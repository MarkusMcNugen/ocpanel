//! The web process's listeners. Connections from addresses outside the
//! allowed networks are dropped before any TLS; at most MAX_CONNECTIONS are
//! served at once; the TLS handshake and each request's headers have time
//! limits; everything else is HTTP/1.1 into the app's router, over TLS but
//! on the plain metrics port. A reload replaces a listener's certificate and
//! allowed networks from its next connection on.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, TryAcquireError};
use tokio_rustls::TlsAcceptor;

use crate::net::{self, Network};

/// The most connections served at once; more are closed on arrival.
pub const MAX_CONNECTIONS: usize = 256;

/// How long a client has to finish the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a client has to send a request's headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// The pause after a failed accept, such as when file descriptors run out.
const ACCEPT_PAUSE: Duration = Duration::from_millis(250);

/// The address a request's connection came from, with an IPv4 address
/// mapped into IPv6 written as IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer(pub IpAddr);

/// The address as IPv4 when it is an IPv4 address mapped into IPv6.
pub fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// Binds the port on every IPv6 and IPv4 address, or on every IPv4 address
/// when the container has no IPv6.
pub async fn bind(port: u16) -> Result<TcpListener, String> {
    match TcpListener::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await {
        Ok(listener) => Ok(listener),
        Err(v6) => TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .await
            .map_err(|v4| format!("port {port} could not be bound: {v4} (on IPv6: {v6})")),
    }
}

/// What a listener serves with: its TLS configuration, none on the plain
/// metrics port, and the networks whose addresses may connect.
pub struct Serving {
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub allowed: Vec<Network>,
}

/// A listener's [`Serving`], shared with the reload that replaces it.
pub type Live = Arc<RwLock<Serving>>;

/// A [`Live`] that serves with `tls` to `allowed`.
pub fn live(tls: Option<Arc<rustls::ServerConfig>>, allowed: Vec<Network>) -> Live {
    Arc::new(RwLock::new(Serving { tls, allowed }))
}

/// Has the listener behind `live` serve with `serving` from its next
/// connection on; a connection it took keeps what it started with.
pub fn replace(live: &Live, serving: Serving) -> Result<(), String> {
    let mut current = live.write().map_err(|error| {
        format!("a listener's certificate and networks are unusable after a failure: {error}")
    })?;
    *current = serving;
    Ok(())
}

/// Serves connections until the listener fails for good, each with what
/// `live` holds when it arrives: over TLS with its configuration, and in
/// plain HTTP without one.
pub async fn serve(listener: TcpListener, live: Live, app: Router) -> Result<(), String> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("ocpanel web: a connection could not be accepted: {error}");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let peer = canonical(address.ip());
        let tls = {
            let serving = live.read().map_err(|error| {
                format!(
                    "a listener's certificate and networks are unusable after a failure: {error}"
                )
            })?;
            if !net::any_contains(&serving.allowed, peer) {
                continue;
            }
            serving.tls.clone()
        };
        let permit = match Arc::clone(&slots).try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => continue,
            Err(TryAcquireError::Closed) => {
                return Err("the connection limit was closed".to_owned());
            }
        };
        let acceptor = tls.map(TlsAcceptor::from);
        let app = app.clone();
        tokio::spawn(async move {
            match acceptor {
                Some(acceptor) => {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => http(tls, app, peer).await,
                        Ok(Err(error)) => {
                            eprintln!("ocpanel web: a TLS handshake from {peer} failed: {error}");
                        }
                        Err(elapsed) => {
                            eprintln!(
                                "ocpanel web: a TLS handshake from {peer} stopped after {elapsed}"
                            );
                        }
                    }
                }
                None => http(stream, app, peer).await,
            }
            drop(permit);
        });
    }
}

/// Serves one connection's HTTP/1.1 requests into the app.
async fn http<T>(io: T, app: Router, peer: IpAddr)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = TowerToHyperService::new(app.layer(Extension(Peer(peer))));
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    if let Err(error) = builder.serve_connection(TokioIo::new(io), service).await
        && !error.is_incomplete_message()
    {
        eprintln!("ocpanel web: a connection from {peer} failed: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_ipv4_is_written_as_ipv4() {
        let mapped: IpAddr = "::ffff:192.168.1.20".parse().unwrap();
        assert_eq!(canonical(mapped), "192.168.1.20".parse::<IpAddr>().unwrap());
        let v6: IpAddr = "fd3e::1".parse().unwrap();
        assert_eq!(canonical(v6), v6);
    }
}
