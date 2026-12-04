//! `ocpanel web <socket>`, the unprivileged side of the panel. The helper
//! starts it as the panel's own account with an empty environment and writes
//! the launch message to its standard input. It refuses to run as root,
//! cannot gain privileges, and ends when the helper does. It reads the launch
//! message, checks the helper with a ping, and serves HTTPS on the panel's
//! port, and plain HTTP on the metrics port when METRICS_PORT names one. On
//! SIGHUP it asks the helper for the launch message again and serves with
//! its certificates, allowed networks and metrics port from then on.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use nix::sys::prctl;
use nix::sys::signal::{SigSet, Signal};
use nix::unistd::{Pid, geteuid, getppid, getuid};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::{JoinHandle, JoinSet};

use crate::app::{self, App};
use crate::assets::Assets;
use crate::client::{self, Helper};
use crate::launch::Launch;
use crate::net::Network;
use crate::protocol::{Request, Response};
use crate::server::{self, Live, Serving};
use crate::tls;

pub fn run(socket: &Path) -> ExitCode {
    match serve(socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel web: {error}");
            ExitCode::FAILURE
        }
    }
}

fn serve(socket: &Path) -> Result<(), String> {
    // SIGHUP waits until the reload takes it, so one the helper sends
    // before then is neither lost nor the end of the process.
    let mut hangup = SigSet::empty();
    hangup.add(Signal::SIGHUP);
    hangup
        .thread_block()
        .map_err(|error| format!("SIGHUP could not be held for the reload: {error}"))?;
    // SIGTERM and SIGINT stop the web process, as the parent-death signal
    // below and the init system's stop send them. The helper holds them
    // blocked to wait for them, and a child starts with its parent's blocked
    // set, so they are let through here.
    let mut stops = SigSet::empty();
    stops.add(Signal::SIGTERM);
    stops.add(Signal::SIGINT);
    stops
        .thread_unblock()
        .map_err(|error| format!("SIGTERM and SIGINT could not be let through: {error}"))?;
    if getuid().is_root() || geteuid().is_root() {
        return Err("the web process must not run as root".to_owned());
    }
    prctl::set_no_new_privs().map_err(|error| format!("no_new_privs could not be set: {error}"))?;
    prctl::set_pdeathsig(Signal::SIGTERM)
        .map_err(|error| format!("the parent-death signal could not be set: {error}"))?;
    if getppid() == Pid::from_raw(1) {
        return Err("the helper exited before the web process started".to_owned());
    }
    let launch = Launch::read_from(std::io::stdin().lock())?;
    let tls = tls::server_config(
        &launch.chain_pem,
        &launch.key_pem,
        launch.client_ca_pem.as_deref(),
    )?;
    let allowed = networks(&launch.allowed)?;
    let helper = client::over_socket(socket.to_owned());
    let port = launch.port;
    let assets = Arc::new(Assets::new());
    let app = App {
        helper: helper.clone(),
        bulk: client::over_socket(socket.to_owned()),
        host: launch.host.clone(),
        other_hosts: Vec::new(),
        site: "panel",
        scheme: "https",
        assets: Arc::clone(&assets),
        ocserv_version: launch.ocserv_version.clone(),
        image_version: launch.image_version.clone(),
        instance: launch.instance.clone(),
        min_password_length: launch.min_password_length,
        portal_passkeys: false,
    };
    let metrics_app = App {
        helper: helper.clone(),
        bulk: helper.clone(),
        host: launch.host.clone(),
        other_hosts: Vec::new(),
        site: "metrics port",
        scheme: "http",
        assets: Arc::clone(&assets),
        ocserv_version: launch.ocserv_version.clone(),
        image_version: launch.image_version.clone(),
        instance: launch.instance.clone(),
        min_password_length: launch.min_password_length,
        portal_passkeys: false,
    };
    let metrics = match &launch.metrics {
        None => None,
        Some(metrics) => Some((metrics.port, networks(&metrics.allowed)?)),
    };
    let portal = match &launch.portal {
        None => None,
        Some(portal) => Some(Portal {
            port: portal.port,
            tls: tls::server_config(&portal.chain_pem, &portal.key_pem, None)?,
            allowed: portal_networks(&portal.allowed)?,
            app: App {
                helper: helper.clone(),
                bulk: helper.clone(),
                host: portal.host.clone(),
                other_hosts: vec![launch.host.clone()],
                site: "portal",
                scheme: "https",
                assets,
                ocserv_version: launch.ocserv_version.clone(),
                image_version: launch.image_version.clone(),
                instance: launch.instance.clone(),
                min_password_length: launch.min_password_length,
                portal_passkeys: portal.passkeys,
            },
        }),
    };
    drop(launch);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("the runtime could not start: {error}"))?;
    runtime.block_on(async move {
        match helper.call(Request::Ping).await? {
            Response::Pong { version } => say(&format!(
                "panel: web process running as uid {}, connected to helper {version}",
                getuid()
            ))?,
            other => return Err(format!("the helper replied to a ping with {other:?}")),
        }
        let mut hangups = signal(SignalKind::hangup())
            .map_err(|error| format!("SIGHUP could not be taken for the reload: {error}"))?;
        hangup
            .thread_unblock()
            .map_err(|error| format!("SIGHUP could not be let through to the reload: {error}"))?;
        let listener = server::bind(port).await?;
        say(&format!("panel: serving https on port {port}"))?;
        let panel = server::live(Some(tls), allowed);
        let mut servers = JoinSet::new();
        servers.spawn(server::serve(
            listener,
            Arc::clone(&panel),
            app::router(app),
        ));
        let portal = match portal {
            None => None,
            Some(portal) => {
                let listener = server::bind(portal.port).await?;
                say(&format!(
                    "panel: serving the VPN user portal on port {}",
                    portal.port
                ))?;
                let live = server::live(Some(portal.tls), portal.allowed);
                servers.spawn(server::serve(
                    listener,
                    Arc::clone(&live),
                    app::portal_router(portal.app),
                ));
                Some(live)
            }
        };
        let mut metrics_port = MetricsPort {
            app: metrics_app,
            open: None,
        };
        if let Some((port, allowed)) = metrics {
            metrics_port.serve_on(port, allowed).await?;
        }
        tokio::spawn(async move {
            while hangups.recv().await.is_some() {
                reload(&helper, &panel, portal.as_ref(), &mut metrics_port).await;
            }
        });
        match servers.join_next().await {
            Some(Ok(ended)) => ended,
            Some(Err(error)) => Err(format!("a server stopped: {error}")),
            None => Err("no server was started".to_owned()),
        }
    })
}

/// The plain metrics port as it is open now, which a reload opens, moves or
/// closes.
struct MetricsPort {
    app: App,
    open: Option<OpenMetrics>,
}

/// An open metrics port: its number, what it serves with, and the task of
/// its listener.
struct OpenMetrics {
    port: u16,
    serving: Live,
    task: JoinHandle<()>,
}

impl MetricsPort {
    /// Serves the metrics on `port` to `allowed`: on the port open now when
    /// it is that one, and otherwise on a newly bound one in its place.
    async fn serve_on(&mut self, port: u16, allowed: Vec<Network>) -> Result<(), String> {
        if let Some(open) = &self.open
            && open.port == port
        {
            return server::replace(&open.serving, Serving { tls: None, allowed });
        }
        self.close()?;
        let listener = server::bind(port).await?;
        let serving = server::live(None, allowed);
        let live = Arc::clone(&serving);
        let router = app::metrics_router(self.app.clone());
        let task = tokio::spawn(async move {
            if let Err(error) = server::serve(listener, live, router).await {
                eprintln!("ocpanel web: the metrics port stopped: {error}");
            }
        });
        self.open = Some(OpenMetrics {
            port,
            serving,
            task,
        });
        say(&format!(
            "panel: serving the metrics in plain http on port {port}"
        ))
    }

    /// Stops serving the metrics, when they are served.
    fn close(&mut self) -> Result<(), String> {
        match self.open.take() {
            Some(open) => {
                open.task.abort();
                say(&format!("panel: closed the metrics port {}", open.port))
            }
            None => Ok(()),
        }
    }
}

/// Asks the helper for the launch message as it is now and serves with it:
/// the panel's and the portal's certificates and allowed networks, and the
/// metrics port, opened, moved or closed. A part that cannot follow is
/// reported and keeps what it had.
async fn reload(helper: &Helper, panel: &Live, portal: Option<&Live>, metrics: &mut MetricsPort) {
    let launch = match helper.call(Request::Launch).await {
        Ok(Response::Launch { launch }) => launch,
        Ok(other) => {
            eprintln!("ocpanel web: the helper replied to a launch request with {other:?}");
            return;
        }
        Err(error) => {
            eprintln!("ocpanel web: the launch message could not be read again: {error}");
            return;
        }
    };
    let served = tls::server_config(
        &launch.chain_pem,
        &launch.key_pem,
        launch.client_ca_pem.as_deref(),
    )
    .and_then(|tls| {
        let allowed = networks(&launch.allowed)?;
        server::replace(
            panel,
            Serving {
                tls: Some(tls),
                allowed,
            },
        )
    });
    if let Err(error) = served {
        eprintln!("ocpanel web: the panel keeps its certificate and networks: {error}");
    }
    if let (Some(live), Some(launched)) = (portal, &launch.portal) {
        let served =
            tls::server_config(&launched.chain_pem, &launched.key_pem, None).and_then(|tls| {
                let allowed = portal_networks(&launched.allowed)?;
                server::replace(
                    live,
                    Serving {
                        tls: Some(tls),
                        allowed,
                    },
                )
            });
        if let Err(error) = served {
            eprintln!("ocpanel web: the user portal keeps its certificate and networks: {error}");
        }
    }
    let followed = match &launch.metrics {
        Some(launched) => match networks(&launched.allowed) {
            Ok(allowed) => metrics.serve_on(launched.port, allowed).await,
            Err(error) => Err(error),
        },
        None => metrics.close(),
    };
    if let Err(error) = followed {
        eprintln!("ocpanel web: the metrics port could not follow the settings: {error}");
    }
}

/// The networks a launch message lists as CIDR text.
fn networks(listed: &[String]) -> Result<Vec<Network>, String> {
    listed.iter().map(|text| Network::parse(text)).collect()
}

/// The VPN user portal's listener and pages.
struct Portal {
    port: u16,
    tls: Arc<rustls::ServerConfig>,
    allowed: Vec<Network>,
    app: App,
}

/// The networks PANEL_PORTAL_NETWORKS lets reach the portal: every address
/// when it names none.
fn portal_networks(listed: &[String]) -> Result<Vec<Network>, String> {
    if listed.is_empty() {
        return ["0.0.0.0/0", "::/0"]
            .into_iter()
            .map(Network::parse)
            .collect();
    }
    listed.iter().map(|text| Network::parse(text)).collect()
}

/// Writes a line to standard output, the container log.
fn say(line: &str) -> Result<(), String> {
    writeln!(std::io::stdout(), "{line}")
        .map_err(|error| format!("standard output could not be written: {error}"))
}
