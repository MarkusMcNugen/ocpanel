//! `ocpanel helper`, the root side of the panel. It owns the admin store,
//! the audit log and every session; it creates helper.sock for the web
//! process and serves only connections from the panel's own account; and it
//! starts the web process as that account, again whenever it exits.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigSet, Signal, kill};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::sys::stat::{Mode, umask};
use nix::unistd::{Gid, Pid, Uid, User, chown, geteuid};
use zeroize::Zeroizing;

use crate::alerts::Alerts;
use crate::audit::Audit;
use crate::blocklist::Blocklist;
use crate::cluster::Cluster;
use crate::config::{FailoverSettings, Settings};
use crate::events::{self, EventLog, Spool};
use crate::failover::Kind;
use crate::history::History;
use crate::host_config::Init;
use crate::launch::{Launch, MetricsLaunch, PortalLaunch};
use crate::occtl::{Control, Occtl};
use crate::password::Hasher;
use crate::protocol::{self, Request, Response, VpnSignIn};
use crate::replication::Places;
use crate::server_settings;
use crate::service::{self, Bootstrap, Failover, Membership, Service, Vpn, VpnCheck};
use crate::sessions::Sessions;
use crate::store::Store;
use crate::vpnusers::Ocpasswd;
use crate::{
    alert_send, alerts, clientcerts, clock, countries, exposure, failover_run, files, firewall,
    geoip, location, passkey, policy, quota, sites,
};

/// The socket the web process talks to, in the runtime directory.
pub const SOCKET_NAME: &str = "helper.sock";

/// The socket ocserv's session script requests VPN sign-in location checks
/// on, in the runtime directory: root's alone, and it serves nothing else.
pub const LOCATION_SOCKET_NAME: &str = "location.sock";

/// The first wait before the web process is started again after it exits.
const FIRST_RESTART_DELAY: Duration = Duration::from_secs(1);

/// The longest wait before the web process is started again.
const MAX_RESTART_DELAY: Duration = Duration::from_secs(60);

/// A web process that ran this long resets the restart delay.
const STABLE_RUN: Duration = Duration::from_secs(60);

/// How often the event spool is read: the most an event waits before the
/// Live events page can show it.
const EVENT_POLL: Duration = Duration::from_secs(2);

pub fn run() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel helper: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The location checks' state at start: the environment, the owner's
/// setting, what was recorded, and the databases, read only while the checks
/// are on. A database that cannot be read is reported, and the checks wait
/// for the next download.
fn location_setup(
    settings: &Settings,
    config_dir: &Path,
    wake: mpsc::Sender<()>,
) -> Result<service::Locations, String> {
    let environment = location::Environment::from_env(&|name: &str| std::env::var_os(name))?;
    let stored = settings.data_dir.join(location::STORED_FILE);
    let on = location::Stored::open(&stored)?.in_force(&environment).on;
    let key_set = geoip::environment_key(&|name: &str| std::env::var_os(name))?.is_some()
        || geoip::saved_key(&geoip::key_file(config_dir))?.is_some();
    let atlas = match on {
        false => None,
        true => match location::load_atlas(config_dir, key_set) {
            Ok(atlas) => atlas,
            Err(error) => {
                eprintln!("ocpanel helper: location checks: {error}");
                None
            }
        },
    };
    Ok(service::Locations {
        environment,
        stored,
        atlas,
        learning: location::Learning::open(&settings.data_dir.join("locations.json"))?,
        wake: Some(wake),
        last: None,
        users_page: format!(
            "https://{}:{}/users",
            settings.host.authority(),
            settings.port
        ),
    })
}

/// Keeps the location databases current while the location checks are on:
/// checks FIRST_CHECK after the helper starts, then on the refresh schedule,
/// and at once when the service wakes it, as when an owner turns the checks
/// on. Downloads run outside the service's lock; a pass that installed a
/// database has the service read the databases again. What each pass did
/// goes to the container log.
fn keep_locations_current(service: &Mutex<Service>, woken: &Receiver<()>, config_dir: &Path) {
    let mut wait = geoip::FIRST_CHECK;
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = geoip::CHECK_EVERY;
        let plan = match service.lock() {
            Ok(service) => service.location_plan(),
            Err(poisoned) => Err(format!(
                "the helper's state is unusable after a failure: {poisoned}"
            )),
        };
        let (key, refresh) = match plan {
            Ok(Some(plan)) => plan,
            Ok(None) => continue,
            Err(error) => {
                eprintln!("ocpanel helper: location databases: {error}");
                continue;
            }
        };
        wait = Duration::from_secs(refresh);
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => {
                eprintln!("ocpanel helper: location databases: {error}");
                continue;
            }
        };
        let done = geoip::update_locators(config_dir, key.as_ref(), now);
        let installed = match &done {
            Ok(installed) => {
                for copy in installed {
                    eprintln!("ocpanel helper: location databases: downloaded {copy}");
                }
                !installed.is_empty()
            }
            Err(error) => {
                eprintln!("ocpanel helper: the location database download failed: {error}");
                false
            }
        };
        let reloaded = match service.lock() {
            Ok(mut service) => {
                let reloaded = if installed || service.needs_atlas() {
                    service.reload_atlas(config_dir)
                } else {
                    Ok(())
                };
                let outcome = match (&reloaded, done) {
                    (Ok(()), done) => done,
                    (Err(problem), Ok(_installed)) => {
                        Err(format!("the databases could not be read: {problem}"))
                    }
                    (Err(problem), Err(download)) => Err(format!(
                        "{download}; and the databases could not be read: {problem}"
                    )),
                };
                service.note_location_check(now, outcome);
                reloaded
            }
            Err(poisoned) => Err(format!(
                "the helper's state is unusable after a failure: {poisoned}"
            )),
        };
        if let Err(error) = reloaded {
            eprintln!("ocpanel helper: location databases: {error}");
        }
    }
}

fn serve() -> Result<(), String> {
    if !geteuid().is_root() {
        return Err("the helper must run as root".to_owned());
    }
    // Every thread started from here holds TERM and INT back, so only the
    // stop thread takes them. Children start with no signal held, since
    // Command clears the mask they inherit.
    let stops = stop_signals();
    stops
        .thread_block()
        .map_err(|error| format!("TERM and INT could not be held for the stop thread: {error}"))?;
    let settings = crate::host_config::settings()?;
    let config_dir = crate::config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let intrusion_places = crate::ids::Places::from_env(&|name: &str| std::env::var_os(name))?;
    umask(Mode::from_bits_truncate(0o077));
    let account = User::from_name(&settings.service_user)
        .map_err(|error| {
            format!(
                "the user '{}' could not be looked up: {error}",
                settings.service_user
            )
        })?
        .ok_or_else(|| format!("the user '{}' does not exist", settings.service_user))?;

    files::create_private_dir(&settings.data_dir)?;
    let mut store = Store::open(&settings.data_dir.join("admins.json"))?;
    let mut audit = Audit::open(&settings.data_dir.join("audit.log"))?;
    let hasher = Hasher::new(settings.argon2_memory_kib, settings.argon2_passes)?;
    let policy = settings.policy();
    let created = service::bootstrap(
        &mut store,
        &mut audit,
        &hasher,
        &policy,
        &settings.admin_user,
        settings.admin_password_file.as_deref(),
        clock::now()?,
    )?;
    match created {
        Bootstrap::Existing => {}
        Bootstrap::FromFile { name } => say(&format!(
            "panel: first admin '{name}' created as owner with the password from PANEL_ADMIN_PASSWORD_FILE"
        ))?,
        Bootstrap::OneTime { name, password } => say(&format!(
            "panel: first admin '{name}' created as owner; one-time password: {password} \
             (shown only now; it must be replaced at the first sign-in)"
        ))?,
    }
    let started = clock::now()?;
    let failover = match &settings.failover {
        Some(chosen) => Some(failover_setup(chosen, &settings, &config_dir, started)?),
        None => None,
    };
    if let Some(failover) = &failover {
        service::prepare_audit(&mut audit, failover)?;
    }
    let restored = settings.runtime_dir.join(crate::backup::RESTORED);
    if let Some(record) = crate::backup::take_restored(&restored)? {
        audit.record(
            started,
            &record.by,
            "local",
            "backup.restore.apply",
            crate::audit::Outcome::Allowed,
            &record.detail,
        )?;
    }

    let spool_dir = events::spool_dir(|name: &str| std::env::var_os(name))?;
    if settings.plain_host {
        files::create_private_dir(&spool_dir)?;
    }
    let spool = Spool::new(spool_dir.clone());
    let (wake, woken) = mpsc::channel();
    let (alert_wake, alert_woken) = mpsc::channel();
    let alerts = Alerts::open(
        &settings.data_dir.join("alerts.json"),
        &settings.data_dir.join("country-drops.json"),
        alerts::environment_mail(&|name: &str| std::env::var_os(name))?,
        settings.host.authority(),
        Some(alert_wake),
        clock::now()?,
    )?;
    let (crowdsec_wake, crowdsec_woken) = mpsc::channel();
    let (location_wake, location_woken) = mpsc::channel();
    let (launch_wake, launch_woken) = mpsc::channel();
    let locations = location_setup(&settings, &config_dir, location_wake)?;
    let listener = bind_socket(&settings.runtime_dir, account.uid, account.gid)?;
    let location_listener = bind_location_socket(&settings.runtime_dir)?;
    let backup_places = crate::backup::Places::new(
        config_dir.clone(),
        settings.plain_host,
        &settings.passwd_file,
        &settings.otp_file,
        &settings.ocserv_config,
    );
    for left in crate::backup::clear_leftovers(&backup_places)? {
        say(&format!(
            "panel: removed {left}, which an interrupted backup or restore left behind"
        ))?;
    }
    let settings_files = server_settings::Files {
        state: match settings.plain_host {
            true => settings.data_dir.join("settings-record"),
            false => settings.ocserv_config.with_file_name("panel-settings"),
        },
        stored: settings.data_dir.join("settings.env"),
    };
    // A plain host has no firewall.sh to export the country rules' ports and
    // exempt networks; they come from ocpanel's own firewall's description.
    let country_variables = match settings.plain_host {
        true => {
            let config = crate::serverconf::ServerConfig::read(&settings.ocserv_config)?;
            let spec = crate::host_firewall::spec_of(&settings, &config, Vec::new())?;
            crate::host_firewall::country_variables(&spec, &settings)
        }
        false => BTreeMap::new(),
    };
    let renderer: Box<dyn server_settings::Renderer> = match settings.plain_host {
        true => {
            let host = crate::host_config::Host {
                config: settings.ocserv_config.clone(),
                state: settings_files.state.clone(),
                stored: settings_files.stored.clone(),
            };
            host.record()?;
            Box::new(host)
        }
        false => Box::new(server_settings::System),
    };
    let authority = clientcerts::System {
        ca: clientcerts::CaFiles::of(&settings.certs_dir, settings.client_ca.as_ref()),
        key_type: settings.key_type,
        organization: settings.ca_org.clone(),
        days: settings.ca_days,
    };
    if settings.plain_host {
        match authority.ensure() {
            Ok(true) => say(&format!(
                "panel: made the CA for VPN users' client certificates, {}",
                authority.ca.certificate.display()
            ))?,
            Ok(false) => {}
            Err(error) => eprintln!(
                "ocpanel helper: the CA for VPN users' client certificates cannot issue or revoke: {error}"
            ),
        }
    }
    let mut service = Service::new(
        policy,
        store,
        audit,
        hasher,
        Sessions::new(
            settings.session_idle_minutes * 60,
            settings.session_max_hours * 3600,
        ),
        settings.second_factor_minutes * 60,
        Vpn {
            control: Box::new(Occtl),
            users: Box::new(Ocpasswd {
                passwd_file: settings.passwd_file.clone(),
                otp_file: settings.otp_file.clone(),
            }),
            history: History::new(settings.history_hours, settings.sample_seconds)?,
            ocserv_config: settings.ocserv_config.clone(),
            events: EventLog::new(settings.history_hours),
            address: settings.vpn_address.clone(),
            blocklist: Blocklist::open(
                &settings.data_dir.join("blocklist.json"),
                settings.blocking,
            )?,
            firewall: Box::new(firewall::System {
                backend: settings.firewall.ok_or(
                    "PANEL_FIREWALL is not set; the entrypoint sets it to the firewall it loaded",
                )?,
                site_lock: settings.site_lock.clone(),
                config_dir: config_dir.clone(),
            }),
            docker_hosts: docker_hosts(&settings)?,
            settings: settings_files,
            renderer,
            restart: match (settings.plain_host, Init::of_this_host()) {
                (true, Init::Systemd) => Some(Box::new(crate::host_config::Systemd {
                    unit: settings.ocserv_service.clone(),
                })),
                (true, Init::OpenRc) => Some(Box::new(crate::host_config::OpenRc {
                    service: settings.ocserv_service.clone(),
                })),
                (false, _) => None,
            },
            launch_wake: Some(launch_wake),
            certificate_files: certificate_files(&settings)?,
            client_certificates: clientcerts::Records::open(
                &settings.data_dir.join("client-certificates.json"),
            )?,
            authority: Box::new(authority),
            client_cert_days: settings.client_cert_days,
            local_networks: exposure::local_networks(&read_text(Path::new("/proc/net/route"))?)?,
            sites: sites::Sites::open(&settings.data_dir.join("site-rules.json"))?,
            firewall_policy: policy::PolicyFile::open(
                &settings.data_dir.join("firewall-policy.json"),
            )?
            .ok_or("the firewall policy is missing, which the container's start makes")?,
            source_check: settings.source_check,
            countries: countries::Setup {
                environment: countries::Environment::from_env(&crate::host_config::with_extra(
                    country_variables,
                ))?,
                stored: countries::stored_path(&config_dir),
                database: countries::database_path(&config_dir)
                    .and_then(|path| countries::Named::open(&path)),
                maxmind: geoip::Maxmind {
                    environment: geoip::environment_key(&|name: &str| std::env::var_os(name))?,
                    key_file: geoip::key_file(&config_dir),
                    database_file: geoip::database_file(&config_dir),
                    candidate: None,
                    reread: false,
                    busy: false,
                    last: None,
                    wake: Some(wake),
                    lite: settings.plain_host.then(|| config_dir.clone()),
                },
            },
            alerts,
            crowdsec: crate::crowdsec::Bouncer::new(
                crate::crowdsec::Fields::from_env(&|name: &str| std::env::var_os(name))?,
                settings.data_dir.join(crate::crowdsec::FILE),
                config_dir.clone(),
                settings.firewall,
                Some(crowdsec_wake),
            ),
            passkeys: passkey::relying_party(
                passkey::PANEL_NAME,
                &settings.host,
                settings.port,
                Duration::from_secs(settings.second_factor_minutes * 60),
            )
            .and_then(|party| party.self_test().map(|()| party)),
            portal_passkeys: match &settings.portal {
                Some(portal) => passkey::relying_party(
                    passkey::PORTAL_NAME,
                    &settings.vpn_address.host,
                    portal.port,
                    Duration::from_secs(settings.second_factor_minutes * 60),
                )
                .and_then(|party| party.self_test().map(|()| party)),
                None => Err(passkey::Unavailable::PortalOff),
            },
            locations,
            failover,
            metrics_tokens: crate::metrics::Tokens::open(
                &settings.data_dir.join("metrics-tokens.json"),
            )?,
            read_drops: countries::read_drop_counter,
            read_neighbors: crate::neighbors::read_table,
            scan_engine: run_scan,
            scan_settings: settings.data_dir.join(crate::scan::SETTINGS_FILE),
            other_ports: crate::config::other_ports(
                &|name: &str| std::env::var_os(name),
                settings.port,
                settings.portal.as_ref().map(|portal| portal.port),
                settings.failover.as_ref(),
            )
            .map_err(|error| error.to_string())?,
            backups: service::Backups::new(
                backup_places,
                read_text(Path::new(HOST_NAME_FILE))?.trim().to_owned(),
            ),
            quotas: quota::Keeper::open(quota::Place {
                limits: settings.data_dir.join(quota::FILE),
                usage: settings.data_dir.join(quota::USAGE_FILE),
                counted: settings.runtime_dir.join(quota::COUNTED_FILE),
                refused: settings.runtime_dir.join(quota::REFUSED_FILE),
                zone: quota::server_zone(time_zone()?.as_deref())?,
            })?,
            profiles: crate::profiles::Profiles::open(
                &settings.data_dir.join(crate::profiles::FILE),
            )?,
            onboarding: service::Onboarding {
                links: crate::onboarding::Links::open(
                    &settings.data_dir.join(crate::onboarding::FILE),
                )?,
                portal: settings.portal.as_ref().map(|portal| {
                    format!(
                        "https://{}:{}",
                        settings.vpn_address.host.authority(),
                        portal.port
                    )
                }),
                hello: settings.host.clone(),
                send: crate::alert_send::send_mail,
            },
            intrusions: service::Intrusions {
                running: intrusion_places.is_some(),
                kept: crate::ids::kept_dir(&config_dir),
                mutes: settings.data_dir.join(crate::ids::MUTES_FILE),
                groups: crate::ids::Groups::default(),
                events_page: format!(
                    "https://{}:{}/events?kind=intrusion",
                    settings.host.authority(),
                    settings.port
                ),
            },
        },
    );
    service.add_untaken_usage()?;
    let saved_history = settings.data_dir.join(crate::history::SAVED_FILE);
    match crate::history::read_saved(&saved_history) {
        Ok(restored) => {
            if let Some(first) = restored.unreadable.first() {
                eprintln!(
                    "ocpanel helper: {}: left out {} saved entries that no longer parse; the first, {first}",
                    saved_history.display(),
                    restored.unreadable.len()
                );
            }
            let (samples, events) = service.restore_history(restored, started);
            if samples + events > 0 {
                say(&format!(
                    "panel: kept {samples} dashboard samples and {events} Live events from before the last stop"
                ))?;
            }
        }
        Err(error) => eprintln!(
            "ocpanel helper: the dashboard and Live events start empty, since what the last stop saved cannot be read: {error}"
        ),
    }
    let service = Arc::new(Mutex::new(service));
    let stopped = Arc::clone(&service);
    thread::Builder::new()
        .name("stop".to_owned())
        .spawn(move || stop_on_signal(&stops, &stopped, &saved_history))
        .map_err(|error| format!("the stop thread could not start: {error}"))?;
    if let Some(chosen) = &settings.failover {
        failover_run::start(&service, chosen)?;
    }
    let sampled = Arc::clone(&service);
    let interval = Duration::from_secs(settings.sample_seconds);
    thread::Builder::new()
        .name("sampler".to_owned())
        .spawn(move || sample_every(&sampled, interval))
        .map_err(|error| format!("the sampling thread could not start: {error}"))?;
    let collected = Arc::clone(&service);
    thread::Builder::new()
        .name("events".to_owned())
        .spawn(move || collect_events(&collected, &spool))
        .map_err(|error| format!("the event thread could not start: {error}"))?;
    if settings.plain_host {
        let log = OcservLog::of(&settings, Init::of_this_host());
        let followed = Spool::new(spool_dir.clone());
        say(&format!(
            "panel: following ocserv's log, {}",
            log.describe()
        ))?;
        thread::Builder::new()
            .name("ocserv-log".to_owned())
            .spawn(move || follow_ocserv_log(&log, &followed))
            .map_err(|error| format!("the ocserv log thread could not start: {error}"))?;
        let listed = Arc::clone(&service);
        thread::Builder::new()
            .name("revocations".to_owned())
            .spawn(move || keep_revocation_list_current(&listed))
            .map_err(|error| format!("the revocation list thread could not start: {error}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(places) = &intrusion_places {
            match crate::ids::bind(&places.socket()) {
                Ok(socket) => {
                    let alerted = Spool::new(spool_dir.clone());
                    thread::Builder::new()
                        .name("intrusions".to_owned())
                        .spawn(move || intrusion_log(&socket, &alerted))
                        .map_err(|error| {
                            format!("the intrusion alert thread could not start: {error}")
                        })?;
                }
                Err(error) => eprintln!(
                    "ocpanel helper: Suricata's alerts cannot be received, so Live events shows none: {error}"
                ),
            }
        }
        let logged = Spool::new(spool_dir);
        thread::Builder::new()
            .name("firewall-log".to_owned())
            .spawn(move || firewall_log(&logged))
            .map_err(|error| format!("the firewall log thread could not start: {error}"))?;
    }
    let downloads = Arc::clone(&service);
    let geoip_dir = config_dir.clone();
    thread::Builder::new()
        .name("geoip".to_owned())
        .spawn(move || keep_geoip_current(&downloads, &woken, &geoip_dir))
        .map_err(|error| format!("the GeoLite2 download thread could not start: {error}"))?;
    let bouncing = Arc::clone(&service);
    thread::Builder::new()
        .name("crowdsec".to_owned())
        .spawn(move || keep_crowdsec(&bouncing, &crowdsec_woken))
        .map_err(|error| format!("the CrowdSec bouncer thread could not start: {error}"))?;
    let located = Arc::clone(&service);
    let locations_dir = config_dir.clone();
    thread::Builder::new()
        .name("locations".to_owned())
        .spawn(move || keep_locations_current(&located, &location_woken, &locations_dir))
        .map_err(|error| {
            format!("the location database download thread could not start: {error}")
        })?;
    let sender = Arc::clone(&service);
    let hello = settings.host.clone();
    thread::Builder::new()
        .name("alerts".to_owned())
        .spawn(move || {
            alert_send::keep_sending(
                &sender,
                &alert_woken,
                &countries::reset_drop_counter,
                &|delivery| alert_send::send(delivery, &hello),
            );
        })
        .map_err(|error| format!("the alert thread could not start: {error}"))?;
    let checked = Arc::clone(&service);
    thread::Builder::new()
        .name("location-accept".to_owned())
        .spawn(move || accept_location_checks(&location_listener, &checked))
        .map_err(|error| format!("the location check thread could not start: {error}"))?;
    let web = Arc::new(WebSide {
        settings: settings.clone(),
        state: Mutex::new(WebState::default()),
    });
    let checked = Arc::clone(&web);
    thread::Builder::new()
        .name("launch".to_owned())
        .spawn(move || keep_launch_current(&checked, &launch_woken, interval))
        .map_err(|error| format!("the launch check thread could not start: {error}"))?;
    let web_uid = account.uid;
    let answering = Arc::clone(&web);
    let acceptor = thread::Builder::new()
        .name("accept".to_owned())
        .spawn(move || accept(&listener, &service, web_uid, &answering))
        .map_err(|error| format!("the connection thread could not start: {error}"))?;
    say(&format!(
        "panel: helper listening on {}",
        settings.runtime_dir.join(SOCKET_NAME).display()
    ))?;
    supervise_web(
        &settings,
        &settings.runtime_dir.join(SOCKET_NAME),
        account.uid,
        account.gid,
        &acceptor,
        &web,
    )
}

/// The web process as the helper runs it, with the settings its launch
/// message is built from.
struct WebSide {
    settings: Settings,
    state: Mutex<WebState>,
}

/// The web process's ID while it runs and is not reaped, and the launch
/// message it serves with.
#[derive(Default)]
struct WebState {
    pid: Option<Pid>,
    served: Option<Launch>,
}

impl WebSide {
    fn state(&self) -> MutexGuard<'_, WebState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// The launch message as it is now, with the ocserv version the web
    /// process started with; none before its first start.
    fn launch_now(&self) -> Result<Option<Launch>, String> {
        let version = match &self.state().served {
            Some(served) => served.ocserv_version.clone(),
            None => return Ok(None),
        };
        launch_message(&self.settings, version).map(Some)
    }

    /// The reply to the web process's launch request after a SIGHUP; what
    /// it replies with is what the web process serves with from then on.
    fn answer_launch(&self) -> Response {
        match self.launch_now() {
            Ok(Some(launch)) => {
                self.state().served = Some(launch.clone());
                Response::Launch {
                    launch: Box::new(launch),
                }
            }
            Ok(None) => Response::Error {
                message: "the web process has not started yet".to_owned(),
            },
            Err(message) => Response::Error { message },
        }
    }
}

/// Has the web process load the launch message again, with SIGHUP, when the
/// message differs from what it serves with: after a certificate renewal,
/// a change to the allowed networks, or on a plain host a save of the
/// metrics settings. Checks every `interval` and when woken, as after a
/// settings save. A launch message that cannot be built is reported once,
/// until it builds again or fails otherwise.
fn keep_launch_current(web: &WebSide, woken: &Receiver<()>, interval: Duration) {
    let mut reported: Option<String> = None;
    loop {
        match woken.recv_timeout(interval) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let fresh = match web.launch_now() {
            Ok(Some(fresh)) => fresh,
            Ok(None) => continue,
            Err(error) => {
                if reported.as_ref() != Some(&error) {
                    eprintln!(
                        "ocpanel helper: the web process keeps what it serves with, since its launch message could not be built: {error}"
                    );
                    reported = Some(error);
                }
                continue;
            }
        };
        reported = None;
        let state = web.state();
        if let (Some(pid), Some(served)) = (state.pid, &state.served)
            && *served != fresh
            && let Err(error) = kill(pid, Signal::SIGHUP)
        {
            eprintln!(
                "ocpanel helper: the web process could not be told to load its launch message again: {error}"
            );
        }
    }
}

/// Waits for the web process to end without reaping it, so its ID cannot
/// pass to another process while the launch check may still signal it.
#[cfg(target_os = "linux")]
fn wait_unreaped(pid: Pid) -> Result<(), String> {
    use nix::errno::Errno;
    use nix::sys::wait::{Id, WaitPidFlag, waitid};
    loop {
        match waitid(Id::Pid(pid), WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT) {
            Ok(_ended) => return Ok(()),
            Err(Errno::EINTR) => {}
            Err(error) => return Err(format!("the web process could not be waited for: {error}")),
        }
    }
}

/// Without waitid the web process is not signaled: its ID is given up as it
/// starts, and it serves the launch message it starts with.
#[cfg(not(target_os = "linux"))]
fn wait_unreaped(_pid: Pid) -> Result<(), String> {
    Ok(())
}

/// This server's part in a cluster as FAILOVER_ENABLED and the rest choose
/// it, with its place in the cluster it founded or joined, if any.
fn failover_setup(
    chosen: &FailoverSettings,
    settings: &Settings,
    config_dir: &Path,
    now: u64,
) -> Result<Failover, String> {
    let member = match Cluster::open(&settings.data_dir)? {
        Some(cluster) if cluster.state.kind == Kind::Witness => {
            return Err(format!(
                "{} contains a witness's failover state, which a VPN server cannot use",
                cluster.dir().display()
            ));
        }
        Some(cluster) => Some(Membership::new(cluster)?),
        None => None,
    };
    Ok(Failover {
        name: chosen.name.clone(),
        port: chosen.port,
        host: chosen.host.clone(),
        data_dir: settings.data_dir.clone(),
        places: Places {
            config_dir: config_dir.to_owned(),
            data_dir: settings.data_dir.clone(),
            passwd_file: settings.passwd_file.clone(),
            otp_file: settings.otp_file.clone(),
        },
        certificates: Box::new(crate::cluster::System),
        started: now,
        timings: chosen.timings,
        member,
    })
}

/// Creates the runtime directory, root:<account> 0750, and the socket in
/// it, <account> 0600. Until the socket's owner and mode are set it is
/// root's under the 077 umask, so nobody else can connect in between.
/// TZ, the server's time zone; none when it is unset.
fn time_zone() -> Result<Option<String>, String> {
    match std::env::var("TZ") {
        Ok(zone) => Ok(Some(zone)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(zone)) => Err(format!("TZ is not UTF-8: {zone:?}")),
    }
}

fn bind_socket(runtime_dir: &Path, uid: Uid, gid: Gid) -> Result<UnixListener, String> {
    fs::create_dir_all(runtime_dir)
        .map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
    chown(runtime_dir, Some(Uid::from_raw(0)), Some(gid))
        .map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
    fs::set_permissions(runtime_dir, Permissions::from_mode(0o750))
        .map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
    let path = runtime_dir.join(SOCKET_NAME);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    let listener =
        UnixListener::bind(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    chown(&path, Some(uid), Some(gid)).map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(listener)
}

fn accept(
    listener: &UnixListener,
    service: &Arc<Mutex<Service>>,
    web_uid: Uid,
    web: &Arc<WebSide>,
) {
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let service = Arc::clone(service);
                let web = Arc::clone(web);
                let started = thread::Builder::new()
                    .name("connection".to_owned())
                    .spawn(move || serve_connection(stream, &service, web_uid, &web));
                if let Err(error) = started {
                    eprintln!("ocpanel helper: a connection thread could not start: {error}");
                }
            }
            Err(error) => eprintln!("ocpanel helper: a connection could not be accepted: {error}"),
        }
    }
}

/// Creates the location socket in the runtime directory, root's and mode
/// 0600, so the web process's account cannot connect to it.
fn bind_location_socket(runtime_dir: &Path) -> Result<UnixListener, String> {
    let path = runtime_dir.join(LOCATION_SOCKET_NAME);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    let listener =
        UnixListener::bind(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(listener)
}

/// Replies to the VPN sign-in location checks ocserv's session script requests
/// for, one a connection.
fn accept_location_checks(listener: &UnixListener, service: &Arc<Mutex<Service>>) {
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let service = Arc::clone(service);
                let started = thread::Builder::new()
                    .name("location-check".to_owned())
                    .spawn(move || check_location(stream, &service));
                if let Err(error) = started {
                    eprintln!("ocpanel helper: a location check thread could not start: {error}");
                }
            }
            Err(error) => eprintln!(
                "ocpanel helper: a location check connection could not be accepted: {error}"
            ),
        }
    }
}

/// Replies to one location check. A peer that is not root, or whose request
/// cannot be read, is disconnected without a reply, and the session
/// script lets its client in unchecked.
fn check_location(mut stream: UnixStream, service: &Mutex<Service>) {
    match getsockopt(&stream, PeerCredentials) {
        Ok(credentials) if credentials.uid() == 0 => {}
        Ok(credentials) => {
            eprintln!(
                "ocpanel helper: refused a location check from uid {} pid {}",
                credentials.uid(),
                credentials.pid()
            );
            return;
        }
        Err(error) => {
            eprintln!("ocpanel helper: a location check's credentials could not be read: {error}");
            return;
        }
    }
    let wait = Duration::from_secs(location::VPN_CHECK_WAIT_SECONDS);
    let read = stream
        .set_read_timeout(Some(wait))
        .and_then(|()| stream.set_write_timeout(Some(wait)))
        .map_err(|error| format!("its connection could not be set up: {error}"))
        .and_then(|()| protocol::read_message(&mut stream))
        .and_then(|message| match message {
            Some(message) => protocol::decode::<VpnSignIn>(&message),
            None => Err("the connection closed before the request".to_owned()),
        });
    let sign_in = match read {
        Ok(sign_in) => sign_in,
        Err(error) => {
            eprintln!("ocpanel helper: a location check could not be read: {error}");
            return;
        }
    };
    let mut service = match service.lock() {
        Ok(service) => service,
        Err(poisoned) => {
            eprintln!(
                "ocpanel helper: the location check of {}'s VPN sign-in could not run: the \
                 helper's state is unusable after a failure: {poisoned}",
                sign_in.user
            );
            return;
        }
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!(
                "ocpanel helper: the location check of {}'s VPN sign-in could not run: {error}",
                sign_in.user
            );
            return;
        }
    };
    let checked = service.check_vpn_sign_in(&sign_in, now, &mut |verdict| {
        protocol::encode(verdict).and_then(|bytes| protocol::write_message(&mut stream, &bytes))
    });
    drop(service);
    match checked {
        VpnCheck::Answered {
            unsaved: Some(problem),
        } => eprintln!(
            "ocpanel helper: what {}'s VPN sign-in showed could not be saved: {problem}",
            sign_in.user
        ),
        VpnCheck::Answered { unsaved: None } => {}
        VpnCheck::Undelivered { problem } => eprintln!(
            "ocpanel helper: the result of the location check of {}'s VPN sign-in did not reach \
             the session script, so the client connects unchecked: {problem}",
            sign_in.user
        ),
    }
}

/// Replies to requests on one connection until the peer closes it: a launch
/// request from `web`, every other one from the service. A peer that is not
/// the panel's account is disconnected without a reply.
fn serve_connection(mut stream: UnixStream, service: &Mutex<Service>, web_uid: Uid, web: &WebSide) {
    match getsockopt(&stream, PeerCredentials) {
        Ok(credentials) if credentials.uid() == web_uid.as_raw() => {}
        Ok(credentials) => {
            eprintln!(
                "ocpanel helper: refused a connection from uid {} pid {}",
                credentials.uid(),
                credentials.pid()
            );
            return;
        }
        Err(error) => {
            eprintln!("ocpanel helper: a connection's credentials could not be read: {error}");
            return;
        }
    }
    loop {
        let message = match protocol::read_message(&mut stream) {
            Ok(Some(message)) => Zeroizing::new(message),
            Ok(None) => return,
            Err(error) => {
                eprintln!("ocpanel helper: {error}");
                return;
            }
        };
        let response = match protocol::decode::<Request>(&message) {
            Ok(Request::Launch) => web.answer_launch(),
            Ok(request) => handle(service, request),
            Err(message) => Response::Invalid { message },
        };
        drop(message);
        let sent = protocol::encode(&response)
            .and_then(|bytes| protocol::write_message(&mut stream, &bytes));
        if let Err(error) = sent {
            eprintln!("ocpanel helper: {error}");
            return;
        }
    }
}

/// The certificates the Certificates page shows besides the VPN server's:
/// in the image, its CA in CONFIG_DIR/certs and the panel's own; on a plain
/// host, which has no such CA and whose panel serves ocserv's certificate,
/// the panel's only when PANEL_CERT names one; and the user portal's when it
/// has one of its own.
fn certificate_files(settings: &Settings) -> Result<Vec<(String, PathBuf)>, String> {
    let config_dir = settings
        .data_dir
        .parent()
        .ok_or_else(|| format!("{} has no parent", settings.data_dir.display()))?;
    let mut files = Vec::new();
    if !settings.plain_host {
        files.push((
            "Certificate authority".to_owned(),
            config_dir.join("certs").join("ca.pem"),
        ));
    }
    match (&settings.own_certificate, settings.plain_host) {
        (Some((cert, _key)), _) => files.push(("Admin panel".to_owned(), cert.clone())),
        (None, true) => {}
        (None, false) => files.push((
            "Admin panel".to_owned(),
            settings.data_dir.join("tls").join("cert.pem"),
        )),
    }
    if let Some(portal) = &settings.portal
        && let Some((cert, _key)) = &portal.own_certificate
    {
        files.push(("User portal".to_owned(), cert.clone()));
    }
    Ok(files)
}

/// The Docker host's address, from the default route, as the panel admits
/// it: the firewall blocklist never contains it. A plain host has none.
fn docker_hosts(settings: &Settings) -> Result<Vec<IpAddr>, String> {
    if settings.plain_host {
        return Ok(Vec::new());
    }
    let table = fs::read_to_string("/proc/net/route")
        .map_err(|error| format!("/proc/net/route: {error}"))?;
    Ok(exposure::default_gateway(&table)?
        .map(IpAddr::V4)
        .into_iter()
        .collect())
}

/// Samples the VPN server into the dashboard's history every `interval`; a
/// failed sample is reported in the container log and sampling goes on.
fn sample_every(service: &Mutex<Service>, interval: Duration) {
    loop {
        thread::sleep(interval);
        let sampled = clock::now().and_then(|now| match service.lock() {
            Ok(mut service) => {
                if let Err(error) = service.expire_blocks(now) {
                    eprintln!("ocpanel helper: a block whose time ran out stays: {error}");
                }
                service.sample(now)
            }
            Err(poisoned) => Err(format!(
                "the helper's state is unusable after a failure: {poisoned}"
            )),
        });
        if let Err(error) = sampled {
            eprintln!("ocpanel helper: the VPN server could not be sampled: {error}");
        }
    }
}

/// How often a plain host's helper writes the client CA's revocation list
/// again, well inside the 365 days each list is valid.
const REVOCATION_LIST_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// Writes the client CA's revocation list again every
/// `REVOCATION_LIST_EVERY` on a plain host, where no entrypoint does; a
/// failure is reported in ocpanel's log and the next day tries again.
fn keep_revocation_list_current(service: &Mutex<Service>) {
    loop {
        thread::sleep(REVOCATION_LIST_EVERY);
        let written = match service.lock() {
            Ok(mut service) => service.refresh_revocation_list(),
            Err(poisoned) => Err(format!(
                "the helper's state is unusable after a failure: {poisoned}"
            )),
        };
        if let Err(error) = written {
            eprintln!(
                "ocpanel helper: the revocation list of VPN users' certificates could not be written again, and certificate sign-in stops when the one in place expires: {error}"
            );
        }
    }
}

/// Moves the events in the spool into the live events every `EVENT_POLL`,
/// naming the user behind each firewall match and intrusion alert from the
/// sessions occtl lists then. A file or a step that fails is reported in the
/// container log, and collecting goes on.
fn collect_events(service: &Mutex<Service>, spool: &Spool) {
    loop {
        thread::sleep(EVENT_POLL);
        let drained = spool.drain();
        for problem in &drained.problems {
            eprintln!("ocpanel helper: an event file: {problem}");
        }
        let mut found = drained.events;
        if events::names_wanted(&found) {
            match Occtl.sessions() {
                Ok(sessions) => events::name_users(&mut found, &sessions),
                Err(error) => eprintln!(
                    "ocpanel helper: firewall matches and intrusion alerts were recorded without their users, since occtl did not list the sessions: {error}"
                ),
            }
        }
        let recorded = clock::now().and_then(|now| match service.lock() {
            Ok(mut service) => service.record_events(now, found),
            Err(poisoned) => Err(format!(
                "the helper's state is unusable after a failure: {poisoned}"
            )),
        });
        if let Err(error) = recorded {
            eprintln!("ocpanel helper: the live events could not be updated: {error}");
        }
    }
}

/// Where a plain host's ocserv logs: the journal of its systemd unit, or a
/// syslog file.
enum OcservLog {
    Journal(String),
    File(PathBuf),
}

impl OcservLog {
    /// PANEL_OCSERV_LOG's file when it names one; otherwise the journal of
    /// ocserv's unit under systemd, or under OpenRC /var/log/messages, where
    /// the syslog daemon writes.
    fn of(settings: &Settings, init: Init) -> OcservLog {
        match (&settings.ocserv_log, init) {
            (Some(file), _) => OcservLog::File(file.clone()),
            (None, Init::Systemd) => OcservLog::Journal(settings.ocserv_service.clone()),
            (None, Init::OpenRc) => OcservLog::File(PathBuf::from("/var/log/messages")),
        }
    }

    fn describe(&self) -> String {
        match self {
            OcservLog::Journal(unit) => format!("the journal of {unit}"),
            OcservLog::File(path) => path.display().to_string(),
        }
    }

    /// The command that prints each line the log gains from now on.
    fn follower(&self) -> Command {
        match self {
            OcservLog::Journal(unit) => {
                let mut command = Command::new("journalctl");
                command.args([
                    "--quiet", "--unit", unit, "--follow", "--output", "cat", "--lines", "0",
                ]);
                command
            }
            OcservLog::File(path) => {
                let mut command = Command::new("tail");
                command.args(["-n", "0", "-F"]).arg(path);
                command
            }
        }
    }

    /// What ocserv wrote in a line the follower printed: the whole line from
    /// the journal, and from a syslog file the message of a line with
    /// ocserv's tag; none for another program's line.
    fn message<'line>(&self, line: &'line str) -> Option<&'line str> {
        match self {
            OcservLog::Journal(_) => Some(line),
            OcservLog::File(_) => events::syslog_message(line),
        }
    }
}

/// Leaves each failed sign-in and ban a plain host's ocserv logs in the
/// spool, from the lines a follower of `log` prints. A follower that ends is
/// started again, waiting longer after each quick end, as the web process
/// is.
fn follow_ocserv_log(log: &OcservLog, spool: &Spool) {
    let mut delay = FIRST_RESTART_DELAY;
    loop {
        let started = Instant::now();
        let ended = follow_once(log, spool);
        if started.elapsed() >= STABLE_RUN {
            delay = FIRST_RESTART_DELAY;
        }
        match ended {
            Ok(status) => eprintln!(
                "ocpanel helper: following ocserv's log, {}, ended ({status}); following it again in {} s",
                log.describe(),
                delay.as_secs()
            ),
            Err(error) => eprintln!(
                "ocpanel helper: ocserv's log, {}, cannot be followed ({error}); trying again in {} s",
                log.describe(),
                delay.as_secs()
            ),
        }
        thread::sleep(delay);
        delay = (delay * 2).min(MAX_RESTART_DELAY);
    }
}

/// Follows `log` until its follower ends, recording what each line reports.
fn follow_once(log: &OcservLog, spool: &Spool) -> Result<std::process::ExitStatus, String> {
    let mut child = log
        .follower()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("its follower could not start: {error}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or("its follower has no standard output")?;
    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    let read = loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break Ok(()),
            Ok(_) => {
                let text = String::from_utf8_lossy(&line);
                if let Some(message) = log.message(text.trim_end())
                    && let Err(error) = events::record_log_line(message, spool, clock::now)
                {
                    eprintln!("ocpanel helper: a line of ocserv's log: {error}");
                }
            }
            Err(error) => break Err(format!("its follower's output could not be read: {error}")),
        }
    };
    if let Err(error) = read {
        let stopped = child.kill().and_then(|()| child.wait());
        return Err(match stopped {
            Ok(status) => format!("{error}; the follower was stopped ({status})"),
            Err(stop) => format!("{error}; the follower could not be stopped: {stop}"),
        });
    }
    child
        .wait()
        .map_err(|error| format!("its follower could not be waited for: {error}"))
}

/// Leaves each match a logging firewall rule reports in the spool, until the
/// firewall log cannot be read. A match that cannot be read or recorded is
/// reported in the container log.
#[cfg(target_os = "linux")]
fn firewall_log(spool: &Spool) {
    let ended = crate::nflog::listen(crate::policy_firewall::LOG_GROUP, |found| {
        let recorded = found.and_then(|matched| {
            clock::now().and_then(|time| {
                spool.write(&events::Event {
                    time,
                    what: matched.what(),
                })
            })
        });
        if let Err(error) = recorded {
            eprintln!("ocpanel helper: a firewall log entry: {error}");
        }
    });
    if let Err(error) = ended {
        eprintln!("ocpanel helper: the firewall log stopped: {error}");
    }
}

/// Leaves each alert Suricata sends to `socket` in the spool, until the
/// socket fails. A datagram that is not an eve record is reported in the
/// container log.
#[cfg(target_os = "linux")]
fn intrusion_log(socket: &std::os::unix::net::UnixDatagram, spool: &Spool) {
    loop {
        let datagram = match crate::ids::receive(socket) {
            Ok(datagram) => datagram,
            Err(error) => {
                eprintln!("ocpanel helper: Suricata's alerts stopped arriving: {error}");
                return;
            }
        };
        let recorded = match crate::ids::alert_event(&datagram) {
            Ok(Some(what)) => {
                clock::now().and_then(|time| spool.write(&events::Event { time, what }))
            }
            Ok(None) => Ok(()),
            Err(problem) => Err(problem),
        };
        if let Err(error) = recorded {
            eprintln!("ocpanel helper: an alert from Suricata: {error}");
        }
    }
}

/// Keeps the country database current: MaxMind GeoLite2 while a key is set,
/// as docker-sftp does, and without one on a plain host DB-IP Country Lite,
/// a newer copy each month. Checks FIRST_CHECK after the helper starts, or
/// at once while there is no country database yet, as at a plain host's
/// first start, and every CHECK_EVERY after that, at once when the service
/// wakes it for a key
/// an admin saved or removed, and again at once after a job that worked, so
/// a job that follows it, as DB-IP's copy after a key's removal, does not
/// wait; one that failed waits for the next check. Downloads run outside the service's lock; what each did goes to
/// the service, which shows it on the Bans page, and to the container log.
fn keep_geoip_current(service: &Mutex<Service>, woken: &Receiver<()>, config_dir: &Path) {
    let mut wait = if countries::database_path(config_dir).is_ok() {
        geoip::FIRST_CHECK
    } else {
        Duration::ZERO
    };
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = geoip::CHECK_EVERY;
        let job = clock::now().and_then(|now| match service.lock() {
            Ok(mut service) => service.take_geoip_job(now),
            Err(poisoned) => Err(format!(
                "the helper's state is unusable after a failure: {poisoned}"
            )),
        });
        let reread =
            || countries::database_path(config_dir).and_then(|path| countries::Named::open(&path));
        let (outcome, database) = match job {
            Ok(geoip::Job::Idle) => continue,
            Ok(geoip::Job::Download { key, save }) => {
                let fetched = geoip::download(&key)
                    .and_then(|bytes| geoip::install(&geoip::database_file(config_dir), &bytes))
                    .and_then(|()| match save {
                        true => geoip::save_key(&geoip::key_file(config_dir), &key),
                        false => Ok(()),
                    })
                    .map(|()| "downloaded MaxMind GeoLite2 Country".to_owned());
                let database = fetched.is_ok().then(reread);
                (fetched, database)
            }
            Ok(geoip::Job::Reread) => (
                Ok("read the country database again".to_owned()),
                Some(reread()),
            ),
            Ok(geoip::Job::Lite(months)) => match fetch_country_lite(config_dir, &months) {
                Ok(Some(done)) => (Ok(done), Some(reread())),
                Ok(None) => continue,
                Err(why) => (Err(why), None),
            },
            Err(error) => {
                eprintln!("ocpanel helper: the country database: {error}");
                continue;
            }
        };
        if let Err(why) = &outcome {
            eprintln!("ocpanel helper: the country database download failed: {why}");
        }
        let worked = outcome.is_ok();
        let finished = clock::now().and_then(|now| match service.lock() {
            Ok(mut service) => service.finish_geoip(now, outcome, database),
            Err(poisoned) => Err(format!(
                "the helper's state is unusable after a failure: {poisoned}"
            )),
        });
        if let Err(error) = finished {
            eprintln!("ocpanel helper: the country database: {error}");
        }
        if worked {
            wait = Duration::ZERO;
        }
    }
}

/// Downloads DB-IP Country Lite for the first of `months` DB-IP has
/// published, checks it and installs it in place of the older copies; what
/// it installed, or none while DB-IP has published none of those months.
fn fetch_country_lite(
    config_dir: &Path,
    months: &[geoip::Month],
) -> Result<Option<String>, String> {
    let country = geoip::Locator::Country;
    for &month in months {
        match geoip::download_lite(country, month)? {
            geoip::Lite::Database(bytes) => {
                geoip::install_lite(config_dir, country, month, &bytes)?;
                return Ok(Some(format!(
                    "downloaded DB-IP {}-{:04}-{:02}",
                    country.lite(),
                    month.0,
                    month.1
                )));
            }
            geoip::Lite::NotOut => {}
        }
    }
    Ok(None)
}

/// Loads `commands` into the CrowdSec sets of `firewall`: nftables takes
/// them in one transaction; with legacy iptables ipset runs them, and each
/// set's drop rule then goes in the chain the firewall's start made for it.
fn load_crowdsec_sets(commands: &str, firewall: firewall::Backend) -> Result<(), String> {
    let (program, args): (&str, &[&str]) = match firewall {
        firewall::Backend::Nftables => ("nft", &["-f", "-"]),
        firewall::Backend::Iptables => ("ipset", &["-exist", "restore"]),
    };
    let ran = crate::command::run(program, args, commands.as_bytes())?;
    if !ran.status.success() {
        return Err(ran.failed(program));
    }
    match firewall {
        firewall::Backend::Nftables => Ok(()),
        firewall::Backend::Iptables => crowdsec_drop_rules(),
    }
}

/// Puts the rule dropping the sources in each CrowdSec ipset in the chain
/// of its family, once. IPv6 keeps none when its chain is missing, as on a
/// host whose ip6tables the firewall's start could not load.
fn crowdsec_drop_rules() -> Result<(), String> {
    let chain = crate::crowdsec::IPTABLES_CHAIN;
    for (program, set, needed) in [
        (firewall::iptables(true), crate::crowdsec::SET_V4, true),
        (firewall::iptables(false), crate::crowdsec::SET_V6, false),
    ] {
        let listed = crate::command::run(program, &["-w", "-S", chain], b"")?;
        if !listed.status.success() {
            if needed {
                return Err(listed.failed(program));
            }
            continue;
        }
        let rule = ["-m", "set", "--match-set", set, "src", "-j", "DROP"];
        let checked = crate::command::run(
            program,
            &[&["-w", "-C", chain][..], &rule[..]].concat(),
            b"",
        )?;
        if checked.status.success() {
            continue;
        }
        let added = crate::command::run(
            program,
            &[&["-w", "-A", chain][..], &rule[..]].concat(),
            b"",
        )?;
        if !added.status.success() {
            return Err(added.failed(program));
        }
    }
    Ok(())
}

/// Runs `step` on the CrowdSec bouncer under the service's lock; none when
/// the service is unusable, which the container log then says.
fn with_bouncer<T>(
    service: &Mutex<Service>,
    step: impl FnOnce(&mut crate::crowdsec::Bouncer) -> T,
) -> Option<T> {
    match service.lock() {
        Ok(mut service) => Some(step(service.crowdsec())),
        Err(poisoned) => {
            eprintln!(
                "ocpanel helper: the CrowdSec bouncer stopped, since the helper's state is unusable after a failure: {poisoned}"
            );
            None
        }
    }
}

/// Pulls CrowdSec's decisions into the firewall's sets while the bouncer
/// has settings: at once, then every poll interval, sooner when a wider ban
/// that hides a longer one ends, and when the service wakes it for new
/// settings or a report. Calls to the LAPI and nft run outside the
/// service's lock; what each did goes to the service, which shows it on the
/// Bans page, and a change between working and failing to the container
/// log.
fn keep_crowdsec(service: &Mutex<Service>, woken: &Receiver<()>) {
    let mut wait = Some(Duration::ZERO);
    let mut client: Option<(crate::crowdsec::Settings, crate::crowdsec::Lapi)> = None;
    let mut failing: Option<String> = None;
    loop {
        match wait {
            Some(wait) => match woken.recv_timeout(wait) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            },
            None => match woken.recv() {
                Ok(()) => {}
                Err(mpsc::RecvError) => return,
            },
        }
        let Some(job) = with_bouncer(service, |bouncer| bouncer.job()) else {
            return;
        };
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => {
                eprintln!("ocpanel helper: the CrowdSec bouncer has no clock: {error}");
                wait = Some(Duration::from_secs(crate::crowdsec::DEFAULT_POLL));
                continue;
            }
        };
        let (settings, startup, reports, firewall) = match job {
            crate::crowdsec::Job::Idle { clear } => {
                client = None;
                wait = None;
                if let Some(firewall) = clear {
                    let outcome = load_crowdsec_sets(&crate::crowdsec::clear(firewall), firewall);
                    if let Err(error) = &outcome {
                        eprintln!(
                            "ocpanel helper: the CrowdSec sets could not be emptied: {error}"
                        );
                    }
                    if with_bouncer(service, |bouncer| bouncer.cleared(now, outcome)).is_none() {
                        return;
                    }
                }
                continue;
            }
            crate::crowdsec::Job::Pull {
                settings,
                startup,
                reports,
                firewall,
            } => (settings, startup, reports, firewall),
        };
        let poll = Duration::from_secs(settings.poll);
        if client
            .as_ref()
            .is_none_or(|(made_for, _lapi)| *made_for != settings)
        {
            client = match crate::crowdsec::Lapi::new(&settings) {
                Ok(lapi) => Some((settings.clone(), lapi)),
                Err(error) => {
                    let said = format!("the CrowdSec bouncer cannot reach its LAPI: {error}");
                    if failing.as_deref() != Some(said.as_str()) {
                        eprintln!("ocpanel helper: {said}");
                    }
                    failing = Some(said);
                    if with_bouncer(service, |bouncer| bouncer.unpulled(now, error)).is_none() {
                        return;
                    }
                    wait = Some(poll);
                    continue;
                }
            };
        }
        let Some((_made_for, lapi)) = &client else {
            continue;
        };
        let pulled = lapi.pull(startup);
        let reported: Vec<_> = reports
            .into_iter()
            .map(|report| {
                let outcome = lapi.report(&report);
                (report, outcome)
            })
            .collect();
        match &pulled {
            Ok(_pulled) => {
                if failing.take().is_some() {
                    eprintln!("ocpanel helper: the CrowdSec LAPI answers again");
                }
            }
            Err(error) => {
                if failing.as_deref() != Some(error.as_str()) {
                    eprintln!("ocpanel helper: CrowdSec: {error}");
                }
                failing = Some(error.clone());
            }
        }
        let absorbed = with_bouncer(service, |bouncer| {
            bouncer.reported(now, reported);
            match pulled {
                Ok(pulled) => Some(bouncer.absorb(settings, startup, firewall, pulled, now)),
                Err(error) => {
                    bouncer.unpulled(now, error);
                    None
                }
            }
        });
        let load = match absorbed {
            Some(Some(load)) => load,
            Some(None) => {
                wait = Some(poll);
                continue;
            }
            None => return,
        };
        let (outcome, holding) = match &load.commands {
            None => (Ok(load.summary.clone()), load.after),
            Some(commands) => match load_crowdsec_sets(commands, firewall) {
                Ok(()) => (Ok(load.summary.clone()), load.after),
                Err(refused) => match load_crowdsec_sets(&load.fallback, firewall) {
                    Ok(()) => (
                        Ok(format!(
                            "{}; reloaded the sets after the firewall refused a change: {refused}",
                            load.summary
                        )),
                        load.refilled,
                    ),
                    Err(error) => (
                        Err(format!("the firewall refused the CrowdSec sets: {error}")),
                        load.refilled,
                    ),
                },
            },
        };
        if let Err(error) = &outcome {
            eprintln!("ocpanel helper: {error}");
        }
        let until_change = load
            .next_change
            .map(|at| Duration::from_secs(at.saturating_sub(now).max(1)));
        wait = Some(match until_change {
            Some(until_change) => until_change.min(poll),
            None => poll,
        });
        if with_bouncer(service, |bouncer| bouncer.loaded(now, holding, outcome)).is_none() {
            return;
        }
    }
}

fn handle(service: &Mutex<Service>, request: Request) -> Response {
    service::answer(service, request)
}

/// The file the image build writes the ocserv version into.
const OCSERV_VERSION_FILE: &str = "/usr/local/share/ocserv-docker/ocserv-version";

/// The kernel's host name, which inside a container is the container's.
const HOST_NAME_FILE: &str = "/proc/sys/kernel/hostname";

/// The ocserv version the sidebar names: the image's, from the file its
/// build writes, or on a plain host the one `ocserv --version` reports,
/// where one it cannot read is reported and shown as unknown.
fn ocserv_version(settings: &Settings) -> Result<String, String> {
    match settings.plain_host {
        true => match crate::host_config::ocserv_version() {
            Ok(version) => Ok(version),
            Err(error) => {
                eprintln!("ocpanel helper: the sidebar names no ocserv version: {error}");
                Ok("unknown".to_owned())
            }
        },
        false => Ok(read_text(Path::new(OCSERV_VERSION_FILE))?.trim().to_owned()),
    }
}

/// Runs the web process as the panel's account with an empty environment,
/// and starts it again whenever it exits, waiting longer after each quick
/// exit. Returns only when the socket stops accepting connections.
fn supervise_web(
    settings: &Settings,
    socket: &Path,
    uid: Uid,
    gid: Gid,
    acceptor: &JoinHandle<()>,
    web: &WebSide,
) -> Result<(), String> {
    let program: PathBuf = std::env::current_exe()
        .map_err(|error| format!("the helper's own program could not be found: {error}"))?;
    let mut delay = FIRST_RESTART_DELAY;
    loop {
        if acceptor.is_finished() {
            return Err("the socket stopped accepting connections".to_owned());
        }
        let started = Instant::now();
        let status = ocserv_version(settings)
            .and_then(|version| launch_message(settings, version))
            .and_then(|launch| run_web(&program, socket, uid, gid, &launch, web));
        if started.elapsed() >= STABLE_RUN {
            delay = FIRST_RESTART_DELAY;
        }
        match status {
            Ok(status) => say(&format!(
                "panel: the web process exited ({status}); starting it again in {} s",
                delay.as_secs()
            ))?,
            Err(error) => eprintln!(
                "ocpanel helper: the web process could not start ({error}); trying again in {} s",
                delay.as_secs()
            ),
        }
        thread::sleep(delay);
        delay = (delay * 2).min(MAX_RESTART_DELAY);
    }
}

/// Starts the web process, writes the launch message to its standard input,
/// closes it, and waits for the process to end. While it runs, `web` holds
/// its ID and the launch message, for the launch check.
fn run_web(
    program: &Path,
    socket: &Path,
    uid: Uid,
    gid: Gid,
    launch: &Launch,
    web: &WebSide,
) -> Result<std::process::ExitStatus, String> {
    let message = launch.encode()?;
    let mut child = Command::new(program)
        .arg("web")
        .arg(socket)
        .env_clear()
        .current_dir("/")
        .gid(gid.as_raw())
        .uid(uid.as_raw())
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    {
        let mut state = web.state();
        state.pid = match i32::try_from(child.id()) {
            Ok(raw) => Some(Pid::from_raw(raw)),
            Err(error) => {
                eprintln!(
                    "ocpanel helper: the web process's ID {} cannot be signaled, so it serves its first launch message until it ends: {error}",
                    child.id()
                );
                None
            }
        };
        state.served = Some(launch.clone());
    }
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin
            .write_all(&message)
            .map_err(|error| format!("the launch message could not be written: {error}")),
        None => Err("the web process has no standard input".to_owned()),
    };
    if let Err(error) = written {
        eprintln!("ocpanel helper: {error}");
    }
    let running = web.state().pid;
    if let Some(pid) = running {
        let waited = wait_unreaped(pid);
        web.state().pid = None;
        if let Err(error) = waited {
            eprintln!("ocpanel helper: {error}");
        }
    }
    child
        .wait()
        .map_err(|error| format!("the web process could not be waited for: {error}"))
}

/// The launch message for the web process, built afresh at each of its
/// starts and each launch check, so a renewed certificate is served within a
/// check. On a plain host the panel serves the certificate ocserv.conf gives
/// ocserv unless PANEL_CERT names its own, takes client certificates from
/// ocserv's CA, and opens the metrics port the Settings page stored.
fn launch_message(settings: &Settings, ocserv_version: String) -> Result<Launch, String> {
    let config_dir = settings
        .data_dir
        .parent()
        .ok_or("the panel's data directory has no parent")?;
    let ca_path = config_dir.join("certs").join("ca.pem");
    let host = match settings.plain_host {
        true => Some(crate::serverconf::ServerConfig::read(
            &settings.ocserv_config,
        )?),
        false => None,
    };
    let (chain_pem, key_path) = match (&settings.own_certificate, &host) {
        (Some((cert, key)), _) => (read_text(cert)?, key.clone()),
        (None, Some(config)) => {
            let (cert, key) = crate::host_config::server_certificate(config)?;
            (read_text(&cert)?, key)
        }
        (None, None) => {
            let tls = settings.data_dir.join("tls");
            let leaf = read_text(&tls.join("cert.pem"))?;
            (
                format!("{leaf}\n{}", read_text(&ca_path)?),
                tls.join("key.pem"),
            )
        }
    };
    let client_ca_pem = match (settings.require_client_cert, &host) {
        (false, _) => None,
        (true, Some(config)) => Some(read_text(&crate::host_config::client_ca(config)?)?),
        (true, None) => Some(read_text(&ca_path)?),
    };
    let allowed = exposure::on_this_host(settings)?
        .iter()
        .map(ToString::to_string)
        .collect();
    let portal = match &settings.portal {
        None => None,
        Some(portal) => {
            let (portal_chain, portal_key) = match &portal.own_certificate {
                Some((cert, key)) => (read_text(cert)?, read_text(key)?),
                None => (chain_pem.clone(), read_text(&key_path)?),
            };
            Some(PortalLaunch {
                port: portal.port,
                host: settings.vpn_address.host.authority(),
                allowed: portal.networks.iter().map(ToString::to_string).collect(),
                chain_pem: portal_chain,
                key_pem: portal_key,
                passkeys: matches!(settings.vpn_address.host, crate::config::Host::Name(_)),
            })
        }
    };
    let metrics = match settings.plain_host {
        true => crate::config::metrics_settings(
            &crate::host_config::with_extra(server_settings::read_stored(
                &settings.data_dir.join("settings.env"),
            )?),
            settings.port,
            settings.portal.as_ref().map(|portal| portal.port),
            settings.failover.as_ref(),
        )
        .map_err(|error| error.to_string())?,
        false => settings.metrics.clone(),
    };
    Ok(Launch {
        port: settings.port,
        host: settings.host.authority(),
        allowed,
        chain_pem,
        key_pem: read_text(&key_path)?,
        client_ca_pem,
        ocserv_version,
        image_version: crate::peer::image_version().to_owned(),
        instance: read_text(Path::new(HOST_NAME_FILE))?.trim().to_owned(),
        min_password_length: settings.min_password_length,
        portal,
        metrics: metrics.map(|metrics| MetricsLaunch {
            port: metrics.port,
            allowed: metrics.networks.iter().map(ToString::to_string).collect(),
        }),
    })
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// Runs a scan with the scanner, reverse lookups going to the first
/// nameserver of /etc/resolv.conf, writing each step into `progress` and each
/// problem to the container log, and setting how the scan ended.
#[cfg(target_os = "linux")]
fn run_scan(
    mut plan: crate::scan::Plan,
    stop: Arc<std::sync::atomic::AtomicBool>,
    progress: Arc<Mutex<crate::scan::Progress>>,
) {
    use crate::scan::{State, Step};
    let network = plan.network;
    let record = |step: Step| {
        if let Step::Problem(problem) = &step {
            eprintln!("ocpanel helper: scan of {network}: {problem}");
        }
        match progress.lock() {
            Ok(mut progress) => progress.step(step),
            Err(poisoned) => eprintln!(
                "ocpanel helper: scan of {network}: its progress is unusable after a failure: {poisoned}"
            ),
        }
    };
    match fs::read_to_string("/etc/resolv.conf")
        .map_err(|error| format!("/etc/resolv.conf could not be read: {error}"))
        .and_then(|text| crate::scan::first_nameserver(&text))
    {
        Ok(resolver) => plan.resolver = resolver,
        Err(error) => record(Step::Problem(format!(
            "reverse lookups are left out: {error}"
        ))),
    }
    let state = match crate::scanner::run(&plan, &stop, record) {
        Ok(()) if stop.load(std::sync::atomic::Ordering::Relaxed) => State::Stopped,
        Ok(()) => State::Finished,
        Err(error) => {
            eprintln!("ocpanel helper: scan of {network} ended early: {error}");
            State::Failed(error)
        }
    };
    match progress.lock() {
        Ok(mut progress) => progress.state = state,
        Err(poisoned) => eprintln!(
            "ocpanel helper: scan of {network}: its progress is unusable after a failure: {poisoned}"
        ),
    }
}

/// Scans run only on Linux, whose sockets the scanner uses.
#[cfg(not(target_os = "linux"))]
fn run_scan(
    _plan: crate::scan::Plan,
    _stop: Arc<std::sync::atomic::AtomicBool>,
    progress: Arc<Mutex<crate::scan::Progress>>,
) {
    match progress.lock() {
        Ok(mut progress) => {
            progress.state = crate::scan::State::Failed("scans run only on Linux".to_owned());
        }
        Err(poisoned) => {
            eprintln!(
                "ocpanel helper: the scan's progress is unusable after a failure: {poisoned}"
            );
        }
    }
}

/// What the helper keeps as it stops on `signal`: the country rules' drops
/// since their last reading, folded into the day's before the firewall goes,
/// the usage counted since it was last written, and the history, saved to
/// `saved`. Each that fails is reported; the status is 1 when any did.
fn keep_at_stop(service: &mut Service, saved: &Path, signal: Signal) -> i32 {
    let mut failed = false;
    match clock::now() {
        Ok(now) => {
            if let Err(error) = service.fold_drops(now, countries::reset_drop_counter()) {
                eprintln!(
                    "ocpanel helper: stopping on {signal} without keeping the country rules' latest drops: {error}"
                );
                failed = true;
            }
            if let Err(error) = service.save_usage_at_stop(now) {
                eprintln!(
                    "ocpanel helper: stopping on {signal} without writing the latest usage: {error}"
                );
                failed = true;
            }
        }
        Err(error) => {
            eprintln!(
                "ocpanel helper: stopping on {signal} without keeping the latest drops and usage, since the clock could not be read: {error}"
            );
            failed = true;
        }
    }
    match service.save_history(saved) {
        Ok(()) => {
            if let Err(error) = say(&format!(
                "panel: helper stopping on {signal}; the dashboard and Live events are saved for the next start"
            )) {
                eprintln!("ocpanel helper: {error}");
            }
        }
        Err(error) => {
            eprintln!(
                "ocpanel helper: stopping on {signal} without saving the dashboard and Live events: {error}"
            );
            failed = true;
        }
    }
    match failed {
        true => 1,
        false => 0,
    }
}

/// The signals that stop the helper.
fn stop_signals() -> SigSet {
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    signals
}

/// Waits for one of `signals`, which every other thread holds back, then
/// keeps what keep_at_stop keeps and ends the helper, which sends the web
/// process TERM. The helper ends with failure when any of it could not be
/// kept.
fn stop_on_signal(signals: &SigSet, service: &Mutex<Service>, saved: &Path) {
    let status = match signals.wait() {
        Err(error) => {
            eprintln!(
                "ocpanel helper: waiting for a stop failed, so the helper stops now: {error}"
            );
            1
        }
        Ok(signal) => match service.lock() {
            Ok(mut service) => keep_at_stop(&mut service, saved, signal),
            Err(poisoned) => {
                eprintln!(
                    "ocpanel helper: stopping on {signal} without saving the dashboard and Live events, since the helper's state is unusable after a failure: {poisoned}"
                );
                1
            }
        },
    };
    std::process::exit(status);
}

/// Writes a line to standard output, the container log.
fn say(line: &str) -> Result<(), String> {
    writeln!(std::io::stdout(), "{line}")
        .map_err(|error| format!("standard output could not be written: {error}"))
}
