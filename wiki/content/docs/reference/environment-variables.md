---
title: Environment Variables
weight: 1
---

Every setting ocpanel reads from its environment, which on a plain host is `/etc/ocpanel/ocpanel.env`. `ocpanel setup` writes the file from `ocserv.conf`, and keeps one that exists. ocpanel's service reads it at each start, so restart ocpanel after a change, with `sudo systemctl restart ocpanel` or `sudo rc-service ocpanel restart`; the session hook reads it at every session. `ocpanel check-config` checks the settings, as setup does before it starts the service, and an invalid value stops ocpanel with a message naming the variable.

Write each line as `NAME='value'`. **Booleans** are `true` or `false`. **Lists** of networks are separated by commas, such as `192.168.1.0/24,fd00::/64`.

ocserv's own settings, such as its DNS servers, limits, timeouts and tunnel, are not set here: owners set them on the Settings page, which writes them into `ocserv.conf`, or you set them in `ocserv.conf` itself. See [How The Configuration Is Built](../../explanation/how-the-configuration-is-built/#what-a-save-writes).

## Written by setup

| Variable | Written as | What it sets |
|---|---|---|
| `PANEL_HOST` | `true` | Runs ocpanel beside the host's own ocserv. |
| `PANEL_HOSTNAME` | `--hostname`, else the host's name | The host name or address browsers use for the panel; requests for any other host are refused. |
| `PANEL_PORT` | `--port`, else `8443` | The panel's HTTPS port. |
| `PANEL_ALLOWED_NETWORKS` | `--allow`, when given | More networks that may reach the panel, beyond loopback and the VPN pools. |
| `PANEL_LAN_NETWORKS` | `--lan`, when given | Networks from which an admin's password alone signs in; from anywhere else a second factor is required. |
| `CONFIG_DIR` | `/var/lib/ocpanel` | Where ocpanel keeps its data; see [Files ocpanel Keeps](../files/). |
| `RUNTIME_DIR`, `PANEL_RUNTIME_DIR` | `/run/ocpanel` | Where ocpanel keeps its sockets and locks while it runs. |
| `PANEL_EVENTS_DIR` | `/run/ocpanel/events` | Where the session hook leaves the events the panel shows on Live events. |
| `OCSERV_CONFIG` | `--config`, else `/etc/ocserv/ocserv.conf` | ocserv's configuration, which the Settings page edits in place. |
| `PASSWD_FILE` | from `ocserv.conf`'s `plain[passwd=...]` | The VPN users' password file. |
| `OTP_FILE` | from `ocserv.conf`'s `plain[otp=...]` | The VPN users' one-time-password file. |
| `LISTEN_PORT` | `ocserv.conf`'s `tcp-port` | ocserv's TCP port, which ocpanel's firewall guards and the VPN's address names by default. |
| `PANEL_FIREWALL` | `nftables`, else `iptables`, as the host has | Which firewall ocpanel's own rules go into. |
| `PANEL_SOURCE_CHECK` | what the kernel can do | `true` when the kernel can check that a tunnel's packets come from that tunnel's own addresses; with `false`, no site-to-site rule opens anything. |
| `PANEL_OCSERV_SERVICE` | `--service`, else `ocserv` | ocserv's systemd unit or OpenRC service, which owners restart from the Settings page and whose journal ocpanel follows under systemd. |
| `OCPANEL_BIN`, `OCPANEL_SESSION_HOOK` | the installed paths | Where the ocpanel binary and its session hook are. |
| `OCPANEL_CONNECT_SCRIPT`, `OCPANEL_DISCONNECT_SCRIPT` | the scripts `ocserv.conf` named before | The scripts the session hook hands each session on to; see [Customize ocserv](../../how-to/customize-ocserv/#connection-hooks). |

## Admin panel

| Variable | Default | What it sets |
|---|---|---|
| `PANEL_ALLOW_VPN` | `true` | `false` keeps connected VPN clients out of the panel. |
| `PANEL_REQUIRE_CLIENT_CERT` | `false` | `true` requires a browser certificate from the CA that `ocserv.conf`'s `ca-cert` names. |
| `PANEL_CERT`, `PANEL_KEY` | unset | Your own certificate and key for the panel, in place of the `server-cert` and `server-key` that `ocserv.conf` names. Set both or neither. A renewed file is served within `PANEL_SAMPLE_SECONDS`. |
| `PANEL_ADMIN_USER` | `admin` | Name of the first admin, created with a one-time password printed to ocpanel's log. |
| `PANEL_ADMIN_PASSWORD_FILE` | unset | Absolute path to a file containing the first admin's password, instead of the one-time password. |
| `PANEL_MIN_PASSWORD_LENGTH` | `12` | Shortest password, from 8 to 128 characters, for admins and for VPN passwords set through the panel or the user portal. |
| `PANEL_LOGIN_MAX_FAILURES` | `5` | Wrong passwords in a row, from 1 to 100, that lock an account or block an address from signing in. |
| `PANEL_LOCKOUT_MINUTES` | `15` | How long that lock lasts, from 1 to 1440 minutes. |
| `PANEL_SESSION_IDLE_MINUTES` | `30` | Minutes without use, from 1 to 1440, that end a panel or portal session. |
| `PANEL_SESSION_MAX_HOURS` | `12` | Hours, from 1 to 168, after which any session ends. |
| `PANEL_REAUTH_MINUTES` | `10` | How recent a sign-in must be, from 1 to 1440 minutes, for sensitive changes, such as an admin removing a passkey or a VPN user changing their password in the portal. |
| `PANEL_SECOND_FACTOR_MINUTES` | `5` | How long, from 1 to 60 minutes, a sign-in waits for its second factor, a new authenticator key for its first code, and a passkey prompt for the browser's reply. |
| `PANEL_HISTORY_HOURS` | `24` | Hours of dashboard history and live events kept, from 1 to 168. A stop saves them for the next start. |
| `PANEL_SAMPLE_SECONDS` | `10` | How often, from 1 to 3600 seconds, the dashboard samples the VPN server. |
| `PANEL_BLOCK_AFTER_BANS` | `3` | Bans of one address within `PANEL_BLOCK_WINDOW_HOURS`, from 0 to 100, that block it at ocpanel's firewall on ocserv's ports and ocpanel's. `0` blocks only by hand. |
| `PANEL_BLOCK_WINDOW_HOURS` | `24` | The window, from 1 to 720 hours, those bans are counted in. |
| `PANEL_BLOCK_HOURS` | `24` | How long, from 1 to 8760 hours, an automatic block lasts. |
| `PANEL_OCSERV_LOG` | unset | An absolute path to the file ocserv's log goes to, which ocpanel then follows in place of ocserv's journal under systemd, or `/var/log/messages` under OpenRC, for failed sign-ins and bans. |
| `PANEL_CLIENT_CERT_DAYS` | `365` | Days, from 1 to 3650, a VPN user's certificate from the Certificates page is valid. |
| `CLIENT_CA_CERT`, `CLIENT_CA_KEY` | unset | Your own CA certificate and key, as absolute paths, to issue VPN users' certificates from the Certificates page and sign their revocation list, in place of the client CA ocpanel makes in `/var/lib/ocpanel/certs`. Set both or neither. |
| `CA_ORG` | `OCSERV` | Organization of the client CA ocpanel makes. |
| `CA_DAYS` | `3650` | Days the client CA ocpanel makes is valid. |
| `CERT_KEY_TYPE` | `ecdsa` | Key type of the client CA ocpanel makes and of the key files the panel issues: `ecdsa` (P-256) or `rsa` (3072 bits). |
| `PANEL_SMTP_HOST` | unset | The mail server every admin's email alerts go through, instead of the one an owner saves on the **Alerts** page; needs `PANEL_SMTP_FROM`. See [Get Alerts](../../how-to/get-alerts/#3-set-the-mail-server-for-email). |
| `PANEL_SMTP_SECURITY` | `starttls` | How the mail server is reached: `tls`, usually on port 465; `starttls`, usually on 587; or `plain`, usually on 25, only to a relay that takes no password. |
| `PANEL_SMTP_PORT` | the usual port of `PANEL_SMTP_SECURITY` | The mail server's port. |
| `PANEL_SMTP_USER`, `PANEL_SMTP_PASSWORD` | unset | The sign-in to the mail server. Set both or neither; `plain` takes neither. |
| `PANEL_SMTP_FROM` | unset | The address email alerts come from. |
| `VPN_ADDRESS` | the host name setup was given, with `LISTEN_PORT` | Address VPN clients connect to, as the onboarding kit, the user portal and the AnyConnect profile give it: a host or address and an optional port, `443` when left out, an IPv6 address in brackets (`[2001:db8::5]:443`). Set it when clients reach the server by another name or port than its own, as behind a load balancer or a forwarded port. |

### User portal

| Variable | Default | What it sets |
|---|---|---|
| `PANEL_PORTAL_ENABLED` | `false` | `true` serves a portal where VPN users sign in with their VPN password to see how to connect, change their password, set up or replace their authenticator key and end their own sessions. |
| `PANEL_PORTAL_PORT` | `8444` | HTTPS port of the portal; it may not be the panel's or the VPN's. The portal accepts requests at the host of `VPN_ADDRESS` and at `PANEL_HOSTNAME`. |
| `PANEL_PORTAL_NETWORKS` | unset | Networks that may reach the portal. Unset admits every address. |
| `PANEL_PORTAL_CERT`, `PANEL_PORTAL_KEY` | unset | A certificate and key for the portal, such as a public one for the VPN's name; unset uses the panel's. Set both or neither. |

### Metrics

The panel serves Prometheus metrics at `/metrics` on its own port once an owner makes a token on the **Metrics** tab of **Settings**; see [Read The Metrics With Prometheus](../../how-to/read-the-metrics-with-prometheus/).

| Variable | Default | What it sets |
|---|---|---|
| `METRICS_PORT` | unset | A port, such as `8447`, on which the panel also serves the metrics in plain HTTP without a token, to `METRICS_NETWORKS` alone. It may not be the panel's port, the VPN's or the portal's. |
| `METRICS_NETWORKS` | unset | The networks that may reach `METRICS_PORT`, each an address or `address/prefix`; ocpanel's firewall drops every other address. Needed with `METRICS_PORT`. A network that holds every address, such as `0.0.0.0/0` or `::/0`, is refused, since the port has neither TLS nor a token. |
| `METRICS_PER_USER` | `false` | `true` adds each connected user's sessions and bytes, labeled with the user's name, to the server-wide figures. |

An owner can also set the three on the **Metrics** tab, where they take effect once saved, without a restart; a value set here wins over the tab's.

### Location checks

| Variable | Default | What it sets |
|---|---|---|
| `LOCATION_CHECKS` | unset | `true` scores every sign-in to the VPN and the panel by where it comes from, alerts on an unusual one and refuses an implausible one once the account has enough history; `false` turns the checks off. Unset, the setting on the panel's Bans page applies, off until an owner turns it on. See [Check Where Sign-ins Come From](../../how-to/check-where-sign-ins-come-from/). |
| `LOCATION_REFRESH_HOURS` | `6` | How often, from 1 to 168 hours, the panel looks for newer city and network data while the checks are on. Unset, the panel's setting applies. |

## Firewall

ocpanel's own firewall, beside the host's; see [ocpanel's firewall](../../explanation/security-model/#ocpanels-firewall).

| Variable | Default | What it sets |
|---|---|---|
| `COUNTRY_RULE` | unset | `block` drops new connections from the countries in `COUNTRIES` to ocserv's ports and ocpanel's. `allow` drops them from every other country, and from addresses that belong to no country. `off` turns the rule off. Private ranges and `PANEL_LAN_NETWORKS` always pass. Unset, the rule chosen on the panel's Bans page applies, off until one is chosen. See [Block Or Allow Countries](../../how-to/block-countries/). |
| `COUNTRIES` | unset | Two-letter country codes, separated by commas or spaces, such as `CN, RU`. Unset, the countries listed on the panel's Bans page apply. An allow rule needs at least one. |
| `MAXMIND_ACCOUNT_ID` | unset | With `MAXMIND_LICENSE_KEY`, the key of a free MaxMind account: countries then come from MaxMind GeoLite2 Country, fetched at start when missing or three days old and every three days while ocpanel runs, instead of DB-IP Country Lite, which ocpanel downloads every month. Unset, a key saved on the panel's Bans page is used. |
| `MAXMIND_LICENSE_KEY` | unset | The license key for `MAXMIND_ACCOUNT_ID`. |
| `CROWDSEC_LAPI_URL` | unset | The `http://` or `https://` address of a CrowdSec LAPI whose bans the panel pulls into ocpanel's firewall. Unset, the CrowdSec card on the Bans page applies. See [Block Attackers With CrowdSec](../../how-to/block-attackers-with-crowdsec/). |
| `CROWDSEC_BOUNCER_KEY` | unset | The bouncer key `cscli bouncers add` printed, for `CROWDSEC_LAPI_URL`. |
| `CROWDSEC_POLL_SECONDS` | `10` | Seconds between pulls of the LAPI's bans, at least 1. |
| `CROWDSEC_MACHINE_ID`, `CROWDSEC_MACHINE_PASSWORD` | unset | A CrowdSec machine login, with which the panel reports each automatic block to the LAPI as an alert carrying a ban. Set both or neither. |
| `CROWDSEC_CA_FILE` | unset | A CA certificate file for a LAPI served over https whose certificate no public CA signs. |
| `PANEL_CLIENT_TO_CLIENT`, `PANEL_CLIENT_TO_CLIENT_SET` | `false` | With `PANEL_CLIENT_TO_CLIENT_SET=true`, the firewall policy's client isolation rule follows `PANEL_CLIENT_TO_CLIENT`: `true` lets VPN clients reach each other, `false` keeps them apart. Without it, the isolation rule is an ordinary rule of the policy. |

## Failover

A plain host does not take part in a failover cluster yet: ocpanel's service never runs `ocpanel failover-start`, so leave the `FAILOVER_` variables unset.

## Backups

The **Backups** tab of **Settings**, `ocpanel backup` and `ocpanel restore` follow these; see [Back Up And Restore The Server](../../how-to/back-up-and-restore-the-server/).

| Variable | Default | What it sets |
|---|---|---|
| `BACKUP_MAX_MB` | `256` | The largest backup, in MB: one that would be larger is not made, and a larger one is not taken for a restore. |
| `BACKUP_UNPACKED_MAX_MB` | `1024` | The most a backup may unpack to, in MB; a restore that would unpack to more is refused before it fills the disk. |
| `BACKUP_PASSPHRASE_MIN_LENGTH` | `16` | The shortest passphrase, from 8 to 128 characters, that an encrypted backup takes. |
| `BACKUP_WORK_FACTOR` | `18` | How costly scrypt makes each guess at a passphrase, from 15 to 22. Making or opening a backup uses 2 to this power KB of memory: 256 MB at 18, 4 GB at 22. A restore opens no backup sealed with more. |

An owner can also set the four on the **Backups** tab, where a change reaches the next backup and restore.

## Quotas

These set how the data allowances on users' and groups' settings pages are counted.

| Variable | Default | What it sets |
|---|---|---|
| `QUOTA_PERIODS` | `calendar` | `calendar`: a day's allowance starts over at midnight and a month's on the 1st, in the server's time zone. `rolling`: they count the last 24 hours and the last 30 days. |
| `QUOTA_COUNTS` | `both` | What counts against an allowance, from the user's side: `both`, `download`, what the server sends the user, or `upload`, what the user sends. |
| `QUOTA_WARN_PERCENT` | `80` | The share of an allowance, from 50 to 99 percent, whose passing alerts admins, once a period. |
| `TZ` | the host's `/etc/localtime` | The server's time zone, as a zone name such as `America/New_York` or a POSIX TZ string. Calendar days and months begin at its midnight. ocpanel stops at start with a message naming `TZ` when it names no zone. |

An owner can also set the three `QUOTA_` settings on the **Quotas** tab of **Settings**, where a change reaches the next count of each user's traffic.

## Onboarding

These set how the admin panel onboards VPN users by email, through the mail server on its **Alerts** page.

| Variable | Default | What it sets |
|---|---|---|
| `ONBOARDING_LINK_HOURS` | `72` | How long, from 1 to 168 hours, an emailed setup link works. A link works once, and sending a user a new one cancels the old. |
| `ONBOARDING_EMAIL_KIT` | `false` | `true` offers to email a user's onboarding kit while the user portal is off, with the password and the authenticator key each included only when checked. `false` leaves the printed kit alone. |

An owner can also set both on the **Onboarding** tab of **Settings**, where a change reaches the next setup link or kit sent.
