---
title: Commands
weight: 4
---

These programs set up ocpanel and manage the ocserv beside it. Run them as root.

## ocpanel setup

Sets ocpanel up beside the host's ocserv after its package is installed: writes `/etc/ocpanel/ocpanel.env` from ocserv.conf, makes ocpanel's session hook ocserv's connect-script and disconnect-script, which hands each session on to the scripts ocserv.conf named before, has ocserv reload and starts ocpanel.

```bash
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

| Option | Effect |
|---|---|
| `--hostname NAME` | The name admins reach the panel by. Without it, the host's own name. |
| `--port PORT` | The panel's port, 8443 unless given. |
| `--allow NETWORKS` | The networks that may reach the panel besides VPN clients, comma-separated. Without it, only the host itself and VPN clients. |
| `--lan NETWORKS` | The networks where a password alone signs in; elsewhere the panel also asks for a second factor. |
| `--config FILE` | ocserv's configuration, `/etc/ocserv/ocserv.conf` unless given. |
| `--service NAME` | ocserv's systemd unit or OpenRC service, `ocserv` unless given. |
| `--uninstall` | Puts ocserv.conf's own scripts back, stops ocpanel and takes its firewall out. Removing the package does the same. |
| `--uninstall --purge` | Also removes `/etc/ocpanel` and `/var/lib/ocpanel`. |

Run again over an existing `/etc/ocpanel/ocpanel.env`, setup keeps it; change a setting by editing the file and restarting ocpanel.

## ocpasswd

Edits the password file. ocserv reads the file at every login, so a change applies to the next login.

```bash
sudo ocpasswd -c /etc/ocserv/ocpasswd [options] USERNAME
```

| Option | Effect |
|---|---|
| none | Adds the user or changes the password. Asks twice on a terminal; without one, reads one line from standard input. |
| `-g GROUPS`, `--groupname=GROUPS` | Sets the user's groups, comma-separated. |
| `-l`, `--lock` | Locks the user; logins are refused. |
| `-u`, `--unlock` | Unlocks the user. |
| `-d`, `--delete` | Removes the user. |
| `-c FILE`, `--passwd=FILE` | The password file: the one ocserv.conf's `plain[passwd=...]` names, which ocpanel's env file also gives as `PASSWD_FILE`. |

## occtl

Queries and controls the running server through its control socket, which needs `use-occtl = true` in ocserv.conf.

```bash
sudo occtl [--json] COMMAND
```

`--json` prints JSON instead of text, for scripts. `occtl` with no command opens an interactive prompt.

| Command | Effect |
|---|---|
| `show status` | Server status and statistics; exits non-zero when ocserv does not respond. |
| `show users` | The connected sessions, one per line. |
| `show user NAME` | Details of each session of one user: addresses, DNS, routes, traffic and the client. |
| `show id ID` | The same for one session, by the ID `show users` prints. |
| `show sessions all`, `show sessions valid` | Session cookies, all or only those a client can still reconnect with. |
| `show session SID` | One session cookie. |
| `show ip bans` | Banned client addresses. |
| `show ip ban points` | Every client address with points toward a ban. |
| `show iroutes` | Routes that users' per-user settings make them offer. |
| `show events` | Connections and disconnections as they happen, until interrupted. |
| `disconnect user NAME`, `disconnect id ID` | Ends sessions; the client may reconnect with its cookie. |
| `terminate user NAME`, `terminate id ID` | Ends sessions and invalidates their cookies, so the client must log in again. |
| `terminate session SID` | Invalidates one cookie of a disconnected session. |
| `unban ip ADDRESS` | Lifts a ban. |
| `reload` | Reloads the configuration and certificates. |
| `stop now` | Stops ocserv; its service manager may start it again. |

## ocpanel backup and ocpanel restore

Write a backup of ocpanel's data and ocserv's files to standard output, and stage one from standard input for ocpanel's next start. See [Back Up And Restore The Server](../../how-to/back-up-and-restore-the-server/).

```bash
sudo ocpanel backup --passphrase-file /root/backup-passphrase > server.tar.gz.age
sudo ocpanel restore --passphrase-file /root/backup-passphrase < server.tar.gz.age
sudo systemctl restart ocpanel
```

Both read ocpanel's settings from `/etc/ocpanel/ocpanel.env`. The passphrase comes from the file `--passphrase-file` names, without its line ending, or from `OCPANEL_PASSPHRASE` in the command's own environment, which `sudo` does not pass on.

| Command and switch | Effect |
|---|---|
| `ocpanel backup` | Writes a backup encrypted with the passphrase. Refuses to write to a terminal. |
| `ocpanel backup --plain` | Writes a plain tar.gz instead, and takes no passphrase. |
| `ocpanel backup --with-location-databases` | Puts the location databases in `/var/lib/ocpanel/geoip` in the backup too. |
| `ocpanel restore` | Checks the backup on standard input whole and stages it. ocpanel's next start replaces `/var/lib/ocpanel` with it, removing files not in the backup, puts ocserv's files back where the env file keeps them, and keeps copies of replaced files in `/var/lib/ocpanel/panel/restore-kept/`. |
| `ocpanel restore --lay-over` | Leaves files that are not in the backup where they are. |
| `ocpanel restore --discard-replaced` | Keeps no copies of what the restore replaces. |
| `--passphrase-file PATH` | Reads the passphrase from the file at `PATH`. |

## Output

From a test run, with two sessions of the user `smoke` connected.

`occtl show users`:

```text
      id     user    vhost             ip         vpn-ip device   since    dtls-cipher    status
      94    smoke  default      10.89.0.4 192.168.255.241  vpns1    15s      (no-dtls) connected
      88    smoke  default      10.89.0.3 192.168.255.80  vpns0    34s      (no-dtls) connected
```

`ip` is the client's own address and `vpn-ip` its address in the tunnel. `dtls-cipher` shows the UDP channel's cipher, or `(no-dtls)` while the session runs over TCP only.

`occtl show user smoke` prints a block per session:

```text
	ID: 94
	Username: smoke   Groupname: (none)
	State: connected
	vhost: default
	Device: vpns1   MTU: 1434
	Remote IP: 10.89.0.4   Location: unknown
	Local Device IP: 10.89.0.2
	IPv4: 192.168.255.241   P-t-P IPv4: 192.168.255.1
	IPv6: fd3e:7a0c:5b19:bc5c:c44b:cdf0:a15e:160d   P-t-P IPv6: fd3e:7a0c:5b19::
	User-Agent: Open AnyConnect VPN Agent v9.12
	RX: 48 (48 bytes)   TX: 520 (520 bytes)
	Average bandwidth RX: 3 bytes/s  TX: 34 bytes/s
	DPD: 90   KeepAlive: 32400
	Hostname: a7a8c0f628eb
	Last connected at: 2026-11-25 21:25 (   15s)
	Session started at: 2026-11-25 21:25 (   15s)
	Session: eGPmN+
	TLS ciphersuite: (TLS1.3)-(ECDHE-SECP256R1)-(ECDSA-SECP256R1-SHA256)-(AES-256-GC

	DNS: 9.9.9.9
		1.1.1.1
	Routes: defaultroute
	Restricted to routes: False
```

`occtl --json show users` prints the same fields as a JSON array, one object per session, with numbers and lists as JSON values:

```json
[
  {
    "ID":  94,
    "Username":  "smoke",
    "State":  "connected",
    "Device":  "vpns1",
    "Remote IP":  "10.89.0.4",
    "IPv4":  "192.168.255.241",
    "IPv6":  "fd3e:7a0c:5b19:bc5c:c44b:cdf0:a15e:160d",
    "RX":  "48",
    "TX":  "520",
    "raw_connected_at":  1795641920,
    "TLS ciphersuite":  "(TLS1.3)-(ECDHE-SECP256R1)-(ECDSA-SECP256R1-SHA256)-(AES-256-GC",
    "DNS":	["9.9.9.9", "1.1.1.1"],
    "Restricted to routes":  "False"
  }
]
```

The object above is cut to the commonly used fields; each object also has `Groupname`, `vhost`, `MTU`, `Local Device IP`, `P-t-P IPv4`, `P-t-P IPv6`, `User-Agent`, the `_RX`/`_TX` text forms, the averages, `DPD`, `KeepAlive`, `Hostname`, both timestamps in text and `raw_` form, `Full session`, `Session`, `NBNS`, `Split-DNS-Domains`, `Routes`, `No-routes`, `iRoutes` and `Restricted to ports`.

`occtl show status`:

```text
General info:
	Status: online
	Server PID: 2
	Sec-mod PID: 83
	Sec-mod instance count: 1
	Up since: 2026-11-25 21:24 (   42s)
	Active sessions: 2
	Total sessions: 0
	Total authentication failures: 0
	IPs in ban list: 0
```

followed by the same counters for the current statistics period.
