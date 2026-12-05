<p align="center">
  <img src="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/assets/logo.svg" alt="ocpanel logo" width="128"/>
</p>

<h1 align="center">ocpanel</h1>

<p align="center">
The web admin panel and user portal for an OpenConnect VPN server.
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/wiki/static/images/readme/dashboard-dark.png">
  <img src="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/wiki/static/images/readme/dashboard.png" alt="The admin panel's dashboard: the VPN server's state, the connected sessions and the traffic over the last day, beside the menu of pages" width="900">
</picture>

## Features

- VPN users and groups, with their routes, DNS servers, limits, data allowances and last days
- Admins who are owners, operators or viewers, with a passkey or an authenticator app as their second factor
- A portal where VPN users change their password, set up their authenticator app, add passkeys and end their own sessions
- Failover between servers that share their users and settings
- Live events and bans, country rules and sign-in location checks, with alerts by ntfy, Telegram, a webhook or email
- Backups of the server's configuration, encrypted with a passphrase
- An audit log of every sign-in, refusal and change
- Signed packages and repositories; every change checked against the RustSec advisories, with newly locked crates at least 14 days old unless they fix a vulnerability, and no unsafe code

## Quick start

ocpanel runs beside a configured ocserv on a Linux host with systemd or OpenRC. Add the package repository, install ocpanel and set it up. On Debian or Ubuntu:

```bash
curl -fsSL https://packages.variablyconstant.com/keys/packages.variablyconstant.com.gpg \
  | sudo tee /usr/share/keyrings/variablyconstant.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/variablyconstant.gpg] https://packages.variablyconstant.com/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/variablyconstant.list
sudo apt update && sudo apt install ocpanel
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

<details>
<summary>Fedora and RHEL</summary>

```bash
sudo tee /etc/yum.repos.d/variablyconstant.repo >/dev/null <<'EOF'
[variablyconstant]
name=VariablyConstant
baseurl=https://packages.variablyconstant.com/rpm
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://packages.variablyconstant.com/keys/packages.variablyconstant.com.asc
EOF
sudo dnf install ocpanel
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

On RHEL and its rebuilds, ocserv comes from EPEL.

</details>

<details>
<summary>Alpine</summary>

The repository carries ocserv for Alpine too, and `ocserv-oidc` with single sign-on. It installs upstream's sample configuration as `/etc/ocserv/ocserv.conf`, to edit before setting ocpanel up.

```sh
wget -qO /etc/apk/keys/packages.variablyconstant.com.rsa.pub \
  https://packages.variablyconstant.com/keys/packages.variablyconstant.com.rsa.pub
echo "https://packages.variablyconstant.com/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" >>/etc/apk/repositories
apk add ocpanel
ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

</details>

`ocpanel setup` writes `/etc/ocpanel/ocpanel.env` from ocserv.conf, makes ocpanel's session hook ocserv's connect-script and disconnect-script, which hands each session on to the scripts ocserv.conf named before, and starts ocpanel. `--allow` names the networks that may reach the panel besides VPN clients, and `--lan` those where a password alone signs in; without `--allow`, only the host itself and VPN clients reach it. setup prints the panel's address, and ocpanel's log holds the first admin's one-time password. `ocpanel setup --uninstall` undoes it, as removing the package does. Each release also has a static binary for each architecture with `install.sh`, for a host without these package managers.

## Building and testing

```bash
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
cargo run -- dev-server 8090
```

The last runs a development server with sample data at `http://localhost:8090/`, in debug builds only. The root helper and the web process run only on Linux; elsewhere the tests and the development server run.

## Releases

Pushing a tag `vX.Y.Z` that matches `Cargo.toml` publishes a release with the version's [CHANGELOG](CHANGELOG.md) entry as its notes: the source archive, which leaves the wiki out, and its SHA-256; for x86_64, aarch64 and armv7, a static binary with `install.sh` in one archive and a `.deb`, `.rpm` and `.apk`; and `SHA256SUMS` with its OpenPGP signature. The same packages then go into the signed apt, dnf and apk repositories at packages.variablyconstant.com, beside the Alpine packages of ocserv that `ocserv/` builds. A locked crates.io release is at least 14 days old unless it fixes an advisory and `crate-age-exceptions.toml` lists it.

## Repository layout

| Path | Role |
|---|---|
| `src/` | The root helper, the web process, the failover service, and the commands run at start and from ocserv's hooks |
| `templates/`, `assets/` | The pages, styles, scripts, logo, flags and fonts, compiled into the binary |
| `data/eff_large_wordlist.txt` | The word list for generated passphrases |
| `packaging/` | The plain-host installer, the systemd unit, the OpenRC service, ocserv's session hook, their tests, and the package site's index script |
| `ocserv/` | The ocserv package: its Alpine recipe and OpenRC service, the patches ocpanel's ocserv carries, the key upstream releases are signed with, and the scripts CI builds and checks it with |
| `scripts/check-crate-age.py` | The check that locked crates.io releases are at least 14 days old |
| `deny.toml`, `crate-age-exceptions.toml` | cargo-deny's policy and the age check's exceptions |
| `wiki/` | The documentation site |
| `.github/workflows/` | CI and releases |
| `CHANGELOG.md` | What changed in each version |

## License

GPL-3.0-only.
