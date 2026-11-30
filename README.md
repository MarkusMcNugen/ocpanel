<p align="center">
  <img src="https://raw.githubusercontent.com/MarkusMcNugen/ocpanel/main/assets/logo.svg" alt="ocpanel logo" width="128"/>
</p>

<h1 align="center">ocpanel</h1>

<p align="center">
The web admin panel of the <a href="https://github.com/MarkusMcNugen/docker-openconnect">docker-openconnect</a> image, for running an OpenConnect VPN server from a browser.
</p>

## Features

- VPN users and groups, with their routes, DNS servers, limits, [data allowances and last days](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/set-data-allowances-and-last-days/)
- [Admins](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/use-the-admin-panel/#admins-and-roles) who are owners, operators or viewers, with a passkey or an authenticator app as their second factor
- A [portal](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/use-the-admin-panel/#let-vpn-users-help-themselves) where VPN users change their password, set up their authenticator app, add passkeys and end their own sessions
- [Failover](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/set-up-failover/) between servers that share their users and settings
- [Live events and bans](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/troubleshoot/#watch-the-server), [country rules](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/block-countries/) and [sign-in location checks](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/check-where-sign-ins-come-from/), with [alerts](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/get-alerts/) by ntfy, Telegram, a webhook or email
- [Backups](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/back-up-and-restore-the-server/) of `/config`, encrypted with a passphrase
- An audit log of every sign-in, refusal and change

## Quick start

ocpanel runs inside the docker-openconnect image, off until `PANEL_ENABLED` turns it on. In `docker-compose.yml`:

```yaml
    environment:
      PANEL_ENABLED: "true"
      PANEL_ALLOWED_NETWORKS: 192.168.1.0/24
    ports:
      - "8443:8443"
```

The first start prints a one-time password for the owner `admin`:

```bash
docker logs openconnect 2>&1 | grep "one-time password"
```

Open `https://vpn.example.com:8443/`, sign in with it and choose your own password. [Use The Admin Panel](https://markusmcnugen.github.io/docker-openconnect/docs/how-to/use-the-admin-panel/) covers the second factor, the admins and every page.

## Building and testing

```bash
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
cargo run -- dev-server 8090
```

The last runs a development server with sample data at `http://localhost:8090/`, in debug builds only. The root helper and the web process run only on Linux; elsewhere the tests and the development server run. In a docker-openconnect checkout, `docker buildx build --build-context ocpanel=../ocpanel -t openconnect .` builds the image with this checkout in place of the release its Dockerfile pins.

## Releases

ocpanel's version numbers are its own and start at 1.0.0. Pushing a tag `vX.Y.Z` that matches `Cargo.toml` publishes a release with the source archive, which leaves the wiki out, the archive's SHA-256, and the version's [CHANGELOG](CHANGELOG.md) entry as its notes; docker-openconnect's Dockerfile pins the archive by version and SHA-256. A locked crates.io release is at least 14 days old unless it fixes an advisory and `crate-age-exceptions.toml` lists it.

## Repository layout

| Path | Role |
|---|---|
| `src/` | The root helper, the web process, the failover service, and the commands the image's entrypoint runs |
| `templates/`, `assets/` | The pages, styles, scripts, logo, flags and fonts, compiled into the binary |
| `data/eff_large_wordlist.txt` | The word list for generated passphrases |
| `vendor/age/` | A patched copy of age 0.11.5 |
| `scripts/check-crate-age.py` | The check that locked crates.io releases are at least 14 days old |
| `deny.toml`, `crate-age-exceptions.toml` | cargo-deny's policy and the age check's exceptions |
| `wiki/` | The documentation site, copied from docker-openconnect's |
| `.github/workflows/` | CI and releases |
| `CHANGELOG.md` | What changed in each version |

## License

GPL-3.0-only.
