---
title: Security Model
weight: 1
---

What protects the server and its clients on a plain host, and who sets each protection: your `ocserv.conf`, your host's own firewall, or ocpanel.

## Leak protection

A VPN leaks when a client's traffic reaches the internet without passing through the tunnel. On a host, closing those paths is `ocserv.conf`'s work; the Settings page sets the DNS and tunnel options among them.

- **Routes.** `route = default` makes the tunnel a full-tunnel client's default route. When only some networks are tunneled, `restrict-user-to-routes = true` keeps each client to them, so a client cannot use the server to reach anything else.
- **DNS.** `tunnel-all-dns = true` sends every query through the tunnel, in split-tunnel mode as well, so the local network can neither see nor change name lookups. ocserv leaves it off unless it is set.
- **IPv6.** A full-tunnel client with native IPv6 sends its IPv6 traffic straight out when the VPN carries only IPv4. An IPv6 pool, `ipv6-network`, gives each client an IPv6 address and route through the tunnel, so IPv6 enters the tunnel too, and the host then forwards or drops it as it does IPv4.

## ocpanel's firewall

Beside your firewall, whose rules it never changes, ocpanel loads one of its own at its service's start: the nftables table `vpn_gateway`, or with legacy iptables its `VPN_*` chains and ipset sets, each reached by one jump. It can drop what your rules let through, never pass what they drop.

Toward the host:

- **Blocked and banned addresses**, from the panel's blocklist and from [CrowdSec](../../how-to/block-attackers-with-crowdsec/), lose ocserv's ports and ocpanel's. SSH and the host's other services stay as your firewall has them.
- **ocpanel's ports**, the panel's, the user portal's and the metrics port, admit only the networks set for them. Without `--allow` and `--lan` at setup, the panel admits loopback and VPN clients alone.
- What VPN clients send to the host itself, such as to a DNS server on it, stays your firewall's to judge.

Through the tunnels:

- **A tunnel speaks only for its own addresses.** A packet from a tunnel must come from an address routed back through that tunnel, so a client cannot send as another client or as a site. On a kernel that cannot make this check, setup says so, and no site-to-site rule opens anything.
- **TCP MSS clamping** keeps TCP segments within the tunnel's MTU, so large downloads do not stall on dropped oversized packets.
- **The cloud metadata addresses**, `169.254.169.254` and `fd00:ec2::254`, are dropped.
- **The [firewall policy](../../how-to/control-what-vpn-clients-reach/)** judges everything else a tunnel sends, and its rules start by keeping VPN clients from each other unless client isolation is off. Until `ocpanel site-sync` loads it, its chain drops everything, so the policy is never open. A network published behind a site reaches past the VPN only when the Sites page lets it.
- **A new connection into a tunnel from elsewhere is dropped**, so clients cannot be reached from the networks the host sits on.
- **Translation** covers only the published networks the Sites page lets out; the VPN pool's own translation stays yours.

## The TLS channel

ocserv's TLS settings are `ocserv.conf`'s own. `tls-priorities` decides the protocol versions and ciphers of the TLS channel and of OpenConnect clients' UDP channel. `cisco-client-compat` and `dtls-legacy` decide whether Cisco Secure Client and AnyConnect may negotiate their UDP channel through Cisco's older method, which uses ocserv's own fixed cipher list; the Settings page sets the two together. Compressing data before encrypting it lets an attacker who can inject traffic learn secrets from the change in packet sizes, so leave `compression` off unless that trade is acceptable on a link.

## Logins

- Passwords are checked by ocserv's security module, a separate process, the only one with access to the password file and the server key; the processes handling client connections never see either.
- Each wrong password adds `ban-points-wrong-password` to the client address's score, and an address over `max-ban-score` is banned for `ban-time` seconds. The Settings page sets all three.
- `max-same-clients` caps the sessions one account can have open, which limits what a stolen password is worth.
- A one-time-password file adds a second factor to every password sign-in.
- [Client certificates](../../how-to/sign-in-with-certificates/) come from a client CA that signs nothing else, ocpanel's own or yours, and a revoked certificate is refused. ocserv does not read the password file for a certificate, so ocpanel's session hook refuses a certificate whose user is locked or removed. A key file the panel makes is issued once and kept nowhere; a key from a signing request never leaves the user's device.
- [Camouflage](../../how-to/hide-the-server-with-camouflage/) makes the server reply like an empty web server unless the URL holds its secret, which hides it from scanners.

## The processes

ocserv's main process runs as root because it creates tun devices, and each client connection is handled by a worker process that runs as an unprivileged user. With `isolate-workers = true` each worker also gets a seccomp filter that limits its system calls, so a bug in the code that parses client traffic stays in one sandboxed process.

## The admin panel

The panel is split in two. A root helper, which ocpanel's service runs, keeps every secret and makes every decision: admin passwords (Argon2), sessions, second factors, the VPN users' files, the firewall blocklist and the audit log. The web process that faces the network runs as the `ocpanel` account, refuses to run as root, has no capabilities, cannot gain privileges, and only forwards requests to the helper over a socket that only it can open. A bug in the code that parses web requests can therefore read no secret and change nothing the helper would refuse.

Requests must name the panel's own host, so a site that points its own name at the panel (DNS rebinding) is refused. Forms are accepted only with the panel's own `Origin` and a same-origin `Sec-Fetch-Site`. The panel sends `Referrer-Policy: same-origin` rather than `no-referrer`, because under `no-referrer` browsers send `Origin: null` with every form, which the origin check would refuse. Every change also includes a per-session token. Session cookies use the `__Host-` prefix with `Secure`, `HttpOnly` and `SameSite=Strict`, and every response sends a strict content security policy, `X-Frame-Options: DENY`, `Cache-Control: no-store`, same-origin opener and resource policies and `Cross-Origin-Embedder-Policy: require-corp`, so another site can neither hold a panel window nor load the panel's responses into its own pages.

Outside `PANEL_LAN_NETWORKS`, an admin signs in with a passkey or a code from an authenticator app as well as the password. Wrong passwords lock the account and the address for a while. The user portal for VPN users follows the same rules on its own port, with its own sessions and lockouts, so no portal session is ever an admin session. A VPN user's portal passkey signs them in to the portal alone, never to the VPN, and its sign-in prompt is the same for every name typed, so the portal never tells whether a user exists or has a passkey.

The panel's blocklist drops a blocked address at ocpanel's firewall, on ocserv's ports and ocpanel's. Behind a load balancer with the PROXY protocol on, VPN connections reach ocserv from the balancer's address, so ocpanel's session hook also checks each connecting client's own address and refuses a blocked one, and refuses every client it cannot check. The panel and the portal do not read the PROXY protocol: reach them directly, never through a balancer, or every request comes from the balancer's address and the checks above apply to it.
