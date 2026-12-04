#!/bin/sh
# Installs ocpanel beside ocserv in a container of a Linux distribution that
# boots its own init, and checks the plain-host path end to end: the service
# starts and loads ocpanel's firewall, ocserv runs the session hook, the
# panel answers on its port, the blocklist guards only ocserv's and
# ocpanel's ports, the helper follows ocserv's log, and removing ocpanel
# puts ocserv's scripts back and takes the firewall out. Prints PASS or FAIL
# for each check and exits non-zero when any failed. POSIX sh.
#
# Usage: host-smoke.sh <distribution> <source> [<container engine>]
#   distribution  debian (trixie, systemd and Debian's ocserv), fedora
#                 (systemd and Fedora's ocserv) or alpine (3.24, OpenRC and
#                 the repository's ocserv)
#   source        a static ocpanel binary for this machine's architecture,
#                 which install.sh installs from the files beside this
#                 script; or a package repository laid out as
#                 packages.variablyconstant.com is, a directory or the site's
#                 address, from which the distribution's package manager
#                 installs ocpanel before `ocpanel setup` runs
# Alpine has no ocserv package of its own, so it takes a repository.
set -u

usage="usage: host-smoke.sh <debian|fedora|alpine> <binary|repository> [<container engine>]"
distro=${1:?$usage}
source=${2:?$usage}
engine=${3:-podman}
packaging=$(cd "$(dirname "$0")" && pwd)
name=ocpanel-host-smoke-$$
image=localhost/$name:latest
failed=0

case $source in
    http://* | https://*)
        mode=repository
        repo=$source
        ;;
    *)
        if [ -d "$source" ]; then
            mode=repository
            repo=file:///srv/site
        elif [ -f "$source" ]; then
            mode=binary
        else
            echo "$source is neither a binary, a directory nor an address" >&2
            exit 1
        fi
        ;;
esac

case $distro in
    debian)
        base=docker.io/library/debian:trixie
        prepare='apt-get update -qq &&
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
                systemd systemd-sysv ocserv gnutls-bin nftables curl ca-certificates \
                openconnect openssl iproute2 >/dev/null'
        init=systemd
        boot=/lib/systemd/systemd
        group=nogroup
        ;;
    fedora)
        base=docker.io/library/fedora:latest
        prepare='dnf -q -y install systemd ocserv gnutls-utils nftables curl openconnect openssl \
            iproute >/dev/null'
        init=systemd
        boot=/usr/sbin/init
        group=nobody
        ;;
    alpine)
        if [ "$mode" != repository ]; then
            echo "alpine has no ocserv of its own, so it takes a repository" >&2
            exit 1
        fi
        base=docker.io/library/alpine:3.24
        prepare='apk add -q openrc openrc-init busybox-openrc nftables curl gnutls-utils \
            openconnect openssl &&
            printf "%s\n" "rc_sys=\"docker\"" >>/etc/rc.conf && rc-update add syslog boot'
        init=openrc
        group=nogroup
        ;;
    *)
        echo "$usage" >&2
        exit 1
        ;;
esac

say() {
    printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"
}

check() {
    label=$1
    shift
    if said=$("$@" 2>&1); then
        say "PASS $label"
    else
        say "FAIL $label"
        printf '%s\n' "$said"
        failed=1
    fi
}

inside() {
    "$engine" exec "$name" sh -c "$1"
}

holds() {
    case $1 in
        *"$2"*) return 0 ;;
    esac
    printf 'expected to find: %s\nin: %s\n' "$2" "$1"
    return 1
}

cleanup() {
    "$engine" rm -f "$name" "$name-build" >/dev/null 2>&1 || say "could not remove the containers $name"
    "$engine" rmi -f "$image" >/dev/null 2>&1 || say "could not remove the image $image"
}
trap cleanup EXIT

say "building a $distro image with $init, nftables and certtool"
"$engine" run --name "$name-build" "$base" sh -c "$prepare" || exit 1
"$engine" commit "$name-build" "$image" >/dev/null || exit 1
"$engine" rm -f "$name-build" >/dev/null || exit 1
say "booting it"
case $init in
    systemd)
        "$engine" run -d --name "$name" --systemd=always --cap-add NET_ADMIN --cap-add NET_RAW \
            --device /dev/net/tun "$image" "$boot" >/dev/null || exit 1
        check "systemd runs" inside '
            for i in $(seq 1 30); do
                [ -d /run/systemd/system ] && systemctl is-system-running --wait >/dev/null 2>&1
                [ -d /run/systemd/system ] && exit 0
                sleep 1
            done
            exit 1'
        ;;
    openrc)
        "$engine" run -d --name "$name" --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
            "$image" /sbin/openrc-init >/dev/null || exit 1
        check "OpenRC boots and runs the system log" inside '
            for i in $(seq 1 30); do
                rc-service syslog status >/dev/null 2>&1 && exit 0
                sleep 1
            done
            rc-status --all
            exit 1'
        ;;
esac

case $mode in
    binary)
        "$engine" cp "$source" "$name:/root/ocpanel" || exit 1
        for file in install.sh session-hook ocpanel.service ocpanel.openrc; do
            "$engine" cp "$packaging/$file" "$name:/root/$file" || exit 1
        done
        ;;
    repository)
        if [ -d "$source" ]; then
            "$engine" cp "$source" "$name:/srv/site" || exit 1
        fi
        case $distro in
            debian)
                check "apt trusts the repository's key and its signed index" inside "
                    curl -fsS $repo/keys/packages.variablyconstant.com.gpg \
                        -o /usr/share/keyrings/variablyconstant.gpg &&
                    printf '%s\n' 'deb [signed-by=/usr/share/keyrings/variablyconstant.gpg] $repo/apt stable main' \
                        >/etc/apt/sources.list.d/variablyconstant.list &&
                    apt-get update -qq 2>&1 | tee /tmp/update.log &&
                    ! grep -q -E '^(W|E):' /tmp/update.log &&
                    apt-cache policy ocpanel | grep -q Candidate"
                ;;
            fedora)
                check "dnf trusts the repository's key and its signed metadata" inside "
                    printf '%s\n' '[variablyconstant]' 'name=VariablyConstant' 'baseurl=$repo/rpm' \
                        'gpgcheck=1' 'repo_gpgcheck=1' \
                        'gpgkey=$repo/keys/packages.variablyconstant.com.asc' \
                        >/etc/yum.repos.d/variablyconstant.repo &&
                    dnf -q -y --setopt=variablyconstant.skip_if_unavailable=False makecache --repo variablyconstant &&
                    dnf -q repoquery --repo variablyconstant ocpanel | grep -q ocpanel"
                ;;
            alpine)
                check "apk trusts the repository's key and its signed index, and installs its ocserv" inside "
                    curl -fsS $repo/keys/packages.variablyconstant.com.rsa.pub \
                        -o /etc/apk/keys/packages.variablyconstant.com.rsa.pub &&
                    printf '%s\n' \"${repo#file://}/alpine/v\$(cut -d. -f1,2 /etc/alpine-release)/main\" \
                        >>/etc/apk/repositories &&
                    apk update -q && apk add -q ocserv && rc-update add ocserv default"
                ;;
        esac
        ;;
esac

# The distribution's ocserv with a self-signed certificate, a password file
# with one user, and a connect-script of the admin's own.
check "ocserv is configured" inside '
    cd /etc/ocserv &&
    certtool --generate-privkey --outfile key.pem >/dev/null 2>&1 &&
    printf "cn = localhost\nexpiration_days = 30\nsigning_key\nencryption_key\ntls_www_server\n" >tmpl &&
    certtool --generate-self-signed --load-privkey key.pem --template tmpl --outfile cert.pem >/dev/null 2>&1 &&
    printf "%s\n%s\n" pass-word-1 pass-word-1 | ocpasswd -c /etc/ocserv/ocpasswd alex &&
    printf "#!/bin/sh\necho admin-hook \$REASON\n" >/etc/ocserv/admin-hook && chmod +x /etc/ocserv/admin-hook &&
    printf "%s\n" \
        "auth = \"plain[passwd=/etc/ocserv/ocpasswd]\"" \
        "tcp-port = 4443" "udp-port = 4443" "run-as-user = nobody" "run-as-group = '"$group"'" \
        "socket-file = /run/ocserv-socket" "server-cert = /etc/ocserv/cert.pem" \
        "server-key = /etc/ocserv/key.pem" "use-occtl = true" "pid-file = /run/ocserv.pid" \
        "device = vpns" "ipv4-network = 192.168.99.0/24" "dns = 192.168.99.1" "route = default" \
        "connect-script = /etc/ocserv/admin-hook" "disconnect-script = /etc/ocserv/admin-hook" \
        >/etc/ocserv/ocserv.conf'
case $init in
    systemd) check "ocserv starts" inside 'systemctl restart ocserv && sleep 2 && occtl show status' ;;
    openrc) check "ocserv starts" inside 'rc-service ocserv restart && sleep 2 && occtl show status' ;;
esac

# The networks the panel admits besides loopback and VPN clients, and where
# a password alone signs in: TEST-NET-1, which nothing here uses.
networks="--allow 192.0.2.0/24 --lan 192.0.2.0/24"
case $mode in
    binary)
        out=$(inside "cd /root && sh install.sh --hostname localhost $networks 2>&1")
        status=$?
        hook=/usr/local/libexec/ocpanel/session-hook
        ;;
    repository)
        case $distro in
            debian) installer='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocpanel' ;;
            fedora) installer='dnf -y install ocpanel' ;;
            alpine) installer='apk add ocpanel' ;;
        esac
        out=$(inside "$installer 2>&1 && ocpanel setup --hostname localhost $networks 2>&1")
        status=$?
        hook=/usr/libexec/ocpanel/session-hook
        ;;
esac
printf '%s\n' "$out"
check "ocpanel installs" test "$status" -eq 0
if [ "$mode" = repository ]; then
    check "the package says how to set ocpanel up" holds "$out" "sudo ocpanel setup --hostname"
fi
check "the installer names the panel's address" holds "$out" "https://localhost:8443"

env=$(inside 'cat /etc/ocpanel/ocpanel.env')
check "the env file takes the password file from the auth line" holds "$env" "PASSWD_FILE='/etc/ocserv/ocpasswd'"
check "the env file keeps the admin's connect-script" holds "$env" "OCPANEL_CONNECT_SCRIPT='/etc/ocserv/admin-hook'"
check "the env file names the firewall" holds "$env" "PANEL_FIREWALL='nftables'"
check "the env file takes the networks --allow names" holds "$env" "PANEL_ALLOWED_NETWORKS='192.0.2.0/24'"
check "the env file takes the networks --lan names" holds "$env" "PANEL_LAN_NETWORKS='192.0.2.0/24'"
profile=$(inside 'set -a; . /etc/ocpanel/ocpanel.env; set +a
    BACKUP_SERVERS=backup.example.com ocpanel anyconnect-profile /tmp/profile.xml && cat /tmp/profile.xml')
check "the AnyConnect profile names this host as the server" holds "$profile" "<HostAddress>localhost"
conf=$(inside 'cat /etc/ocserv/ocserv.conf')
check "ocserv.conf runs the session hook" holds "$conf" "connect-script = $hook"
check "ocserv.conf keeps its other lines" holds "$conf" "dns = 192.168.99.1"

case $init in
    systemd)
        check "the service is active" inside 'systemctl is-active ocpanel'
        logs='journalctl -u ocpanel --no-pager | tail -n 30'
        ;;
    openrc)
        check "the service is active" inside 'rc-service ocpanel status'
        logs='tail -n 30 /var/log/messages'
        ;;
esac
check "the panel answers on its port" inside '
    for i in $(seq 1 30); do
        code=$(curl -ks -o /dev/null -w "%{http_code}" https://localhost:8443/login)
        [ "$code" = 200 ] && exit 0
        sleep 1
    done
    echo "last answer: $code"
    '"$logs"'
    exit 1'
table=$(inside 'nft list table inet vpn_gateway')
check "ocpanel's table is loaded" holds "$table" "chain firewall_policy"
check "the policy is loaded into its chain" holds "$table" "pol_end"
check "a block guards only ocserv's and ocpanel's ports" holds "$table" "elements = { 4443, 8443 }"
check "the forward chain leaves other traffic to the host" holds "$table" "policy accept"
case $init in
    systemd)
        log=$(inside 'journalctl -u ocpanel --no-pager')
        followed="following ocserv's log, the journal of ocserv"
        ;;
    openrc)
        log=$(inside 'cat /var/log/messages')
        followed="following ocserv's log, /var/log/messages"
        ;;
esac
check "the helper follows ocserv's log" holds "$log" "$followed"
check "the helper made the client CA" holds "$log" \
    "made the CA for VPN users' client certificates, /var/lib/ocpanel/certs/client-ca.pem"
ca=$(inside 'certtool --crl-info --infile /var/lib/ocpanel/certs/client-crl.pem &&
    stat -c "key mode %a" /var/lib/ocpanel/certs/client-ca-key.pem')
check "the client CA signed its revocation list" holds "$ca" "CN=VPN client CA"
check "only root reads the client CA's key" holds "$ca" "key mode 600"
check "the helper downloads DB-IP Country Lite, the host's country database" inside '
    for i in $(seq 1 120); do
        ls /var/lib/ocpanel/geoip/dbip-country-lite-*.mmdb >/dev/null 2>&1 && exit 0
        sleep 1
    done
    '"$logs"'
    exit 1'
case $init in
    systemd) restart='systemctl restart ocpanel' ;;
    openrc) restart='rc-service ocpanel restart' ;;
esac
check "a country rule loads from the downloaded copy at start" inside '
    printf "COUNTRY_RULE=block\nCOUNTRIES=KP\n" >>/etc/ocpanel/ocpanel.env &&
    '"$restart"' >/dev/null 2>&1 &&
    nft list table inet vpn_countries >/dev/null'

# Certificate sign-in end to end: ocserv takes the lines the Certificates
# page names, an owner signs in from a LAN address and issues alex a key
# file, a client signs in with it, and once it is revoked it is refused.
case $init in
    systemd) ocserv_restart='systemctl restart ocserv' ;;
    openrc) ocserv_restart='rc-service ocserv restart' ;;
esac
check "ocserv takes the client CA's lines for certificate sign-in" inside '
    printf "%s\n" "enable-auth = \"certificate\"" \
        "ca-cert = /var/lib/ocpanel/certs/client-ca.pem" \
        "crl = /var/lib/ocpanel/certs/client-crl.pem" \
        "cert-user-oid = 0.9.2342.19200300.100.1.1" >>/etc/ocserv/ocserv.conf &&
    '"$ocserv_restart"' >/dev/null 2>&1 && sleep 2 && occtl show status >/dev/null'
once=${log##*one-time password: }
once=$(printf '%s\n' "$once" | awk 'NR == 1 { print $1 }')
certs=$(inside '
    ip addr add 192.0.2.10/32 dev lo 2>/dev/null
    jar=/tmp/panel.jar
    rm -f "$jar"
    base=https://localhost:8443
    web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
    echo "the one-time password read from the log has '"${#once}"' characters"
    echo "the sign-in answered $(web -o /dev/null -w "%{http_code} %{redirect_url}" \
        --data-urlencode name=admin --data-urlencode "password='"$once"'" "$base/login")"
    out=$(web "$base/password")
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    web -o /dev/null --data-urlencode "csrf=$csrf" --data-urlencode "current='"$once"'" \
        --data-urlencode new=smoke-panel-password-1 --data-urlencode repeat=smoke-panel-password-1 "$base/password"
    out=$(web "$base/certificates")
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$(web --data-urlencode "csrf=$csrf" --data-urlencode user=alex --data-urlencode how=key_file \
        --data-urlencode cipher=aes256 "$base/certificates/issue")
    case $out in
        *"Download alex.p12"*) echo "issued a key file" ;;
        *)
            echo "the issue failed"
            printf "%s\n" "$out" | tail -n 5
            ip addr show lo
            curl -sk -o /dev/null -w "the login page answered %{http_code}\n" \
                --resolve localhost:8443:192.0.2.10 https://localhost:8443/login
            '"$logs"'
            exit 0
            ;;
    esac
    phrase=${out#*id=\"key-passphrase\">}
    phrase=${phrase%%<*}
    serial=${out#*Serial number <span class=\"mono\">}
    serial=${serial%%<*}
    p12=${out#*data:application/x-pkcs12;base64,}
    p12=${p12%%\"*}
    printf "%s" "$p12" | base64 -d >/tmp/alex.p12
    pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64)
    sign_in() {
        openconnect --authenticate --non-inter --certificate=/tmp/alex.p12 --key-password="$phrase" \
            --servercert="pin-sha256:$pin" https://localhost:4443 </dev/null >/tmp/sign-in.out 2>&1
    }
    if sign_in; then echo "signed in with the key file"; else echo "the sign-in failed"; tail -n 5 /tmp/sign-in.out; fi
    code=$(web -o /dev/null -w "%{http_code}" --data-urlencode "csrf=$csrf" --data-urlencode "serial=$serial" \
        "$base/certificates/revoke")
    echo "the revocation answered $code"
    [ "$code" = 303 ] || { '"$logs"'; }
    sleep 2
    if sign_in; then echo "the revoked certificate still signs in"; else echo "the revoked certificate is refused"; fi')
check "an owner issues a VPN user a key file on the Certificates page" holds "$certs" "issued a key file"
check "a client signs in with the key file" holds "$certs" "signed in with the key file"
check "revoking it on the Certificates page is done" holds "$certs" "the revocation answered 303"
check "the revoked certificate no longer signs in" holds "$certs" "the revoked certificate is refused"

case $mode in
    binary)
        out=$(inside 'cd /root && sh install.sh --uninstall 2>&1')
        status=$?
        ;;
    repository)
        case $distro in
            debian) remover='DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq ocpanel' ;;
            fedora) remover='dnf -y remove ocpanel' ;;
            alpine) remover='apk del ocpanel' ;;
        esac
        out=$(inside "$remover 2>&1")
        status=$?
        ;;
esac
printf '%s\n' "$out"
check "ocpanel uninstalls" test "$status" -eq 0
conf=$(inside 'cat /etc/ocserv/ocserv.conf')
check "removal puts the admin's connect-script back" holds "$conf" "connect-script = /etc/ocserv/admin-hook"
check "removal takes ocpanel's tables out" inside '! nft list table inet vpn_gateway >/dev/null 2>&1'
if [ "$mode" = repository ] && [ "$distro" = debian ]; then
    check "purging ocpanel removes its settings and data" inside '
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq ocpanel >/dev/null 2>&1 &&
        [ ! -e /etc/ocpanel ] && [ ! -e /var/lib/ocpanel ]'
fi

say "RESULT $([ "$failed" = 0 ] && echo pass || echo fail)"
exit "$failed"
