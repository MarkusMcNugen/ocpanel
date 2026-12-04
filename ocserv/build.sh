#!/bin/sh
# Builds ocserv's .apk for the Alpine release and architecture this runs on.
# Runs as root in an Alpine container that has this directory mounted.
#
#   build.sh check [<version>]
#       Applies every patch to the release, the newest one by default, and
#       stops. Exits non-zero when the release's signature does not verify
#       or a patch does not apply.
#   build.sh package <version> <flavor> <pkgrel> <out dir>
#       Builds the default or oidc flavor into <out dir>/main/<arch>, with
#       the APKINDEX, signed with the RSA key PACKAGER_PRIVKEY names. Its
#       public key is the same path with .pub added, and the key's name in
#       every signature is that file's name.
#   build.sh smoke <out dir> <flavor>
#       Trusts the public key PACKAGER_PUBKEY names, verifies every package's
#       signature, installs the flavor from <out dir> and runs its programs.
#   build.sh source <version> <pkgrel> <out dir>
#       Writes the corresponding source to <out dir>: abuild's source package
#       ocserv-<version>-<pkgrel>.src.tar.gz (this recipe, the service, the
#       patches and the release tarball) and the release's signature.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
# Nikos Mavrogiannopoulos, the key every ocserv release is signed with.
fingerprint=1F42418905D8206AA754CCDC29EE58B996865171
work=/tmp/ocserv-build
export PACKAGER="Variably-Constant/ocpanel"

fetch() {
    curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2" \
        || curl -4 -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$1" "$2"
}

package_name() {
    case $1 in
        default) echo ocserv ;;
        oidc) echo ocserv-oidc ;;
        *)
            echo "the flavor must be default or oidc, not '$1'" >&2
            return 1
            ;;
    esac
}

# Lays out this recipe, the service, every patch and the release tarball,
# once its signature verifies, in $work/main/<package>, the directory abuild
# builds from, exports what the recipe reads and enters the directory.
lay_out() {
    version=$1
    flavor=$2
    pkgrel=$3
    case $version in
        '' | *[!0-9.]*)
            echo "invalid ocserv version: $version" >&2
            exit 1
            ;;
    esac
    name=$(package_name "$flavor")
    tree=$work/main/$name
    rm -rf "$tree"
    mkdir -p "$tree"
    cp "$here/APKBUILD" "$here/ocserv.initd" "$here"/patches/*.patch "$tree/"
    url="https://www.infradead.org/ocserv/download/ocserv-$version.tar.xz"
    fetch "$tree/ocserv-$version.tar.xz" "$url"
    fetch "$work/ocserv-$version.tar.xz.sig" "$url.sig"
    GNUPGHOME=$(mktemp -d)
    export GNUPGHOME
    gpg --batch --quiet --import "$here/signing-key.asc"
    signer=$(gpg --batch --status-fd 1 --verify "$work/ocserv-$version.tar.xz.sig" \
        "$tree/ocserv-$version.tar.xz" 2>/dev/null | awk '$2 == "VALIDSIG" { print $NF }')
    if [ "$signer" != "$fingerprint" ]; then
        echo "ocserv-$version.tar.xz is not signed by $fingerprint (signer: ${signer:-none})" >&2
        exit 1
    fi
    export OCSERV_VERSION="$version" OCSERV_PKGREL="$pkgrel" OCSERV_FLAVOR="$flavor"
    cd "$tree"
    abuild -F checksum
}

mode=${1:-}
case $mode in
    check)
        apk add --no-cache abuild curl gnupg patch xz >/dev/null
        version=${2:-$(sh "$here/latest-version.sh")}
        lay_out "$version" default 0
        abuild -F unpack prepare
        echo "every patch applies to ocserv $version"
        ;;
    package)
        [ $# -eq 5 ] || { echo "usage: build.sh package <version> <flavor> <pkgrel> <out dir>" >&2; exit 1; }
        : "${PACKAGER_PRIVKEY:?PACKAGER_PRIVKEY names the RSA key the packages are signed with}"
        if ! { [ -r "$PACKAGER_PRIVKEY" ] && [ -r "$PACKAGER_PRIVKEY.pub" ]; }; then
            echo "$PACKAGER_PRIVKEY and $PACKAGER_PRIVKEY.pub must both be readable" >&2
            exit 1
        fi
        export PACKAGER_PRIVKEY
        # abuild installs the build dependencies from the indexes this keeps.
        apk update >/dev/null
        apk add abuild build-base curl gnupg patch xz >/dev/null
        cp "$PACKAGER_PRIVKEY.pub" /etc/apk/keys/
        lay_out "$2" "$3" "$4"
        mkdir -p "$5"
        abuild -F -r -P "$5"
        ;;
    smoke)
        [ $# -eq 3 ] || { echo "usage: build.sh smoke <out dir> <flavor>" >&2; exit 1; }
        : "${PACKAGER_PUBKEY:?PACKAGER_PUBKEY names the RSA public key the packages are signed with}"
        name=$(package_name "$3")
        cp "$PACKAGER_PUBKEY" /etc/apk/keys/
        apk verify "$2"/main/*/*.apk
        apk add --no-cache --repository "$2/main" "$name"
        ocserv --version
        occtl --version
        ocpasswd --version
        [ -x /etc/init.d/ocserv ] || { echo "/etc/init.d/ocserv is missing" >&2; exit 1; }
        [ -f /etc/ocserv/ocserv.conf ] || { echo "/etc/ocserv/ocserv.conf is missing" >&2; exit 1; }
        echo "$name installs and runs"
        ;;
    source)
        [ $# -eq 4 ] || { echo "usage: build.sh source <version> <pkgrel> <out dir>" >&2; exit 1; }
        apk add --no-cache abuild curl gnupg xz >/dev/null
        lay_out "$2" default "$3"
        abuild -F -P "$work/srcpkg" srcpkg
        mkdir -p "$4"
        cp "$work"/srcpkg/src/*.src.tar.gz "$work/ocserv-$2.tar.xz.sig" "$4/"
        ;;
    *)
        echo "usage: build.sh check|package|smoke|source ..." >&2
        exit 1
        ;;
esac
