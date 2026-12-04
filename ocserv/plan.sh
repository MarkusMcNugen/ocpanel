#!/bin/sh
# Decides what the ocserv workflow builds, and prints it as key=value lines
# for GITHUB_OUTPUT:
#   version   the newest stable ocserv release
#   branches  the Alpine releases still supported, written as
#             ["v3.24","v3.23","v3.22"], from Alpine's releases.json
#   pkgrel    the package release to build
#   build     true when a supported release has no published build of
#             version, or when REBUILD is true
# SITE is the package site's address; set to the empty string, nothing counts
# as published. REBUILD=true asks for a new build of a version already
# published, with the next pkgrel. VERSION names the release to judge in
# place of the newest. Needs curl, jq and tar.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
site=${SITE-https://packages.variablyconstant.com}
rebuild=${REBUILD:-false}
version=${VERSION:-$(sh "$here/latest-version.sh")}
today=$(date -u +%Y-%m-%d)
branches=$(curl -fsSL --retry 5 --retry-delay 5 https://alpinelinux.org/releases.json \
    | jq -c --arg today "$today" '[.release_branches[]
        | select(.rel_branch != "edge" and .eol_date != null and .eol_date > $today)
        | .rel_branch]')
if [ "$branches" = "[]" ]; then
    echo "Alpine's releases.json names no supported release" >&2
    exit 1
fi

# The highest pkgrel any supported release publishes for version, or -1,
# and whether some supported release publishes none.
highest=-1
missing=false
index=$(mktemp)
trap 'rm -f "$index"' EXIT
for branch in $(printf '%s' "$branches" | jq -r '.[]'); do
    if [ -z "$site" ]; then
        missing=true
        continue
    fi
    url="$site/alpine/$branch/main/x86_64/APKINDEX.tar.gz"
    code=$(curl -sS --retry 5 --retry-delay 5 -o "$index" -w '%{http_code}' "$url")
    case $code in
        200)
            published=$(tar -xzOf "$index" APKINDEX \
                | awk -F: '$1 == "P" { name = $2 } $1 == "V" && name == "ocserv" { print $2 }')
            ;;
        404)
            published=""
            ;;
        *)
            echo "$url answered $code" >&2
            exit 1
            ;;
    esac
    case $published in
        "$version"-r*)
            rel=${published##*-r}
            if [ "$rel" -gt "$highest" ]; then
                highest=$rel
            fi
            ;;
        *)
            missing=true
            ;;
    esac
done

if [ "$highest" -lt 0 ]; then
    pkgrel=0
    build=true
elif [ "$missing" = true ] || [ "$rebuild" = true ]; then
    pkgrel=$((highest + 1))
    build=true
else
    pkgrel=$highest
    build=false
fi

echo "version=$version"
echo "branches=$branches"
echo "pkgrel=$pkgrel"
echo "build=$build"
