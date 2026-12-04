#!/bin/sh
# Runs after ocpanel's .deb, .rpm or .apk is removed. When dpkg purges the
# package, it removes ocpanel's settings in /etc/ocpanel and its data in
# /var/lib/ocpanel; every other removal keeps them for a reinstall.
set -e

if [ "${1:-}" = purge ]; then
    rm -rf /etc/ocpanel /var/lib/ocpanel
fi
