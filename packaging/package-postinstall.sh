#!/bin/sh
# Runs after ocpanel's .deb, .rpm or .apk is installed or upgraded. Once
# `ocpanel setup` has run, it restarts ocpanel on the new binary; before
# that, it says how to set ocpanel up. It changes nothing of ocserv's.
set -e

if [ -f /etc/ocpanel/ocpanel.env ]; then
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl try-restart ocpanel.service
    elif command -v rc-service >/dev/null 2>&1 && rc-service ocpanel status >/dev/null 2>&1; then
        rc-service ocpanel restart
    fi
else
    echo "ocpanel is installed. Set it up beside this host's ocserv with:"
    echo "    sudo ocpanel setup --hostname <this server's name>"
    echo "ocpanel setup --help lists its other options."
fi
