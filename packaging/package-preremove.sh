#!/bin/sh
# Runs before ocpanel's .deb, .rpm or .apk is removed. On removal, not on an
# upgrade, the packaged installer puts ocserv.conf's own connect-script and
# disconnect-script back, stops ocpanel and takes its firewall out, so ocserv
# never runs a hook that is gone; it does nothing when setup never ran. dpkg
# passes upgrade or failed-upgrade on an upgrade and rpm the count of
# copies left, 1; apk runs this on removal alone.
set -e

case ${1:-} in
    upgrade | failed-upgrade | 1)
        exit 0
        ;;
esac
/bin/sh /usr/libexec/ocpanel/install.sh --packaged --uninstall
