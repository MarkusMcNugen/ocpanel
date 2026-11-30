# Changelog

Each version is published as one commit on top of the version before it, so this file is the record of what changed inside each one.

## 1.0.0

ocpanel is a project of its own. It was the admin panel in docker-openconnect's `panel/` folder, released with the image up to the image's 2.1.0, whose version number it carried; it now has its own repository, version numbers, CI and releases. docker-openconnect's image builds it from the release archive its Dockerfile pins by version and SHA-256, and tells it the image's own version, so the sidebar reads, for example, "Image 3.0.0: ocserv 1.6.0 - ocpanel 1.0.0".

Servers in a failover cluster sync only while they run the same ocpanel version. A pull or a join carries the server's ocpanel and image versions, and a primary on another ocpanel version takes neither; both Failover pages and the logs name each server's image and ocpanel versions and say which server to upgrade, and a server whose image predates the check is said to run an older image. A replica can still be promoted across versions, and then takes the role without a handover. A backup records the image's version and ocpanel's.

A user's settings page has a tab, What sessions get: for each group the user signs in with, the routes, networks kept out of the tunnel, DNS servers, split DNS domains and NetBIOS name servers a session gets, each with where it comes from, the group, the user's own settings, the site rules or the server, with `append-routes` and `expose-iroutes` taken into account.

A settings form that refuses a save keeps what the admin typed.

`ocpanel panel-settings` prints the variables the Settings page changes, and `ocpanel sign-in-methods` the `AUTH_METHOD` values the panel names; docker-openconnect's tests compare them with its entrypoint's settings and its ocserv patch.

The vendored copy of age uses x25519-dalek 3, which brings curve25519-dalek 5.1.0, the release that fixes its advisory.

The development server takes a new folder at each start and removes it when it stops, on `POST /dev/stop` or Ctrl+C.
