//! What a VPN session gets from the lists ocserv 1.6 adds up: routes,
//! networks kept out of the tunnel, DNS servers, domains resolved through the
//! VPN and NetBIOS servers. ocserv reads the session's group file, then the
//! user's file, and adds each list up; the server's list applies where
//! neither file gives one; with `append-routes` the server's routes and
//! networks kept out follow every session's own, and with `expose-iroutes`
//! the networks behind every other site user join its routes.

use serde::{Deserialize, Serialize};

use crate::serverconf::ServerConfig;

/// The lists one configuration gives, each in file order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    pub routes: Vec<String>,
    pub no_routes: Vec<String>,
    pub dns: Vec<String>,
    pub split_dns: Vec<String>,
    pub nbns: Vec<String>,
}

impl Lists {
    pub fn of(config: &ServerConfig) -> Lists {
        let list = |names: &[&str]| -> Vec<String> {
            config
                .values_of(names)
                .into_iter()
                .map(str::to_owned)
                .collect()
        };
        Lists {
            routes: list(&["route"]),
            no_routes: list(&["no-route"]),
            dns: list(&["dns", "ipv4-dns", "ipv6-dns"]),
            split_dns: list(&["split-dns"]),
            nbns: list(&["nbns", "ipv4-nbns", "ipv6-nbns"]),
        }
    }
}

/// A per-user or per-group file: the lists its own lines give, and the
/// routes the site rules wrote at its end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct File {
    pub own: Lists,
    pub site_routes: Vec<String>,
}

/// The server's side: its own lists, whether `append-routes` is on, and,
/// with `expose-iroutes` on, the networks behind each site user, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Server {
    pub lists: Lists,
    pub append_routes: bool,
    pub exposed: Vec<(String, Vec<String>)>,
}

impl Server {
    /// The server's side as `config` sets it, with `site_users` the networks
    /// behind each site user, which only `expose-iroutes` uses.
    pub fn of(config: &ServerConfig, site_users: Vec<(String, Vec<String>)>) -> Server {
        let on = |name: &str| config.last(&[name]) == Some("true");
        Server {
            lists: Lists::of(config),
            append_routes: on("append-routes"),
            exposed: match on("expose-iroutes") {
                true => site_users,
                false => Vec::new(),
            },
        }
    }
}

/// Where an entry of a session's list comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Source {
    /// The group's own settings.
    Group,
    /// The site rules, written into the group's file.
    GroupSites,
    /// The user's own settings.
    Own,
    /// The site rules, written into the user's file.
    OwnSites,
    /// The server's, which apply where neither file gives the list.
    Server,
    /// The server's, which `append-routes` adds after the session's own.
    Appended,
    /// The networks behind the site user of this name, which
    /// `expose-iroutes` adds.
    SiteUser(String),
}

/// One entry of a session's list and where it comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub value: String,
    pub source: Source,
}

/// The lists a session gets, each in the order ocserv sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLists {
    pub routes: Vec<Entry>,
    pub no_routes: Vec<Entry>,
    pub dns: Vec<Entry>,
    pub split_dns: Vec<Entry>,
    pub nbns: Vec<Entry>,
}

/// What a session gets in `group`, or in no group when there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSession {
    pub group: Option<String>,
    pub lists: SessionLists,
}

fn tagged(values: &[String], source: &Source) -> impl Iterator<Item = Entry> {
    values.iter().map(|value| Entry {
        value: value.clone(),
        source: source.clone(),
    })
}

/// The server's `values` in place of an empty `list`.
fn defaulted(list: &mut Vec<Entry>, values: &[String]) {
    if list.is_empty() {
        list.extend(tagged(values, &Source::Server));
    }
}

/// What a session of the user `user_name`, whose file is `user`, gets in the
/// group whose file is `group`; none for no file.
pub fn session(
    server: &Server,
    group: Option<&File>,
    user_name: &str,
    user: Option<&File>,
) -> SessionLists {
    let mut lists = SessionLists::default();
    for (file, own, sites) in [
        (group, Source::Group, Source::GroupSites),
        (user, Source::Own, Source::OwnSites),
    ] {
        let Some(file) = file else {
            continue;
        };
        lists.routes.extend(tagged(&file.own.routes, &own));
        lists.routes.extend(tagged(&file.site_routes, &sites));
        lists.no_routes.extend(tagged(&file.own.no_routes, &own));
        lists.dns.extend(tagged(&file.own.dns, &own));
        lists.split_dns.extend(tagged(&file.own.split_dns, &own));
        lists.nbns.extend(tagged(&file.own.nbns, &own));
    }
    defaulted(&mut lists.routes, &server.lists.routes);
    defaulted(&mut lists.no_routes, &server.lists.no_routes);
    defaulted(&mut lists.dns, &server.lists.dns);
    defaulted(&mut lists.split_dns, &server.lists.split_dns);
    defaulted(&mut lists.nbns, &server.lists.nbns);
    if server.append_routes {
        lists
            .routes
            .extend(tagged(&server.lists.routes, &Source::Appended));
        lists
            .no_routes
            .extend(tagged(&server.lists.no_routes, &Source::Appended));
    }
    for (name, networks) in &server.exposed {
        if name != user_name {
            lists
                .routes
                .extend(tagged(networks, &Source::SiteUser(name.clone())));
        }
    }
    lists
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn routes_of(lists: &SessionLists) -> Vec<(String, Source)> {
        lists
            .routes
            .iter()
            .map(|entry| (entry.value.clone(), entry.source.clone()))
            .collect()
    }

    fn server(text: &str) -> Server {
        Server::of(
            &ServerConfig::parse(text),
            vec![
                ("branch".to_owned(), strings(&["10.10.0.0/24"])),
                ("sam".to_owned(), strings(&["10.99.0.0/24"])),
            ],
        )
    }

    const SERVER: &str = "route = 10.0.0.0/8\nno-route = 192.168.0.0/16\ndns = 9.9.9.9\n\
                          ipv6-dns = 2620:fe::fe\nsplit-dns = corp.example\n";

    #[test]
    fn the_group_file_comes_first_then_the_users_own_lines_and_each_files_site_routes() {
        let group = File {
            own: Lists::of(&ServerConfig::parse(
                "route = 10.20.0.0/16\ndns = 10.20.0.53\n",
            )),
            site_routes: strings(&["10.10.0.0/24"]),
        };
        let user = File {
            own: Lists::of(&ServerConfig::parse(
                "route = 10.30.0.0/16\nipv4-dns = 10.30.0.53\n",
            )),
            site_routes: strings(&["10.40.0.0/24"]),
        };
        let lists = session(&server(SERVER), Some(&group), "sam", Some(&user));
        assert_eq!(
            routes_of(&lists),
            [
                ("10.20.0.0/16".to_owned(), Source::Group),
                ("10.10.0.0/24".to_owned(), Source::GroupSites),
                ("10.30.0.0/16".to_owned(), Source::Own),
                ("10.40.0.0/24".to_owned(), Source::OwnSites),
            ]
        );
        let dns: Vec<&str> = lists.dns.iter().map(|entry| entry.value.as_str()).collect();
        assert_eq!(dns, ["10.20.0.53", "10.30.0.53"]);
        assert_eq!(
            lists.no_routes,
            [Entry {
                value: "192.168.0.0/16".to_owned(),
                source: Source::Server
            }]
        );
        assert_eq!(lists.split_dns[0].source, Source::Server);
        assert!(lists.nbns.is_empty());
    }

    #[test]
    fn the_servers_lists_apply_where_no_file_gives_one() {
        let lists = session(&server(SERVER), None, "sam", None);
        assert_eq!(
            routes_of(&lists),
            [("10.0.0.0/8".to_owned(), Source::Server)]
        );
        let dns: Vec<&str> = lists.dns.iter().map(|entry| entry.value.as_str()).collect();
        assert_eq!(dns, ["9.9.9.9", "2620:fe::fe"]);
    }

    #[test]
    fn append_routes_adds_the_servers_routes_after_the_sessions_own_even_when_they_are_the_servers()
    {
        let appended = format!("{SERVER}append-routes = true\n");
        let user = File {
            own: Lists::of(&ServerConfig::parse("route = 10.30.0.0/16\n")),
            site_routes: Vec::new(),
        };
        let own = session(&server(&appended), None, "sam", Some(&user));
        assert_eq!(
            routes_of(&own),
            [
                ("10.30.0.0/16".to_owned(), Source::Own),
                ("10.0.0.0/8".to_owned(), Source::Appended),
            ]
        );
        assert_eq!(own.no_routes.len(), 2);
        let none = session(&server(&appended), None, "sam", None);
        assert_eq!(
            routes_of(&none),
            [
                ("10.0.0.0/8".to_owned(), Source::Server),
                ("10.0.0.0/8".to_owned(), Source::Appended),
            ]
        );
    }

    #[test]
    fn expose_iroutes_adds_every_other_site_users_networks() {
        let exposed = format!("{SERVER}expose-iroutes = true\n");
        let lists = session(&server(&exposed), None, "sam", None);
        assert_eq!(
            routes_of(&lists),
            [
                ("10.0.0.0/8".to_owned(), Source::Server),
                (
                    "10.10.0.0/24".to_owned(),
                    Source::SiteUser("branch".to_owned())
                ),
            ]
        );
        let off = session(&server(SERVER), None, "sam", None);
        assert_eq!(off.routes.len(), 1);
    }
}
