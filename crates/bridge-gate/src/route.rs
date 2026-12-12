//! Routes and the routing decision (docs/11 §3) - pure functions, no I/O.

use serde_json::Value;

/// Most routes in one file.
pub const MAX_ROUTES: usize = 64;
/// Longest request target (path and query).
pub const MAX_TARGET: usize = 2048;
/// Longest part of a key (the network's, the node's).
pub const MAX_KEY: usize = 64;
/// The prefix Tailscale Funnel mounts the gate at; removed if Tailscale did not cut it off.
pub const PREFIX: &str = "bridge4";
/// Most Bridge 3 servers of one network.
pub const MAX_BRIDGE3: usize = 32;
/// Longest Bridge 3 server ID.
pub const MAX_BRIDGE3_ID: usize = 40;
/// Most websites of one route (docs/11 §22).
pub const MAX_SITES: usize = 256;
/// Most names of one website in a route.
pub const MAX_SITE_NAMES: usize = 8;
/// Most other routes tried when the node of a route can not be reached (docs/11 §22).
pub const MAX_FALLBACKS: usize = 8;
/// Largest route file.
pub const MAX_FILE: usize = 512 * 1024;

/// A website the node of a route hosts and may show to visitors (docs/11 §22, ADR 0036): where the gate turns when
/// another node of the same network is down. Only a hint of BridgeControll - the node decides what it shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The app ID: 1-64 of `a-z 0-9 -`.
    pub app: String,
    /// Its names (at most [`MAX_SITE_NAMES`]), each 1-64 of `a-z 0-9 -`.
    pub names: Vec<String>,
}

/// A Bridge 3 server of a network (docs/11 §8): `/bridge4/<key>/bridge3/<id>/…` → `127.0.0.1:<port>/…`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bridge3Route {
    /// Its ID: 1-40 of `a-z 0-9 -`.
    pub id: String,
    /// Its port on `127.0.0.1`.
    pub port: u16,
}

/// Names the node part of a key may never have (docs/11 §19.4): the paths of a node (`/v4/`, `/app/`, `/web/`,
/// `/login.js`, `/login/move`, `/login/window`, `/status`) and of the gate, and a few kept for later - besides `v<digits>` (protocol
/// versions). A node key of this list would hide those paths of the network's first node.
pub const RESERVED: [&str; 11] =
    ["api", "app", "apps", "bridge3", "bridge4", "login", "logout", "site", "sites", "status", "web"];

/// One public node on this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The key in the path (`/bridge4/<key>/…`): the network's key, or `<network>/<node>` for a further node of the
    /// same network (docs/11 §19.4) - lower case letters, digits, `-` (see [`valid_key`]).
    pub key: String,
    /// The port of the network's node on `127.0.0.1`.
    pub port: u16,
    /// Websites and apps public (`false`: the Not-Aus - only `/v4/` and the Bridge 3 servers go through).
    pub web: bool,
    /// Its Bridge 3 servers (at most [`MAX_BRIDGE3`]).
    pub bridge3: Vec<Bridge3Route>,
    /// The websites its node hosts and shows (at most [`MAX_SITES`], docs/11 §22).
    pub sites: Vec<Site>,
}

/// The routes of the gate (from the file BridgeControll writes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routes {
    routes: Vec<Route>,
}

/// Whether `key` may be a route key: a network key ([`valid_net_key`]), or `<network>/<node>` with a node key
/// ([`valid_node_key`]) - nothing else.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    match key.split_once('/') {
        None => valid_net_key(key),
        Some((net, node)) => valid_net_key(net) && valid_node_key(node),
    }
}

/// Whether `key` may be a network key: 1-64 of `a-z 0-9 -`, not the gate's own prefix or Bridge 3's.
#[must_use]
pub fn valid_net_key(key: &str) -> bool {
    valid_part(key) && key != PREFIX && key != "bridge3"
}

/// Whether `key` may be the node part of a key: 1-64 of `a-z 0-9 -`, none of [`RESERVED`], not `v<digits>`.
#[must_use]
pub fn valid_node_key(key: &str) -> bool {
    let version =
        key.strip_prefix('v').is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()));
    valid_part(key) && !RESERVED.contains(&key) && !version
}

fn valid_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= MAX_KEY
        && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `id` may be a Bridge 3 server ID in a path: 1-40 of `a-z 0-9 -`.
#[must_use]
pub fn valid_bridge3_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_BRIDGE3_ID
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Routes {
    /// Routes from a list (checked like [`Routes::parse`]).
    ///
    /// # Errors
    /// Too many routes or Bridge 3 servers, an invalid key, ID or port, a key or ID twice.
    pub fn new(routes: Vec<Route>) -> Result<Self, String> {
        if routes.len() > MAX_ROUTES {
            return Err(format!("at most {MAX_ROUTES} routes"));
        }
        for (index, route) in routes.iter().enumerate() {
            if !valid_key(&route.key) {
                return Err(format!("route {index}: bad key"));
            }
            if route.port < 1024 {
                return Err(format!("route {index}: port 1024-65535"));
            }
            if routes[..index].iter().any(|other| other.key == route.key) {
                return Err(format!("route {index}: key twice"));
            }
            if route.bridge3.len() > MAX_BRIDGE3 {
                return Err(format!("route {index}: at most {MAX_BRIDGE3} Bridge 3 servers"));
            }
            for (number, server) in route.bridge3.iter().enumerate() {
                if !valid_bridge3_id(&server.id) || server.port < 1024 {
                    return Err(format!("route {index}: Bridge 3 server {number} is bad"));
                }
                if route.bridge3[..number].iter().any(|other| other.id == server.id) {
                    return Err(format!("route {index}: Bridge 3 server {} twice", server.id));
                }
            }
            if route.sites.len() > MAX_SITES {
                return Err(format!("route {index}: at most {MAX_SITES} websites"));
            }
            for (number, site) in route.sites.iter().enumerate() {
                let names_ok = site.names.len() <= MAX_SITE_NAMES && site.names.iter().all(|name| valid_part(name));
                if !valid_part(&site.app) || !names_ok {
                    return Err(format!("route {index}: website {number} is bad"));
                }
            }
        }
        Ok(Self { routes })
    }

    /// `{"routes":[{"key":"testnetz","port":7401,"web":true,"bridge3":[{"id":"spiel","port":7801}],
    /// "sites":[{"app":"<id>","names":["shop"]}]}, …]}` - nothing else; `bridge3` and `sites` may be left out (none).
    /// A further node of a network: `"key":"testnetz/laptop"`.
    ///
    /// # Errors
    /// Not this form, or [`Routes::new`] refuses it.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_FILE {
            return Err("routes file too large".into());
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("routes file: {e}"))?;
        let object = value.as_object().filter(|o| o.len() == 1).ok_or("routes file: only {\"routes\": [...]}")?;
        let list = object.get("routes").and_then(Value::as_array).ok_or("routes file: routes is missing")?;
        let port_of = |value: Option<&Value>| value.and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok());
        let mut routes = Vec::with_capacity(list.len().min(MAX_ROUTES));
        for item in list.iter().take(MAX_ROUTES + 1) {
            let item = item.as_object().ok_or("Route: key, port, web")?;
            if item.len() < 3 || item.keys().any(|k| !["key", "port", "web", "bridge3", "sites"].contains(&k.as_str()))
            {
                return Err("Route: key, port, web (bridge3, sites)".into());
            }
            let key = item.get("key").and_then(Value::as_str).ok_or("Route: key")?;
            let port = port_of(item.get("port")).ok_or("Route: port")?;
            let web = item.get("web").and_then(Value::as_bool).ok_or("Route: web")?;
            let mut bridge3 = Vec::new();
            if let Some(list) = item.get("bridge3") {
                for server in list.as_array().ok_or("Route: bridge3")?.iter().take(MAX_BRIDGE3 + 1) {
                    let server = server.as_object().filter(|o| o.len() == 2).ok_or("Bridge-3-Server: id, port")?;
                    let id = server.get("id").and_then(Value::as_str).ok_or("Bridge-3-Server: id")?;
                    let port = port_of(server.get("port")).ok_or("Bridge-3-Server: port")?;
                    bridge3.push(Bridge3Route { id: id.to_owned(), port });
                }
            }
            let mut sites = Vec::new();
            if let Some(list) = item.get("sites") {
                for site in list.as_array().ok_or("Route: sites")?.iter().take(MAX_SITES + 1) {
                    let site = site.as_object().filter(|o| o.len() == 2).ok_or("Website: app, names")?;
                    let app = site.get("app").and_then(Value::as_str).ok_or("Website: app")?;
                    let names = site.get("names").and_then(Value::as_array).ok_or("Website: names")?;
                    let names: Option<Vec<String>> =
                        names.iter().take(MAX_SITE_NAMES + 1).map(|name| name.as_str().map(str::to_owned)).collect();
                    sites.push(Site { app: app.to_owned(), names: names.ok_or("Website: names")? });
                }
            }
            routes.push(Route { key: key.to_owned(), port, web, bridge3, sites });
        }
        Self::new(routes)
    }

    /// The file form ([`Routes::parse`] reads it back).
    #[must_use]
    pub fn to_json(&self) -> String {
        let list: Vec<Value> = self
            .routes
            .iter()
            .map(|r| {
                let bridge3: Vec<Value> =
                    r.bridge3.iter().map(|b| serde_json::json!({"id": b.id, "port": b.port})).collect();
                let mut route = serde_json::json!({"key": r.key, "port": r.port, "web": r.web, "bridge3": bridge3});
                if !r.sites.is_empty() {
                    let sites: Vec<Value> =
                        r.sites.iter().map(|s| serde_json::json!({"app": s.app, "names": s.names})).collect();
                    route["sites"] = Value::from(sites);
                }
                route
            })
            .collect();
        serde_json::json!({ "routes": list }).to_string()
    }

    /// The route of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Route> {
        self.routes.iter().find(|route| route.key == key)
    }

    /// All routes.
    #[must_use]
    pub fn all(&self) -> &[Route] {
        &self.routes
    }
}

/// What the gate does with a request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// `/`: the gate's own small page (no list - other networks of this PC stay unknown).
    Home,
    /// `308` to this relative location (`<key>/`).
    Redirect(String),
    /// To the node on `127.0.0.1:<port>` with this target (path and query, without `/bridge4/<key>`).
    Forward {
        /// The node's port.
        port: u16,
        /// Path (starting with `/`) and query.
        target: String,
        /// Ports of other nodes of the same network that host this website, tried in order when the node can not be
        /// reached (docs/11 §22) - empty for everything but websites.
        fallbacks: Vec<u16>,
    },
    /// The network's websites are switched off (Not-Aus): `503`.
    Off,
    /// No such network: `404`.
    NotFound,
    /// A target the gate never forwards (too long, odd characters, `..`, encoded slashes): `400`.
    Bad,
}

/// The routing decision for a request target (path and query, as sent) - see docs/11 §3.
#[must_use]
pub fn decide(routes: &Routes, target: &str) -> Decision {
    if target.len() > MAX_TARGET {
        return Decision::Bad;
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    if !clean_path(path) || query.is_some_and(|query| !clean_query(query)) {
        return Decision::Bad;
    }
    let mut rest = path;
    if let Some(after) = rest.strip_prefix('/').and_then(|r| r.strip_prefix(PREFIX)) {
        if after.is_empty() || after.starts_with('/') {
            rest = if after.is_empty() { "/" } else { after };
        }
    }
    let Some(inner) = rest.strip_prefix('/') else { return Decision::Bad };
    if inner.is_empty() {
        return Decision::Home;
    }
    let (key, tail) = match inner.split_once('/') {
        Some((key, tail)) => (key, Some(tail)),
        None => (inner, None),
    };
    if !valid_net_key(key) {
        return Decision::NotFound;
    }
    // A further node of this network (docs/11 §19.4): `/<key>/<node>/…` goes to the route `<key>/<node>` if there is
    // one. Node keys are never paths of a node (`RESERVED`), so this hides nothing of the network's first node.
    if let Some(tail) = tail {
        let (node, after) = match tail.split_once('/') {
            Some((node, after)) => (node, Some(after)),
            None => (tail, None),
        };
        if valid_node_key(node) {
            if let Some(route) = routes.get(&format!("{key}/{node}")) {
                let Some(after) = after else { return Decision::Redirect(format!("{node}/")) };
                return forward_in(routes, key, route, after, query);
            }
        }
    }
    let Some(route) = routes.get(key) else { return Decision::NotFound };
    let Some(tail) = tail else { return Decision::Redirect(format!("{key}/")) };
    forward_in(routes, key, route, tail, query)
}

/// `<tail>` (the path after the route's key, without its `/`) to the route's node - or its Bridge 3 server, or `Off`.
/// `net`: the network's key (for the fallbacks).
fn forward_in(routes: &Routes, net: &str, route: &Route, tail: &str, query: Option<&str>) -> Decision {
    if let Some(rest) = tail.strip_prefix("bridge3/").or_else(|| (tail == "bridge3").then_some("")) {
        return bridge3(route, rest, query);
    }
    let forwarded = format!("/{tail}");
    if !route.web && web_path(&forwarded) {
        return Decision::Off;
    }
    let fallbacks = fallbacks(routes, net, route, tail);
    let target = match query {
        Some(query) => format!("{forwarded}?{query}"),
        None => forwarded,
    };
    Decision::Forward { port: route.port, target, fallbacks }
}

/// Which website a path of a node asks for (docs/11 §22): the frame of a name, an app, or the frame's script.
enum Wanted<'a> {
    Name(&'a str),
    App(&'a str),
    Script,
}

/// Other routes of the network `net` whose node hosts the website `tail` asks for, with websites on, in the order of
/// the file - only for `web/<name>/…`, `app/<id>/…` and `login.js` (never `/`, the protocol or Bridge 3).
fn fallbacks(routes: &Routes, net: &str, primary: &Route, tail: &str) -> Vec<u16> {
    let part =
        |prefix: &str| tail.strip_prefix(prefix).and_then(|rest| rest.split('/').next()).filter(|p| valid_part(p));
    let wanted = if tail == "login.js" {
        Wanted::Script
    } else if let Some(name) = part("web/") {
        Wanted::Name(name)
    } else if let Some(app) = part("app/") {
        Wanted::App(app)
    } else {
        return Vec::new();
    };
    let same_net = |key: &str| key == net || key.strip_prefix(net).is_some_and(|rest| rest.starts_with('/'));
    let mut ports: Vec<u16> = Vec::new();
    for route in routes.all() {
        if ports.len() >= MAX_FALLBACKS {
            break;
        }
        if route.key == primary.key || !route.web || !same_net(&route.key) || route.port == primary.port {
            continue;
        }
        let hosts = match wanted {
            Wanted::Script => !route.sites.is_empty(),
            Wanted::Name(name) => route.sites.iter().any(|site| site.names.iter().any(|n| n == name)),
            Wanted::App(app) => route.sites.iter().any(|site| site.app == app),
        };
        if hosts && !ports.contains(&route.port) {
            ports.push(route.port);
        }
    }
    ports
}

/// `/<key>/bridge3/<rest>`: to the Bridge 3 server `<id>` of the route with `/<after the id>` (docs/11 §8).
fn bridge3(route: &Route, rest: &str, query: Option<&str>) -> Decision {
    let (id, after) = match rest.split_once('/') {
        Some((id, after)) => (id, Some(after)),
        None => (rest, None),
    };
    if !valid_bridge3_id(id) {
        return Decision::NotFound;
    }
    let Some(server) = route.bridge3.iter().find(|server| server.id == id) else { return Decision::NotFound };
    let Some(after) = after else { return Decision::Redirect(format!("{id}/")) };
    let target = match query {
        Some(query) => format!("/{after}?{query}"),
        None => format!("/{after}"),
    };
    Decision::Forward { port: server.port, target, fallbacks: Vec::new() }
}

/// Paths of websites and apps (switched off by the Not-Aus): the start page, `/web/…`, `/app/…` and the frame's
/// login script.
fn web_path(path: &str) -> bool {
    path == "/"
        || path == "/web"
        || path == "/app"
        || path == "/login.js"
        || path.starts_with("/web/")
        || path.starts_with("/app/")
}

/// A path the gate forwards: starts with `/`; only RFC 3986 path characters and valid `%XX`; no empty segment
/// except a trailing `/`; no `.`/`..` segment (also encoded); no encoded `/`, `\` or NUL.
fn clean_path(path: &str) -> bool {
    let Some(inner) = path.strip_prefix('/') else { return false };
    if !escapes_ok(path, |b| is_pchar(b) || b == b'/') {
        return false;
    }
    let segments: Vec<&str> = inner.split('/').collect();
    let last = segments.len().saturating_sub(1);
    segments.iter().enumerate().all(|(index, segment)| {
        if segment.is_empty() {
            return index == last; // `//` never, a trailing `/` (or the root) yes
        }
        let decoded_dots = segment.replace("%2e", ".").replace("%2E", ".");
        decoded_dots != "." && decoded_dots != ".."
    })
}

fn clean_query(query: &str) -> bool {
    escapes_ok(query, |b| is_pchar(b) || b == b'/' || b == b'?')
}

/// Every byte allowed or part of a valid `%XX` that is not `/`, `\` or NUL.
fn escapes_ok(text: &str, allowed: impl Fn(u8) -> bool) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let (Some(high), Some(low)) = (bytes.get(index + 1), bytes.get(index + 2)) else { return false };
            let (Some(high), Some(low)) = (hex(*high), hex(*low)) else { return false };
            if matches!(high * 16 + low, b'/' | b'\\' | 0) {
                return false;
            }
            index += 3;
        } else if allowed(byte) {
            index += 1;
        } else {
            return false;
        }
    }
    true
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 `pchar` without `%` (handled apart): unreserved, sub-delims, `:` and `@`.
fn is_pchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes() -> Routes {
        Routes::new(vec![
            Route {
                key: "testnetz".into(),
                port: 7401,
                web: true,
                bridge3: vec![Bridge3Route { id: "spiel".into(), port: 7801 }],
                sites: Vec::new(),
            },
            Route {
                key: "zu".into(),
                port: 7402,
                web: false,
                bridge3: vec![Bridge3Route { id: "s".into(), port: 7802 }],
                sites: Vec::new(),
            },
        ])
        .unwrap_or_default()
    }

    fn forward(port: u16, target: &str) -> Decision {
        Decision::Forward { port, target: target.into(), fallbacks: Vec::new() }
    }

    #[test]
    fn routing_with_and_without_the_prefix() {
        let r = routes();
        for prefix in ["", "/bridge4"] {
            let d = |rest: &str| decide(&r, &format!("{prefix}{rest}"));
            assert_eq!(d("/testnetz/v4/info"), forward(7401, "/v4/info"), "{prefix}");
            assert_eq!(d("/testnetz/"), forward(7401, "/"));
            assert_eq!(d("/testnetz/web/shop/"), forward(7401, "/web/shop/"));
            assert_eq!(d("/testnetz/app/abc/x.js?v=1&a=b"), forward(7401, "/app/abc/x.js?v=1&a=b"));
            assert_eq!(d("/testnetz"), Decision::Redirect("testnetz/".into()));
            assert_eq!(d("/nix/v4/info"), Decision::NotFound);
            assert_eq!(d("/Testnetz/v4/info"), Decision::NotFound);
            // Not-Aus: websites and apps off, the protocol stays.
            assert_eq!(d("/zu/"), Decision::Off);
            assert_eq!(d("/zu/web/shop/"), Decision::Off);
            assert_eq!(d("/zu/app/abc/"), Decision::Off);
            assert_eq!(d("/zu/app"), Decision::Off);
            assert_eq!(d("/zu/login.js"), Decision::Off);
            assert_eq!(d("/zu/v4/poll"), forward(7402, "/v4/poll"));
            assert_eq!(d("/zu/status"), forward(7402, "/status"), "the status page is no website");
            // Neither is the move page of Bridge Login (docs/11 §21): devices still move along.
            assert_eq!(d("/zu/login/move"), forward(7402, "/login/move"));
            assert_eq!(d("/zu/move.js"), forward(7402, "/move.js"));
            assert_eq!(d("/testnetz/login/move"), forward(7401, "/login/move"));
            // Nor the login window (docs/11 §23): websites elsewhere still log in through this login node.
            assert_eq!(d("/zu/login/window"), forward(7402, "/login/window"));
            assert_eq!(d("/zu/login/window.js"), forward(7402, "/login/window.js"));
            // Bridge 3 servers of a network (also with its websites off).
            assert_eq!(d("/testnetz/bridge3/spiel/client/login?x=1"), forward(7801, "/client/login?x=1"));
            assert_eq!(d("/testnetz/bridge3/spiel/"), forward(7801, "/"));
            assert_eq!(d("/testnetz/bridge3/spiel"), Decision::Redirect("spiel/".into()));
            assert_eq!(d("/zu/bridge3/s/admin"), forward(7802, "/admin"));
            assert_eq!(d("/testnetz/bridge3/nix/"), Decision::NotFound);
            assert_eq!(d("/testnetz/bridge3/Spiel/"), Decision::NotFound);
            assert_eq!(d("/testnetz/bridge3/"), Decision::NotFound);
            assert_eq!(d("/testnetz/bridge3"), Decision::NotFound);
            assert_eq!(d("/zu/bridge3/spiel/"), Decision::NotFound, "only the network's own servers");
        }
        assert_eq!(decide(&r, "/"), Decision::Home);
        assert_eq!(decide(&r, "/bridge4"), Decision::Home);
        assert_eq!(decide(&r, "/bridge4/"), Decision::Home);
        assert_eq!(decide(&r, "/bridge4x/v4"), Decision::NotFound, "only the whole segment is the prefix");
        // The prefix goes once only: `/bridge4/bridge4/…` is the (invalid) key `bridge4`.
        assert_eq!(decide(&r, "/bridge4/bridge4/testnetz/v4/info"), Decision::NotFound);
    }

    /// Two nodes of one network on this PC (docs/11 §19.4): the first at `/testnetz/`, a further one at
    /// `/testnetz/laptop/` - each with its own protocol, websites, Not-Aus and Bridge 3 servers.
    #[test]
    fn further_nodes_of_a_network() -> Result<(), String> {
        let route = |key: &str, port: u16, web: bool| Route {
            key: key.into(),
            port,
            web,
            bridge3: Vec::new(),
            sites: Vec::new(),
        };
        let mut laptop = route("testnetz/laptop", 7403, false);
        laptop.bridge3.push(Bridge3Route { id: "spiel".into(), port: 7803 });
        let r = Routes::new(vec![
            route("testnetz", 7401, true),
            laptop,
            route("testnetz/pc-2", 7404, true),
            route("anderes/nur-ich", 7405, true),
        ])?;
        for prefix in ["", "/bridge4"] {
            let d = |rest: &str| decide(&r, &format!("{prefix}{rest}"));
            // The first node is unchanged.
            assert_eq!(d("/testnetz/v4/info"), forward(7401, "/v4/info"), "{prefix}");
            assert_eq!(d("/testnetz/"), forward(7401, "/"));
            assert_eq!(d("/testnetz/web/shop/"), forward(7401, "/web/shop/"));
            assert_eq!(d("/testnetz/status"), forward(7401, "/status"));
            assert_eq!(d("/testnetz/nix/v4/info"), forward(7401, "/nix/v4/info"), "no such node: the first one's path");
            // The further nodes at their own path.
            assert_eq!(d("/testnetz/laptop/v4/info?a=1"), forward(7403, "/v4/info?a=1"));
            assert_eq!(d("/testnetz/pc-2/web/shop/"), forward(7404, "/web/shop/"));
            assert_eq!(d("/testnetz/pc-2/"), forward(7404, "/"));
            assert_eq!(d("/testnetz/laptop"), Decision::Redirect("laptop/".into()));
            // Not-Aus and Bridge 3 per node.
            assert_eq!(d("/testnetz/laptop/web/shop/"), Decision::Off);
            assert_eq!(d("/testnetz/laptop/"), Decision::Off);
            assert_eq!(d("/testnetz/laptop/bridge3/spiel/x"), forward(7803, "/x"));
            assert_eq!(d("/testnetz/bridge3/spiel/x"), Decision::NotFound, "the server belongs to the laptop");
            // A further node without the first one: only its own path.
            assert_eq!(d("/anderes/nur-ich/v4/info"), forward(7405, "/v4/info"));
            assert_eq!(d("/anderes/v4/info"), Decision::NotFound);
            assert_eq!(d("/anderes/"), Decision::NotFound);
            assert_eq!(d("/anderes"), Decision::NotFound);
        }
        Ok(())
    }

    #[test]
    fn reserved_node_keys_are_refused() {
        for good in ["testnetz", "testnetz/laptop", "a/b", "testnetz/v", "testnetz/v4a", "testnetz/web-2", "x/vx1"] {
            assert!(valid_key(good), "{good}");
        }
        let mut bad: Vec<String> = RESERVED.iter().map(|name| format!("testnetz/{name}")).collect();
        bad.extend(
            [
                "testnetz/v4",
                "testnetz/v1",
                "testnetz/v12",
                "testnetz/",
                "/laptop",
                "testnetz/laptop/x",
                "testnetz//laptop",
                "testnetz/Laptop",
                "testnetz/lap top",
                "bridge4/laptop",
                "bridge3/laptop",
                "",
            ]
            .map(str::to_owned),
        );
        bad.push(format!("testnetz/{}", "a".repeat(MAX_KEY + 1)));
        for key in &bad {
            assert!(!valid_key(key), "{key}");
            let route = Route { key: key.clone(), port: 7401, web: true, bridge3: Vec::new(), sites: Vec::new() };
            assert!(Routes::new(vec![route]).is_err(), "{key}");
        }
        assert!(valid_key(&format!("{}/{}", "a".repeat(MAX_KEY), "b".repeat(MAX_KEY))));
        // Such a route cannot exist, so the paths of a node always reach the network's first node.
        let r = routes();
        assert_eq!(decide(&r, "/testnetz/v4/info"), forward(7401, "/v4/info"));
        assert_eq!(decide(&r, "/testnetz/web/x/"), forward(7401, "/web/x/"));
    }

    #[test]
    fn odd_targets_are_refused() {
        let r = routes();
        for bad in [
            "",
            "testnetz/v4",
            "/testnetz/../x",
            "/testnetz/./x",
            "/testnetz/%2e%2e/x",
            "/testnetz/%2E./x",
            "/testnetz/a%2fb",
            "/testnetz/a%2Fb",
            "/testnetz/a%5cb",
            "/testnetz/a%00b",
            "/testnetz/a%zzb",
            "/testnetz/a%2",
            "/testnetz//v4",
            "//testnetz/v4",
            "/testnetz/a b",
            "/testnetz/a\\b",
            "/testnetz/a\"b",
            "/testnetz/a<b",
            "/testnetz/v4?x=<",
            "/testnetz/v4?x=%2f",
        ] {
            assert_eq!(decide(&r, bad), Decision::Bad, "{bad:?}");
        }
        assert_eq!(decide(&r, &format!("/testnetz/{}", "a".repeat(MAX_TARGET))), Decision::Bad);
        assert_eq!(decide(&r, "/testnetz/a%20b%C3%A4"), forward(7401, "/a%20b%C3%A4"));
        assert_eq!(decide(&r, "/testnetz/v4?q=a/b?c"), forward(7401, "/v4?q=a/b?c"));
    }

    #[test]
    fn route_files() -> Result<(), String> {
        let r = routes();
        assert_eq!(Routes::parse(r.to_json().as_bytes())?, r);
        assert_eq!(Routes::parse(br#"{"routes":[]}"#)?.all().len(), 0);
        for bad in [
            r#"{"routes":[{"key":"a","port":7401}]}"#,
            r#"{"routes":[{"key":"a","port":7401,"web":true,"x":1}]}"#,
            r#"{"routes":[{"key":"a","port":7401,"web":true,"bridge3":[{"id":"S","port":7801}]}]}"#,
            r#"{"routes":[{"key":"a","port":7401,"web":true,"bridge3":[{"id":"s","port":80}]}]}"#,
            r#"{"routes":[{"key":"a","port":7401,"web":true,"bridge3":[{"id":"s","port":7801,"x":1}]}]}"#,
            r#"{"routes":[{"key":"a","port":7401,"web":true,"bridge3":[{"id":"s","port":7801},{"id":"s","port":7802}]}]}"#,
            r#"{"routes":[{"key":"A","port":7401,"web":true}]}"#,
            r#"{"routes":[{"key":"bridge4","port":7401,"web":true}]}"#,
            r#"{"routes":[{"key":"bridge3","port":7401,"web":true}]}"#,
            r#"{"routes":[{"key":"a","port":80,"web":true}]}"#,
            r#"{"routes":[{"key":"a","port":70000,"web":true}]}"#,
            r#"{"routes":[{"key":"a","port":7401,"web":true},{"key":"a","port":7402,"web":true}]}"#,
            r#"{"routes":[],"more":1}"#,
            r#"[]"#,
        ] {
            assert!(Routes::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(Routes::parse(br#"{"routes":[{"key":"a","port":7401,"web":true}]}"#)?.all()[0].bridge3.is_empty());
        let further =
            Routes::parse(br#"{"routes":[{"key":"a","port":7401,"web":true},{"key":"a/b","port":7402,"web":true}]}"#)?;
        assert_eq!(further.get("a/b").map(|route| route.port), Some(7402));
        assert_eq!(Routes::parse(further.to_json().as_bytes())?, further);
        for bad in [
            r#"{"routes":[{"key":"a/web","port":7401,"web":true}]}"#,
            r#"{"routes":[{"key":"a/b/c","port":7401,"web":true}]}"#,
            r#"{"routes":[{"key":"a/b","port":7401,"web":true},{"key":"a/b","port":7402,"web":true}]}"#,
        ] {
            assert!(Routes::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let many: Vec<Route> = (0..=MAX_ROUTES)
            .map(|n| Route { key: format!("n{n}"), port: 7401, web: true, bridge3: Vec::new(), sites: Vec::new() })
            .collect();
        assert!(Routes::new(many).is_err());
        Ok(())
    }

    fn site(app: &str, names: &[&str]) -> Site {
        Site { app: app.into(), names: names.iter().map(|name| (*name).to_owned()).collect() }
    }

    fn route(key: &str, port: u16, web: bool, sites: Vec<Site>) -> Route {
        Route { key: key.into(), port, web, bridge3: Vec::new(), sites }
    }

    fn fallback(port: u16, target: &str, fallbacks: &[u16]) -> Decision {
        Decision::Forward { port, target: target.into(), fallbacks: fallbacks.to_vec() }
    }

    /// Teil 47 (docs/11 §22): the network's other nodes that host a website are the fallbacks for its frame, its app
    /// and the frame's script - nothing else, never another network, never a route with websites off.
    #[test]
    fn fallbacks_are_the_hosts_of_the_website() -> Result<(), String> {
        let r = Routes::new(vec![
            route("testnetz", 7401, true, vec![site("appa", &["shop"]), site("appb", &[])]),
            route("testnetz/laptop", 7402, true, vec![site("appa", &["shop", "laden"])]),
            route("testnetz/pc", 7403, true, vec![site("appc", &["markt"])]),
            route("testnetz/aus", 7404, false, vec![site("appa", &["shop"])]),
            route("testnetzwerk", 7405, true, vec![site("appa", &["shop"])]),
            route("anderes", 7406, true, vec![site("appa", &["shop"])]),
            route("anderes/x", 7407, true, vec![site("appa", &["shop"])]),
        ])?;
        let d = |target: &str| decide(&r, target);
        assert_eq!(d("/testnetz/web/shop/"), fallback(7401, "/web/shop/", &[7402]), "only its hosts of this network");
        assert_eq!(d("/bridge4/testnetz/web/laden/x?y=1"), fallback(7401, "/web/laden/x?y=1", &[7402]));
        assert_eq!(d("/testnetz/app/appa/style.css"), fallback(7401, "/app/appa/style.css", &[7402]));
        assert_eq!(d("/testnetz/app/appc/"), fallback(7401, "/app/appc/", &[7403]));
        assert_eq!(d("/testnetz/login.js"), fallback(7401, "/login.js", &[7402, 7403]), "any node with a website");
        // From a further node back to the first one (and the others).
        assert_eq!(d("/testnetz/laptop/app/appb/"), fallback(7402, "/app/appb/", &[7401]));
        assert_eq!(d("/testnetz/pc/web/shop/"), fallback(7403, "/web/shop/", &[7401, 7402]));
        // Never: the start page, the protocol, other paths, unknown websites, bad parts.
        for target in [
            "/testnetz/",
            "/testnetz/v4/info",
            "/testnetz/web/",
            "/testnetz/web/nichts/",
            "/testnetz/app/fremd/",
            "/testnetz/status",
            "/testnetz/web/Shop/",
            "/testnetz/login.jsx",
            "/testnetz/login/window",
            "/testnetz/login/window.js",
        ] {
            match d(target) {
                Decision::Forward { fallbacks, .. } => assert!(fallbacks.is_empty(), "{target}: {fallbacks:?}"),
                other => assert!(!matches!(other, Decision::Forward { .. }), "{target}: {other:?}"),
            }
        }
        // A route with websites off stays off (no fallback around the Not-Aus).
        assert_eq!(d("/testnetz/aus/web/shop/"), Decision::Off);
        // The other network has its own hosts.
        assert_eq!(d("/anderes/web/shop/"), fallback(7406, "/web/shop/", &[7407]));
        // At most MAX_FALLBACKS, each port once.
        let mut many = vec![route("n", 7400, true, Vec::new())];
        for number in 0..20u16 {
            many.push(route(&format!("n/k{number}"), 7500 + number % 12, true, vec![site("appa", &["shop"])]));
        }
        let many = Routes::new(many)?;
        match decide(&many, "/n/web/shop/") {
            Decision::Forward { fallbacks, .. } => {
                assert_eq!(fallbacks.len(), MAX_FALLBACKS);
                let mut unique = fallbacks.clone();
                unique.dedup();
                assert_eq!(unique.len(), fallbacks.len(), "{fallbacks:?}");
            }
            other => return Err(format!("{other:?}")),
        }
        Ok(())
    }

    /// Route files with websites: read back exactly; bad websites refused (attack: a file that names paths, too many).
    #[test]
    fn route_files_with_websites() -> Result<(), String> {
        let r = Routes::new(vec![route("a", 7401, true, vec![site("appa", &["shop"]), site("appb", &[])])])?;
        assert_eq!(Routes::parse(r.to_json().as_bytes())?, r);
        assert!(!routes().to_json().contains("sites"), "no websites: no field");
        let names: Vec<String> = (0..=MAX_SITE_NAMES).map(|n| format!("\"n{n}\"")).collect();
        let too_many_names = format!(
            r#"{{"routes":[{{"key":"a","port":7401,"web":true,"sites":[{{"app":"x","names":[{}]}}]}}]}}"#,
            names.join(",")
        );
        for bad in [
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":[{"app":"../x","names":[]}]}]}"#.to_owned(),
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":[{"app":"x","names":["Shop"]}]}]}"#.to_owned(),
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":[{"app":"x","names":["a/b"]}]}]}"#.to_owned(),
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":[{"app":"x"}]}]}"#.to_owned(),
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":[{"app":"x","names":[1]}]}]}"#.to_owned(),
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":[{"app":"x","names":[],"y":1}]}]}"#.to_owned(),
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":{}}]}"#.to_owned(),
            r#"{"routes":[{"key":"a","port":7401,"web":true,"sites":[{"app":"","names":[]}]}]}"#.to_owned(),
            too_many_names,
        ] {
            assert!(Routes::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let sites = (0..=MAX_SITES).map(|n| site(&format!("app{n}"), &[])).collect();
        assert!(Routes::new(vec![route("a", 7401, true, sites)]).is_err(), "too many websites");
        Ok(())
    }
}
