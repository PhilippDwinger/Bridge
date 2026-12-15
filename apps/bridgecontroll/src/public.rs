//! Public through the gate (docs/11 §5, §19, ADR 0025): **one** function for a node's public address and Tailscale
//! Funnel ([`plan`] + [`apply`]) - used by "Make public" / "Make reachable" in the dashboard, step 3 of the assistant,
//! "Join network" and "Make reachable now" in the choices -, "Websites off/on" (Not-Aus), "Not public any more", the
//! gate process.
//!
//! - **The gate** runs as its own supervised process (`bridgecontroll gate`, id [`GATE_ID`]) with the routes this app
//!   writes (`gate/routes.json`, owner-only): one route per public node (`key` → its port, `web`) - `<network>` for the
//!   first node of a network on this PC, `<network>/<node>` for each further one (§19.4). Any change writes the file;
//!   without public nodes the gate is stopped. Teil 47 (§22): each route also names the websites its node serves and
//!   may show (`sites`) - where the gate turns when another node of the network is down; the status rounds keep
//!   them current ([`refresh_routes`]).
//! - **Tailscale**: only `tailscale status --json` (the PC's name, whether Funnel is allowed), `tailscale serve status
//!   --json` (which Funnel port can take `/bridge4`, §19.1) and `tailscale funnel` for exactly `/bridge4` on the chosen
//!   port - set when the first node goes public, removed when the last one stops (only if this app set it). Never
//!   `reset`, never another path: entries of BridgeControll 3 or by hand stay as they are, and a port with entries only
//!   for the tailnet never gets Funnel (it would publish them). Fixed arguments, no shell, 40 s at most
//!   ([`TailscaleCli`] - tests put a stand-in there). Messages say in English what to do next.
//! - **Checks**: the network forbids 18+ (else never public, ADR 0018). Keys stay fixed once given: the network's key
//!   is its short name (or its ID if another network has that key here), a further node of the network adds its own
//!   part (from its name, never a reserved path - `bridge_gate::route::RESERVED`).
//! - **Sealed again** with the new card (level and services as before): the owner's own node, and a member's node when
//!   the network's owner node is on this PC too (§19.4); else a member's node shows "card outdated" until its owner
//!   seals it again.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bridge_core::{Id, KeyCard};
use bridge_gate::route::{MAX_SITE_NAMES, MAX_SITES};
use bridge_gate::route::{valid_key, valid_net_key};
use bridge_gate::{Bridge3Route, Route, Routes, Site};
use bridge_net::{AdultPolicy, Service, Services};
use bridge_node::admin::AdminClient;
use serde_json::{Map, Value, json};

use crate::config::{self, AppConfig, NodeEntry, NodeRole, PublicConfig, check_host};
use crate::ops::{self, admin_client, entry_of, patient, save};
use crate::supervisor::{Launch, RunState};
use crate::texts;
use crate::{App, now_ms};

/// The gate's ID at the supervisor (no node ID has this form).
pub const GATE_ID: &str = "gate";
/// First port tried for the gate.
pub const FIRST_GATE_PORT: u16 = 7390;
/// The path Tailscale Funnel gives the gate.
pub const FUNNEL_PATH: &str = "/bridge4";
/// Longest wait for a `tailscale` command.
const TAILSCALE_TIMEOUT: Duration = Duration::from_secs(40);
/// Most output of a `tailscale` command read.
const MAX_OUTPUT: usize = 8 * 1024 * 1024;
/// Longest wait for a restarted node to serve its new card (before it is sealed again).
const CARD_WAIT: Duration = Duration::from_secs(30);
/// Longest node part of a key made from a node's name.
const MAX_NODE_KEY: usize = 24;
/// Most foreground sessions of `serve status` looked at.
const MAX_SERVE_SESSIONS: usize = 64;
/// Shown in a preview instead of the network's ID (a new network has none yet).
const NET_ID_LATER: &str = "(network-id)";

/// What a `tailscale` command printed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOutput {
    /// Exit code (`-1` if it had none).
    pub code: i32,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// A boxed future (for the object-safe [`TailscaleCli`]).
pub type CliFuture<'a> = Pin<Box<dyn Future<Output = Result<CliOutput, String>> + Send + 'a>>;

/// Runs the `tailscale` command line.
pub trait TailscaleCli: Send + Sync + std::fmt::Debug {
    /// Runs `tailscale <args>` (fixed arguments, no shell).
    fn run(&self, args: Vec<String>) -> CliFuture<'_>;
}

/// The message when `tailscale` cannot be started at all.
#[must_use]
pub fn not_installed(error: &str) -> String {
    texts::fill("public.tailscale_missing", &[("error", error)])
}

/// The real `tailscale`: `BRIDGECONTROLL_TAILSCALE` if set, else `C:\Program Files\Tailscale\tailscale.exe` on
/// Windows if it exists, else `tailscale` from the path.
#[derive(Debug, Clone)]
pub struct SystemTailscale {
    exe: PathBuf,
}

impl SystemTailscale {
    /// Finds the program (see type docs).
    #[must_use]
    pub fn find() -> Self {
        if let Some(exe) = std::env::var_os("BRIDGECONTROLL_TAILSCALE").filter(|exe| !exe.is_empty()) {
            return Self { exe: PathBuf::from(exe) };
        }
        let windows = PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe");
        if cfg!(windows) && windows.exists() {
            return Self { exe: windows };
        }
        Self { exe: PathBuf::from("tailscale") }
    }
}

impl TailscaleCli for SystemTailscale {
    fn run(&self, args: Vec<String>) -> CliFuture<'_> {
        Box::pin(async move {
            let mut command = tokio::process::Command::new(&self.exe);
            command
                .args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                command.creation_flags(CREATE_NO_WINDOW);
            }
            let output = tokio::time::timeout(TAILSCALE_TIMEOUT, command.output())
                .await
                .map_err(|_| texts::t("public.tailscale_slow").to_owned())?
                .map_err(|e| not_installed(&e.to_string()))?;
            let text = |bytes: &[u8]| String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_OUTPUT)]).into_owned();
            Ok(CliOutput {
                code: output.status.code().unwrap_or(-1),
                stdout: text(&output.stdout),
                stderr: text(&output.stderr),
            })
        })
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|arg| (*arg).to_owned()).collect()
}

/// The PC's Tailscale name from `tailscale status --json`: running and signed in, `Self.DNSName` without the dot -
/// and Funnel allowed for it (the capability `funnel`, when the answer lists capabilities; older versions do not, then
/// `tailscale funnel` says it).
///
/// # Errors
/// Not running, not signed in, no name, Funnel not allowed, odd output - each with the step that helps (English).
pub fn host_from_status(output: &CliOutput) -> Result<String, String> {
    if output.code != 0 {
        return Err(texts::fill(
            "public.tailscale_signed_out",
            &[("error", &(short(&output.stderr, &output.stdout)).to_string())],
        ));
    }
    let value: Value = serde_json::from_str(&output.stdout).map_err(|_| texts::t("public.tailscale_garbled"))?;
    if value.get("BackendState").and_then(Value::as_str) != Some("Running") {
        return Err(texts::t("public.tailscale_offline").into());
    }
    let name = value.pointer("/Self/DNSName").and_then(Value::as_str).unwrap_or_default();
    let host = name.trim_end_matches('.').to_ascii_lowercase();
    check_host(&host).map_err(|_| texts::t("public.tailscale_no_name").to_owned())?;
    let listed = |pointer: &str| value.pointer(pointer).filter(|caps| !caps.is_null());
    let funnel = match (listed("/Self/CapMap"), listed("/Self/Capabilities")) {
        (Some(Value::Object(caps)), _) => caps.contains_key("funnel"),
        (_, Some(Value::Array(caps))) => caps.iter().any(|cap| cap.as_str() == Some("funnel")),
        _ => true, // not said - `tailscale funnel` tells if it is not allowed
    };
    if !funnel {
        return Err(texts::t("public.funnel_not_allowed").into());
    }
    Ok(host)
}

/// The first lines of a command's message (at most 400 characters).
fn short(stderr: &str, stdout: &str) -> String {
    let text = if stderr.trim().is_empty() { stdout } else { stderr };
    let text: String = text.trim().chars().take(400).collect();
    if text.is_empty() { texts::t("public.no_message").into() } else { text }
}

/// What Tailscale Serve has on one Funnel port (from `tailscale serve status --json`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortUse {
    /// `/bridge4` is served there.
    pub bridge4: bool,
    /// Funnel is on for the port.
    pub funnel: bool,
    /// Something else is served there (another path, a TCP forward).
    pub others: bool,
}

impl PortUse {
    /// Funnel may go on here: it is on already, or nothing else would become public.
    #[must_use]
    pub fn safe(&self) -> bool {
        self.funnel || !self.others
    }
}

/// [`PortUse`] of each of [`config::FUNNEL_PORTS`] from `tailscale serve status --json` (Tailscale's `ServeConfig`:
/// `TCP`, `Web` with `Handlers`, `AllowFunnel`, foreground sessions) - `None` if the answer is not that (old versions).
#[must_use]
pub fn ports_in_use(output: &CliOutput) -> Option<[PortUse; 3]> {
    if output.code != 0 {
        return None;
    }
    let text = output.stdout.trim();
    let value: Value = if text.is_empty() { json!({}) } else { serde_json::from_str(text).ok()? };
    let top = value.as_object()?;
    let mut ports = [PortUse::default(); 3];
    let sessions = top.get("Foreground").and_then(Value::as_object);
    let configs =
        std::iter::once(top).chain(sessions.into_iter().flat_map(|map| map.values().filter_map(Value::as_object)));
    for serve in configs.take(MAX_SERVE_SESSIONS + 1) {
        note_ports(serve, &mut ports);
    }
    Some(ports)
}

fn note_ports(serve: &Map<String, Value>, ports: &mut [PortUse; 3]) {
    let index =
        |port: &str| port.parse::<u16>().ok().and_then(|port| config::FUNNEL_PORTS.iter().position(|p| *p == port));
    let of_host_port = |host_port: &str| host_port.rsplit_once(':').and_then(|(_, port)| index(port));
    for (port, handler) in serve.get("TCP").and_then(Value::as_object).into_iter().flatten() {
        let forwards = ["TCPForward", "TerminateTLS"]
            .iter()
            .any(|field| handler.get(*field).and_then(Value::as_str).is_some_and(|text| !text.is_empty()));
        if let (Some(at), true) = (index(port), forwards) {
            ports[at].others = true;
        }
    }
    for (host_port, web) in serve.get("Web").and_then(Value::as_object).into_iter().flatten() {
        let Some(at) = of_host_port(host_port) else { continue };
        for path in web.get("Handlers").and_then(Value::as_object).into_iter().flat_map(Map::keys) {
            if path == FUNNEL_PATH {
                ports[at].bridge4 = true;
            } else {
                ports[at].others = true;
            }
        }
    }
    for (host_port, on) in serve.get("AllowFunnel").and_then(Value::as_object).into_iter().flatten() {
        if let (Some(at), Some(true)) = (of_host_port(host_port), on.as_bool()) {
            ports[at].funnel = true;
        }
    }
}

/// The Funnel port for `/bridge4` (docs/11 §19.1): `set` - the one this app set already - stays (another `wanted` is
/// refused); else `wanted` if it is safe; else, of the safe ports, one with `/bridge4` → one with Funnel on → an empty
/// one (443, 8443, 10000). Without `ports` (unreadable status) `wanted` or 443, as before.
///
/// # Errors
/// A port that is no Funnel port, or not safe; no safe port at all.
pub fn choose_port(set: Option<u16>, wanted: Option<u16>, ports: Option<&[PortUse; 3]>) -> Result<u16, String> {
    if let Some(set) = set {
        return match wanted {
            Some(other) if other != set => Err(texts::fill("public.funnel_port_set", &[("port", &set.to_string())])),
            _ => Ok(set),
        };
    }
    let at = |port: u16| config::FUNNEL_PORTS.iter().position(|p| *p == port);
    if let Some(wanted) = wanted {
        let index = at(wanted).ok_or(texts::t("config.funnel_port"))?;
        if ports.is_some_and(|ports| !ports[index].safe()) {
            return Err(texts::fill("public.port_private", &[("port", &wanted.to_string())]));
        }
        return Ok(wanted);
    }
    let Some(ports) = ports else { return Ok(config::FUNNEL_PORTS[0]) };
    let pick = |rule: &dyn Fn(&PortUse) -> bool| {
        config::FUNNEL_PORTS.iter().zip(ports.iter()).find(|(_, used)| used.safe() && rule(used)).map(|(port, _)| *port)
    };
    pick(&|used| used.bridge4)
        .or_else(|| pick(&|used| used.funnel))
        .or_else(|| pick(&|used| !used.others && !used.bridge4))
        .ok_or_else(|| texts::t("public.all_ports_private").to_owned())
}

/// The node part of a key from a node's name (docs/11 §19.4): lower case `a-z 0-9`, umlauts spelled out, anything else
/// one `-` (none at the ends), at most [`MAX_NODE_KEY`]; `node` if nothing is left.
#[must_use]
pub fn node_slug(name: &str) -> String {
    let mut slug = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        let spelled = match c {
            'ä' => "ae",
            'ö' => "oe",
            'ü' => "ue",
            'ß' => "ss",
            c if c.is_ascii_alphanumeric() => {
                slug.push(c);
                continue;
            }
            _ => "-",
        };
        for c in spelled.chars() {
            if c != '-' || !(slug.is_empty() || slug.ends_with('-')) {
                slug.push(c);
            }
        }
        if slug.len() >= MAX_NODE_KEY {
            break;
        }
    }
    slug.truncate(MAX_NODE_KEY);
    let slug = slug.trim_matches('-');
    if slug.is_empty() { "node".to_owned() } else { slug.to_owned() }
}

/// The key of a node going public (docs/11 §2, §19.4), from the keys taken on this PC (each with its node's network,
/// if known):
/// - the network's key here: the one a public node of the same network has; else its short name, unless a node of
///   another (or an unknown) network has it; else its ID (`None` while the ID is not known yet);
/// - that key if it is free (the network's first node here), else `<network>/<node>` with [`node_slug`] - and `-2`,
///   `-3` … while it is taken or reserved.
#[must_use]
pub fn choose_key(
    taken: &[(String, Option<String>)],
    net: Option<&str>,
    short: Option<&str>,
    name: &str,
) -> Option<String> {
    let net_part = |key: &str| key.split('/').next().unwrap_or_default().to_owned();
    let same =
        net.and_then(|net| taken.iter().find(|(_, of)| of.as_deref() == Some(net)).map(|(key, _)| net_part(key)));
    let net_key = match same {
        Some(key) => key,
        None => {
            match short.filter(|short| valid_net_key(short) && !taken.iter().any(|(key, _)| net_part(key) == *short)) {
                Some(short) => short.to_owned(),
                None => net?.to_ascii_lowercase(),
            }
        }
    };
    let used = |key: &str| taken.iter().any(|(other, _)| other == key);
    if !used(&net_key) {
        return Some(net_key);
    }
    let base = node_slug(name);
    (1..=taken.len() + 2)
        .map(|number| if number == 1 { format!("{net_key}/{base}") } else { format!("{net_key}/{base}-{number}") })
        .find(|key| valid_key(key) && !used(key))
}

/// What a node's public address depends on besides this PC: its network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetFacts {
    /// The network's ID (`None` for a network not made yet - only in a preview).
    pub net: Option<String>,
    /// Its short name.
    pub short: Option<String>,
    /// Its 18+ policy (`None`: not known - then never public).
    pub adult: Option<AdultPolicy>,
}

/// A public address worked out by [`plan`] - nothing changed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The PC's Tailscale name.
    pub host: String,
    /// The Funnel port.
    pub port: u16,
    /// The gate's key for the node.
    pub key: String,
    /// The public address.
    pub url: String,
    /// Funnel `/bridge4` is on already (shared with the other public nodes of this PC).
    pub shared: bool,
}

/// Works out a node's public address through Tailscale (docs/11 §19.1) - changes nothing. `except`: the node itself
/// (its own key does not count), `name`: its name (for a further node's key), `wanted`: a port chosen by hand.
///
/// # Errors
/// 18+ allowed or not known, Tailscale not ready (with the step that helps), no safe Funnel port.
pub async fn plan(
    app: &App,
    facts: &NetFacts,
    except: Option<&str>,
    name: &str,
    wanted: Option<u16>,
) -> Result<Plan, String> {
    match facts.adult {
        Some(AdultPolicy::Forbidden) => {}
        Some(_) => return Err(texts::t("public.adult").into()),
        None => return Err(texts::t("public.adult_unknown").into()),
    }
    let host = host_from_status(&app.options.tailscale.run(args(&["status", "--json"])).await?)?;
    let (funnel_on, set_port) = {
        let config = app.config.lock().await;
        (config.public.funnel_on, config.public.funnel_port)
    };
    let port = if funnel_on {
        choose_port(Some(set_port), wanted, None)?
    } else {
        let serve = app.options.tailscale.run(args(&["serve", "status", "--json"])).await;
        let ports = serve.ok().as_ref().and_then(ports_in_use);
        choose_port(None, wanted, ports.as_ref())?
    };
    let taken = taken_keys(app, except).await;
    let key = choose_key(&taken, facts.net.as_deref(), facts.short.as_deref(), name)
        .unwrap_or_else(|| NET_ID_LATER.to_owned());
    let url = PublicConfig { funnel_port: port, ..PublicConfig::default() }.url_of(&host, &key);
    Ok(Plan { host, port, key, url, shared: funnel_on })
}

/// The keys of the public nodes of this PC (but `except`), each with its node's network if the status knows it.
async fn taken_keys(app: &App, except: Option<&str>) -> Vec<(String, Option<String>)> {
    let public: Vec<(String, String)> = app
        .config
        .lock()
        .await
        .nodes
        .iter()
        .filter(|node| Some(node.id.as_str()) != except)
        .filter_map(|node| Some((node.id.clone(), node.public_key.clone()?)))
        .collect();
    let mut taken = Vec::with_capacity(public.len());
    for (id, key) in public {
        let cache = app.poller.cache(&id);
        let net = cache.read().await.net.as_ref().map(|view| view.net.as_str().to_owned());
        taken.push((key, net));
    }
    taken
}

/// The network of a node of this PC, as its status knows it.
async fn facts_of(app: &App, id: &str) -> Option<NetFacts> {
    let cache = app.poller.cache(id);
    let cache = cache.read().await;
    let view = cache.net.as_ref()?;
    let manifest = view.state.manifest();
    Some(NetFacts {
        net: Some(view.net.as_str().to_owned()),
        short: manifest.short.clone(),
        adult: Some(manifest.adult_policy()),
    })
}

/// Makes a [`plan`] real for node `id` (docs/11 §19.1): key and address in the settings, the gate's route, Funnel
/// `/bridge4` if not on yet - or everything back as it was. The node is not restarted here.
///
/// # Errors
/// The key or port changed meanwhile, the gate or Funnel failed (with Tailscale's message and the next step).
pub async fn apply(app: &App, id: &str, plan: &Plan) -> Result<(), String> {
    if !valid_key(&plan.key) {
        return Err(texts::t("public.no_address").into());
    }
    let previous = entry_of(app, id).await?.public_url;
    let ui_port = app.port;
    let funnel_on = save_public(app, id, plan, ui_port).await?;
    if let Err(error) = apply_gate(app).await {
        return Err(rollback(app, id, previous, error).await);
    }
    if !funnel_on {
        let gate_port = app.config.lock().await.public.gate_port;
        if let Err(error) = funnel(app, plan.port, gate_port).await {
            return Err(rollback(app, id, previous, error).await);
        }
        save(app, |config| {
            config.public.funnel_on = true;
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// The settings part of [`apply`]; whether Funnel was on already.
async fn save_public(app: &App, id: &str, plan: &Plan, ui_port: u16) -> Result<bool, String> {
    let mut funnel_on = false;
    save(app, |config| {
        funnel_on = config.public.funnel_on;
        if funnel_on && config.public.funnel_port != plan.port {
            return Err(texts::t("public.funnel_changed").into());
        }
        if config.nodes.iter().any(|node| node.id != id && node.public_key.as_deref() == Some(plan.key.as_str())) {
            return Err(texts::t("public.address_taken").into());
        }
        config.public.funnel_port = plan.port;
        config.public.host = Some(plan.host.clone());
        if config.public.gate_port.is_none() {
            config.public.gate_port = Some(ops::free_port(config, FIRST_GATE_PORT, false, &[ui_port]));
        }
        let node = config.node_mut(id).ok_or(texts::t("ops.no_node"))?;
        if node.public_key.is_some() {
            return Err(texts::t("public.already").into());
        }
        node.public_key = Some(plan.key.clone());
        node.public_url = Some(plan.url.clone());
        node.public_web = true;
        Ok(())
    })
    .await?;
    Ok(funnel_on)
}

/// `tailscale funnel` for exactly [`FUNNEL_PATH`] on `port`: on (to the gate) or off.
fn funnel_args(port: u16, gate_port: Option<u16>) -> Vec<String> {
    let mut args = vec!["funnel".to_owned()];
    if gate_port.is_some() {
        args.push("--bg".to_owned());
    }
    args.push(format!("--https={port}"));
    args.push(format!("--set-path={FUNNEL_PATH}"));
    args.push(gate_port.map_or_else(|| "off".to_owned(), |gate| format!("http://127.0.0.1:{gate}")));
    args
}

async fn funnel(app: &App, port: u16, gate_port: Option<u16>) -> Result<(), String> {
    let output = app.options.tailscale.run(funnel_args(port, gate_port)).await?;
    if output.code == 0 {
        Ok(())
    } else {
        Err(texts::fill("public.funnel_refused", &[("error", &(short(&output.stderr, &output.stdout)).to_string())]))
    }
}

/// The gate's routes from the settings: one per public node.
#[must_use]
pub fn routes_of(config: &AppConfig) -> Vec<Route> {
    config
        .nodes
        .iter()
        .filter_map(|node| {
            let key = node.public_key.as_ref()?;
            let bridge3 = config
                .bridge3
                .servers
                .iter()
                .filter(|server| server.node == node.id)
                .map(|server| Bridge3Route { id: server.id.clone(), port: server.port })
                .collect();
            Some(Route { key: key.clone(), port: node.listen_port, web: node.public_web, bridge3, sites: Vec::new() })
        })
        .collect()
}

/// The websites a public node serves and may show to visitors from the Internet (docs/11 §22): every app it serves
/// now with its names - if it is a website entrance (level 3) or shows the apps it hosts (`shows_hosted_apps`), and
/// its websites are on. Read from its own database and this PC's view of the network. `None`: its database could not
/// be read right now (busy) - then the routes stay as they are rather than lose the node's websites for a round.
async fn sites_of(app: &App, entry: &NodeEntry) -> Option<Vec<Site>> {
    if !entry.public_web {
        return Some(Vec::new());
    }
    let now = now_ms();
    let shows = {
        let cache = app.poller.cache(&entry.id);
        let cache = cache.read().await;
        let (Some(view), Some(info)) = (&cache.net, &cache.info) else { return Some(Vec::new()) };
        let (state, me) = (&view.state, info.card.id());
        state.level(me, now).is_some_and(|level| level >= 3) || bridge_net::shows_hosted_apps(state, me, now)
    };
    if !shows {
        return Some(Vec::new());
    }
    // Its database without holding the view (a blocking read).
    let dir = app.node_dir(entry);
    let hosted = match tokio::task::spawn_blocking(move || bridge_node::admin::hosted_apps(&dir, MAX_SITES)).await {
        Ok(Ok(hosted)) => hosted,
        Ok(Err(error)) => {
            tracing::debug!(node = %entry.id, %error, "websites of the node not readable now");
            return None;
        }
        Err(_) => return None,
    };
    let serving: Vec<Id> =
        hosted.into_iter().filter(|hosted| hosted.state == "serving").map(|hosted| hosted.app).collect();
    let cache = app.poller.cache(&entry.id);
    let cache = cache.read().await;
    let Some(view) = &cache.net else { return Some(Vec::new()) };
    let sites = serving
        .iter()
        .map(|id| Site {
            app: id.as_str().to_owned(),
            names: view
                .state
                .names_for(id, now)
                .iter()
                .map(|resolved| resolved.info.name.name.clone())
                .take(MAX_SITE_NAMES)
                .collect(),
        })
        .collect();
    Some(sites)
}

/// The gate's routes as they are now: [`routes_of`] with the websites of each node ([`sites_of`]). `None`: a node's
/// websites could not be read right now.
pub async fn routes_now(app: &App) -> Option<Vec<Route>> {
    let (mut routes, nodes) = {
        let config = app.config.lock().await;
        (routes_of(&config), config.nodes.clone())
    };
    for route in &mut routes {
        if let Some(entry) = nodes.iter().find(|node| node.public_key.as_deref() == Some(route.key.as_str())) {
            route.sites = sites_of(app, entry).await?;
        }
    }
    Some(routes)
}

/// Rewrites the route file when the websites of the public nodes changed (docs/11 §22) - the running gate takes it
/// by itself. Nothing else: starting and stopping the gate stays with [`apply_gate`].
pub async fn refresh_routes(app: &App) {
    if !matches!(app.supervisor.status(GATE_ID).state, RunState::Running | RunState::Waiting) {
        return;
    }
    // A database busy right now: the file stays as it is (the next round tries again).
    let Some(routes) = routes_now(app).await else { return };
    if routes.is_empty() {
        return;
    }
    let routes = match Routes::new(routes) {
        Ok(routes) => routes,
        Err(error) => return tracing::warn!(%error, "gate routes"),
    };
    let (file, json) = (routes_file(app), routes.to_json());
    if std::fs::read(&file).ok().as_deref() == Some(json.as_bytes()) {
        return;
    }
    if let Err(error) = config::write_private(&file, json.as_bytes()) {
        tracing::warn!(%error, "gate routes");
    }
}

/// The gate's route file.
#[must_use]
pub fn routes_file(app: &App) -> PathBuf {
    app.options.app_dir.join("gate").join("routes.json")
}

/// Writes the routes and (re)starts the gate - or stops it when no node is public.
pub async fn apply_gate(app: &App) -> Result<(), String> {
    let gate_port = app.config.lock().await.public.gate_port;
    // Without the websites if a database is busy right now - the status rounds add them ([`refresh_routes`]).
    let routes = match routes_now(app).await {
        Some(routes) => routes,
        None => routes_of(&*app.config.lock().await),
    };
    let Some(gate_port) = gate_port.filter(|_| !routes.is_empty()) else {
        app.supervisor.stop(GATE_ID).await;
        return Ok(());
    };
    let routes = Routes::new(routes)?;
    let file = routes_file(app);
    config::write_private(&file, routes.to_json().as_bytes())?;
    // A running gate takes the new file by itself (docs/11 §3) - no restart, no dropped connection. Its port never
    // changes once chosen; a gate that waits for its watchdog restart reads the new file then.
    if matches!(app.supervisor.status(GATE_ID).state, RunState::Running | RunState::Waiting) {
        return Ok(());
    }
    app.supervisor.stop(GATE_ID).await;
    app.supervisor.start(Launch {
        id: GATE_ID.to_owned(),
        mode: "gate",
        program: None,
        env: Vec::new(),
        args: vec![
            "--listen".to_owned(),
            format!("127.0.0.1:{gate_port}"),
            "--routes".to_owned(),
            file.display().to_string(),
        ],
        log: app.node_log(GATE_ID),
    });
    Ok(())
}

/// "Make public" (docs/11 §5) - for a member's node "Make reachable" (§13), also "Make reachable now" (§19.5):
/// [`plan`] + [`apply`], the node restarted with its address, sealed again where this PC can (§19.4). `funnel_port`:
/// 443, 8443 or 10000 chosen by hand (`None`: BridgeControll chooses, §19.1).
pub async fn make_public(app: &App, id: &str, funnel_port: Option<u16>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    if entry.public_key.is_some() {
        return Err(texts::t("public.already").into());
    }
    // A member's node may become reachable too (docs/11 §13): for the protocol of the other nodes (storage, gateway,
    // logins); websites it shows only once the owner seals it with level 3 - the node itself decides that.
    let facts = facts_of(app, id).await.ok_or(texts::t("public.not_running"))?;
    let plan = plan(app, &facts, Some(id), &entry.name, funnel_port).await?;
    let owner = owner_here(app, &entry).await;
    apply(app, id, &plan).await?;
    let changed = entry_of(app, id).await?;
    let running = restart(app, &entry, &changed).await;
    let sealed = running && reseal_with(app, owner.as_ref(), &changed).await;
    crate::bridge3::restart_for_node(app, id).await; // their address changes with the network's
    Ok(json!({"ok": true, "url": plan.url, "key": plan.key, "port": plan.port, "sealed": sealed}))
}

/// `POST /api/public/preview` (docs/11 §19.1): the address [`plan`] would give - for a node of this PC (`node`), the
/// assistant's new network (`wizard`) or a network to join (`net`, `short`, `adult`, `name` from `join/check`; only
/// shown - the join takes them from the checked genesis). `{"ok":true,"url","port","host","key","shared"}` or
/// `{"ok":false,"error"}`.
pub async fn preview(app: &App, body: &Map<String, Value>) -> Value {
    match preview_plan(app, body).await {
        Ok(plan) => json!({"ok": true, "url": plan.url, "port": plan.port, "host": plan.host, "key": plan.key,
                           "shared": plan.shared}),
        Err(error) => json!({"ok": false, "error": error}),
    }
}

async fn preview_plan(app: &App, body: &Map<String, Value>) -> Result<Plan, String> {
    let wanted = match body.get("funnel_port") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| config::FUNNEL_PORTS.contains(port))
                .ok_or(texts::t("config.funnel_port"))?,
        ),
    };
    let text = |name: &str| body.get(name).and_then(Value::as_str).map(str::trim);
    if let Some(id) = text("node") {
        let entry = entry_of(app, id).await?;
        if entry.public_key.is_some() {
            return Err(texts::t("public.already").into());
        }
        let facts = facts_of(app, id).await.ok_or(texts::t("public.not_running"))?;
        return plan(app, &facts, Some(id), &entry.name, wanted).await;
    }
    if let Some(wizard) = text("wizard") {
        let options = app.wizards.options(wizard, now_ms())?;
        let adult = if options.adult { AdultPolicy::Allowed } else { AdultPolicy::Forbidden };
        let facts = NetFacts { net: None, short: options.short, adult: Some(adult) };
        return plan(app, &facts, None, &ops::host_name(), wanted).await;
    }
    let net = text("net").filter(|net| Id::parse(net).is_ok()).ok_or(texts::t("public.bad_net"))?;
    let short = text("short").filter(|short| bridge_net::names::check_short(short).is_ok());
    let facts = NetFacts { net: Some(net.to_owned()), short: short.map(str::to_owned), adult: adult_of(text("adult")) };
    let name = text("name").filter(|name| config::check_name(name, "name").is_ok()).unwrap_or("node");
    plan(app, &facts, None, name, wanted).await
}

/// An 18+ policy by its wire name (`None` for anything else: not known).
#[must_use]
pub fn adult_of(name: Option<&str>) -> Option<AdultPolicy> {
    match name {
        Some("forbidden") => Some(AdultPolicy::Forbidden),
        Some("allowed") => Some(AdultPolicy::Allowed),
        _ => None,
    }
}

/// Undoes a failed [`apply`]: the node as before, the gate without its route.
async fn rollback(app: &App, id: &str, previous_url: Option<String>, error: String) -> String {
    let undone = save(app, |config| {
        if let Some(node) = config.node_mut(id) {
            node.public_key = None;
            node.public_url = previous_url;
            node.public_web = true;
        }
        Ok(())
    })
    .await;
    let _ = apply_gate(app).await;
    match undone {
        Ok(()) => error,
        Err(more) => format!("{error} ({more})"),
    }
}

/// "Websites off" / "Websites on" (the Not-Aus): only the gate's route, at once.
pub async fn set_web(app: &App, id: &str, on: bool) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    if entry.public_key.is_none() {
        return Err(texts::t("public.not_public").into());
    }
    save(app, |config| {
        let node = config.node_mut(id).ok_or(texts::t("ops.no_node"))?;
        node.public_web = on;
        Ok(())
    })
    .await?;
    apply_gate(app).await?;
    Ok(json!({"ok": true, "web": on}))
}

/// "Not public any more": route away, local address again, the node restarted; the last one also removes Funnel and
/// stops the gate.
pub async fn make_private(app: &App, id: &str) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    if entry.public_key.is_none() {
        return Err(texts::t("public.not_public").into());
    }
    let owner = owner_here(app, &entry).await;
    save(app, |config| {
        let node = config.node_mut(id).ok_or(texts::t("ops.no_node"))?;
        node.public_key = None;
        node.public_url = None;
        node.public_web = true;
        Ok(())
    })
    .await?;
    apply_gate(app).await?;
    let (last, funnel_on, port) = {
        let config = app.config.lock().await;
        (routes_of(&config).is_empty(), config.public.funnel_on, config.public.funnel_port)
    };
    let mut warning = None;
    if last && funnel_on {
        match funnel(app, port, None).await {
            Ok(()) => {
                save(app, |config| {
                    config.public.funnel_on = false;
                    Ok(())
                })
                .await?;
            }
            Err(error) => warning = Some(texts::fill("public.funnel_not_removed", &[("error", &error.to_string())])),
        }
    }
    let changed = entry_of(app, id).await?;
    let running = restart(app, &entry, &changed).await;
    let sealed = running && reseal_with(app, owner.as_ref(), &changed).await;
    crate::bridge3::restart_for_node(app, id).await;
    Ok(json!({"ok": true, "sealed": sealed, "warning": warning}))
}

/// Restarts a node whose arguments changed (only if it ran) - whether it did.
async fn restart(app: &App, before: &NodeEntry, after: &NodeEntry) -> bool {
    if app.supervisor.status(&before.id).state != RunState::Running {
        return false;
    }
    app.supervisor.stop(&before.id).await;
    app.start_node(after).await;
    true
}

/// The node that can seal `entry`'s node again on this PC: the owner node of its network - the node itself for an
/// owner node, else the owner node of the same network here (docs/11 §19.4), if any (as the status knows it).
async fn owner_here(app: &App, entry: &NodeEntry) -> Option<NodeEntry> {
    if entry.role == NodeRole::Owner {
        return Some(entry.clone());
    }
    let net = facts_of(app, &entry.id).await?.net?;
    let owners: Vec<NodeEntry> =
        app.config.lock().await.nodes.iter().filter(|node| node.role == NodeRole::Owner).cloned().collect();
    for owner in owners {
        let cache = app.poller.cache(&owner.id);
        if cache.read().await.net.as_ref().is_some_and(|view| view.net.as_str() == net) {
            return Some(owner);
        }
    }
    None
}

/// Seals `entry`'s node again with the card it serves now (level and services as before) through `owner` (from
/// [`owner_here`]; `None`: nobody here can - `false`). A member's node without a seal is only waited for (a seal that
/// follows takes its new card). Whether it was sealed; a failure is logged (the dashboard then shows "card outdated").
pub(crate) async fn reseal_with(app: &App, owner: Option<&NodeEntry>, entry: &NodeEntry) -> bool {
    let Some(owner) = owner else { return false };
    match reseal(app, owner, entry).await {
        Ok(sealed) => sealed,
        Err(error) => {
            tracing::warn!(%error, node = %entry.id, "seal again");
            false
        }
    }
}

async fn reseal(app: &App, owner: &NodeEntry, entry: &NodeEntry) -> Result<bool, String> {
    let own = owner.id == entry.id;
    if own {
        ops::wait_ready(owner).await?;
    }
    let admin = admin_client(app, owner)?;
    let card = wait_card(&admin, entry).await?;
    let node = card.id().clone();
    // Level and services from the owner node's log now (the status cache may be a round behind - a seal with `web`
    // must never get lost, its apps would stop).
    let (_, state) = patient(|| admin.load_state()).await?;
    let (level, services) = (state.level(&node, now_ms()), state.services(&node, now_ms()));
    let Some(level) = level.filter(|level| *level >= 1) else {
        return if own { Err(texts::t("public.owner_no_seal").into()) } else { Ok(false) };
    };
    patient(|| admin.seal_card(card.clone(), &node, level, services)).await?;
    Ok(true)
}

/// The card `entry`'s node serves once it names the address its settings give it (after a restart) - at most
/// [`CARD_WAIT`].
async fn wait_card(admin: &AdminClient, entry: &NodeEntry) -> Result<KeyCard, String> {
    let expected = entry.public_url.clone().unwrap_or_else(|| entry.local_url());
    let local = entry.local_url();
    let deadline = tokio::time::Instant::now() + CARD_WAIT;
    loop {
        if let Ok(card) = admin.fetch_node_card(&local).await {
            if card.urls().contains(&expected) {
                return Ok(card);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(texts::t("public.not_back").into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// "Switch Bridge Login on here" (docs/11 §18.4): the public owner node becomes the network's one login node - also the
/// one click for networks from before §18 whose owner node holds the accounts already ("Carry on as before").
pub async fn login_on(app: &App, id: &str) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    if entry.role != NodeRole::Owner {
        return Err(texts::t("ops.owner_only").into());
    }
    if entry.public_key.is_none() {
        return Err(texts::t("login.needs_public").into());
    }
    ops::wait_ready(&entry).await?;
    let admin = admin_client(app, &entry)?;
    let local = entry.local_url();
    let card = patient(|| admin.fetch_node_card(&local)).await?;
    make_login_node(app, &entry, card.id().clone()).await
}

/// `POST /api/nodes/<owner>/login-node` `{"node"}` (docs/11 §18.4): sets the network's login node - or switches it
/// (the old one keeps a copy).
pub async fn set_login_node(app: &App, id: &str, body: &serde_json::Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    if entry.role != NodeRole::Owner {
        return Err(texts::t("login.owner_chooses").into());
    }
    let node = body
        .get("node")
        .and_then(Value::as_str)
        .and_then(|text| Id::parse(text).ok())
        .ok_or(texts::t("login.bad_node"))?;
    ops::wait_ready(&entry).await?;
    make_login_node(app, &entry, node).await
}

/// Whether a card names a public `https` address a login node can work at (its host is the relying party).
fn login_address(card: &KeyCard) -> Option<String> {
    card.urls()
        .iter()
        .find(|url| url.starts_with("https://") && bridge_core::webauthn::relying_party(url).is_some())
        .cloned()
}

/// Makes `node` the login node: a card with a public `https` address, level 3 with its services + `login`. A login
/// node before it is sealed again first without `login` and with `storage` (it keeps a copy of the accounts).
async fn make_login_node(app: &App, entry: &NodeEntry, node: Id) -> Result<Value, String> {
    let admin = admin_client(app, entry)?;
    let (_, state) = patient(|| admin.load_state()).await?;
    let now = now_ms();
    // The newest card: from the node itself if it is one of this PC (its address may be newer), else from the log.
    let mut card = state.card_of(&node).cloned();
    for local in app.config.lock().await.nodes.clone() {
        let cache = app.poller.cache(&local.id);
        let fresh = cache.read().await.info.as_ref().map(|info| info.card.clone());
        if fresh.as_ref().is_some_and(|fresh| fresh.id() == &node) {
            let url = local.local_url();
            card = Some(patient(|| admin.fetch_node_card(&url)).await?);
            break;
        }
    }
    let card = card.ok_or(texts::t("login.no_card"))?;
    if state.is_banned(&node, now) {
        return Err(texts::t("login.banned").into());
    }
    if &node != admin.node_id() && state.level(&node, now).is_none() {
        return Err(texts::t("login.no_seal").into());
    }
    let address = login_address(&card).ok_or(texts::t("public.no_https"))?;
    let old = state.login_node(now).map(|(id, _)| id);
    if old.as_ref() == Some(&node) {
        return Ok(json!({"ok": true, "already": true, "node": node.as_str(), "address": address}));
    }
    if let Some(old) = &old {
        // The old login node keeps a copy: its services without `login`, with `storage` (level stays 3).
        let old_card = state.card_of(old).cloned().ok_or(texts::t("login.old_no_card"))?;
        let services: Vec<Service> = state
            .services(old, now)
            .iter()
            .filter(|service| *service != Service::Login)
            .chain(std::iter::once(Service::Storage))
            .collect();
        let services = Services::of(&services);
        patient(|| admin.seal_card(old_card.clone(), old, 3, services)).await?;
    }
    let mut services: Vec<Service> = state.services(&node, now).iter().collect();
    if !services.contains(&Service::Login) {
        services.push(Service::Login);
    }
    let services = Services::of(&services);
    patient(|| admin.seal_card(card.clone(), &node, 3, services)).await?;
    Ok(json!({"ok": true, "already": false, "node": node.as_str(), "address": address, "switched": old.is_some()}))
}

/// After each status round: a public network that allows 18+ now gets its websites switched off (docs/11 §5).
pub async fn housekeeping(app: &App) {
    refresh_routes(app).await;
    let public: Vec<NodeEntry> = app
        .config
        .lock()
        .await
        .nodes
        .iter()
        .filter(|node| node.public_key.is_some() && node.public_web)
        .cloned()
        .collect();
    for entry in public {
        let adult = {
            let cache = app.poller.cache(&entry.id);
            let cache = cache.read().await;
            cache.net.as_ref().map(|view| view.state.manifest().adult_policy())
        };
        if adult.is_some_and(|policy| policy != AdultPolicy::Forbidden) {
            tracing::warn!(node = %entry.id, "the network allows 18+ now - websites not public any more");
            if let Err(error) = set_web(app, &entry.id, false).await {
                tracing::warn!(%error, "switch websites off");
            }
        }
    }
}

/// What the UI shows of a node: `null`, or its key, address and whether its websites are public.
#[must_use]
pub fn node_view(entry: &NodeEntry) -> Value {
    match &entry.public_key {
        Some(key) => json!({"key": key, "url": entry.public_url, "web": entry.public_web}),
        None => Value::Null,
    }
}

/// The global part for the UI: Funnel port and whether it is set, the PC's name, the gate's state.
pub async fn summary(app: &App) -> Value {
    let public = app.config.lock().await.public.clone();
    json!({
        "funnel_port": public.funnel_port,
        "funnel_on": public.funnel_on,
        "host": public.host,
        "gate_port": public.gate_port,
        "gate": app.supervisor.status(GATE_ID).state.as_str(),
        "ports": config::FUNNEL_PORTS,
    })
}

/// The stand-in for tests (docs/11 §19.6): answers `status --json` with `host` (Funnel allowed unless `no_funnel`),
/// `serve status --json` with `serve` (`None`: nothing served), records every call, refuses Funnel if asked to - or is
/// not installed at all (`missing`).
#[derive(Debug, Default)]
pub struct FakeTailscale {
    /// The name `status` reports (`None`: not signed in).
    pub host: Option<String>,
    /// Refuse `funnel` with this message.
    pub refuse_funnel: Option<String>,
    /// Not installed: no call starts.
    pub missing: bool,
    /// Funnel not allowed for this PC (`status` lists capabilities without `funnel`).
    pub no_funnel: bool,
    /// What `serve status --json` prints (`None`: `{}`).
    pub serve: Option<String>,
    /// Every call's arguments.
    pub calls: std::sync::Mutex<Vec<Vec<String>>>,
}

impl TailscaleCli for FakeTailscale {
    fn run(&self, args: Vec<String>) -> CliFuture<'_> {
        Box::pin(async move {
            self.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(args.clone());
            if self.missing {
                return Err(not_installed("program not found"));
            }
            let ok = |stdout: String| CliOutput { code: 0, stdout, stderr: String::new() };
            let refused = |stderr: &str| CliOutput { code: 1, stdout: String::new(), stderr: stderr.to_owned() };
            let words: Vec<&str> = args.iter().map(String::as_str).collect();
            Ok(match words.as_slice() {
                ["status", "--json"] => match &self.host {
                    Some(host) => {
                        let caps = if self.no_funnel {
                            json!({"https": null})
                        } else {
                            json!({"https": null, "funnel": null})
                        };
                        ok(json!({"BackendState": "Running", "Self": {"DNSName": format!("{host}."), "CapMap": caps}})
                            .to_string())
                    }
                    None => refused("Logged out."),
                },
                ["serve", "status", "--json"] => ok(self.serve.clone().unwrap_or_else(|| "{}".to_owned())),
                ["funnel", ..] => match &self.refuse_funnel {
                    Some(message) => refused(message),
                    None => CliOutput::default(),
                },
                _ => refused("unknown command"),
            })
        })
    }
}

/// A shared [`TailscaleCli`].
pub type SharedTailscale = Arc<dyn TailscaleCli>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_funnel_commands() -> Result<(), String> {
        let ok = CliOutput {
            code: 0,
            stdout: json!({"BackendState": "Running", "Self": {"DNSName": "PC.tail1234.ts.net."}}).to_string(),
            stderr: String::new(),
        };
        assert_eq!(host_from_status(&ok)?, "pc.tail1234.ts.net");
        let stopped = CliOutput { stdout: json!({"BackendState": "Stopped"}).to_string(), ..ok.clone() };
        assert!(host_from_status(&stopped).is_err());
        let odd = CliOutput {
            stdout: json!({"BackendState": "Running", "Self": {"DNSName": "a b."}}).to_string(),
            ..ok.clone()
        };
        assert!(host_from_status(&odd).is_err());
        assert!(host_from_status(&CliOutput { code: 1, ..ok }).is_err());
        assert_eq!(
            funnel_args(443, Some(7390)),
            ["funnel", "--bg", "--https=443", "--set-path=/bridge4", "http://127.0.0.1:7390"]
        );
        assert_eq!(funnel_args(8443, None), ["funnel", "--https=8443", "--set-path=/bridge4", "off"]);
        for args in [funnel_args(443, Some(7390)), funnel_args(10000, None)] {
            assert!(!args.iter().any(|arg| arg == "reset" || arg.contains("serve")), "never reset: {args:?}");
        }
        Ok(())
    }

    #[test]
    fn funnel_capability_and_messages() {
        let status = |self_part: Value| CliOutput {
            code: 0,
            stdout: json!({"BackendState": "Running", "Self": self_part}).to_string(),
            stderr: String::new(),
        };
        let name = "pc.tail1234.ts.net.";
        assert!(host_from_status(&status(json!({"DNSName": name, "CapMap": {"funnel": null}}))).is_ok());
        assert!(host_from_status(&status(json!({"DNSName": name, "Capabilities": ["https", "funnel"]}))).is_ok());
        assert!(host_from_status(&status(json!({"DNSName": name}))).is_ok(), "older versions do not say");
        for denied in
            [json!({"DNSName": name, "CapMap": {"https": null}}), json!({"DNSName": name, "Capabilities": []})]
        {
            let error = host_from_status(&status(denied)).err().unwrap_or_default();
            assert!(error.contains("Funnel is not allowed") && error.contains("admin console"), "{error}");
        }
        let logged_out = CliOutput { code: 1, stdout: String::new(), stderr: "Logged out.".into() };
        let error = host_from_status(&logged_out).err().unwrap_or_default();
        assert!(
            error.contains("not signed in") && error.contains("Logged out.") && error.contains("sign in"),
            "{error}"
        );
        let error = host_from_status(&status(json!({"DNSName": ""}))).err().unwrap_or_default();
        assert!(error.contains("MagicDNS"), "{error}");
        let error = host_from_status(&CliOutput { code: 0, stdout: "nope".into(), stderr: String::new() });
        assert!(error.err().unwrap_or_default().contains("Update Tailscale"));
        assert!(not_installed("x").contains("https://tailscale.com/download"));
    }

    fn serve(stdout: &str) -> Option<[PortUse; 3]> {
        ports_in_use(&CliOutput { code: 0, stdout: stdout.into(), stderr: String::new() })
    }

    #[test]
    fn serve_status_is_read() {
        let none = PortUse::default();
        assert_eq!(serve("{}"), Some([none; 3]));
        assert_eq!(serve(""), Some([none; 3]), "nothing served at all");
        assert_eq!(serve("No serve config"), None);
        assert_eq!(ports_in_use(&CliOutput { code: 1, ..CliOutput::default() }), None);
        let used = serve(
            &json!({
                "TCP": {"443": {"HTTPS": true}, "8443": {"HTTPS": true}, "10000": {"TCPForward": "127.0.0.1:22"}},
                "Web": {
                    "pc.tail1234.ts.net:443": {"Handlers": {"/bridge3/spiel": {"Proxy": "http://127.0.0.1:8000"}}},
                    "pc.tail1234.ts.net:8443": {"Handlers": {"/bridge4": {"Proxy": "http://127.0.0.1:7390"}}},
                    "pc.tail1234.ts.net:9999": {"Handlers": {"/x": {"Proxy": "http://127.0.0.1:1"}}}
                },
                "AllowFunnel": {"pc.tail1234.ts.net:443": true, "pc.tail1234.ts.net:8443": false}
            })
            .to_string(),
        );
        assert_eq!(
            used,
            Some([
                PortUse { bridge4: false, funnel: true, others: true },
                PortUse { bridge4: true, funnel: false, others: false },
                PortUse { bridge4: false, funnel: false, others: true },
            ])
        );
        // Foreground sessions count as well.
        let foreground = serve(
            &json!({"Foreground": {"abc": {"Web": {"pc.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "x"}}}}}}})
                .to_string(),
        );
        assert_eq!(foreground.map(|ports| ports[0].others), Some(true));
    }

    #[test]
    fn funnel_ports_are_chosen_safely() {
        let free = PortUse::default();
        let private = PortUse { others: true, ..free };
        let shared = PortUse { funnel: true, others: true, ..free };
        let ours = PortUse { bridge4: true, ..free };
        // Unreadable status: 443 as before (or the one chosen by hand).
        assert_eq!(choose_port(None, None, None), Ok(443));
        assert_eq!(choose_port(None, Some(10000), None), Ok(10000));
        // Set by this app already: it stays.
        assert_eq!(choose_port(Some(8443), None, Some(&[private; 3])), Ok(8443));
        assert_eq!(choose_port(Some(8443), Some(8443), None), Ok(8443));
        assert!(choose_port(Some(8443), Some(443), None).is_err_and(|e| e.contains("port 8443 already")));
        // A port with /bridge4 first, then one with Funnel on, then an empty one; never a private one.
        assert_eq!(choose_port(None, None, Some(&[free, ours, free])), Ok(8443));
        assert_eq!(choose_port(None, None, Some(&[free, free, shared])), Ok(10000));
        assert_eq!(choose_port(None, None, Some(&[free; 3])), Ok(443));
        assert_eq!(choose_port(None, None, Some(&[private, free, free])), Ok(8443));
        assert_eq!(choose_port(None, None, Some(&[private, private, free])), Ok(10000));
        let ours_but_private = PortUse { bridge4: true, others: true, ..free };
        assert_eq!(choose_port(None, None, Some(&[ours_but_private, free, free])), Ok(8443));
        assert!(choose_port(None, None, Some(&[private; 3])).is_err_and(|e| e.contains("only for your tailnet")));
        // Chosen by hand: the same rule.
        assert!(choose_port(None, Some(443), Some(&[private, free, free])).is_err_and(|e| e.contains("Port 443")));
        assert_eq!(choose_port(None, Some(443), Some(&[shared, free, free])), Ok(443));
        assert!(choose_port(None, Some(80), None).is_err());
    }

    #[test]
    fn node_slugs() {
        assert_eq!(node_slug("laptop"), "laptop");
        assert_eq!(node_slug("Paddys Laptop"), "paddys-laptop");
        assert_eq!(node_slug("  Büro-PC (2) "), "buero-pc-2");
        assert_eq!(node_slug("Straße"), "strasse");
        assert_eq!(node_slug("!!!"), "node");
        assert_eq!(node_slug(""), "node");
        assert_eq!(node_slug("日本"), "node");
        let long = node_slug(&"a".repeat(100));
        assert_eq!(long.len(), MAX_NODE_KEY);
        assert_eq!(node_slug(&format!("{}-x", "a".repeat(23))), "a".repeat(23), "no dash at the end");
    }

    #[test]
    fn keys_of_networks_and_further_nodes() {
        let net = Some("abcdef");
        let taken = |list: &[(&str, Option<&str>)]| -> Vec<(String, Option<String>)> {
            list.iter().map(|(key, net)| ((*key).to_owned(), net.map(str::to_owned))).collect()
        };
        // The first node of a network: its short name, else its ID; never the gate's own prefixes.
        assert_eq!(choose_key(&[], net, Some("testnetz"), "pc"), Some("testnetz".into()));
        assert_eq!(choose_key(&[], net, None, "pc"), Some("abcdef".into()));
        assert_eq!(choose_key(&[], Some("ABCDEF"), Some("bridge4"), "pc"), Some("abcdef".into()));
        // Short name taken by another network (or one not known): the ID.
        let other = taken(&[("testnetz", Some("zzz"))]);
        assert_eq!(choose_key(&other, net, Some("testnetz"), "pc"), Some("abcdef".into()));
        let unknown = taken(&[("testnetz", None)]);
        assert_eq!(choose_key(&unknown, net, Some("testnetz"), "pc"), Some("abcdef".into()), "never a foreign prefix");
        assert_eq!(choose_key(&other, None, Some("testnetz"), "pc"), None, "the ID is not known yet");
        // A further node of the same network: its own part under the network's key; the first stays.
        let first = taken(&[("testnetz", Some("abcdef"))]);
        assert_eq!(choose_key(&first, net, Some("testnetz"), "Laptop"), Some("testnetz/laptop".into()));
        assert_eq!(choose_key(&first, net, Some("anders"), "Laptop"), Some("testnetz/laptop".into()), "the key stays");
        let two = taken(&[("testnetz", Some("abcdef")), ("testnetz/laptop", Some("abcdef"))]);
        assert_eq!(choose_key(&two, net, Some("testnetz"), "laptop"), Some("testnetz/laptop-2".into()));
        // Reserved names get a number (docs/11 §19.4).
        for reserved in bridge_gate::route::RESERVED.iter().chain(&["v4", "V12"]) {
            let key = choose_key(&first, net, Some("testnetz"), reserved).unwrap_or_default();
            assert_eq!(key, format!("testnetz/{}-2", reserved.to_lowercase()), "{reserved}");
            assert!(valid_key(&key));
        }
        // The first node went private: the next one gets the network's key again.
        let only_second = taken(&[("testnetz/laptop", Some("abcdef"))]);
        assert_eq!(choose_key(&only_second, net, Some("testnetz"), "pc"), Some("testnetz".into()));
        // Another network keyed by its ID next to this one: no mix-up.
        let by_id = taken(&[("abcdef", Some("abcdef"))]);
        assert_eq!(choose_key(&by_id, net, Some("testnetz"), "pc"), Some("abcdef/pc".into()));
    }

    #[test]
    fn routes_of_public_nodes() {
        let mut config = AppConfig::default();
        let node = |id: &str, key: &str, port: u16| NodeEntry {
            id: id.into(),
            name: "pc".into(),
            net_name: "Testnetz".into(),
            role: NodeRole::Owner,
            listen_port: port,
            lan_port: None,
            public_url: Some(format!("https://pc.tail1.ts.net/bridge4/{key}")),
            autostart: true,
            join_link: None,
            probe: None,
            offer_gateway: false,
            peer_addresses: bridge_transport::PeerAddresses::Tailnet,
            reader: bridge_node::ReaderAccess::Local,
            reader_port: Some(port + 200),
            storage_gib: None,
            public_key: Some(key.into()),
            public_web: false,
            created: 1,
        };
        config.nodes.push(node("0a0a0a0a", "testnetz", 7401));
        config.nodes.push(node("0b0b0b0b", "testnetz/laptop", 7402));
        assert!(config.check().is_ok());
        let routes = routes_of(&config);
        assert_eq!(
            routes,
            vec![
                Route { key: "testnetz".into(), port: 7401, web: false, bridge3: Vec::new(), sites: Vec::new() },
                Route { key: "testnetz/laptop".into(), port: 7402, web: false, bridge3: Vec::new(), sites: Vec::new() },
            ]
        );
        assert_eq!(node_view(&config.nodes[0])["web"], json!(false));
        config.nodes[1].public_key = Some("testnetz/web".into());
        assert!(config.check().is_err(), "a reserved node key is refused");
    }
}
