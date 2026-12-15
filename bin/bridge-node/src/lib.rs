//! The Bridge 4 node program.
//!
//! ```text
//! bridge-node --data <folder> [--listen 127.0.0.1:7400] [--name <text>] [--url <public url>]...
//!             [--trust-proxy <ip>]... [--pow-bits <n>] [--join-net <link>] [--lan <port>|<ip:port>]
//!             [--standalone-blobs <MiB>] [--probe web,storage,compute|-] [--reader off|local|lan|tailnet|public]
//!             [--reader-listen 127.0.0.1:<port>] [--storage-gib <n>]
//! bridge-node net create --data <folder> --name <text> --url <public url> --contact <text> [--short <name>]
//!                        [--template open|invite|closed] [--adult allowed|forbidden]
//! bridge-node net invite --data <folder> [--uses 1] [--days 30] [--node <url>]
//! bridge-node net seal   --data <folder> --node-url <url> --node-id <id> [--level <1-3>] [--services <list>]
//!                        [--node <url>]
//! bridge-node net revoke --data <folder> (--statement <hash> | --identity <id>) [--reason <text>] [--node <url>]
//! bridge-node net ban    --data <folder> --identity <id> [--days 30] [--reason <text>] [--node <url>]
//! bridge-node net rescue --data <folder> (--witnesses <ids> [--threshold <n>] [--logs <ids>] | --file <json>)
//!                        [--node <url>]
//! bridge-node net watch-status --data <folder>
//! bridge-node net label  --data <folder> --target <name|id> --category adult|general [--reason <text>] [--days 365]
//! bridge-node net reports --data <folder> [--status open|done|all] [--done <id>] [--open <id>]
//! bridge-node name register --data <folder> --name <name> (--app <id> | --kind node|member) [--description <text>]
//!                           [--tags a,b] [--category general|adult] [--days 365] [--node <url>]
//! bridge-node name list   --data <folder> [--owner <id>] [--node <url>]
//! bridge-node name revoke --data <folder> --name <name> [--reason <text>] [--node <url>]
//! bridge-node app create  --data <folder> --name <text>
//! bridge-node app publish --data <folder> --app <id> --folder <path> [--host <node-id>]... [--entry <file>]
//!                         [--description <text>] [--node <url>]
//! bridge-node app hosts   --data <folder> --app <id> [--add <node-id>]... [--remove <node-id>]... [--node <url>]
//! bridge-node app delete  --data <folder> --app <id> [--node <url>]
//! bridge-node app renew   --data <folder> [--app <id>] [--node <url>]
//! ```
//! `net rescue` reads the 24 words from the terminal or standard input (one line, never shown, stored or logged; past
//! std's stdin buffer, see `secret`).
//! Behind Tailscale Funnel: `--listen 127.0.0.1:<port> --trust-proxy 127.0.0.1 --url https://…`, and for the own
//! browser `--reader-listen 127.0.0.1:<other port>` (docs/08 §8: a loopback listener without proxy trust). Stop with
//! Ctrl+C.
//! LAN (docs/06 §2): `--lan 7443` listens with TLS on 0.0.0.0:7443, announces the node via mDNS and finds other
//! nodes of its network there; the node's card then carries the fingerprint of its certificate (`node-tls.pem`).
//! The `net` commands talk to the running owner node (address from `admin-key.json`, or `--node`).
//! `--probe web` (docs/06 §11.5): the node asks the watchers of its network for probes and level 1 with `web` (joins
//! as a member first if needed); `--probe -` for level 1 without services. `net watch-status` reads a data folder
//! (also while its node runs) and shows what the watcher there does.
//! `--standalone-blobs 1024`: a node without a network takes blob uploads (off by default - every identity is
//! anonymous there), at most this many MiB for all blobs together (docs/07 §5).
//!
//! The whole program lives in this library so other programs can run a node the same way: [`run_cli`] is what the
//! `bridge-node` binary does, [`run_node`] runs one node with the same flags until a given shutdown signal
//! (BridgeControll v2 starts every node as its own process this way, ADR 0017). The modules [`apps`] and [`names`]
//! are what `app …` and `name …` do - BridgeControll's owner dashboard uses them as they are.

use std::future::Future;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bridge_core::encoding::b64;
use bridge_core::{Id, Identity, JoinLink, Mnemonic};
use bridge_net::{RevokeTarget, Services, WATCH_SERVICES};
use bridge_node::admin::{self, AdminClient, At};
use bridge_node::admin_pin::{self, AdminSecret};
use bridge_node::{Clock as _, HostApps, LanConfig, NetConfig, NodeConfig, PeerAddresses, ReaderAccess, SystemClock};
use tokio::net::TcpListener;

pub mod agent;
pub mod ai;
pub mod apps;
pub mod backup;
pub mod blocklist;
pub mod names;
pub mod plugin;
pub mod release;
mod secret;

/// The usage text (English, it reaches people through the terminal; ADR 0034: the console is English in the code).
pub const USAGE: &str = "Usage:
  bridge-node --data <folder> [--listen 127.0.0.1:7400] [--name <text>] [--url <public address>]...
              [--trust-proxy <ip>]... [--pow-bits <0-28>] [--join-net <link> | --join-net-file <file>]
              [--lan <port>] [--standalone-blobs <MiB>] [--probe web,storage,compute|-] [--peer-addresses public|tailnet|any]
              [--reader off|local|lan|tailnet|public] [--reader-listen 127.0.0.1:<port>] [--storage-gib <2-65536>]
              [--host-apps asked|anyone]
              (--storage-gib: this much room (GiB) the node gives the network for files, at least 2; default 20)
              (--lan 7443: also in the LAN with TLS on 0.0.0.0:7443, announced by mDNS; or --lan <ip:port>)
              (--standalone-blobs: allow file uploads on a node without a network, at most this many MiB)
              (--probe web,storage,compute: the network's watchers check the node and give it level 1 with these
               services; - without a service; docs/06 §11, docs/09 §6)
              (--join-net-file: the join link is in this file - so no code shows in the process list)
              (--peer-addresses: addresses of other nodes no admin confirmed - public: only public ones
               (default), tailnet: also Tailscale 100.64.0.0/10 + fd7a:115c:a1e0::/48, any: all; docs/06 §2)
              (--reader: load and check apps of other hosts for the own browser - local: only this PC
               (default), lan: also the home network (10/8, 172.16/12, 192.168/16, IPv6 ULA without Tailscale),
               tailnet: also the own tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48), off: off; docs/08 §8)
              (--reader-listen: a second entrance only for this PC (127.0.0.1 or [::1]) with reader and name
               search, without proxy trust - for nodes behind Tailscale Funnel; docs/08 §8)
              (--host-apps: whose apps the node hosts without asking - asked (default): the member key in its
               folder and the ones you accepted, others become requests; anyone: every app that names it; docs/07 §11.6)
  bridge-node net create --data <folder> --name <text> --url <public address> --contact <report channel>
                         [--short <short name>] [--template open|invite|closed] [--adult allowed|forbidden]
                         (--contact: how people reach you as the operator, e.g. an e-mail - required; --short: for
                         addresses like shop.<short name>, else from the name; --adult: default forbidden)
  bridge-node net invite --data <folder> [--uses 1] [--days 30] [--node <address>]
  bridge-node net seal   --data <folder> --node-url <address> --node-id <id> [--level 1-3] [--services gateway,…]
                         [--node <address>]   (--node-id: the ID the node shows when it starts; without --level/
                         --services: those of its highest seal so far, else level 2 and gateway)
  bridge-node net revoke --data <folder> (--statement <hash> | --identity <id>) [--reason <text>] [--node <address>]
  bridge-node net ban    --data <folder> --identity <id> [--days 30] [--reason <text>] [--node <address>]
  bridge-node net rescue --data <folder> (--witnesses <id,…> [--threshold n] [--logs <id,…>] | --file <json>)
                         [--node <address>]   (emergency recovery with the 24 words, see docs/06 §5)
  bridge-node net watch-status --data <folder>   (what the watcher in this folder does, docs/06 §11)
  bridge-node net label  --data <folder> --target <name|id> --category adult|general [--reason <text>] [--days 365]
                         (label by an admin with the right seals, docs/08 §5)
  bridge-node net reports --data <folder> [--status open|done|all] [--done <id>] [--open <id>] [--node <address>]
                         (read and settle the members' reports, docs/08 §6)
  bridge-node name register --data <folder> --name <name> (--app <id> | --kind node|member) [--description <text>]
                         [--tags a,b] [--category general|adult] [--days 365] [--node <address>]
  bridge-node name list   --data <folder> [--owner <id>] [--node <address>]
  bridge-node name revoke --data <folder> --name <name> [--reason <text>] [--node <address>]
  bridge-node app create  --data <folder> --name <text>   (app key in <folder>/apps/<app-id>.json)
  bridge-node app publish --data <folder> --app <id> --folder <path> [--host <node-id>]... [--entry index.html]
                          [--description <text>] [--node <address>]   (new version; hosts need a seal with the
                          service web; without --host: those of the last version, else the owner node)
  bridge-node app hosts   --data <folder> --app <id> [--add <node-id>]... [--remove <node-id>]... [--node <address>]
                          (new version with the same files and changed hosts)
  bridge-node app delete  --data <folder> --app <id> [--node <address>]   (deletes the app in the whole network, for good)
  bridge-node app renew   --data <folder> [--app <id>] [--node <address>]   (versions ending within 60 days: valid
                          for a year again, same files and hosts; without --app all apps of the folder)
  bridge-node net federate --data <folder> --peer <network-id> --gateway <address>... [--days 365] [--node <address>]
                          (connect a network, only with the 24 words; both owners must do it, docs/10 §6)
  bridge-node net unfederate --data <folder> --peer <network-id> [--node <address>]   (disconnect, 24 words)
  bridge-node net blocklists --data <folder> --set <id,…>|none [--node <address>]
                          (blocklist publishers the network follows; at most 8, docs/08 §9)
  bridge-node blocklist key     --key <file>   (create/show a publisher key)
  bridge-node blocklist publish --key <file> --net <network-id> --file <entries.txt> --version <n> --node <address>
                          [--days 365]   (one name or ID per line; # = comment)
  bridge-node plugin key     --key <file>   (create/show a plugin key; its ID is the plugin ID)
  bridge-node plugin sign    --key <file> --name <text> --version <n> --wasm <plugin.wasm> --out <plugin.json>
                             [--capabilities kv,log,caller] [--fuel 100000000] [--kv-mib 16]
  bridge-node plugin install --data <folder> --manifest <plugin.json> --wasm <plugin.wasm> [--allow-new-capabilities yes]
  bridge-node plugin list    --data <folder>
  bridge-node plugin disable|enable --data <folder> --id <plugin-id>   (emergency stop; in the network also: net ban)
  bridge-node agent issue  --owner-key <file> --agent-key <file> --node-url <address> [--scopes send,receive]
                           [--to <id,…>] [--rate 60] [--days 7] [--note <text>] [--out <agent.json>]
                           (own, limited key for a program/an AI; docs/10 §3)
  bridge-node agent revoke --owner-key <file> --node-url <address> --agent <id>
  bridge-node ai --key <file> (--join <link> | --node-url <address>) --model <name> (--allow-members yes | --allow <id,…>)
                 [--backend http://127.0.0.1:11434] [--api ollama|openai] [--models a,b] [--allow-agents yes] [--rate 30]
                 (AI service with a model on this PC, e.g. Ollama; --join only at the first start; docs/10 §4)
  bridge-node backup make    --data <folder> [--node <address>] [--force yes]
                             (owner backup: keys of the owner node, encrypted for the 24 words; docs/12 §10)
  bridge-node backup restore --data <new folder> --from <address of a node>   (asks for the 24 words)
  bridge-node release keygen --out <file>   (release key for BridgeControll updates; docs/12 §6)
  bridge-node release sign   --key <file> --tag bc-v<version> [--notes <text>] --out <bridgecontroll.json>
                             (loads the files of the GitHub release itself, signs size and SHA-256)
  bridge-node release verify --file <bridgecontroll.json> [--public <key>]";

/// Flags as `(name, value)` pairs; every flag takes a value. `--version` without a value shows the program's version;
/// with one it is a flag like any other (`plugin sign --version 2`).
fn flags(args: impl Iterator<Item = String>) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut args = args.peekable();
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            return Err(USAGE.to_owned());
        }
        if flag == "--version" && args.peek().is_none_or(|next| next.starts_with("--")) {
            return Err(format!("bridge-node {}", env!("CARGO_PKG_VERSION")));
        }
        if !flag.starts_with("--") {
            return Err(format!("unknown argument {flag}\n{USAGE}"));
        }
        let value = args.next().ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))?;
        out.push((flag, value));
        if out.len() > 64 {
            return Err("too many arguments".into());
        }
    }
    Ok(out)
}

struct Flags(Vec<(String, String)>);

impl Flags {
    fn one(&self, name: &str) -> Option<&str> {
        self.0.iter().rev().find(|(flag, _)| flag == name).map(|(_, value)| value.as_str())
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.0.iter().filter(|(flag, _)| flag == name).map(|(_, value)| value.as_str()).collect()
    }
    fn need(&self, name: &str) -> Result<&str, String> {
        self.one(name).ok_or_else(|| format!("{name} is missing\n{USAGE}"))
    }
    fn number<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.one(name) {
            None => Ok(default),
            Some(text) => text.parse().map_err(|_| format!("{name}: not a valid number")),
        }
    }
    fn only(&self, allowed: &[&str]) -> Result<(), String> {
        match self.0.iter().find(|(flag, _)| !allowed.contains(&flag.as_str())) {
            Some((flag, _)) => Err(format!("unknown argument {flag}\n{USAGE}")),
            None => Ok(()),
        }
    }
}

struct Run {
    config: NodeConfig,
    listen: SocketAddr,
}

fn run_args(flags: &Flags) -> Result<Run, String> {
    flags.only(&[
        "--data",
        "--listen",
        "--name",
        "--url",
        "--trust-proxy",
        "--pow-bits",
        "--join-net",
        "--lan",
        "--standalone-blobs",
        "--storage-gib",
        "--probe",
        "--join-net-file",
        "--peer-addresses",
        "--reader",
        "--reader-listen",
        "--host-apps",
    ])?;
    let mut config = NodeConfig::new(flags.need("--data")?);
    config.host_apps = match flags.one("--host-apps") {
        None | Some("asked") => HostApps::Asked,
        Some("anyone") => HostApps::Anyone,
        Some(_) => return Err("--host-apps: asked or anyone".into()),
    };
    let listen = match flags.one("--listen") {
        Some(text) => text.parse().map_err(|_| "--listen: e.g. 127.0.0.1:7400".to_owned())?,
        None => ([127, 0, 0, 1], 7400).into(),
    };
    config.name = flags.one("--name").map(str::to_owned);
    config.urls = flags.all("--url").into_iter().map(str::to_owned).collect();
    for url in &config.urls {
        bridge_core::keys::check_url(url).map_err(|_| format!("--url {url}: not a valid address"))?;
    }
    config.server.trusted_proxies = flags
        .all("--trust-proxy")
        .into_iter()
        .map(|ip| ip.parse::<IpAddr>().map_err(|_| "--trust-proxy: an IP address".to_owned()))
        .collect::<Result<_, _>>()?;
    let pow_bits: u32 = flags.number("--pow-bits", 0)?;
    if pow_bits > 28 {
        return Err("--pow-bits: 0-28".into());
    }
    config.limits.pow.always_bits = pow_bits;
    let link = match (flags.one("--join-net"), flags.one("--join-net-file")) {
        (Some(_), Some(_)) => return Err("--join-net or --join-net-file, not both".into()),
        (Some(link), None) => Some(JoinLink::parse(link).map_err(|e| format!("--join-net: {e}"))?),
        (None, Some(path)) => Some(link_from_file(Path::new(path))?),
        (None, None) => None,
    };
    if let Some(link) = link {
        config.network = Some(NetConfig::from_link(&link));
    }
    config.peer_addresses = match flags.one("--peer-addresses") {
        None => PeerAddresses::Public,
        Some(text) => PeerAddresses::parse(text).ok_or("--peer-addresses: public, tailnet or any")?,
    };
    if let Some(lan) = flags.one("--lan") {
        config.lan = Some(LanConfig::new(lan_address(lan)?));
    }
    if flags.one("--storage-gib").is_some() {
        // How much this node holds for the network (docs/09 §4a): at least 2 GiB, so whole shards fit.
        let gib: u64 = flags.number("--storage-gib", 0)?;
        let (min, max) = (bridge_node::MIN_STORAGE_BYTES >> 30, bridge_node::MAX_STORAGE_BYTES >> 30);
        if !(min..=max).contains(&gib) {
            return Err(format!("--storage-gib: {min}-{max} (GiB) - less is not enough for whole pieces"));
        }
        config.limits.blobs.max_node_bytes = gib << 30;
    }
    if flags.one("--standalone-blobs").is_some() {
        let mib: u64 = flags.number("--standalone-blobs", 0)?;
        let bytes =
            mib.checked_mul(1024 * 1024).filter(|bytes| (1..=config.limits.blobs.max_node_bytes).contains(bytes));
        let max = config.limits.blobs.max_node_bytes / (1024 * 1024);
        config.limits.standalone_blobs = Some(bytes.ok_or_else(|| format!("--standalone-blobs: 1-{max} (MiB)"))?);
    }
    if let Some(probe) = flags.one("--probe") {
        config.probe = Some(probe_services(probe)?);
    }
    if let Some(reader) = flags.one("--reader") {
        config.reader.access = ReaderAccess::parse(reader).ok_or("--reader: off, local, lan, tailnet or public")?;
    }
    if let Some(text) = flags.one("--reader-listen") {
        config.reader_listen = Some(reader_listen(text)?);
    }
    Ok(Run { config, listen })
}

/// `--reader-listen 127.0.0.1:7500` (or just the port, on 127.0.0.1): only a loopback address (docs/08 §8).
fn reader_listen(text: &str) -> Result<SocketAddr, String> {
    let address = match text.parse::<u16>() {
        Ok(port) => SocketAddr::from(([127, 0, 0, 1], port)),
        Err(_) => text.parse::<SocketAddr>().map_err(|_| "--reader-listen: e.g. 127.0.0.1:7500".to_owned())?,
    };
    if !address.ip().is_loopback() {
        return Err("--reader-listen: only 127.0.0.1 or [::1] - this entrance is for this PC alone".into());
    }
    if address.port() == 0 {
        return Err("--reader-listen: Port 1-65535".into());
    }
    Ok(address)
}

/// `--join-net-file`: the join link from a file (at most 4 KiB, outer whitespace ignored) - so no invite code shows
/// in the process list (review 8; BridgeControll passes links this way).
fn link_from_file(path: &Path) -> Result<JoinLink, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(4097).read_to_string(&mut text))
        .map_err(|e| format!("--join-net-file {}: {e}", path.display()))?;
    if text.len() > 4096 {
        return Err("--join-net-file: too large".into());
    }
    JoinLink::parse(text.trim()).map_err(|e| format!("--join-net-file: {e}"))
}

/// `--probe web` (or `-` for none): the services a node asks the watchers for - only those a watcher may give.
fn probe_services(text: &str) -> Result<Services, String> {
    if text == "-" {
        return Ok(Services::NONE);
    }
    let services = admin::parse_services(text).map_err(|e| format!("--probe: {e}"))?;
    if services.is_empty() || services.iter().any(|service| !WATCH_SERVICES.contains(&service)) {
        return Err("--probe: web (or - for level 1 without a service)".into());
    }
    Ok(services)
}

/// `--lan 7443` (all interfaces) or `--lan 192.168.1.20:7443` (one address).
fn lan_address(text: &str) -> Result<SocketAddr, String> {
    let address = match text.parse::<u16>() {
        Ok(port) => SocketAddr::from(([0, 0, 0, 0], port)),
        Err(_) => text.parse::<SocketAddr>().map_err(|_| "--lan: a port (e.g. 7443) or ip:port".to_owned())?,
    };
    if address.port() == 0 {
        return Err("--lan: Port 1-65535".into());
    }
    Ok(address)
}

/// Runs one node with the node flags of `bridge-node` (`--data …`, see [`USAGE`]) until `shutdown` completes, then
/// stops it cleanly (background duties, mDNS goodbye, listeners). Errors in the flags or at the start are returned
/// as English text; `--help`/`--version` come back as `Err` with the text to print.
pub async fn run_node(args: Vec<String>, shutdown: impl Future<Output = ()>) -> Result<(), String> {
    let flags = Flags(flags(args.into_iter())?);
    run(&flags, shutdown).await
}

async fn run(flags: &Flags, shutdown: impl Future<Output = ()>) -> Result<(), String> {
    let run = run_args(flags)?;
    let listener = TcpListener::bind(run.listen).await.map_err(|e| format!("cannot listen on {}: {e}", run.listen))?;
    let node = bridge_node::start(run.config, listener).await.map_err(|e| format!("start failed: {e}"))?;
    println!("Bridge 4 node {} listening on http://{}", node.card().id(), node.local_addr());
    if let Some(addr) = node.reader_addr() {
        println!("Reader for the own browser: http://{addr} (only this PC, without proxy)");
    }
    if let (Some(addr), Some(pin)) = (node.lan_addr(), node.card().tls()) {
        println!("LAN: https://{addr} (TLS), fingerprint {}", b64(pin));
        if node.lan_announced() {
            println!(
                "     announced in the LAN (mDNS _bridge4._tcp) - clients and nodes find it without the internet too"
            );
        } else {
            println!("     warning: mDNS announcement failed - in the LAN reachable only by its address");
        }
    }
    if let Some(status) = node.net_status() {
        println!("Network {}: {} log entries", status.net, status.size);
        if let Some(probe) = flags.one("--probe") {
            println!("Probes: the node registers with the watchers of the network (services: {probe})");
        }
    }
    shutdown.await;
    node.shutdown().await;
    Ok(())
}

/// Whether an `Err` of [`run_cli`]'s commands is a text to print normally (usage, version), not an error.
#[must_use]
pub fn is_info(message: &str) -> bool {
    message == USAGE || message.starts_with("bridge-node ")
}

fn create(flags: &Flags) -> Result<(), String> {
    flags.only(&["--data", "--name", "--url", "--template", "--short", "--contact", "--adult"])?;
    let data = PathBuf::from(flags.need("--data")?);
    let mode = admin::parse_template(flags.one("--template").unwrap_or("open"))?;
    let contact = flags.one("--contact").ok_or_else(|| {
        format!(
            "--contact is missing: as the operator of a network you need a report channel (e.g. an e-mail address) \
             where people can report abuse to you (NUTZUNGSREGELN.md).\n{USAGE}"
        )
    })?;
    let adult = match flags.one("--adult").unwrap_or("forbidden") {
        "allowed" => true,
        "forbidden" => false,
        _ => return Err("--adult: allowed or forbidden".into()),
    };
    let options = admin::NetOptions {
        short: flags.one("--short").map(str::to_owned),
        contact: Some(contact.to_owned()),
        adult,
        apps_min_level: None,
    };
    let created = admin::create_network_with_options(
        &data,
        flags.need("--name")?,
        flags.need("--url")?,
        mode,
        SystemClock.now_ms(),
        &Mnemonic::generate(&mut rand_core::OsRng),
        &options,
    )?;
    println!("New BridgeNet created.");
    println!("  Network ID:    {}", created.net);
    println!("  Owner node:    {} (log leader, witness, receiver)", created.node);
    println!("  Admin:         {} (key in {})", created.admin, data.join(admin::ADMIN_KEY_FILE).display());
    println!();
    println!("=================================== IMPORTANT ===================================");
    println!("These are the 24 recovery words of the master key of your network:");
    println!();
    for (index, word) in created.words.split(' ').enumerate() {
        print!("{:>4}. {word:<10}", index + 1);
        if index % 6 == 5 {
            println!();
        }
    }
    println!();
    println!("Write them on paper NOW and keep them safe. They are shown only this once and stored");
    println!("nowhere. Whoever has them owns the network. Without them you can not renew the admin key");
    println!("after 90 days and can no longer change the network at its foundations.");
    println!("=================================================================================");
    println!();
    println!("Start:            bridge-node --data {} --listen <ip:port where the address arrives>", data.display());
    println!("Link for clients: {}", created.link);
    println!("Addresses:        <name>.{} (report channel: {contact})", created.short);
    println!("As the operator you are responsible for your network - see NUTZUNGSREGELN.md.");
    Ok(())
}

async fn admin_command(command: &str, flags: &Flags) -> Result<(), String> {
    let data = PathBuf::from(flags.need("--data")?);
    let key = opened_admin_key(&data).await?;
    let client = AdminClient::load(&data, At { url: flags.one("--node"), key: key.as_ref() })?;
    match command {
        "invite" => {
            flags.only(&["--data", "--node", "--uses", "--days"])?;
            let uses: u32 = flags.number("--uses", 1)?;
            if !(1..=1000).contains(&uses) {
                return Err("--uses: 1-1000".into());
            }
            let (code, link) = client.invite(uses, flags.number("--days", 30)?).await?;
            println!("Invitation created (code {code}, usable {uses}×).");
            println!("Link: {link}");
            if JoinLink::parse(&link).is_ok_and(|parsed| parsed.tls.is_some()) {
                println!(
                    "The link holds the TLS fingerprint: in the same LAN, joining works without the internet too."
                );
            }
        }
        "seal" => {
            flags.only(&["--data", "--node", "--node-url", "--node-id", "--level", "--services"])?;
            let level: Option<u8> = flags.one("--level").map(|_| flags.number("--level", 2)).transpose()?;
            if level.is_some_and(|level| !(1..=3).contains(&level)) {
                return Err("--level: 1-3".into());
            }
            let services = flags.one("--services").map(admin::parse_services).transpose()?;
            let node_url = flags.need("--node-url")?;
            let Some(node_id) = flags.one("--node-id") else {
                // Show what answers there, but seal nothing: the ID must come from the node itself, not the address.
                let found = client.fetch_node_card(node_url).await?;
                return Err(format!(
                    "--node-id is missing. The node at {node_url} reports the ID {}. Check it at the node itself (it \
                     shows it when it starts) and give it with --node-id - nothing was sealed.",
                    found.id()
                ));
            };
            let node_id = Id::parse(node_id).map_err(|_| "--node-id: an ID (32 characters)".to_owned())?;
            // Re-sealing replaces the current seal (docs/06 §2): its level and services unless given.
            let seals =
                if level.is_none() || services.is_none() { client.current_seals(&node_id).await? } else { Vec::new() };
            let (level, services) = admin::seal_defaults(&seals, level, services);
            let (statement, submitted) = client.seal(node_url, &node_id, level, services).await?;
            println!("Seal (level {level}) given to {node_id} (log entry {}).", submitted.index);
            println!(
                "To take it back: bridge-node net revoke --data {} --statement {}",
                data.display(),
                statement.hash()
            );
        }
        "revoke" => {
            flags.only(&["--data", "--node", "--statement", "--identity", "--reason"])?;
            let target = match (flags.one("--statement"), flags.one("--identity")) {
                (Some(hash), None) => RevokeTarget::Statement(
                    bridge_core::encoding::b64_fixed::<32>(hash, "statement").map_err(|_| "--statement: a hash")?,
                ),
                (None, Some(id)) => {
                    RevokeTarget::Identity { id: Id::parse(id).map_err(|_| "--identity: an ID")?, cascade: false }
                }
                _ => return Err(format!("exactly one of --statement or --identity\n{USAGE}")),
            };
            let (_, submitted) = client.revoke(target, flags.one("--reason").unwrap_or("")).await?;
            println!("Revoked (log entry {}).", submitted.index);
        }
        "ban" => {
            flags.only(&["--data", "--node", "--identity", "--days", "--reason"])?;
            let subject = Id::parse(flags.need("--identity")?).map_err(|_| "--identity: an ID")?;
            let (_, submitted) =
                client.ban(subject, flags.number("--days", 30)?, flags.one("--reason").unwrap_or("")).await?;
            println!("Banned (log entry {}).", submitted.index);
        }
        "rescue" => {
            flags.only(&["--data", "--node", "--witnesses", "--threshold", "--logs", "--file"])?;
            let change = rescue_change(flags)?;
            let master = read_master().await?;
            let rescued = client.rescue(&master, &change).await?;
            println!(
                "Emergency recovery: manifest in log entry {}, transition head confirmed by the master key ({} \
                 entries not witnessed until then).",
                rescued.index, rescued.unwitnessed
            );
            if rescued.witnessed {
                println!("The log leader reports the head as witnessed - the network goes on with the new log rules.");
            } else {
                println!("The log leader took the cosign but does not report the head as witnessed yet.");
            }
        }
        "federate" => {
            flags.only(&["--data", "--node", "--peer", "--gateway", "--days"])?;
            let peer = bridge_core::Id::parse(flags.need("--peer")?).map_err(|_| "--peer: a network ID".to_owned())?;
            let urls: Vec<String> = flags.all("--gateway").into_iter().map(str::to_owned).collect();
            let master = read_master().await?;
            let (_, submitted) = client.federate(&master, &peer, &urls, flags.number("--days", 365)?).await?;
            println!(
                "Network {peer} connected (log entry {}, statement {}). Messages flow as soon as the owner of the other \
                 network connects this network the same way. Disconnect: net revoke --statement {}",
                submitted.index, submitted.hash, submitted.hash
            );
        }
        "unfederate" => {
            flags.only(&["--data", "--node", "--peer"])?;
            let peer = bridge_core::Id::parse(flags.need("--peer")?).map_err(|_| "--peer: a network ID".to_owned())?;
            let master = read_master().await?;
            let (_, submitted) = client.unfederate(&master, &peer).await?;
            println!("Connection to network {peer} ended (log entry {}).", submitted.index);
        }
        "label" => {
            flags.only(&["--data", "--node", "--target", "--category", "--reason", "--days"])?;
            let target = bridge_net::LabelTarget::parse(flags.need("--target")?)
                .map_err(|_| "--target: a name or an ID".to_owned())?;
            let category =
                bridge_net::Category::parse(flags.need("--category")?).ok_or("--category: adult or general")?;
            let (statement, submitted) = client
                .label(target, category, flags.number("--days", 365)?, flags.one("--reason").unwrap_or(""))
                .await?;
            println!("Labelled as {} (log entry {}).", category.as_str(), submitted.index);
            println!("To lift it: bridge-node net revoke --data {} --statement {}", data.display(), statement.hash());
        }
        "blocklists" => {
            flags.only(&["--data", "--node", "--set"])?;
            let set = flags.need("--set")?;
            let ids = if set.trim() == "none" { Vec::new() } else { bridge_node::admin::parse_ids(set)? };
            let count = ids.len();
            let (version, index) = client.set_blocklists(ids).await?;
            println!("Manifest version {version} (log entry {index}): {count} blocklist publishers.");
            if count > 0 {
                println!(
                    "The nodes fetch the lists themselves; a publisher hands them in with `bridge-node blocklist publish`."
                );
            }
        }
        "reports" => {
            flags.only(&["--data", "--node", "--status", "--done", "--open"])?;
            if let Some(id) = flags.one("--done") {
                client.report_status(id, "done").await?;
                println!("Report {id} is done.");
                return Ok(());
            }
            if let Some(id) = flags.one("--open") {
                client.report_status(id, "open").await?;
                println!("Report {id} is open again.");
                return Ok(());
            }
            let status = flags.one("--status").unwrap_or("open");
            if !["open", "done", "all"].contains(&status) {
                return Err("--status: open, done or all".into());
            }
            let reports = client.reports(status, 100).await?;
            println!("{} reports ({status}):", reports.len());
            for report in &reports {
                let text = |name: &str| report.get(name).and_then(serde_json::Value::as_str).unwrap_or("-").to_owned();
                println!(
                    "  {}  {}  reason {}  by {}  via {}  [{}]",
                    text("id"),
                    text("target"),
                    text("reason"),
                    text("reporter"),
                    text("via"),
                    text("status")
                );
                match report.get("text").and_then(serde_json::Value::as_str) {
                    Some("") => {}
                    Some(message) => println!("      \"{}\"", message.replace('\n', " / ")),
                    // Sealed to another log operator (review 9): only that node can open the text.
                    None => println!("      (text readable only by the log leader {})", text("sealed_to")),
                }
            }
            println!("A report triggers nothing by itself. Tools: net label, net revoke, net ban.");
        }
        other => return Err(format!("unknown command net {other}\n{USAGE}")),
    }
    Ok(())
}

/// `bridge-node plugin …` (docs/09 §12).
fn plugin_command(command: &str, flags: &Flags) -> Result<(), String> {
    match command {
        "key" => {
            flags.only(&["--key"])?;
            println!("Plugin ID: {}", plugin::key(Path::new(flags.need("--key")?))?);
        }
        "sign" => {
            flags.only(&["--key", "--name", "--version", "--wasm", "--out", "--capabilities", "--fuel", "--kv-mib"])?;
            let capabilities: Vec<String> = flags
                .one("--capabilities")
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect();
            let spec = bridge_node::plugins::PluginSpec {
                name: flags.need("--name")?.to_owned(),
                version: flags.number("--version", 0)?,
                capabilities,
                fuel: flags.number("--fuel", 100_000_000)?,
                kv: flags.number::<u64>("--kv-mib", 16)?.saturating_mul(1024 * 1024),
            };
            let json = plugin::sign(Path::new(flags.need("--key")?), &spec, flags.need("--wasm")?)?;
            let out = flags.need("--out")?;
            std::fs::write(out, &json).map_err(|e| format!("{out}: {e}"))?;
            println!("Plugin statement written: {out}");
        }
        "install" => {
            flags.only(&["--data", "--manifest", "--wasm", "--allow-new-capabilities"])?;
            let allow = flags.one("--allow-new-capabilities") == Some("yes");
            let data = PathBuf::from(flags.need("--data")?);
            let done = plugin::install(&data, flags.need("--manifest")?, flags.need("--wasm")?, allow)?;
            match done.previous {
                Some(old) => println!("Plugin {} updated from version {old} to {}.", done.plugin, done.version),
                None => println!("Plugin {} version {} installed.", done.plugin, done.version),
            }
        }
        "list" => {
            flags.only(&["--data"])?;
            let lines = plugin::list(Path::new(flags.need("--data")?));
            println!("{} Plugins:", lines.len());
            for line in lines {
                println!("  {line}");
            }
        }
        "disable" | "enable" => {
            flags.only(&["--data", "--id"])?;
            plugin::set_disabled(Path::new(flags.need("--data")?), flags.need("--id")?, command == "disable")?;
            println!("Plugin {}.", if command == "disable" { "switched off" } else { "switched on" });
        }
        other => return Err(format!("unknown command plugin {other}\n{USAGE}")),
    }
    Ok(())
}

/// `bridge-node ai …` (docs/10 §4): runs the AI service until Ctrl+C.
async fn ai_command(flags: &Flags) -> Result<(), String> {
    flags.only(&[
        "--key",
        "--join",
        "--node-url",
        "--model",
        "--allow-members",
        "--allow",
        "--backend",
        "--api",
        "--models",
        "--allow-agents",
        "--rate",
    ])?;
    let api = bridge_ai::Api::parse(flags.one("--api").unwrap_or("ollama")).ok_or("--api: ollama or openai")?;
    let backend = flags.one("--backend").unwrap_or("http://127.0.0.1:11434").to_owned();
    bridge_ai::check_backend(&backend)?;
    let allow = match (flags.one("--allow-members"), flags.one("--allow")) {
        (Some("yes"), None) => bridge_ai::Allow::Members,
        (None, Some(list)) => bridge_ai::Allow::List(admin::parse_ids(list)?),
        _ => return Err(format!("exactly one of --allow-members yes or --allow <id,…>\n{USAGE}")),
    };
    let config = bridge_ai::Config {
        api,
        backend,
        model: flags.need("--model")?.to_owned(),
        models: flags
            .one("--models")
            .map(|list| list.split(',').map(|m| m.trim().to_owned()).collect())
            .unwrap_or_default(),
        allow,
        allow_agents: flags.one("--allow-agents") == Some("yes"),
        rate: flags.number("--rate", 30)?,
    };
    let reach = match (flags.one("--join"), flags.one("--node-url")) {
        (Some(link), None) => ai::Reach::Join(link.to_owned()),
        (None, Some(url)) => ai::Reach::Node(url.to_owned()),
        _ => return Err(format!("exactly one of --join <link> or --node-url <address>\n{USAGE}")),
    };
    let client = ai::connect(Path::new(flags.need("--key")?), &reach).await?;
    println!("AI service {} running (model {}). Stop with Ctrl+C.", client.identity().id(), config.model);
    ai::serve(client, config, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

/// `bridge-node agent …` (docs/10 §3.5).
async fn agent_command(command: &str, flags: &Flags) -> Result<(), String> {
    match command {
        "issue" => {
            flags.only(&[
                "--owner-key",
                "--agent-key",
                "--node-url",
                "--scopes",
                "--to",
                "--rate",
                "--days",
                "--note",
                "--out",
            ])?;
            let (send, receive) = agent::scopes(flags.one("--scopes").unwrap_or("send,receive"))?;
            let to = match flags.one("--to") {
                None => None,
                Some(list) => Some(
                    list.split(',')
                        .map(|id| bridge_core::Id::parse(id.trim()).map_err(|_| format!("--to: {id} is not an ID")))
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            };
            let rights = bridge_sdk::AgentRights {
                send,
                receive,
                to,
                rate: flags.number("--rate", 60)?,
                note: flags.one("--note").map(str::to_owned),
                days: u32::try_from(flags.number("--days", 7)?).map_err(|_| "--days: 1-30".to_owned())?,
            };
            let (id, statement) = agent::issue(
                flags.need("--owner-key")?,
                flags.need("--agent-key")?,
                flags.need("--node-url")?,
                &rights,
            )
            .await?;
            match flags.one("--out") {
                Some(out) => {
                    std::fs::write(out, &statement).map_err(|e| format!("{out}: {e}"))?;
                    println!("Agent {id} issued ({} days) - credential in {out}.", rights.days);
                }
                None => println!("{}", String::from_utf8_lossy(&statement)),
            }
        }
        "revoke" => {
            flags.only(&["--owner-key", "--node-url", "--agent"])?;
            let agent =
                bridge_core::Id::parse(flags.need("--agent")?).map_err(|_| "--agent: an agent ID".to_owned())?;
            let ended = agent::revoke(flags.need("--owner-key")?, flags.need("--node-url")?, &agent).await?;
            println!("Agent {agent} revoked{}.", if ended { " - its session has ended" } else { "" });
        }
        other => return Err(format!("unknown command agent {other}\n{USAGE}")),
    }
    Ok(())
}

/// `bridge-node blocklist …` (docs/08 §9).
async fn blocklist_command(command: &str, flags: &Flags) -> Result<(), String> {
    match command {
        "key" => {
            flags.only(&["--key"])?;
            let key = blocklist::key(Path::new(flags.need("--key")?))?;
            println!("Publisher ID: {}", key.id());
            println!("A network follows the list when its operator adds it:");
            println!("  bridge-node net blocklists --data <folder> --set {}", key.id());
        }
        "publish" => {
            flags.only(&["--key", "--net", "--file", "--version", "--days", "--node"])?;
            let key = blocklist::key(Path::new(flags.need("--key")?))?;
            let net = bridge_core::Id::parse(flags.need("--net")?).map_err(|_| "--net: a network ID".to_owned())?;
            let entries = blocklist::entries_of_file(Path::new(flags.need("--file")?))?;
            let version: u64 = flags.number("--version", 0)?;
            if version == 0 {
                return Err("--version: 1 or more (higher than the last list)".into());
            }
            let count = entries.len();
            let taken =
                blocklist::publish(&key, &net, version, entries, flags.number("--days", 365)?, flags.need("--node")?)
                    .await?;
            if taken {
                println!("List version {version} with {count} entries taken - the nodes of the network fetch it.");
            } else {
                println!("The node has this or a newer version already - nothing changed.");
            }
        }
        other => return Err(format!("unknown command blocklist {other}\n{USAGE}")),
    }
    Ok(())
}

/// `bridge-node backup …` (docs/12 §10).
async fn backup_command(command: &str, flags: &Flags) -> Result<(), String> {
    match command {
        "make" => {
            flags.only(&["--data", "--node", "--force"])?;
            let data = PathBuf::from(flags.need("--data")?);
            let force = flags.one("--force") == Some("yes");
            let key = opened_admin_key(&data).await?;
            let at = At { url: flags.one("--node"), key: key.as_ref() };
            let made = backup::make(&data, &serde_json::json!({}), at, force).await?;
            if made.published {
                println!("Owner backup saved (app {}, {} hosts).", made.app, made.hosts);
            } else {
                println!("Owner backup unchanged (app {}).", made.app);
            }
            if made.statement {
                println!("The log entry backup points to it now.");
            }
        }
        "restore" => {
            flags.only(&["--data", "--from"])?;
            let data = PathBuf::from(flags.need("--data")?);
            let from = flags.need("--from")?.to_owned();
            let master = read_master().await?;
            let restored = backup::restore(&master, &from, &data).await?;
            println!(
                "Restored: {} files in {} (network {}, owner node {}).",
                restored.files,
                data.display(),
                restored.net,
                restored.node
            );
            println!(
                "Start: bridge-node --data {} --join-net {}",
                data.display(),
                // No anchor: the restored folder already holds the log (nothing is loaded on the first contact).
                JoinLink { net: restored.net, gateway: from, code: None, node: None, tls: None, head: None }.to_link()
            );
        }
        other => return Err(format!("unknown command backup {other}\n{USAGE}")),
    }
    Ok(())
}

/// `bridge-node release …` (docs/12 §6).
async fn release_command(command: &str, flags: &Flags) -> Result<(), String> {
    match command {
        "keygen" => {
            flags.only(&["--out"])?;
            let path = Path::new(flags.need("--out")?);
            let public = release::keygen(path)?;
            println!("Release key created: {}", path.display());
            println!("Public key (goes into the program): {}", b64(&public));
            println!("Keep the file secret and backed up (e.g. a USB stick) - whoever has it can sign updates.");
        }
        "sign" => {
            flags.only(&["--key", "--tag", "--notes", "--out", "--base"])?;
            let key = release::load_key(Path::new(flags.need("--key")?))?;
            let tag = flags.need("--tag")?;
            let (base, rule) = release_source(flags)?;
            let (bytes, signed) =
                release::sign(&key, tag, flags.one("--notes").unwrap_or_default(), &base, &rule, SystemClock.now_ms())
                    .await?;
            let out = Path::new(flags.need("--out")?);
            if let Some(dir) = out.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            let mut text = bytes;
            text.push(b'\n');
            std::fs::write(out, text).map_err(|e| format!("{}: {e}", out.display()))?;
            print!("{}", release::describe(&signed, &key.public()));
            println!("Written: {} - commit and push, then every BridgeControll finds the update.", out.display());
        }
        "verify" => {
            flags.only(&["--file", "--public"])?;
            let keys = match flags.one("--public") {
                Some(text) => vec![
                    bridge_core::encoding::b64_fixed::<32>(text, "--public")
                        .map_err(|_| "--public: 32 bytes base64url")?,
                ],
                None => release::built_in_keys(),
            };
            if keys.is_empty() {
                return Err("The program has no release key yet - give --public".into());
            }
            let (signed, key) = release::verify(Path::new(flags.need("--file")?), &keys, SystemClock.now_ms())?;
            print!("Valid: {}", release::describe(&signed, &key));
        }
        other => return Err(format!("unknown command release {other}\n{USAGE}")),
    }
    Ok(())
}

/// Where `release sign` loads the files: GitHub; debug builds also `--base http://127.0.0.1:<port>/…/` (tests).
fn release_source(flags: &Flags) -> Result<(String, bridge_transport::download::HostRule), String> {
    match flags.one("--base") {
        None => Ok((release::RELEASE_BASE.to_owned(), release::github_rule())),
        #[cfg(debug_assertions)]
        Some(base) if base.starts_with("http://127.0.0.1:") && base.ends_with('/') => Ok((
            base.to_owned(),
            bridge_transport::download::HostRule { hosts: vec!["127.0.0.1".into()], allow_http: true },
        )),
        Some(_) => Err("--base exists only in test builds".into()),
    }
}

/// `bridge-node name …` (docs/08 §10).
async fn name_command(command: &str, flags: &Flags) -> Result<(), String> {
    let data = PathBuf::from(flags.need("--data")?);
    match command {
        "register" => {
            flags.only(&[
                "--data",
                "--node",
                "--name",
                "--app",
                "--kind",
                "--description",
                "--tags",
                "--category",
                "--days",
            ])?;
            let target = match (flags.one("--app"), flags.one("--kind")) {
                (Some(app), None) => names::Target::App(Id::parse(app).map_err(|_| "--app: an app ID")?),
                (None, Some("node")) => names::Target::Node,
                (None, Some("member")) => names::Target::Member,
                _ => return Err(format!("exactly one of --app <id> or --kind node|member\n{USAGE}")),
            };
            let tags: Vec<String> = flags
                .one("--tags")
                .map(|tags| tags.split(',').map(|tag| tag.trim().to_owned()).filter(|tag| !tag.is_empty()).collect())
                .unwrap_or_default();
            let category = bridge_net::Category::parse(flags.one("--category").unwrap_or("general"))
                .ok_or("--category: general or adult")?;
            let request = names::Request {
                name: flags.need("--name")?,
                target,
                description: flags.one("--description").unwrap_or(""),
                tags,
                category,
                days: flags.number("--days", 365)?,
            };
            let key = opened_admin_key(&data).await?;
            let done = names::register(&data, request, At { url: flags.one("--node"), key: key.as_ref() }).await?;
            println!("Name {} registered (log entry {}).", done.address, done.index);
            println!(
                "Statement: {} - to give it up: bridge-node name revoke --data {} --name {}",
                done.hash,
                data.display(),
                flags.need("--name")?
            );
        }
        "list" => {
            flags.only(&["--data", "--node", "--owner"])?;
            let owner = flags.one("--owner").map(Id::parse).transpose().map_err(|_| "--owner: an ID")?;
            let key = opened_admin_key(&data).await?;
            let at = At { url: flags.one("--node"), key: key.as_ref() };
            let (listed, total) = names::list(&data, owner.as_ref(), at).await?;
            println!("{} names ({total} in the network):", listed.len());
            for name in &listed {
                println!(
                    "  {:<32} {:<6} target {}  owner {}  {}  {} left  ({})",
                    name.address,
                    name.kind,
                    name.target,
                    name.owner,
                    name.status,
                    duration(name.left_ms),
                    name.hash
                );
            }
        }
        "revoke" => {
            flags.only(&["--data", "--node", "--name", "--reason"])?;
            let name = flags.need("--name")?;
            let key = opened_admin_key(&data).await?;
            let at = At { url: flags.one("--node"), key: key.as_ref() };
            let (who, index) = names::revoke(&data, name, flags.one("--reason").unwrap_or(""), at).await?;
            println!("Name {name} revoked {who} (log entry {index}).");
        }
        other => return Err(format!("unknown command name {other}\n{USAGE}")),
    }
    Ok(())
}

fn ids(flags: &Flags, name: &str) -> Result<Vec<Id>, String> {
    flags
        .all(name)
        .into_iter()
        .map(|id| Id::parse(id).map_err(|_| format!("{name}: a node ID (32 characters)")))
        .collect()
}

/// `bridge-node app …` (docs/07 §8).
async fn app_command(command: &str, flags: &Flags) -> Result<(), String> {
    let data = PathBuf::from(flags.need("--data")?);
    if command == "create" {
        flags.only(&["--data", "--name"])?;
        let app = apps::create(&data, flags.need("--name")?)?;
        println!("New app created.");
        println!("  App ID:      {app}");
        println!(
            "  Key:         {} (readable only by you, never copy it to a host)",
            data.join(apps::APPS_DIR).join(format!("{app}.json")).display()
        );
        println!("Publish: bridge-node app publish --data {} --app {app} --folder <folder>", data.display());
        return Ok(());
    }
    if command == "renew" {
        flags.only(&["--data", "--app", "--node"])?;
        let chosen = match flags.one("--app") {
            Some(app) => vec![Id::parse(app).map_err(|_| "--app: an app ID (32 characters)".to_owned())?],
            None => apps::list(&data, apps::MAX_LISTED)?.into_iter().map(|(id, _)| id).collect(),
        };
        let mut failed = 0;
        let key = opened_admin_key(&data).await?;
        for app in chosen {
            match apps::renew(&data, &app, At { url: flags.one("--node"), key: key.as_ref() }).await {
                Ok(Some(done)) => println!("App {app}: renewed as version {} (valid for a year).", done.version),
                Ok(None) => println!("App {app}: not due (ends in more than 60 days)."),
                Err(error) => {
                    failed += 1;
                    println!("App {app}: {error}");
                }
            }
        }
        return if failed == 0 { Ok(()) } else { Err(format!("{failed} app(s) not renewed")) };
    }
    let app = Id::parse(flags.need("--app")?).map_err(|_| "--app: an app ID (32 characters)".to_owned())?;
    let key = opened_admin_key(&data).await?;
    let at = At { url: flags.one("--node"), key: key.as_ref() };
    if command == "delete" {
        flags.only(&["--data", "--app", "--node"])?;
        let names = apps::delete(&data, &app, at).await?;
        println!("App {app} deleted: every host stops and frees the files, the app key is gone.");
        if !names.is_empty() {
            println!("Freed: {}", names.join(", "));
        }
        return Ok(());
    }
    let done = match command {
        "publish" => {
            flags.only(&["--data", "--app", "--folder", "--host", "--entry", "--description", "--node"])?;
            let folder = PathBuf::from(flags.need("--folder")?);
            apps::publish(
                &data,
                &app,
                &folder,
                ids(flags, "--host")?,
                flags.one("--entry"),
                flags.one("--description"),
                at,
            )
            .await?
        }
        "hosts" => {
            flags.only(&["--data", "--app", "--add", "--remove", "--node"])?;
            let (add, remove) = (ids(flags, "--add")?, ids(flags, "--remove")?);
            if add.is_empty() && remove.is_empty() {
                return Err(format!("app hosts: --add or --remove is missing\n{USAGE}"));
            }
            apps::change_hosts(&data, &app, add, remove, at).await?
        }
        other => return Err(format!("unknown command app {other}\n{USAGE}")),
    };
    println!("App {app}: version {} handed to host {}.", done.version, done.host);
    if done.active {
        println!("It is served there now: {}/app/{app}/", done.url.trim_end_matches('/'));
    } else {
        println!("The host still fetches files and switches over once everything is there and checked.");
    }
    let hosts: Vec<String> = done.hosts.iter().map(Id::to_string).collect();
    println!("Hosts: {} (the others fetch the version themselves)", hosts.join(", "));
    for id in &done.retired {
        println!("No longer a host: {id} (told, no longer serves the app)");
    }
    for id in &done.unreached {
        println!("Warning: old host {id} not reached - it stops as soon as it learns of the new version.");
    }
    Ok(())
}

/// `net watch-status`: what the watcher in a data folder does (docs/06 §11.7), in English.
fn watch_status(flags: &Flags) -> Result<(), String> {
    flags.only(&["--data"])?;
    let now = SystemClock.now_ms();
    let status = admin::watch_status(&PathBuf::from(flags.need("--data")?), now)?;
    print!("{}", watch_report(&status, now));
    Ok(())
}

/// A duration for people: days, hours, minutes or seconds.
fn duration(ms: i64) -> String {
    let secs = ms.max(0) / 1000;
    match secs {
        0..=119 => format!("{secs} s"),
        120..=7_199 => format!("{} min", secs / 60),
        7_200..=172_799 => format!("{} h", secs / 3600),
        _ => format!("{} days", secs / 86_400),
    }
}

fn service_names(services: Services) -> String {
    let names: Vec<&str> = services.iter().map(bridge_net::Service::as_str).collect();
    if names.is_empty() { "-".to_owned() } else { names.join(",") }
}

/// The text of `net watch-status` (at most 50 seals and 50 nodes listed).
fn watch_report(status: &bridge_node::WatchStatus, now: i64) -> String {
    use std::fmt::Write as _;
    const SHOWN: usize = 50;
    let rules = &status.rules;
    let mut out = String::new();
    let _ = writeln!(out, "Network {}, node {}", status.net, status.node);
    if status.watcher {
        let _ = writeln!(out, "Watcher: yes (active seal level ≥ 2 with service watch)");
    } else {
        let _ = writeln!(out, "Watcher: no (no active seal level ≥ 2 with service watch – nothing is checked)");
    }
    let _ = writeln!(
        out,
        "Rules: members after {}, probes every {}, observation {}, at least {} % passed, down after {} failures \
         in a row, seal {} (renewed with less than {} left), at most {} seals per day",
        duration(rules.member_age_ms()),
        duration(rules.probe_interval_ms()),
        duration(rules.node_observe_ms()),
        rules.success_pct,
        rules.fail_limit,
        duration(rules.seal_ms()),
        duration(rules.renew_ms()),
        rules.seals_per_day
    );
    let _ = writeln!(out, "Issued today: {} of {} seals", status.used_today, rules.seals_per_day);
    let _ = writeln!(out, "Level 1 seals of this watcher: {}", status.seals.len());
    for (subject, seal) in status.seals.iter().take(SHOWN) {
        let kind = if seal.card.is_some() { "node" } else { "member" };
        let _ = writeln!(
            out,
            "  {subject}  {kind}, services {}, expires in {}",
            service_names(seal.services),
            duration(seal.exp.saturating_sub(now))
        );
    }
    if status.seals.len() > SHOWN {
        let _ = writeln!(out, "  … and {} more", status.seals.len() - SHOWN);
    }
    let _ = writeln!(out, "Registered nodes: {}", status.nodes.len());
    for node in status.nodes.iter().take(SHOWN) {
        let since = node.since.map_or_else(
            || "not passed yet".to_owned(),
            |since| format!("observed for {}", duration(now.saturating_sub(since))),
        );
        let share = node.passed.saturating_mul(100).checked_div(node.probes).unwrap_or(0);
        let last = node
            .last_probe
            .map_or_else(|| "never".to_owned(), |at| format!("{} ago", duration(now.saturating_sub(at))));
        let _ = writeln!(
            out,
            "  {}  services {}, {since}, probes in the window {}/{} ({share} %), failures in a row {}, last probe {last}",
            node.node,
            service_names(node.services),
            node.passed,
            node.probes,
            node.fails
        );
    }
    if status.nodes.len() > SHOWN {
        let _ = writeln!(out, "  … and {} more", status.nodes.len() - SHOWN);
    }
    out
}

/// The change of `net rescue`: flags or a JSON file (not both).
fn rescue_change(flags: &Flags) -> Result<admin::RulesChange, String> {
    let by_flags = ["--witnesses", "--threshold", "--logs"].iter().any(|flag| flags.one(flag).is_some());
    let change = match flags.one("--file") {
        Some(_) if by_flags => return Err("either --file or --witnesses/--threshold/--logs".into()),
        Some(path) => {
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .and_then(|file| file.take(admin::MAX_RESCUE_FILE_BYTES as u64 + 1).read_to_end(&mut bytes))
                .map_err(|e| format!("--file {path}: {e}"))?;
            admin::RulesChange::from_json(&bytes)?
        }
        None => admin::RulesChange {
            logs: flags.one("--logs").map(admin::parse_ids).transpose()?,
            witnesses: flags.one("--witnesses").map(admin::parse_ids).transpose()?,
            witness_threshold: flags.one("--threshold").map(|_| flags.number("--threshold", 1)).transpose()?,
        },
    };
    if change.is_empty() {
        return Err(format!("net rescue: what should change? (--witnesses, --threshold, --logs or --file)\n{USAGE}"));
    }
    Ok(change)
}

/// The opened admin key of `data` if it is locked with a Bridge PIN (docs/11 §27.5): asks for the PIN once (read like
/// the 24 words - past std's buffer, hidden on a Unix terminal, visible on Windows). `None`: no PIN (or no admin key).
async fn opened_admin_key(data: &Path) -> Result<Option<AdminSecret>, String> {
    if !admin_pin::is_locked(data) {
        return Ok(None);
    }
    let prompt = if cfg!(windows) {
        "Bridge PIN of the admin key (visible while typing on Windows - nobody may watch):"
    } else {
        "Bridge PIN of the admin key (not shown):"
    };
    let line = secret::read_secret_line(prompt).await?;
    let pin = std::str::from_utf8(&line).map_err(|_| bridge_node::texts::t("pin.wrong").to_owned())?;
    admin_pin::unlock(data, pin).map(Some).map_err(|e| e.to_string())
}

/// Reads the 24 words (one line, at most 1 KiB; past std's stdin buffer, with the echo off on a Unix terminal - see
/// `secret`) and derives the master key. The words are never shown, stored or logged.
async fn read_master() -> Result<Identity, String> {
    let prompt = if cfg!(windows) {
        "Enter the 24 words of the master key (one line, then Enter):\n\
         (On Windows they are visible while typing - nobody may watch.)"
    } else {
        "Enter the 24 words of the master key (one line, then Enter; they are not shown):"
    };
    let line = secret::read_secret_line(prompt).await?;
    let text = std::str::from_utf8(&line).map_err(|_| "These are not valid 24 words.".to_owned())?;
    let words = Mnemonic::parse(text.trim()).map_err(|_| "These are not valid 24 words (checksum).".to_owned())?;
    words.to_identity().map_err(|e| e.to_string())
}

/// The `bridge-node` program with its arguments (without the program name): runs a node until Ctrl+C or one of the
/// `net`/`app` commands. Prints results and errors; returns the exit code.
pub async fn run_cli(args: Vec<String>) -> ExitCode {
    let mut args = args.into_iter().peekable();
    let result = if args.peek().map(String::as_str) == Some("app") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) => app_command(&command, &Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("name") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) => name_command(&command, &Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("plugin") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) => plugin_command(&command, &Flags(flags)),
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("ai") {
        args.next();
        match flags(args) {
            Ok(flags) => ai_command(&Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("agent") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) => agent_command(&command, &Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("backup") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) => backup_command(&command, &Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("release") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) => release_command(&command, &Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("blocklist") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) => blocklist_command(&command, &Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else if args.peek().map(String::as_str) == Some("net") {
        args.next();
        let command = args.next().unwrap_or_default();
        match flags(args) {
            Ok(flags) if command == "create" => create(&Flags(flags)),
            Ok(flags) if command == "watch-status" => watch_status(&Flags(flags)),
            Ok(flags) => admin_command(&command, &Flags(flags)).await,
            Err(message) => Err(message),
        }
    } else {
        match flags(args) {
            Ok(flags) => {
                run(&Flags(flags), async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
            }
            Err(message) => Err(message),
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) if is_info(&message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<Flags, String> {
        flags(list.iter().map(|text| (*text).to_owned())).map(Flags)
    }

    /// `--version` alone shows the version; with a value it is the flag of `plugin sign` or `blocklist publish`.
    #[test]
    fn version_shows_the_version_or_takes_a_value() -> Result<(), String> {
        for alone in [&["--version"][..], &["--version", "--data", "d"], &["--data", "d", "--version"]] {
            assert!(args(alone).is_err_and(|message| is_info(&message) && message.starts_with("bridge-node ")));
        }
        let signed = args(&["--key", "k.json", "--version", "2", "--name", "Counter"])?;
        assert_eq!((signed.one("--version"), signed.one("--name")), (Some("2"), Some("Counter")));
        assert_eq!(signed.number::<u64>("--version", 0)?, 2);
        // ATTACK: a value that is no number is refused by the command, not taken as "show the version".
        let bad = args(&["--version", "x"])?;
        assert!(bad.number::<u64>("--version", 0).is_err());
        Ok(())
    }

    #[test]
    fn lan_flag() -> Result<(), String> {
        let run = run_args(&args(&["--data", "d", "--lan", "7443"])?)?;
        let lan = run.config.lan.ok_or("no LAN config")?;
        assert_eq!(lan.listen, SocketAddr::from(([0, 0, 0, 0], 7443)));
        assert!(lan.announce && lan.discovery.is_on());
        let one = run_args(&args(&["--data", "d", "--lan", "192.168.1.20:7443"])?)?;
        assert_eq!(one.config.lan.map(|lan| lan.listen), Some(SocketAddr::from(([192, 168, 1, 20], 7443))));
        assert!(run_args(&args(&["--data", "d"])?)?.config.lan.is_none(), "LAN is off by default");
        for bad in ["0", "70000", "x", "1.2.3.4", "1.2.3.4:0", ""] {
            assert!(run_args(&args(&["--data", "d", "--lan", bad])?).is_err(), "{bad}");
        }
        Ok(())
    }

    /// Review 8: the join link can come from a file (no invite code in the process list); the peer address rule is
    /// public unless `any` is asked for.
    #[test]
    fn join_link_file_and_peer_addresses() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let net = bridge_core::Id::of_sign_key(&[1; 32]);
        let link = JoinLink {
            net: net.clone(),
            gateway: "https://pc.tail1.ts.net:8443/k".into(),
            code: Some("K7Q2-M9XA".into()),
            node: None,
            tls: None,
            head: None,
        };
        let file = dir.path().join("join-link.txt");
        std::fs::write(&file, format!("  {}\n", link.to_link())).map_err(|e| e.to_string())?;
        let path = file.display().to_string();
        let run = run_args(&args(&["--data", "d", "--join-net-file", &path])?)?;
        let network = run.config.network.ok_or("no network")?;
        assert_eq!((network.net, network.invite), (net, Some("K7Q2-M9XA".to_owned())));
        assert!(run_args(&args(&["--data", "d", "--join-net-file", &path, "--join-net", &link.to_link()])?).is_err());
        assert!(run_args(&args(&["--data", "d", "--join-net-file", "/does/not/exist"])?).is_err());
        std::fs::write(&file, "x".repeat(5000)).map_err(|e| e.to_string())?;
        assert!(run_args(&args(&["--data", "d", "--join-net-file", &path])?).is_err(), "too large");
        let rule = |extra: &[&str]| -> Result<PeerAddresses, String> {
            let mut list = vec!["--data", "d"];
            list.extend_from_slice(extra);
            Ok(run_args(&args(&list)?)?.config.peer_addresses)
        };
        assert_eq!(rule(&[])?, PeerAddresses::Public, "public by default");
        for value in ["public", "tailnet", "any"] {
            assert_eq!(rule(&["--peer-addresses", value])?.as_str(), value);
        }
        assert!(rule(&["--peer-addresses", "lan"]).is_err());
        let hosting = |extra: &[&str]| -> Result<HostApps, String> {
            let mut list = vec!["--data", "d"];
            list.extend_from_slice(extra);
            Ok(run_args(&args(&list)?)?.config.host_apps)
        };
        assert_eq!(hosting(&[])?, HostApps::Asked, "asked by default");
        assert_eq!(hosting(&["--host-apps", "anyone"])?, HostApps::Anyone);
        assert!(hosting(&["--host-apps", "all"]).is_err());
        Ok(())
    }

    #[test]
    fn standalone_blobs_flag() -> Result<(), String> {
        assert_eq!(run_args(&args(&["--data", "d"])?)?.config.limits.standalone_blobs, None, "off by default");
        let on = run_args(&args(&["--data", "d", "--standalone-blobs", "1024"])?)?;
        assert_eq!(on.config.limits.standalone_blobs, Some(1 << 30));
        for bad in ["0", "-1", "x", "99999999999999999", "20481"] {
            assert!(run_args(&args(&["--data", "d", "--standalone-blobs", bad])?).is_err(), "{bad}");
        }
        Ok(())
    }

    /// docs/09 §4a: how much the node gives the network - at least 2 GiB, so whole shards fit.
    #[test]
    fn storage_flag() -> Result<(), String> {
        let default = run_args(&args(&["--data", "d"])?)?.config.limits.blobs.max_node_bytes;
        assert_eq!(default, 20 << 30, "20 GiB as before");
        let set = run_args(&args(&["--data", "d", "--storage-gib", "50"])?)?;
        assert_eq!(set.config.limits.blobs.max_node_bytes, 50 << 30);
        assert_eq!(
            run_args(&args(&["--data", "d", "--storage-gib", "2"])?)?.config.limits.blobs.max_node_bytes,
            2 << 30
        );
        for bad in ["0", "1", "-5", "x", "65537", "99999999999999999999"] {
            let error = run_args(&args(&["--data", "d", "--storage-gib", bad])?).err().unwrap_or_default();
            assert!(error.contains("--storage-gib"), "{bad}: {error}");
        }
        // The standalone switch stays below the node total.
        let both = run_args(&args(&["--data", "d", "--storage-gib", "2", "--standalone-blobs", "1024"])?)?;
        assert_eq!(both.config.limits.standalone_blobs, Some(1 << 30));
        assert!(run_args(&args(&["--data", "d", "--storage-gib", "2", "--standalone-blobs", "4096"])?).is_err());
        Ok(())
    }

    #[test]
    fn probe_flag() -> Result<(), String> {
        assert_eq!(run_args(&args(&["--data", "d"])?)?.config.probe, None, "off by default");
        let web = run_args(&args(&["--data", "d", "--probe", "web"])?)?;
        assert_eq!(web.config.probe, Some(Services::of(&[bridge_net::Service::Web])));
        assert_eq!(run_args(&args(&["--data", "d", "--probe", "-"])?)?.config.probe, Some(Services::NONE));
        let both = run_args(&args(&["--data", "d", "--probe", "storage,compute"])?)?;
        assert_eq!(
            both.config.probe,
            Some(Services::of(&[bridge_net::Service::Storage, bridge_net::Service::Compute]))
        );
        for bad in ["gateway", "web,watch", "names", "", "x"] {
            assert!(run_args(&args(&["--data", "d", "--probe", bad])?).is_err(), "{bad}");
        }
        Ok(())
    }

    /// Review 9: `--reader tailnet` and the loopback listener for the own browser (`--reader-listen`, loopback only).
    #[test]
    fn reader_flags() -> Result<(), String> {
        let config = run_args(&args(&["--data", "d"])?)?.config;
        assert_eq!((config.reader.access, config.reader_listen), (ReaderAccess::Local, None), "defaults");
        let tailnet = run_args(&args(&["--data", "d", "--reader", "tailnet"])?)?.config;
        assert_eq!(tailnet.reader.access, ReaderAccess::Tailnet);
        let local = run_args(&args(&["--data", "d", "--reader-listen", "7500"])?)?.config;
        assert_eq!(local.reader_listen, Some(SocketAddr::from(([127, 0, 0, 1], 7500))));
        let v6 = run_args(&args(&["--data", "d", "--reader-listen", "[::1]:7501"])?)?.config;
        assert_eq!(v6.reader_listen.map(|addr| addr.port()), Some(7501));
        for bad in ["0.0.0.0:7500", "192.168.1.2:7500", "100.64.0.1:7500", "127.0.0.1:0", "0", "x"] {
            assert!(run_args(&args(&["--data", "d", "--reader-listen", bad])?).is_err(), "{bad}");
        }
        assert!(run_args(&args(&["--data", "d", "--reader", "all"])?).is_err());
        Ok(())
    }

    #[test]
    fn watch_report_in_english() {
        assert_eq!(duration(90_000), "90 s");
        assert_eq!(duration(600_000), "10 min");
        assert_eq!(duration(3 * 3_600_000), "3 h");
        assert_eq!(duration(30 * 86_400_000), "30 days");
        let id = Id::of_sign_key(&[1; 32]);
        let status = bridge_node::WatchStatus {
            net: id.clone(),
            node: id.clone(),
            watcher: true,
            rules: bridge_net::WatchRules::default(),
            used_today: 3,
            seals: Vec::new(),
            nodes: vec![bridge_node::WatchedNode {
                node: id,
                services: Services::of(&[bridge_net::Service::Web]),
                expires: 10_000_000,
                since: Some(0),
                fails: 1,
                last_probe: Some(60_000),
                probes: 10,
                passed: 9,
            }],
        };
        let text = watch_report(&status, 120_000);
        assert!(text.contains("Watcher: yes"), "{text}");
        assert!(text.contains("Issued today: 3 of 1000 seals"), "{text}");
        assert!(text.contains("probes in the window 9/10 (90 %)"), "{text}");
        assert!(text.contains("members after 7 days"), "{text}");
    }

    #[test]
    fn rescue_flags() -> Result<(), String> {
        let a = Id::of_sign_key(&[1; 32]);
        let change = rescue_change(&args(&["--data", "d", "--witnesses", a.as_str(), "--threshold", "1"])?)?;
        assert_eq!((change.witnesses, change.witness_threshold, change.logs), (Some(vec![a.clone()]), Some(1), None));
        assert!(rescue_change(&args(&["--data", "d"])?).is_err(), "nothing to change");
        assert!(rescue_change(&args(&["--data", "d", "--file", "x.json", "--witnesses", a.as_str()])?).is_err());
        assert!(rescue_change(&args(&["--data", "d", "--witnesses", "kaputt"])?).is_err());
        assert!(rescue_change(&args(&["--data", "d", "--threshold", "zwei"])?).is_err());
        Ok(())
    }

    #[test]
    fn join_link_with_lan_pin() -> Result<(), String> {
        let net = Id::of_sign_key(&[1; 32]);
        let node = Id::of_sign_key(&[2; 32]);
        let link = JoinLink {
            net: net.clone(),
            gateway: "https://a.example".into(),
            code: None,
            node: Some(node.clone()),
            tls: Some([3; 32]),
            head: None,
        };
        let run = run_args(&args(&["--data", "d", "--lan", "7443", "--join-net", &link.to_link()])?)?;
        let network = run.config.network.ok_or("no network")?;
        assert_eq!(network.bootstrap, vec!["https://a.example".to_owned()]);
        assert_eq!(network.lan_bootstrap, Some(bridge_node::LanPin { node, tls: [3; 32] }));
        assert_eq!(network.anchor, None, "a link without head has no anchor");
        Ok(())
    }

    /// Teil 37: `--join-net` takes the join anchor of the link into the membership; a broken anchor stops the start.
    #[test]
    fn join_link_with_anchor() -> Result<(), String> {
        let anchor = bridge_core::LogAnchor { size: 7, root: [5; 32] };
        let link = JoinLink {
            net: Id::of_sign_key(&[1; 32]),
            gateway: "https://a.example".into(),
            code: None,
            node: None,
            tls: None,
            head: Some(anchor),
        };
        let run = run_args(&args(&["--data", "d", "--join-net", &link.to_link()])?)?;
        assert_eq!(run.config.network.ok_or("no network")?.anchor, Some(anchor));
        let broken = format!("{}&head=0.{}", JoinLink { head: None, ..link }.to_link(), "A".repeat(43));
        assert!(run_args(&args(&["--data", "d", "--join-net", &broken])?).is_err(), "size 0 is no anchor");
        Ok(())
    }
}
