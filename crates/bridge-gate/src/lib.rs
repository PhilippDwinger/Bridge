//! # bridge-gate – the gate (docs/11 §3, ADR 0025)
//!
//! One local entrance for all public networks of a PC. Tailscale Funnel sends `/bridge4` here; the gate hands
//! `/<netz>/…` to that network's node on `127.0.0.1` - nothing else, never a general proxy.
//!
//! - **Own process** (`bridgecontroll gate`), no keys, no sessions of the UI: the Internet never reaches the process
//!   that holds them (Z1, compartments).
//! - **Routes** only from the file BridgeControll writes ([`Routes`]); targets only `127.0.0.1:<port>`. A changed file
//!   is taken within half a second, without a restart (running requests keep their routes).
//! - **Paths** are checked before routing ([`decide`]): `..`, encoded slashes, odd characters → `400`.
//! - **Headers**: hop-by-hop headers and every forwarding header of the caller are dropped; the gate sets
//!   `X-Forwarded-For` (the last entry Tailscale appended, else the caller), `X-Forwarded-Proto: https` and `Host`.
//! - **Limits**: [`Limits`] - connections, requests per client address at once, header time and size, body size.
//!   Answers are streamed through (app files, long polls); their time limits are the node's (docs/04 §7).
#![forbid(unsafe_code)]

mod proxy;
pub mod route;
mod texts;

pub use proxy::{Limits, SharedRoutes, serve, serve_shared};
pub use route::{Bridge3Route, Decision, Route, Routes, Site, decide};

use std::net::SocketAddr;
use std::path::PathBuf;

/// Usage of the gate's command line.
pub const USAGE: &str = "Usage: bridgecontroll gate [--supervised] --listen 127.0.0.1:<port> --routes <file>";

/// The gate's command line (after `gate`, without `--supervised`): `--listen 127.0.0.1:<port> --routes <file>`.
///
/// # Errors
/// Unknown or missing flags, a listen address that is not loopback.
pub fn args(args: &[String]) -> Result<(SocketAddr, PathBuf), String> {
    let (mut listen, mut routes) = (None, None);
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let value = iter.next().ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))?;
        match flag.as_str() {
            "--listen" => {
                listen =
                    Some(value.parse::<SocketAddr>().map_err(|_| format!("--listen: e.g. 127.0.0.1:7390\n{USAGE}"))?)
            }
            "--routes" => routes = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown: {flag}\n{USAGE}")),
        }
    }
    let listen = listen.ok_or_else(|| format!("--listen is missing\n{USAGE}"))?;
    if !listen.ip().is_loopback() {
        return Err("--listen: only a loopback address (127.0.0.1) - the gate stands only behind Tailscale".into());
    }
    Ok((listen, routes.ok_or_else(|| format!("--routes is missing\n{USAGE}"))?))
}

/// How often the gate looks at its route file.
pub const RELOAD_EVERY: std::time::Duration = std::time::Duration::from_millis(500);
/// Largest route file read.
const MAX_ROUTES_FILE: u64 = 1024 * 1024;

/// Runs the gate (see [`args`]) until `shutdown` completes: reads the routes, listens, serves - and takes a changed
/// route file without a restart (BridgeControll writes it whole, by renaming). A file that does not parse changes
/// nothing (the gate keeps its routes and says so in its log).
///
/// # Errors
/// Bad arguments, an unreadable route file at the start, a port in use.
pub async fn run(arguments: &[String], shutdown: impl std::future::Future<Output = ()>) -> Result<(), String> {
    let (listen, file) = args(arguments)?;
    let mut seen = read_file(&file)?;
    let routes = Routes::parse(&seen)?;
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| format!("{listen}: {e}"))?;
    tracing::info!(%listen, routes = routes.all().len(), "Gate running");
    let shared = SharedRoutes::new(routes);
    let watched = shared.clone();
    let watcher = tokio::spawn(async move {
        loop {
            tokio::time::sleep(RELOAD_EVERY).await;
            let Ok(now) = read_file(&file) else { continue };
            if now == seen {
                continue;
            }
            match Routes::parse(&now) {
                Ok(routes) => {
                    let sites: usize = routes.all().iter().map(|route| route.sites.len()).sum();
                    tracing::info!(routes = routes.all().len(), sites, "Gate: routes reloaded");
                    watched.set(routes);
                }
                Err(error) => tracing::warn!(%error, "Gate: routes file not readable - the old routes stay"),
            }
            seen = now;
        }
    });
    serve_shared(listener, shared, Limits::default(), shutdown).await;
    watcher.abort();
    Ok(())
}

/// The route file's bytes (at most [`MAX_ROUTES_FILE`]). A change is told by the content: size and modification time
/// are not enough - a file renamed into place within the same clock tick as the last one keeps both (seen in CI).
fn read_file(file: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let opened = std::fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut bytes = Vec::new();
    opened.take(MAX_ROUTES_FILE + 1).read_to_end(&mut bytes).map_err(|e| format!("{}: {e}", file.display()))?;
    if bytes.len() as u64 > MAX_ROUTES_FILE {
        return Err(format!("{}: too large", file.display()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn command_line() -> Result<(), String> {
        let (listen, routes) = args(&strings(&["--listen", "127.0.0.1:7390", "--routes", "r.json"]))?;
        assert_eq!((listen.port(), routes), (7390, PathBuf::from("r.json")));
        for bad in [
            &["--listen", "0.0.0.0:7390", "--routes", "r.json"][..],
            &["--listen", "127.0.0.1:7390"],
            &["--routes", "r.json"],
            &["--listen"],
            &["--x", "1"],
        ] {
            assert!(args(&strings(bad)).is_err(), "{bad:?}");
        }
        Ok(())
    }
}
