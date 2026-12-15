//! "Website hochladen" in the owner dashboard (docs/07 §8a, ADR 0017 Nachtrag 4): a folder of this PC becomes a Bridge
//! app - the same library functions as `bridge-node app create|publish` ([`bridge_node_cli::apps`]), run in the owner
//! node's folder. User-facing texts are German.
//!
//! - The folder is checked first, counted exactly like the upload counts it (no symbolic links, at most 16 levels,
//!   10,000 files, 4 GiB, names after docs/07 §3, the start file present). Nothing is read but names and sizes - and
//!   the first bytes of a `.json` file below a folder `apps` (is it an app key?).
//! - **Never publish keys**: a folder inside BridgeControll's app folder or containing it (both resolved) is refused,
//!   and so is any folder with a key file of a node folder, a protected secret file (ADR 0040) or an app key
//!   anywhere below it.
//! - The owner node hosts: without a `web` seal it is sealed again (level 3, its services + `web`, its own card). The
//!   member key of this PC gets level 2 first (like for names), so the site shows in the safe search.
//! - A member's node (docs/07 §11.4) hosts the websites of its keeper (the member key in its folder): no admin key,
//!   nothing sealed here - the node needs its `web` seal from a watcher or the owner, the keeper the level the network
//!   asks. Addresses and co-hosts for members come with step 2b.
//! - **Renewal** (docs/07 §9): every few hours each running node of this PC renews the websites in its folder whose
//!   version ends within two months (`app renew`): same files and hosts, valid for a year again.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bridge_core::Id;
use bridge_core::app::{
    MAX_APP_BYTES, MAX_APP_DESCRIPTION_CHARS, MAX_APP_FILES, MAX_APP_HOSTS, MAX_APP_NAME_CHARS, check_path,
};
use bridge_net::names::check_name;
use bridge_net::statements::check_text;
use bridge_net::{Service, Services, is_web_host};
use bridge_node::admin::{ADMIN_KEY_FILE, AdminClient, At, YEAR_MS};
use bridge_node::keyfile::{KEY_FILE, TLS_FILE};
use bridge_node_cli::apps::{APPS_DIR, OWNER_KEY_FILE};
use bridge_node_cli::backup::BACKUP_APP_KEY;
use serde_json::{Map, Value, json};

use crate::browser::reader_origin;
use crate::config::{NodeEntry, NodeRole};
use crate::ops::{admin_client, entry_of, patient};
use crate::supervisor::RunState;
use crate::texts;
use crate::{App, now_ms};

/// First renewal round after the start (docs/07 §9): the nodes are up by then.
const RENEW_FIRST: Duration = Duration::from_secs(10 * 60);
/// Then every 6 hours: a version is due two months before its end, so BridgeControll running now and then is enough.
const RENEW_EVERY: Duration = Duration::from_secs(6 * 3600);

/// Renews, now and then, the websites of every running node of this PC whose version ends soon.
pub async fn renew_rounds(app: Arc<App>) {
    tokio::time::sleep(RENEW_FIRST).await;
    loop {
        renew_all(&app).await;
        tokio::time::sleep(RENEW_EVERY).await;
    }
}

/// Most renewal problems kept (one per website; beyond, the oldest information goes).
const MAX_RENEW_ERRORS: usize = 4096;

/// The last renewal problem per website (app ID → why), shown at its row in the dashboards until a round renews it or
/// finds it not due.
#[derive(Default)]
pub struct RenewErrors(std::sync::Mutex<std::collections::BTreeMap<String, String>>);

impl RenewErrors {
    fn map(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<String, String>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps the problem of `app` (or forgets it with `None`).
    pub fn set(&self, app: &str, error: Option<String>) {
        let mut map = self.map();
        match error {
            Some(error) => {
                if !map.contains_key(app) && map.len() >= MAX_RENEW_ERRORS {
                    map.clear();
                }
                map.insert(app.to_owned(), error);
            }
            None => {
                map.remove(app);
            }
        }
    }

    /// The problem of `app`, if the last round had one.
    #[must_use]
    pub fn get(&self, app: &str) -> Option<String> {
        self.map().get(app).cloned()
    }

    /// Adds `"renew_error"` to every row of a dashboard's `app_keys` (`null` without a problem).
    pub fn annotate(&self, keys: &mut [Value]) {
        for key in keys {
            let error = key.get("id").and_then(Value::as_str).and_then(|id| self.get(id));
            if let Some(row) = key.as_object_mut() {
                row.insert("renew_error".into(), json!(error));
            }
        }
    }
}

/// One round of [`renew_rounds`]: every running node, every app key in its folder (`app renew`). Returns how many
/// versions were renewed; problems are logged, shown at the website in the dashboards and tried again next round.
pub async fn renew_all(app: &App) -> usize {
    let nodes: Vec<NodeEntry> = app.config.lock().await.nodes.clone();
    let mut renewed = 0;
    for entry in nodes {
        if app.supervisor.status(&entry.id).state != RunState::Running {
            continue;
        }
        let dir = app.node_dir(&entry);
        let folder = dir.clone();
        let Ok(Ok(sites)) = tokio::task::spawn_blocking(move || {
            bridge_node_cli::apps::list(&folder, bridge_node_cli::apps::MAX_LISTED)
        })
        .await
        else {
            continue;
        };
        // The owner node's websites need its admin key: locked with the Bridge PIN, they wait (docs/11 §27.4).
        let key = match crate::pin::key_for(app, &entry) {
            Ok(key) => key,
            Err(error) => {
                for (site, _) in &sites {
                    app.renew_errors.set(site.as_str(), Some(crate::pin::readable(&error)));
                }
                continue;
            }
        };
        let url = entry.local_url();
        for (site, name) in sites {
            match bridge_node_cli::apps::renew(&dir, &site, At { url: Some(&url), key: key.as_ref() }).await {
                Ok(Some(done)) => {
                    renewed += 1;
                    app.renew_errors.set(site.as_str(), None);
                    tracing::info!(node = %entry.id, app = %site, %name, version = done.version, "website renewed");
                }
                Ok(None) => app.renew_errors.set(site.as_str(), None),
                Err(error) => {
                    tracing::warn!(node = %entry.id, app = %site, %name, %error, "website not renewed");
                    app.renew_errors.set(site.as_str(), Some(error));
                }
            }
        }
    }
    renewed
}

/// Longest folder path accepted.
pub const MAX_FOLDER_CHARS: usize = 1024;
/// Deepest folder level below the chosen one (like the upload).
const MAX_DEPTH: usize = 16;
/// Most directory entries looked at in one check (files and folders) - a folder of millions is refused, not walked.
const MAX_ENTRIES: usize = 4 * MAX_APP_FILES;
/// Names of disallowed files shown.
const MAX_BAD_SHOWN: usize = 5;
/// Files that hold secret keys of a node folder: a folder with one of them anywhere below is never published.
pub const KEY_FILES: [&str; 5] = [ADMIN_KEY_FILE, OWNER_KEY_FILE, KEY_FILE, TLS_FILE, BACKUP_APP_KEY];
/// Bytes read of a `.json` to see whether it is a protected secret file (ADR 0040) or, below a folder `apps`, an app
/// key.
const KEY_SNIFF_BYTES: usize = 512;
/// How long a fresh seal of the owner node may take until its log counts it.
const SEAL_WAIT: Duration = Duration::from_secs(20);

fn text<'a>(body: &'a Map<String, Value>, name: &str) -> &'a str {
    body.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// The folder from the field: trimmed, without the quotes of Explorer's "Als Pfad kopieren", absolute.
pub fn folder_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    let unquoted = trimmed.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap_or(trimmed).trim();
    if unquoted.is_empty() {
        return Err(texts::t("site.folder_missing").into());
    }
    if unquoted.chars().count() > MAX_FOLDER_CHARS || unquoted.chars().any(char::is_control) {
        return Err(texts::t("site.folder_size").into());
    }
    let path = PathBuf::from(unquoted);
    if !path.is_absolute() {
        return Err(texts::t("site.folder_full").into());
    }
    Ok(path)
}

/// The start file: `index.html` unless given; a path after docs/07 §3.
fn start_file(body: &Map<String, Value>) -> Result<String, String> {
    let start = match text(body, "entry").trim() {
        "" => "index.html",
        other => other,
    };
    check_path(start).map_err(|_| texts::t("site.bad_start").to_owned())?;
    Ok(start.to_owned())
}

/// The folder resolved, if it may be published at all: it exists, is a folder, and is neither inside BridgeControll's
/// app folder (keys of every node) nor contains it.
pub fn guard(folder: &Path, app_dir: &Path) -> Result<PathBuf, String> {
    let resolved = std::fs::canonicalize(folder)
        .map_err(|_| texts::fill("site.no_folder", &[("path", &folder.display().to_string())]))?;
    if !resolved.is_dir() {
        return Err(texts::fill("site.not_folder", &[("path", &folder.display().to_string())]));
    }
    // The app folder exists while the app runs; if it cannot be resolved, its path as given is compared.
    let app_dir = std::fs::canonicalize(app_dir).unwrap_or_else(|_| app_dir.to_path_buf());
    if resolved.starts_with(&app_dir) || app_dir.starts_with(&resolved) {
        return Err(texts::t("site.key_folder").into());
    }
    Ok(resolved)
}

/// What a folder holds, counted like the upload counts it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FolderInfo {
    /// Regular files (symbolic links are skipped).
    pub files: usize,
    /// Their size together.
    pub bytes: u64,
    /// The start file is there.
    pub entry: bool,
    /// The first file paths that are not allowed (docs/07 §3).
    pub bad: Vec<String>,
    /// How many are not allowed.
    pub bad_total: usize,
    /// A key file below the folder (its path) - never published.
    pub key: Option<String>,
}

impl FolderInfo {
    /// What stops an upload (German, most important first). Empty: the folder may go.
    #[must_use]
    pub fn problems(&self, start: &str) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(key) = &self.key {
            problems.push(texts::fill("site.key_file", &[("key", &key.to_string())]));
        }
        if self.files == 0 {
            problems.push(texts::t("site.empty").into());
        } else if !self.entry {
            problems.push(texts::fill("site.start_missing", &[("start", start)]));
        }
        if self.bad_total > 0 {
            let more = if self.bad_total > self.bad.len() { " …" } else { "" };
            problems.push(texts::fill(
                "site.bad_names",
                &[("count", &self.bad_total.to_string()), ("names", &self.bad.join(", ")), ("more", more)],
            ));
        }
        if self.bytes > MAX_APP_BYTES {
            problems.push(texts::t("site.too_big").into());
        }
        problems
    }
}

/// Walks the (resolved) folder: files, size, start file, disallowed names, key files. Bounded: at most
/// [`MAX_ENTRIES`] entries, [`MAX_APP_FILES`] files, [`MAX_DEPTH`] levels - more is an error, not a long walk.
pub fn scan(folder: &Path, start: &str) -> Result<FolderInfo, String> {
    fn walk(
        dir: &Path,
        prefix: &str,
        depth: usize,
        seen: &mut usize,
        info: &mut FolderInfo,
        start: &str,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(texts::fill("site.too_deep", &[("max", &MAX_DEPTH.to_string()), ("path", prefix)]));
        }
        let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            *seen += 1;
            if *seen > MAX_ENTRIES {
                return Err(texts::fill("site.too_many_entries", &[("max", &MAX_ENTRIES.to_string())]));
            }
            let kind = entry.file_type().map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            if kind.is_symlink() {
                continue; // the upload never follows links out of the folder
            }
            if kind.is_dir() {
                walk(&entry.path(), &path, depth + 1, seen, info, start)?;
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            info.files += 1;
            if info.files > MAX_APP_FILES {
                return Err(texts::t("site.too_many_files").into());
            }
            info.bytes = info.bytes.saturating_add(entry.metadata().map(|meta| meta.len()).unwrap_or(0));
            if path == start {
                info.entry = true;
            }
            if check_path(&path).is_err() {
                info.bad_total += 1;
                if info.bad.len() < MAX_BAD_SHOWN {
                    info.bad.push(path.clone());
                }
            }
            if info.key.is_none() && is_key_file(&entry.path(), &name, prefix) {
                info.key = Some(path);
            }
        }
        Ok(())
    }
    let mut info = FolderInfo::default();
    let mut seen = 0;
    walk(folder, "", 0, &mut seen, &mut info, start)?;
    Ok(info)
}

/// A node key file by name, a protected secret file anywhere (`"t":"protected"` in its first bytes, ADR 0040) or an
/// app key (`apps/<id>.json` with `"t":"app-key"` in its first bytes).
fn is_key_file(path: &Path, name: &str, parent: &str) -> bool {
    if KEY_FILES.iter().any(|key| name.eq_ignore_ascii_case(key)) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".json") && !lower.ends_with(".pem") {
        return false;
    }
    let mut head = vec![0u8; KEY_SNIFF_BYTES];
    let read = std::fs::File::open(path).and_then(|mut file| file.read(&mut head)).unwrap_or(0);
    let head = String::from_utf8_lossy(&head[..read]).replace(char::is_whitespace, "");
    let in_apps = parent.rsplit('/').next().is_some_and(|last| last.eq_ignore_ascii_case(APPS_DIR));
    head.contains("\"t\":\"protected\"") || (in_apps && head.contains("\"t\":\"app-key\""))
}

/// The folder as JSON for the dialog.
fn folder_json(info: &FolderInfo, start: &str) -> Value {
    let problems = info.problems(start);
    json!({
        "ok": problems.is_empty(),
        "files": info.files,
        "bytes": info.bytes,
        "entry": info.entry,
        "bad": info.bad,
        "bad_total": info.bad_total,
        "problems": problems,
    })
}

/// Checks the folder of `body` (`folder`, `entry`) off the async threads.
async fn checked_folder(app: &App, body: &Map<String, Value>) -> Result<(PathBuf, FolderInfo, String), String> {
    let start = start_file(body)?;
    let folder = folder_path(text(body, "folder"))?;
    let app_dir = app.options.app_dir.clone();
    let start_name = start.clone();
    let (resolved, info) = tokio::task::spawn_blocking(move || {
        let resolved = guard(&folder, &app_dir)?;
        let info = scan(&resolved, &start_name)?;
        Ok::<_, String>((resolved, info))
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok((resolved, info, start))
}

/// Whether the websites of this node's folder may be published from here: the owner node (its admin key) or a member's
/// node (its keeper's websites, docs/07 §11.4).
pub(crate) fn publisher(app: &App, entry: &NodeEntry) -> Result<(), String> {
    match entry.role {
        NodeRole::Owner => admin_client(app, entry).map(|_| ()),
        NodeRole::Member => Ok(()),
    }
}

/// Who moderates the entries of a website of this node's folder: the admin key at the owner node, the keeper (the
/// app's owner) at a member's node - its node must be running (network and node ID from its status).
pub(crate) async fn moderator(app: &App, entry: &NodeEntry) -> Result<AdminClient, String> {
    if entry.role == NodeRole::Owner {
        return admin_client(app, entry);
    }
    let (net, node) = net_and_node(app, entry).await?;
    let dir = app.node_dir(entry);
    let keeper = tokio::task::spawn_blocking(move || bridge_node::keyfile::load_existing(&dir.join(OWNER_KEY_FILE)))
        .await
        .map_err(|e| e.to_string())??
        .ok_or(texts::t("site.member_no_key"))?;
    AdminClient::signer(keeper, &entry.local_url(), &net, &node)
}

/// The network and the ID of the node `entry`, as its poller sees them.
async fn net_and_node(app: &App, entry: &NodeEntry) -> Result<(Id, Id), String> {
    let cache = app.poller.cache(&entry.id);
    let cache = cache.read().await;
    let net = cache.net.as_ref().map(|view| view.net.clone());
    let node = cache.info.as_ref().map(|info| info.card.id().clone());
    net.zip(node).ok_or_else(|| texts::t("browser.loading").to_owned())
}

/// Access to the node `entry` signed with its own key (docs/07 §11.6): what a node hosts is decided by whoever has its
/// folder - BridgeControll on this PC.
async fn node_decider(app: &App, entry: &NodeEntry) -> Result<AdminClient, String> {
    let (net, node) = net_and_node(app, entry).await?;
    let path = app.node_dir(entry).join(KEY_FILE);
    let key = tokio::task::spawn_blocking(move || bridge_node::keyfile::load_existing(&path))
        .await
        .map_err(|e| e.to_string())??
        .ok_or(texts::t("hosting.no_key"))?;
    if key.id() != &node {
        return Err(texts::t("hosting.no_key").into());
    }
    AdminClient::signer(key, &entry.local_url(), &net, &node)
}

/// The app named in `body`.
fn app_in(body: &Map<String, Value>) -> Result<Id, String> {
    Id::parse(text(body, "app").trim()).map_err(|_| texts::t("site.no_app_id").to_owned())
}

/// `POST /api/nodes/<id>/hosting` `{"app","do":"accept"|"decline"|"leave"}` (docs/07 §11.6, confirmed by the system
/// layer): a hosting request at this node accepted or declined, or an app of another owner left.
pub async fn hosting(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let app_id = app_in(body)?;
    let action = text(body, "do");
    if !["accept", "decline", "leave"].contains(&action) {
        return Err(texts::t("hosting.bad_action").into());
    }
    let answer = node_decider(app, &entry).await?.hosting(&app_id, action).await?;
    Ok(json!({"ok": true, "state": answer["state"], "active": answer["active"]}))
}

/// `POST /api/nodes/<id>/app-host-states` `{"app"}`: the state of an app at each of its hosts, asked by this node
/// (it hosts the app) - for the hosts dialog.
pub async fn host_states(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let app_id = app_in(body)?;
    let answer = node_decider(app, &entry).await?.app_host_states(&app_id).await?;
    Ok(json!({"ok": true, "hosts": answer["hosts"]}))
}

/// `POST /api/nodes/<id>/site-check` `{"folder","entry"?}`: what the folder holds and what stops an upload.
pub async fn check(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    publisher(app, &entry)?;
    let (_, info, start) = checked_folder(app, body).await?;
    Ok(folder_json(&info, &start))
}

/// Makes the owner node a web host if it is none: sealed again with level 3, its services + `web` and its own card,
/// then waits until its log counts the seal. Returns whether it sealed.
async fn web_host_ready(entry: &NodeEntry, admin: &AdminClient) -> Result<bool, String> {
    let node = admin.node_id().clone();
    let (_, state) = patient(|| admin.load_state()).await?;
    if is_web_host(&state, &node, now_ms()) {
        return Ok(false);
    }
    let services = state.services(&node, now_ms()).union(Services::of(&[Service::Web]));
    let local = entry.local_url();
    let card = patient(|| admin.fetch_node_card(&local)).await?;
    patient(|| admin.seal_card(card.clone(), &node, 3, services)).await?;
    let deadline = tokio::time::Instant::now() + SEAL_WAIT;
    loop {
        let (_, state) = patient(|| admin.load_state()).await?;
        if is_web_host(&state, &node, now_ms()) {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(texts::t("site.seal_pending").into());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// `POST /api/nodes/<id>/site-publish` `{"folder","name"|"app","entry"?,"description"?,"address"?}`: a new app from
/// the folder (`name`) or a new version of an app of the owner folder (`app`); optionally a name for it.
pub async fn publish(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let checked = checked_request(app, id, body).await?;
    let (folder, info, start) = checked_folder(app, body).await?;
    if let Some(problem) = info.problems(&start).into_iter().next() {
        return Err(problem);
    }
    publish_folder(app, id, checked, &folder, &info, &start).await
}

/// What a publish request names besides the folder, checked: description, address, existing app or new name.
pub(crate) struct Checked {
    description: String,
    address: String,
    existing: Option<Id>,
    name: String,
}

/// Checks the inputs of a publish request (`description`, `address`, `app` of the owner folder, else `name`) -
/// nothing changes in the network for a form with a mistake.
pub(crate) async fn checked_request(app: &App, id: &str, body: &Map<String, Value>) -> Result<Checked, String> {
    let entry = entry_of(app, id).await?;
    publisher(app, &entry)?;
    let dir = app.node_dir(&entry);
    let description = text(body, "description").trim().to_owned();
    check_text(&description, 0, MAX_APP_DESCRIPTION_CHARS, false, "description")
        .map_err(|_| texts::t("site.description_size").to_owned())?;
    let address = text(body, "address").trim().to_ascii_lowercase();
    if !address.is_empty() {
        check_name(&address).map_err(|_| texts::t("site.bad_address").to_owned())?;
    }
    let existing = match text(body, "app").trim() {
        "" => None,
        raw => {
            let app_id = Id::parse(raw).map_err(|_| texts::t("site.no_app_id").to_owned())?;
            let keys = crate::moderation::app_keys(&dir).await;
            if !keys.iter().any(|key| key["id"] == json!(app_id.as_str())) {
                return Err(texts::t("names.app_key_missing").into());
            }
            Some(app_id)
        }
    };
    let name = text(body, "name").trim().to_owned();
    if existing.is_none() {
        let count = name.chars().count();
        if count == 0 || count > MAX_APP_NAME_CHARS || name.chars().any(char::is_control) {
            return Err(texts::fill("site.name_size", &[("max", &MAX_APP_NAME_CHARS.to_string())]));
        }
    }
    Ok(Checked { description, address, existing, name })
}

/// The network side of a publish: member key level 2, the owner node a web host, then the app key, the upload of
/// `folder` (start file `start`) and the address.
pub(crate) async fn publish_folder(
    app: &App,
    id: &str,
    checked: Checked,
    folder: &Path,
    info: &FolderInfo,
    start: &str,
) -> Result<Value, String> {
    let Checked { description, address, existing, name } = checked;
    let entry = entry_of(app, id).await?;
    let dir = app.node_dir(&entry);
    // The owner node makes itself a host; a member's node needs its seal from a watcher or the owner (the library
    // explains what is missing).
    let resealed = if entry.role == NodeRole::Owner {
        let admin = admin_client(app, &entry)?;
        crate::moderation::operator_ready(app, &entry, &admin).await?;
        web_host_ready(&entry, &admin).await?
    } else {
        crate::ops::member_ready(app, &entry).await?;
        false
    };
    let (app_id, new) = match existing {
        Some(app_id) => (app_id, false),
        None => {
            let (key_dir, key_name) = (dir.clone(), name.clone());
            let created = tokio::task::spawn_blocking(move || bridge_node_cli::apps::create(&key_dir, &key_name))
                .await
                .map_err(|e| e.to_string())??;
            (created, true)
        }
    };
    let url = entry.local_url();
    let described = (!description.is_empty()).then_some(description.as_str());
    let key = crate::pin::key_for(app, &entry)?;
    let at = At { url: Some(&url), key: key.as_ref() };
    let done =
        patient(|| bridge_node_cli::apps::publish(&dir, &app_id, folder, Vec::new(), Some(start), described, at))
            .await
            .map_err(
                |error| {
                    if new { texts::fill("site.created_retry", &[("error", &error.to_string())]) } else { error }
                },
            )?;

    // The address: a name for the app, like "Name anmelden". The site is published either way.
    let (mut registered, mut address_error) = (Value::Null, Value::Null);
    if !address.is_empty() {
        let mut request = Map::new();
        request.insert("name".into(), json!(address));
        request.insert("target".into(), json!("app"));
        request.insert("app".into(), json!(app_id.as_str()));
        let short: String = description.chars().take(200).collect();
        request.insert("description".into(), json!(short));
        match crate::moderation::register_name(app, id, &request).await {
            Ok(answer) => registered = answer.get("address").cloned().unwrap_or(Value::Null),
            Err(error) => address_error = json!(error),
        }
    }
    Ok(json!({
        "ok": true,
        "app": app_id.as_str(),
        "new": new,
        "version": done.version,
        "active": done.active,
        "files": info.files,
        "bytes": info.bytes,
        "resealed": resealed,
        "address": registered,
        "address_error": address_error,
        "view": reader_origin(&entry).map(|origin| format!("{origin}/app/{app_id}/")),
    }))
}

/// `POST /api/nodes/<id>/site-delete` `{"app"}`: deletes an app of the owner folder in the whole network (docs/07 §10,
/// ADR 0028) - a `retire` entry signed with its key and the owner key, then the app key is gone. Only apps whose key is
/// in the owner node's folder.
pub async fn delete(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    publisher(app, &entry)?;
    let dir = app.node_dir(&entry);
    let app_id = Id::parse(text(body, "app").trim()).map_err(|_| texts::t("site.no_app_id").to_owned())?;
    let keys = crate::moderation::app_keys(&dir).await;
    if !keys.iter().any(|key| key["id"] == json!(app_id.as_str())) {
        return Err(texts::t("site.delete_foreign").into());
    }
    let url = entry.local_url();
    let key = crate::pin::key_for(app, &entry)?;
    let at = At { url: Some(&url), key: key.as_ref() };
    let names = patient(|| bridge_node_cli::apps::delete(&dir, &app_id, at)).await?;
    crate::templates::forget(&dir, &app_id);
    Ok(json!({"ok": true, "app": app_id.as_str(), "names": names}))
}

/// `POST /api/nodes/<id>/app-hosts` `{"app","hosts":[…]}` (docs/07 §8a "Mithosten", §11.6 step 2b-2): a new version
/// of an own app with the same files and the chosen hosts - at the owner node or at a member's node (its keeper's
/// websites). The node itself always stays a host; every other host needs a `web` seal.
pub async fn change_hosts(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    publisher(app, &entry)?;
    let member = entry.role == NodeRole::Member;
    if member {
        crate::ops::member_ready(app, &entry).await?;
    }
    let dir = app.node_dir(&entry);
    let app_id = Id::parse(text(body, "app").trim()).map_err(|_| texts::t("site.no_app_id").to_owned())?;
    let list = body.get("hosts").and_then(Value::as_array).ok_or(texts::t("site.hosts_list"))?;
    if list.len() > MAX_APP_HOSTS {
        return Err(texts::fill("site.hosts_max", &[("max", &MAX_APP_HOSTS.to_string())]));
    }
    let mut wanted: Vec<Id> = Vec::with_capacity(list.len() + 1);
    for value in list {
        let host = value.as_str().and_then(|text| Id::parse(text).ok()).ok_or(texts::t("site.hosts_bad"))?;
        if !wanted.contains(&host) {
            wanted.push(host);
        }
    }
    if bridge_node_cli::backup::app_of(&dir).as_ref() == Some(&app_id) {
        return Err(texts::t("site.backup_own").into());
    }
    let keys = crate::moderation::app_keys(&dir).await;
    if !keys.iter().any(|key| key["id"] == json!(app_id.as_str())) {
        return Err(
            (if member { texts::t("site.hosts_foreign_member") } else { texts::t("site.hosts_foreign") }).into()
        );
    }
    // The node itself stays a host; every other one needs a `web` seal (checked in the network as this PC sees it).
    {
        let cache = app.poller.cache(&entry.id);
        let cache = cache.read().await;
        let owner = cache.info.as_ref().map(|info| info.card.id().clone()).ok_or(texts::t("site.owner_off"))?;
        let state = &cache.net.as_ref().ok_or(texts::t("site.owner_loading"))?.state;
        if !wanted.contains(&owner) {
            wanted.insert(0, owner.clone()); // the new hosts fetch the files from it
        }
        if wanted.len() > MAX_APP_HOSTS {
            return Err(texts::fill("site.hosts_max", &[("max", &MAX_APP_HOSTS.to_string())]));
        }
        let now = now_ms();
        if let Some(host) = wanted.iter().find(|host| *host != &owner && !is_web_host(state, host, now)) {
            return Err(texts::fill(
                "site.host_no_web",
                &[("id", &(host.as_str().chars().take(12).collect::<String>()).to_string())],
            ));
        }
    }
    let hosted_dir = dir.clone();
    let current = tokio::task::spawn_blocking(move || bridge_node::admin::hosted_apps(&hosted_dir, 1000))
        .await
        .map_err(|e| e.to_string())??
        .into_iter()
        .find(|hosted| hosted.app == app_id)
        .ok_or(if member { texts::t("site.not_on_node") } else { texts::t("site.not_on_owner") })?;
    let add: Vec<Id> = wanted.iter().filter(|host| !current.hosts.contains(host)).cloned().collect();
    let remove: Vec<Id> = current.hosts.iter().filter(|host| !wanted.contains(host)).cloned().collect();
    if add.is_empty() && remove.is_empty() {
        return Ok(json!({"ok": true, "changed": false, "hosts": ids(&current.hosts)}));
    }
    let url = entry.local_url();
    let key = crate::pin::key_for(app, &entry)?;
    let at = At { url: Some(&url), key: key.as_ref() };
    let done = patient(|| bridge_node_cli::apps::change_hosts(&dir, &app_id, add.clone(), remove.clone(), at)).await?;
    Ok(json!({
        "ok": true, "changed": true, "version": done.version, "hosts": ids(&done.hosts),
        "unreached": ids(&done.unreached),
    }))
}

/// `POST /api/nodes/<owner>/apps-public` `{"on":bool}` (docs/11 §22, ADR 0036): whether co-hosts (level 2 or higher
/// with `web`) show the websites they host to visitors from the Internet - the network rule `apps.public_level` (2 or
/// 3) in a new manifest version, signed with the admin key like the report channel. At 2 the field stays away (the
/// default; older nodes keep reading the manifest).
pub async fn set_public_hosts(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let on = body.get("on").and_then(Value::as_bool).ok_or(texts::t("api.on_bool"))?;
    let entry = entry_of(app, id).await?;
    let admin = admin_client(app, &entry)?;
    let (_, state) = patient(|| admin.load_state()).await?;
    let wanted = if on { bridge_net::DEFAULT_PUBLIC_LEVEL } else { 3 };
    if state.manifest().app_public_level() == wanted {
        return Ok(json!({"ok": true, "changed": false, "on": on}));
    }
    let mut manifest = state.manifest().next_version();
    let min_level = manifest.app_min_level();
    let public_level = (!on).then_some(3);
    manifest.apps =
        (min_level > 0 || public_level.is_some()).then_some(bridge_net::AppRules { min_level, public_level });
    let statement = admin.sign(&manifest, YEAR_MS)?;
    state
        .validate_candidate(&statement, now_ms())
        .map_err(|e| texts::fill("cohost.refused", &[("error", &e.to_string())]))?;
    let submitted = patient(|| admin.submit(&statement)).await?;
    Ok(json!({"ok": true, "changed": true, "on": on, "version": manifest.version, "index": submitted.index}))
}

/// Highest `apps.min_level` BridgeControll sets: a member's node gives its keeper at most level 2 (docs/07 §11.1), so
/// 3 would end all member websites - and the owner's member key would need a level-3 seal (several admins).
pub const MAX_MIN_LEVEL: u8 = 2;

/// `POST /api/nodes/<owner>/apps-min-level` `{"level":0-2}` (docs/07 §11.3): the level members need to publish
/// websites - `apps.min_level` in a new manifest version, signed with the admin key; `apps.public_level` stays.
pub async fn set_min_level(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let level = body
        .get("level")
        .and_then(Value::as_u64)
        .and_then(|level| u8::try_from(level).ok())
        .filter(|level| *level <= MAX_MIN_LEVEL)
        .ok_or(texts::t("minlevel.bad"))?;
    let entry = entry_of(app, id).await?;
    let admin = admin_client(app, &entry)?;
    let (_, state) = patient(|| admin.load_state()).await?;
    if state.manifest().app_min_level() == level {
        return Ok(json!({"ok": true, "changed": false, "level": level}));
    }
    let mut manifest = state.manifest().next_version();
    let public_level = manifest.apps.as_ref().and_then(|rules| rules.public_level);
    manifest.apps =
        (level > 0 || public_level.is_some()).then_some(bridge_net::AppRules { min_level: level, public_level });
    let statement = admin.sign(&manifest, YEAR_MS)?;
    state
        .validate_candidate(&statement, now_ms())
        .map_err(|e| texts::fill("cohost.refused", &[("error", &e.to_string())]))?;
    let submitted = patient(|| admin.submit(&statement)).await?;
    Ok(json!({"ok": true, "changed": true, "level": level, "version": manifest.version, "index": submitted.index}))
}

fn ids(list: &[Id]) -> Vec<&str> {
    list.iter().map(Id::as_str).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A renewal problem shows at its website until a round clears it; the list stays bounded.
    #[test]
    fn renewal_problems_show_at_their_website_until_cleared() {
        let errors = RenewErrors::default();
        errors.set("a", Some("Renewal waits".into()));
        let mut keys = vec![json!({"id": "a", "name": "Shop"}), json!({"id": "b", "name": "Blog"}), json!("odd")];
        errors.annotate(&mut keys);
        assert_eq!(keys[0]["renew_error"], json!("Renewal waits"));
        assert_eq!(keys[1]["renew_error"], Value::Null);
        assert_eq!(keys[2], json!("odd"), "a row that is no object stays as it is");
        errors.set("a", None);
        assert_eq!(errors.get("a"), None, "renewed or not due: gone");
        for n in 0..MAX_RENEW_ERRORS + 10 {
            errors.set(&n.to_string(), Some("x".into()));
        }
        assert!(errors.map().len() <= MAX_RENEW_ERRORS, "bounded");
    }

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_default();
        }
        std::fs::write(path, bytes).unwrap_or_default();
    }

    #[test]
    fn folder_paths() {
        let absolute = if cfg!(windows) { r"C:\Users\x\Seite" } else { "/home/x/Seite" };
        assert_eq!(folder_path(absolute), Ok(PathBuf::from(absolute)));
        assert_eq!(folder_path(&format!("  \"{absolute}\"  ")), Ok(PathBuf::from(absolute)), "Als Pfad kopieren");
        for bad in ["", "   ", "\"\"", "Seite", "./Seite", "..\\Seite"] {
            assert!(folder_path(bad).is_err(), "{bad:?}");
        }
        assert!(folder_path(&format!("{absolute}\nx")).is_err(), "control characters");
        assert!(folder_path(&format!("{absolute}{}", "a".repeat(MAX_FOLDER_CHARS))).is_err(), "too long");
    }

    #[test]
    fn scan_counts_like_the_upload() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let site = dir.path().join("Seite");
        write(&site.join("index.html"), b"<h1>Hallo</h1>");
        write(&site.join("css/style.css"), b"body{}");
        write(&site.join("Mein Bild.png"), b"x");
        write(&site.join("bilder/Größe.jpg"), b"xy");
        let info = scan(&site, "index.html")?;
        assert_eq!((info.files, info.bytes, info.entry), (4, 23, true));
        assert_eq!(info.bad_total, 2);
        assert!(info.bad.contains(&"Mein Bild.png".to_owned()) && info.bad.contains(&"bilder/Größe.jpg".to_owned()));
        let problems = info.problems("index.html");
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("not allowed"), "{problems:?}");
        assert!(scan(&site, "start.html")?.problems("start.html")[0].contains("is missing"));
        let empty = dir.path().join("leer");
        std::fs::create_dir_all(&empty).map_err(|e| e.to_string())?;
        assert_eq!(scan(&empty, "index.html")?.problems("index.html"), vec![texts::t("site.empty").to_owned()]);
        Ok(())
    }

    /// Attack: a folder with keys in it - node keys anywhere below, an app key, BridgeControll's own folder.
    #[test]
    fn keys_are_never_published() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        for key in KEY_FILES {
            let site = dir.path().join(format!("mit-{key}"));
            write(&site.join("index.html"), b"x");
            write(&site.join("tief/drin").join(key.to_uppercase()), b"{}");
            let info = scan(&site, "index.html")?;
            assert!(info.key.is_some() && info.problems("index.html")[0].contains("key file"), "{key}");
        }
        let site = dir.path().join("mit-app-key");
        write(&site.join("index.html"), b"x");
        write(&site.join("apps/abc.json"), br#"{ "v": 4, "t": "app-key", "app": "x" }"#);
        assert_eq!(scan(&site, "index.html")?.key.as_deref(), Some("apps/abc.json"));
        // A protected secret file (ADR 0040) under any name: a copy of a key, renamed.
        for name in ["apps/abc.json", "kopie.json", "daten/alt.pem"] {
            let site = dir.path().join(format!("geschuetzt-{}", name.replace('/', "-")));
            write(&site.join("index.html"), b"x");
            write(&site.join(name), br#"{"v":4, "t": "protected","by":"windows-user","data":"AAAA"}"#);
            assert_eq!(scan(&site, "index.html")?.key.as_deref(), Some(name), "{name}");
        }
        // An ordinary JSON file in a folder called apps is fine.
        let site = dir.path().join("normal");
        write(&site.join("index.html"), b"x");
        write(&site.join("apps/liste.json"), br#"{"t":"liste"}"#);
        assert_eq!(scan(&site, "index.html")?.key, None);
        // BridgeControll's app folder: neither inside nor around it.
        let app_dir = dir.path().join("BridgeControll2");
        write(&app_dir.join("nodes/n1/index.html"), b"x");
        assert!(guard(&app_dir.join("nodes/n1"), &app_dir).is_err(), "inside");
        assert!(guard(dir.path(), &app_dir).is_err(), "around");
        assert!(guard(&app_dir, &app_dir).is_err(), "itself");
        assert!(guard(&dir.path().join("normal"), &app_dir).is_ok());
        assert!(guard(&dir.path().join("fehlt"), &app_dir).is_err(), "missing");
        assert!(guard(&dir.path().join("normal/index.html"), &app_dir).is_err(), "a file");
        Ok(())
    }

    /// Attack: endless folders - too deep or too many entries is an error, not a long walk.
    #[test]
    fn scans_are_bounded() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let mut deep = dir.path().join("tief");
        for level in 0..=MAX_DEPTH + 1 {
            deep = deep.join(format!("e{level}"));
        }
        write(&deep.join("a.txt"), b"x");
        assert!(scan(&dir.path().join("tief"), "index.html").is_err_and(|e| e.contains("folder levels")));
        #[cfg(unix)]
        {
            // A link out of the folder is not followed (like the upload).
            let site = dir.path().join("link");
            write(&site.join("index.html"), b"x");
            std::os::unix::fs::symlink(dir.path(), site.join("raus")).map_err(|e| e.to_string())?;
            assert_eq!(scan(&site, "index.html")?.files, 1);
        }
        Ok(())
    }
}
