//! Files in the network (docs/09 §4b): a file of this PC goes encrypted and erasure-coded onto the network's storage
//! nodes (`bridge_sdk::storage`); its map - with the file key - stays here, in the app folder, protected like a key
//! (`files/<node>/<file>.json`, DPAPI). Save brings it back into Downloads, Check probes every shard, Repair moves
//! lost ones, a background round pins the shards again before they run out. The owner of the files is the folder's
//! `owner-key.json` (a member of the network).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bridge_core::encoding::b64;
use bridge_core::json::parse_strict;
use bridge_core::{Id, Identity};
use bridge_net::{NetState, Service};
use bridge_node::keyfile;
use bridge_sdk::storage::{self, Holder, ShardState, StorageMap};
use rand_core::{OsRng, RngCore};
use serde_json::{Map, Value, json};

use crate::config::{NodeEntry, NodeRole};
use crate::ops::{entry_of, patient};
use crate::supervisor::RunState;
use crate::{App, now_ms, texts};

/// The maps below the app folder: `files/<node>/<file>.json`.
pub const FILES_DIR: &str = "files";
/// Most files per node.
pub const MAX_FILES: usize = 1000;
/// Largest file (it is handled whole in memory).
pub const MAX_FILE_BYTES: u64 = 384 * 1024 * 1024;
/// Largest shard (docs/09 §2).
const MAX_SHARD_BYTES: u64 = 64 * 1024 * 1024;
/// Longest file name.
pub const MAX_NAME_CHARS: usize = 200;
/// The safety levels (data + parity shards), strongest first (docs/09 §4b).
pub const LEVELS: [(usize, usize); 5] = [(6, 4), (4, 2), (2, 1), (1, 1), (1, 0)];
/// The type of a map file.
const KIND: &str = "bc-file";
/// Largest map file content (the protected file holds at most this).
const MAX_CONTENT_BYTES: usize = keyfile::MAX_SECRET_BYTES;
/// The first renewal round after the start, then every [`RENEW_EVERY`].
const RENEW_FIRST: Duration = Duration::from_secs(120);
const RENEW_EVERY: Duration = Duration::from_secs(6 * 3600);
/// A file is pinned again once its last renewal is this old.
pub const RENEW_AFTER_MS: i64 = 7 * 24 * 3600 * 1000;

/// One file as the screens show it.
#[derive(Debug, Clone)]
pub struct Row {
    /// Its name here (`<id>.json`).
    pub id: String,
    /// The file name.
    pub name: String,
    /// The map (`None`: the map file is damaged).
    pub map: Option<StorageMap>,
}

impl Row {
    fn to_value(&self, error: Option<&String>) -> Value {
        match &self.map {
            Some(map) => json!({
                "id": self.id, "name": self.name, "size": map.size, "k": map.k, "m": map.m,
                "created": map.created, "renewed": map.renewed, "error": error, "damaged": false,
            }),
            None => json!({"id": self.id, "name": self.name, "damaged": true, "error": error}),
        }
    }
}

/// The files of this PC's nodes, read once per node and kept in memory (the maps are protected files; reading them on
/// every dashboard poll would cost too much), and the last problem per file.
#[derive(Default)]
pub struct Files {
    rows: Mutex<HashMap<String, Vec<Row>>>,
    errors: Mutex<HashMap<String, String>>,
    busy: tokio::sync::Mutex<()>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Files {
    fn cached(&self, node: &str) -> Option<Vec<Row>> {
        guard(&self.rows).get(node).cloned()
    }

    fn keep(&self, node: &str, rows: Vec<Row>) {
        guard(&self.rows).insert(node.to_owned(), rows);
    }

    fn set_error(&self, file: &str, error: Option<String>) {
        let mut errors = guard(&self.errors);
        match error {
            Some(error) => {
                if errors.len() >= MAX_FILES * 4 {
                    errors.clear();
                }
                errors.insert(file.to_owned(), error);
            }
            None => {
                errors.remove(file);
            }
        }
    }

    fn error(&self, file: &str) -> Option<String> {
        guard(&self.errors).get(file).cloned()
    }
}

/// The folder of `entry`'s maps.
fn dir_of(app: &App, entry: &NodeEntry) -> PathBuf {
    app.options.app_dir.join(FILES_DIR).join(&entry.id)
}

/// A file name to keep: not empty, at most [`MAX_NAME_CHARS`], no control characters, no path.
pub fn check_name(name: &str) -> Result<(), String> {
    let bad = name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(|c| c.is_control() || c == '/' || c == '\\' || c == ':')
        || name == "."
        || name == ".."
        || name.trim() != name;
    if bad { Err(texts::t("files.bad_name").into()) } else { Ok(()) }
}

/// A file's ID: 22 characters Base64url (16 bytes).
#[must_use]
pub fn id_ok(id: &str) -> bool {
    id.len() == 22 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The content of a map file.
pub fn content(name: &str, map: &StorageMap) -> Result<Vec<u8>, String> {
    check_name(name)?;
    let map =
        parse_strict(&map.to_json().map_err(|e| e.to_string())?, storage::MAX_MAP_BYTES).map_err(|e| e.to_string())?;
    let bytes = json!({"v": 1, "t": KIND, "name": name, "map": map}).to_string().into_bytes();
    if bytes.len() > MAX_CONTENT_BYTES {
        return Err(texts::t("files.map_too_big").into());
    }
    Ok(bytes)
}

/// A map file's content, checked strictly: (name, map).
pub fn parse(bytes: &[u8]) -> Result<(String, StorageMap), String> {
    let value = parse_strict(bytes, MAX_CONTENT_BYTES).map_err(|e| e.to_string())?;
    let object = value.as_object().ok_or("not an object")?;
    if object.len() != 4 || object.get("v") != Some(&json!(1)) || object.get("t") != Some(&json!(KIND)) {
        return Err("version, type or fields".into());
    }
    let name = object.get("name").and_then(Value::as_str).ok_or("name")?;
    check_name(name)?;
    let map = object.get("map").ok_or("map")?;
    let map = StorageMap::from_json(map.to_string().as_bytes()).map_err(|e| e.to_string())?;
    Ok((name.to_owned(), map))
}

/// The map files of `dir`: at most [`MAX_FILES`], newest first; a file that cannot be read is a damaged row.
fn read_all(dir: &Path) -> Vec<Row> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut rows = Vec::new();
    for entry in entries.flatten().take(MAX_FILES * 2) {
        let file = entry.file_name();
        let Some(id) = file.to_str().and_then(|name| name.strip_suffix(".json")).filter(|id| id_ok(id)) else {
            continue;
        };
        let read = keyfile::read_secret(&entry.path())
            .map_err(|e| e.to_string())
            .and_then(|secret| secret.ok_or_else(|| "gone".to_owned()))
            .and_then(|secret| parse(secret.bytes()));
        rows.push(match read {
            Ok((name, map)) => Row { id: id.to_owned(), name, map: Some(map) },
            Err(_) => Row { id: id.to_owned(), name: id.to_owned(), map: None },
        });
        if rows.len() >= MAX_FILES {
            break;
        }
    }
    rows.sort_by(|a, b| {
        let created = |row: &Row| row.map.as_ref().map_or(0, |map| map.created);
        created(b).cmp(&created(a)).then_with(|| a.name.cmp(&b.name))
    });
    rows
}

/// The rows of `entry` (read from disk the first time).
async fn rows(app: &App, entry: &NodeEntry) -> Vec<Row> {
    if let Some(rows) = app.files.cached(&entry.id) {
        return rows;
    }
    let dir = dir_of(app, entry);
    let rows = tokio::task::spawn_blocking(move || read_all(&dir)).await.unwrap_or_default();
    app.files.keep(&entry.id, rows.clone());
    rows
}

/// Reads `entry`'s maps from disk again.
async fn reload(app: &App, entry: &NodeEntry) -> Vec<Row> {
    guard(&app.files.rows).remove(&entry.id);
    rows(app, entry).await
}

/// The network state `entry`'s node holds (from the status rounds).
async fn state_of(app: &App, entry: &NodeEntry) -> Result<(Id, NetState), String> {
    let cache = app.poller.cache(&entry.id);
    let cache = cache.read().await;
    let view = cache.net.as_ref().ok_or(texts::t("files.loading"))?;
    Ok((view.net.clone(), view.state.clone()))
}

/// The storage nodes of the network (docs/09 §4): active seal with `storage`, level ≥ 1, an address in the card.
#[must_use]
pub fn holders(state: &NetState, at: i64) -> Vec<Holder> {
    let cards: Vec<(Id, Vec<String>)> = state
        .service_nodes(Service::Storage, 1, at)
        .into_iter()
        .map(|(id, card)| (id, card.map(|card| card.urls().to_vec()).unwrap_or_default()))
        .collect();
    storage::holders_from(&cards)
}

/// How many different computers (hosts of the first address) the storage nodes are on.
#[must_use]
pub fn computers(holders: &[Holder]) -> usize {
    holders.iter().filter_map(Holder::host).collect::<BTreeSet<_>>().len()
}

/// The levels with whether the network can take them now.
fn levels(computers: usize) -> Value {
    Value::Array(
        LEVELS.iter().map(|(k, m)| json!({"k": k, "m": m, "needs": k + m, "ok": k + m <= computers})).collect(),
    )
}

/// The files part of a dashboard: rows, levels, computers.
pub async fn view(app: &App, entry: &NodeEntry) -> Value {
    let rows = rows(app, entry).await;
    // Counted under the read lock (this runs on every dashboard poll - no copy of the whole state).
    let computers = {
        let cache = app.poller.cache(&entry.id);
        let cache = cache.read().await;
        cache.net.as_ref().map_or(0, |view| computers(&holders(&view.state, now_ms())))
    };
    let files: Vec<Value> = rows.iter().map(|row| row.to_value(app.files.error(&row.id).as_ref())).collect();
    json!({"files": files, "levels": levels(computers), "computers": computers, "max_bytes": MAX_FILE_BYTES})
}

/// `GET /api/nodes/<id>/files`.
pub async fn list(app: &App, id: &str) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    Ok(view(app, &entry).await)
}

fn text<'a>(body: &'a Map<String, Value>, name: &str) -> &'a str {
    body.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// The file the body names (`"file"`), with its map.
async fn row_of(app: &App, entry: &NodeEntry, body: &Map<String, Value>) -> Result<(Row, StorageMap), String> {
    let id = text(body, "file");
    if !id_ok(id) {
        return Err(texts::t("files.unknown").into());
    }
    let row = rows(app, entry).await.into_iter().find(|row| row.id == id).ok_or(texts::t("files.unknown"))?;
    let map = row.map.clone().ok_or(texts::t("files.damaged"))?;
    Ok((row, map))
}

/// The member key of `entry`'s folder (`owner-key.json`), made a member if needed: at the owner node with its admin
/// key (Bridge PIN), a member's node's keeper must already be one.
async fn member_identity(app: &App, entry: &NodeEntry, state: &NetState) -> Result<Identity, String> {
    let dir = app.node_dir(entry);
    let folder = dir.clone();
    let identity = tokio::task::spawn_blocking(move || bridge_node_cli::apps::owner(&folder))
        .await
        .map_err(|e| e.to_string())??;
    if state.is_member(identity.id(), now_ms()) {
        return Ok(identity);
    }
    if entry.role != NodeRole::Owner {
        return Err(texts::t("files.not_member").into());
    }
    let key = crate::pin::key_for(app, entry)?;
    let url = entry.local_url();
    let at = bridge_node::admin::At { url: Some(&url), key: key.as_ref() };
    patient(|| bridge_node_cli::apps::admit_owner(&dir, at)).await?;
    Ok(identity)
}

/// Reads the file at `path` for storing: a file (no folder), not empty, at most `limit` bytes. Returns (name, bytes).
fn read_input(path: &str, limit: u64) -> Result<(String, Vec<u8>), String> {
    let path = path.trim().trim_matches('"');
    if path.is_empty() || path.chars().count() > 1024 || path.chars().any(char::is_control) {
        return Err(texts::t("files.no_path").into());
    }
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err(texts::t("files.not_absolute").into());
    }
    let meta = std::fs::metadata(path).map_err(|_| texts::t("files.not_found").to_owned())?;
    if !meta.is_file() {
        return Err(texts::t("files.not_a_file").into());
    }
    if meta.len() == 0 {
        return Err(texts::t("files.empty").into());
    }
    if meta.len() > limit {
        return Err(texts::fill("files.too_big", &[("max", &mib(limit))]));
    }
    let name = path.file_name().and_then(|name| name.to_str()).ok_or(texts::t("files.bad_name"))?.to_owned();
    check_name(&name)?;
    let mut bytes = Vec::new();
    use std::io::Read as _;
    std::fs::File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(texts::fill("files.too_big", &[("max", &mib(limit))]));
    }
    Ok((name, bytes))
}

fn mib(bytes: u64) -> String {
    format!("{} MiB", bytes / (1024 * 1024))
}

/// The level of the body (`"k"`, `"m"`): one of [`LEVELS`].
fn level_of(body: &Map<String, Value>) -> Result<(usize, usize), String> {
    let number = |name: &str| body.get(name).and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok());
    let level = (number("k").unwrap_or(0), number("m").unwrap_or(usize::MAX));
    if LEVELS.contains(&level) { Ok(level) } else { Err(texts::t("files.bad_level").into()) }
}

/// `POST /api/nodes/<id>/file-store` `{"path","k","m"}`.
pub async fn store(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let (k, m) = level_of(body)?;
    let (net, state) = state_of(app, &entry).await?;
    let candidates = holders(&state, now_ms());
    let have = computers(&candidates);
    if k + m > have {
        return Err(texts::fill("files.too_few", &[("needs", &(k + m).to_string()), ("have", &have.to_string())]));
    }
    if rows(app, &entry).await.len() >= MAX_FILES {
        return Err(texts::fill("files.too_many", &[("max", &MAX_FILES.to_string())]));
    }
    let limit = MAX_FILE_BYTES.min(MAX_SHARD_BYTES * k as u64);
    let path = text(body, "path").to_owned();
    let (name, data) =
        tokio::task::spawn_blocking(move || read_input(&path, limit)).await.map_err(|e| e.to_string())??;
    let identity = member_identity(app, &entry, &state).await?;
    let _turn = app.files.busy.lock().await;
    let map = storage::store(&identity, &net, &data, &candidates, k, m)
        .await
        .map_err(|e| texts::fill("files.store_failed", &[("error", &e.to_string())]))?;
    drop(data);
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let file_id = b64(&raw);
    let bytes = content(&name, &map)?;
    let dir = dir_of(app, &entry);
    let path = dir.join(format!("{file_id}.json"));
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        keyfile::write_new_secret(&path, &bytes)
    })
    .await
    .map_err(|e| e.to_string())??;
    tracing::info!(node = %entry.id, file = %file_id, size = map.size, k, m, "file stored");
    reload(app, &entry).await;
    Ok(json!({"ok": true, "file": Row { id: file_id, name, map: Some(map) }.to_value(None)}))
}

/// The path in `dir` to save `name` at: never over an existing file (`name (2).ext`, … up to 999).
pub fn free_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    check_name(name)?;
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
        _ => (name, String::new()),
    };
    for n in 1..1000 {
        let candidate = if n == 1 { dir.join(name) } else { dir.join(format!("{stem} ({n}){ext}")) };
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(texts::t("files.no_free_name").into())
}

/// Writes `data` as a new file (never over an existing one).
fn write_new_file(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| e.to_string())?;
    file.write_all(data).and_then(|()| file.sync_all()).map_err(|e| {
        let _ = std::fs::remove_file(path);
        e.to_string()
    })
}

/// `POST /api/nodes/<id>/file-save` `{"file"}`: the file into Downloads.
pub async fn save(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let (row, map) = row_of(app, &entry, body).await?;
    let data =
        storage::fetch(&map).await.map_err(|e| texts::fill("files.fetch_failed", &[("error", &e.to_string())]))?;
    let dir = app.options.downloads.clone();
    let name = row.name.clone();
    let path = tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        // Taken between looking and writing: the next free name.
        for _ in 0..3 {
            let path = free_path(&dir, &name)?;
            match write_new_file(&path, &data) {
                Ok(()) => return Ok(path),
                Err(_) if path.exists() => {}
                Err(error) => return Err(error),
            }
        }
        Err(texts::t("files.no_free_name").to_owned())
    })
    .await
    .map_err(|e| e.to_string())??;
    tracing::info!(node = %entry.id, file = %row.id, "file saved");
    Ok(json!({"ok": true, "path": path.display().to_string()}))
}

/// `POST /api/nodes/<id>/file-check` `{"file"}`: every shard probed.
pub async fn check(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let (row, map) = row_of(app, &entry, body).await?;
    let states = storage::audit(&map).await;
    let count = |want: ShardState| states.iter().filter(|state| **state == want).count();
    let (ok, missing, false_) = (count(ShardState::Ok), count(ShardState::Missing), count(ShardState::False));
    let readable = ok >= map.k;
    app.files.set_error(
        &row.id,
        (ok < states.len())
            .then(|| texts::fill("files.check_bad", &[("ok", &ok.to_string()), ("all", &states.len().to_string())])),
    );
    Ok(json!({"ok": ok, "missing": missing, "false": false_, "all": states.len(), "readable": readable}))
}

/// Replaces the map file of `row` with `map` (only if it still holds what was read).
async fn replace(app: &App, entry: &NodeEntry, row: &Row, old: &StorageMap, map: &StorageMap) -> Result<(), String> {
    let path = dir_of(app, entry).join(format!("{}.json", row.id));
    let (before, after) = (content(&row.name, old)?, content(&row.name, map)?);
    tokio::task::spawn_blocking(move || {
        // The file on disk (protected) must still hold the old map (the content is written the same way each time).
        let current = keyfile::read_secret(&path).map_err(|e| e.to_string())?.ok_or("gone")?;
        if current.bytes() != before.as_slice() {
            return Err(texts::t("files.changed").to_owned());
        }
        keyfile::replace_secret(&path, current.bytes(), &after)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// `POST /api/nodes/<id>/file-repair` `{"file"}`: lost and false shards onto new storage nodes.
pub async fn repair(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let (row, map) = row_of(app, &entry, body).await?;
    let (_, state) = state_of(app, &entry).await?;
    let identity = member_identity(app, &entry, &state).await?;
    let _turn = app.files.busy.lock().await;
    let (repaired, report) = storage::repair(&identity, &map, &holders(&state, now_ms()))
        .await
        .map_err(|e| texts::fill("files.repair_failed", &[("error", &e.to_string())]))?;
    if !report.moved.is_empty() {
        replace(app, &entry, &row, &map, &repaired).await?;
        reload(app, &entry).await;
    }
    app.files.set_error(&row.id, None);
    tracing::info!(node = %entry.id, file = %row.id, moved = ?report.moved, "file repaired");
    Ok(json!({"ok": true, "moved": report.moved.len()}))
}

/// `POST /api/nodes/<id>/file-remove` `{"file"}`: the map is forgotten (the shards run out at the storage nodes).
pub async fn remove(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let file = text(body, "file");
    if !id_ok(file) || !rows(app, &entry).await.iter().any(|row| row.id == file) {
        return Err(texts::t("files.unknown").into());
    }
    let path = dir_of(app, &entry).join(format!("{file}.json"));
    tokio::task::spawn_blocking(move || std::fs::remove_file(&path))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    app.files.set_error(file, None);
    tracing::info!(node = %entry.id, file, "file removed");
    reload(app, &entry).await;
    Ok(json!({"ok": true}))
}

/// Pins the shards of every file of `entry` whose last renewal is [`RENEW_AFTER_MS`] old (at `at`); a file whose
/// holders do not all confirm is repaired if the network has room. Returns how many files were renewed.
pub async fn renew_node(app: &App, entry: &NodeEntry, at: i64) -> usize {
    let due: Vec<Row> = rows(app, entry)
        .await
        .into_iter()
        .filter(|row| row.map.as_ref().is_some_and(|map| at - map.renewed >= RENEW_AFTER_MS))
        .collect();
    if due.is_empty() {
        return 0;
    }
    let dir = app.node_dir(entry);
    let Ok(Ok(identity)) = tokio::task::spawn_blocking(move || bridge_node_cli::apps::owner(&dir)).await else {
        return 0;
    };
    let state = state_of(app, entry).await.ok().map(|(_, state)| state);
    let mut renewed = 0;
    for row in due {
        let Some(old) = row.map.clone() else { continue };
        let _turn = app.files.busy.lock().await;
        let mut map = old.clone();
        let confirmed = storage::renew(&identity, &mut map).await;
        let mut problem = None;
        if confirmed < map.shards.len() {
            problem = Some(texts::fill(
                "files.renew_partly",
                &[("ok", &confirmed.to_string()), ("all", &map.shards.len().to_string())],
            ));
            if let Some(state) = &state {
                if let Ok((repaired, _)) = storage::repair(&identity, &map, &holders(state, at)).await {
                    map = repaired;
                    problem = None;
                }
            }
        }
        match replace(app, entry, &row, &old, &map).await {
            Ok(()) => renewed += 1,
            Err(error) => problem = Some(error),
        }
        tracing::info!(node = %entry.id, file = %row.id, confirmed, "file renewed");
        app.files.set_error(&row.id, problem);
    }
    reload(app, entry).await;
    renewed
}

/// The renewal rounds: every running node of this PC.
pub async fn rounds(app: Arc<App>) {
    tokio::time::sleep(RENEW_FIRST).await;
    loop {
        let nodes: Vec<NodeEntry> = app.config.lock().await.nodes.clone();
        for entry in nodes {
            if app.supervisor.status(&entry.id).state == RunState::Running {
                renew_node(&app, &entry, now_ms()).await;
            }
        }
        tokio::time::sleep(RENEW_EVERY).await;
    }
}

/// The user's Downloads folder (`%USERPROFILE%\Downloads`, `$HOME/Downloads`), else the temporary folder.
#[must_use]
pub fn system_downloads() -> PathBuf {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    home.map_or_else(std::env::temp_dir, |home| PathBuf::from(home).join("Downloads"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> Result<StorageMap, String> {
        let shard = bridge_core::blob::HashList::of(b"stueck").map_err(|e| e.to_string())?.id();
        let cipher = bridge_core::file::encrypted_size(6).map_err(|e| e.to_string())?;
        let value = json!({
            "v": 1, "t": "storage-map", "net": Id::of_sign_key(&[1; 32]).as_str(), "size": 6, "cipher": cipher, "k": 1,
            "m": 0, "shard": cipher, "key": b64(&[7u8; 40]),
            "shards": [{"i": 0, "blob": shard.to_string(), "node": Id::of_sign_key(&[2; 32]).as_str(),
                        "urls": ["http://127.0.0.1:7400"]}],
            "created": 1, "renewed": 1,
        });
        StorageMap::from_json(value.to_string().as_bytes()).map_err(|e| e.to_string())
    }

    #[test]
    fn map_files_go_there_and_back() -> Result<(), String> {
        let map = map()?;
        let bytes = content("Urlaub 2026.jpg", &map)?;
        let (name, back) = parse(&bytes)?;
        assert_eq!(name, "Urlaub 2026.jpg");
        assert_eq!(back.to_json().map_err(|e| e.to_string())?, map.to_json().map_err(|e| e.to_string())?);
        Ok(())
    }

    /// Attack: bent map files and names are refused.
    #[test]
    fn bent_map_files_are_refused() -> Result<(), String> {
        let map = map()?;
        let good: Value = serde_json::from_slice(&content("a.txt", &map)?).map_err(|e| e.to_string())?;
        let mut bent = Vec::new();
        for (field, value) in
            [("v", json!(2)), ("t", json!("storage-map")), ("name", json!("../a.txt")), ("map", json!({}))]
        {
            let mut copy = good.clone();
            copy[field] = value;
            bent.push(copy);
        }
        let mut extra = good.clone();
        extra["more"] = json!(1);
        bent.push(extra);
        for value in bent {
            assert!(parse(value.to_string().as_bytes()).is_err(), "{value}");
        }
        assert!(parse(&vec![b' '; MAX_CONTENT_BYTES + 1]).is_err(), "too big");
        for name in ["", "a/b", "a\\b", "C:x", "..", ".", " a", "a\n", &"x".repeat(201)] {
            assert!(check_name(name).is_err(), "{name:?}");
        }
        assert!(check_name("Brief (2).pdf").is_ok());
        Ok(())
    }

    #[test]
    fn saving_never_overwrites() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let first = free_path(dir.path(), "brief.pdf")?;
        assert_eq!(first, dir.path().join("brief.pdf"));
        write_new_file(&first, b"1")?;
        assert_eq!(free_path(dir.path(), "brief.pdf")?, dir.path().join("brief (2).pdf"));
        assert!(write_new_file(&first, b"2").is_err(), "never over an existing file");
        assert_eq!(std::fs::read(&first).map_err(|e| e.to_string())?, b"1");
        assert_eq!(free_path(dir.path(), "README")?, dir.path().join("README"));
        assert!(free_path(dir.path(), "../x").is_err());
        Ok(())
    }

    #[test]
    fn levels_and_inputs() -> Result<(), String> {
        let body = |k: u64, m: u64| json!({"k": k, "m": m}).as_object().cloned().unwrap_or_default();
        assert_eq!(level_of(&body(6, 4))?, (6, 4));
        assert_eq!(level_of(&body(1, 0))?, (1, 0));
        assert!(level_of(&body(3, 3)).is_err(), "only the listed levels");
        assert!(level_of(&Map::new()).is_err());
        assert_eq!(levels(2)[3], json!({"k": 1, "m": 1, "needs": 2, "ok": true}));
        assert_eq!(levels(2)[0]["ok"], false);
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        assert!(read_input("relative.txt", 10).is_err());
        assert!(read_input(&dir.path().display().to_string(), 10).is_err(), "a folder");
        assert!(read_input(&dir.path().join("none").display().to_string(), 10).is_err(), "missing");
        let big = dir.path().join("big.bin");
        std::fs::write(&big, [0u8; 11]).map_err(|e| e.to_string())?;
        assert!(read_input(&big.display().to_string(), 10).is_err(), "too big");
        let (name, bytes) = read_input(&format!("\"{}\"", big.display()), 11)?;
        assert_eq!((name.as_str(), bytes.len()), ("big.bin", 11));
        Ok(())
    }
}
