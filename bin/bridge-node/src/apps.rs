//! `bridge-node app create|publish|hosts|delete` (docs/07 §8, §10): Bridge apps from the owner's data folder, without
//! BridgeControll. User-facing texts are German.
//!
//! - The app key lives in `apps/<app-id>.json` in the data folder (owner-only file) - never on a host.
//! - The owner is a client identity of the data folder (`owner-key.json`, made on first use). The admin key of the
//!   same folder (`admin-key.json`, from `net create`) admits it as a member if it is none yet - so `app publish`
//!   runs in the owner node's folder.
//! - A member's node folder has no admin key (docs/07 §11.4): its node names the owner key as its keeper in the log
//!   by itself; the keeper logs in at that node (`--node <its address>`) and publishes there, the node must stay a
//!   host. Deleting goes through a gateway (`/v4/names/submit`).
//! - Hosts must be sealed with the service `web`; the version is handed to the first host that is also a gateway
//!   (the owner logs in there, uploads what is missing, publishes); the other hosts fetch it themselves.
//! - Hosts the new version no longer lists get it too (`/v4/app/update`, no login): they stop at once. A completely
//!   new host does not know them, so the owner tells them (docs/07 §5 "Stopp-Signal").

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bridge_core::app::{AppManifest, MAX_APP_NAME_CHARS};
use bridge_core::encoding::{b64, b64_fixed};
use bridge_core::json::parse_strict;
use bridge_core::{Id, Identity, Statement};
use bridge_net::{Member, NetState, Retire, is_web_host};
use bridge_node::admin::{ADMIN_KEY_FILE, AdminClient, At, Submitted, YEAR_MS};
use bridge_node::keyfile;
use bridge_node::texts::{fill, t};
use bridge_sdk::{AppDraft, AppVersion, BlobSource, Client, SdkError};
use rand_core::OsRng;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Folder of the app keys inside the data folder.
pub const APPS_DIR: &str = "apps";
/// Most app keys of one folder that are listed (`app renew` without `--app`, BridgeControll's renewal).
pub const MAX_LISTED: usize = 2000;
/// The owner's client identity inside the data folder (the keeper of the folder's node, docs/07 §11.1).
pub const OWNER_KEY_FILE: &str = keyfile::KEEPER_KEY_FILE;
/// How long `app publish` waits until the owner is a member at the publishing host.
const MEMBER_WAIT: Duration = Duration::from_secs(30);
/// Most hosts asked for the current version.
const MAX_ASKED: usize = 16;

fn now() -> i64 {
    use bridge_node::Clock as _;
    bridge_node::SystemClock.now_ms()
}

fn app_key_path(data: &Path, app: &Id) -> PathBuf {
    data.join(APPS_DIR).join(format!("{app}.json"))
}

fn version_path(data: &Path, app: &Id) -> PathBuf {
    data.join(APPS_DIR).join(format!("{app}.version"))
}

/// The last version of `app` published from this folder (`apps/<id>.version`, 0: none known). A host that stopped an
/// app (owner below `apps.min_level`, docs/07 §4) still knows its rank but shows no version any more - the next one
/// counts on from here instead of being refused as old.
fn last_published(data: &Path, app: &Id) -> u64 {
    use std::io::Read as _;
    let mut text = String::new();
    let Ok(file) = std::fs::File::open(version_path(data, app)) else { return 0 };
    if file.take(32).read_to_string(&mut text).is_err() {
        return 0;
    }
    text.trim().parse().unwrap_or(0)
}

/// Notes the version just published (best effort: without the note only the hosts tell the next number).
fn remember_published(data: &Path, app: &Id, version: u64) {
    if let Err(error) = std::fs::write(
        version_path(data, app),
        format!(
            "{version}
"
        ),
    ) {
        tracing::warn!(%error, %app, "the last published version is not noted");
    }
}

/// Makes a new app key in `apps/<app-id>.json`. Returns the app ID.
pub fn create(data: &Path, name: &str) -> Result<Id, String> {
    let count = name.chars().count();
    if count == 0 || count > MAX_APP_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(fill("apps.name_format", &[("max", &MAX_APP_NAME_CHARS.to_string())]));
    }
    std::fs::create_dir_all(data.join(APPS_DIR))
        .map_err(|e| fill("apps.folder", &[("folder", APPS_DIR), ("error", &e.to_string())]))?;
    let app = Identity::generate(&mut OsRng);
    let (sign, receive) = app.secret_bytes();
    let content = Zeroizing::new(
        json!({"v": 4, "t": "app-key", "app": app.id().as_str(), "name": name,
               "sign": b64(sign.as_slice()), "box": b64(receive.as_slice())})
        .to_string(),
    );
    keyfile::write_new_secret(&app_key_path(data, app.id()), content.as_bytes())?;
    Ok(app.id().clone())
}

/// Loads the app key `apps/<app-id>.json`: (key, name).
pub fn load(data: &Path, app: &Id) -> Result<(Identity, String), String> {
    let path = app_key_path(data, app);
    let secret = keyfile::read_required(&path).map_err(|e| {
        fill("apps.key_unreadable", &[("file", &path.display().to_string()), ("error", &e.to_string())])
    })?;
    let bytes = secret.bytes();
    let damaged = |what: &str| fill("apps.damaged", &[("file", &path.display().to_string()), ("what", what)]);
    let Value::Object(object) = parse_strict(bytes, 2048).map_err(|_| damaged(t("apps.damaged_json")))? else {
        return Err(damaged(t("apps.damaged_object")));
    };
    if object.get("v") != Some(&json!(4)) || object.get("t") != Some(&json!("app-key")) {
        return Err(damaged(t("apps.damaged_kind")));
    }
    let text = |name: &str| object.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
    let sign = Zeroizing::new(b64_fixed::<32>(&text("sign"), "sign").map_err(|_| damaged("sign"))?);
    let receive = Zeroizing::new(b64_fixed::<32>(&text("box"), "box").map_err(|_| damaged("box"))?);
    let identity = Identity::from_secret_bytes(&sign, &receive);
    if identity.id() != app || text("app") != app.as_str() {
        return Err(damaged(t("apps.damaged_other_app")));
    }
    let name = text("name");
    secret.valid();
    Ok((identity, name))
}

/// The owner's client identity of the data folder (`owner-key.json`, made on first use): owner of the apps and
/// names made there (BridgeControll: the member key of the PC in this network).
pub fn owner(data: &Path) -> Result<Identity, String> {
    keyfile::load_or_create_at(&data.join(OWNER_KEY_FILE))
}

/// Makes sure the owner key of the folder is a member (the admin key of the same folder admits it if needed, like
/// `app publish` does). Returns its ID.
pub async fn admit_owner<'a>(data: &Path, at: impl Into<At<'a>>) -> Result<Id, String> {
    Owner::open(data, at.into()).await?;
    Ok(owner(data)?.id().clone())
}

/// The app keys of the folder (`apps/<id>.json`): (app ID, name), sorted by name, at most `max`. Files that are no
/// valid app key are left out.
pub fn list(data: &Path, max: usize) -> Result<Vec<(Id, String)>, String> {
    let dir = data.join(APPS_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", dir.display())),
    };
    let mut apps = Vec::new();
    // Bounded: at most 4 × max directory entries are looked at.
    for entry in entries.flatten().take(max.saturating_mul(4)) {
        let file = entry.file_name();
        let Some(id) = file.to_str().and_then(|name| name.strip_suffix(".json")).and_then(|id| Id::parse(id).ok())
        else {
            continue;
        };
        if let Ok((_, name)) = load(data, &id) {
            apps.push((id, name));
        }
        if apps.len() >= max {
            break;
        }
    }
    apps.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.as_str().cmp(b.0.as_str())));
    Ok(apps)
}

/// The owner's admin side: the admin key of the folder, the network state from the owner node, the owner key (a
/// member - admitted here if needed).
pub(crate) struct Owner {
    data: PathBuf,
    pub(crate) admin: AdminClient,
    pub(crate) state: NetState,
    /// A member's folder without admin key: `admin` only reads, publishing happens at the folder's node as its keeper.
    member: bool,
}

impl Owner {
    pub(crate) async fn open(data: &Path, at: At<'_>) -> Result<Self, String> {
        if !data.join(ADMIN_KEY_FILE).exists() && data.join(keyfile::KEY_FILE).exists() {
            return Self::open_member(data, at.url).await;
        }
        let admin = AdminClient::load(data, at)?;
        let (_, mut state) = admin.load_state().await?;
        let owner_id = owner(data)?.id().clone();
        if !state.is_member(&owner_id, now()) {
            let member = Member { member: owner_id.clone(), invite: None };
            let statement =
                admin.sign(&member, YEAR_MS).map_err(|e| fill("apps.membership", &[("error", &e.to_string())]))?;
            admin.submit(&statement).await.map_err(|e| fill("apps.admit_owner", &[("error", &e.to_string())]))?;
            state = admin.load_state().await?.1;
            if !state.is_member(&owner_id, now()) {
                return Err(t("apps.owner_not_member").into());
            }
        }
        Ok(Self { data: data.to_path_buf(), admin, state, member: false })
    }

    /// A member's node folder (docs/07 §11.4): the node of the folder (reached at `node_url`, checked against its key
    /// file) and the network state it holds. The owner key must be its keeper in the log, with the level the network
    /// asks for apps.
    async fn open_member(data: &Path, node_url: Option<&str>) -> Result<Self, String> {
        let url = node_url.ok_or(t("apps.member_node_url"))?;
        let node = keyfile::load_existing(&data.join(keyfile::KEY_FILE))?.ok_or(t("apps.member_node_url"))?;
        let keeper = owner(data)?;
        let keeper_id = keeper.id().clone();
        let mut client = Client::new(keeper, url, Some(node.id().clone())).map_err(|e| e.to_string())?;
        client.node_info().await.map_err(|e| {
            fill("apps.login_at_host", &[("host", node.id().as_str()), ("url", url), ("error", &e.to_string())])
        })?;
        let net = client.net().cloned().ok_or(t("apps.member_node_url"))?;
        let admin = AdminClient::reader(url, &net, node.id())?;
        let (_, state) = admin.load_state().await?;
        let at = now();
        if state.keeper_of(node.id(), at).is_none_or(|(kept_by, _)| kept_by != keeper_id) {
            return Err(t("apps.member_no_keeper").into());
        }
        let needed = state.manifest().app_min_level();
        let level = state.level(&keeper_id, at).unwrap_or(0);
        if level < needed {
            return Err(fill("apps.member_level", &[("level", &level.to_string()), ("needed", &needed.to_string())]));
        }
        Ok(Self { data: data.to_path_buf(), admin, state, member: true })
    }

    /// Every host must be sealed with `web` (level ≥ 1); a member's own node must be one of them.
    fn check_hosts(&self, hosts: &[Id]) -> Result<(), String> {
        if self.member && !hosts.contains(self.admin.node_id()) {
            return Err(t("apps.member_own_node").into());
        }
        for host in hosts {
            if !is_web_host(&self.state, host, now()) {
                if self.member && host == self.admin.node_id() {
                    return Err(t("apps.member_host_without_web").into());
                }
                return Err(fill(
                    "apps.host_without_web",
                    &[("host", host.as_str()), ("data", &self.data.display().to_string())],
                ));
            }
        }
        Ok(())
    }

    /// Where to reach a node: the address of the admin commands for the owner node, else its card in the log.
    fn url_of(&self, id: &Id) -> Option<String> {
        if id == self.admin.node_id() {
            return Some(self.admin.node_url().to_owned());
        }
        self.state.card_of(id).and_then(|card| card.urls().first().cloned())
    }

    /// The owner logged in at the first host of `hosts` that is a gateway - a member at its own node (its keeper) -
    /// retried while the membership is not there yet.
    async fn client(&self, hosts: &[Id]) -> Result<(Client, Id), String> {
        let gateways: Vec<Id> = self.state.gateways(now()).into_iter().map(|(id, _)| id).collect();
        let host = if self.member {
            hosts.iter().find(|host| *host == self.admin.node_id()).ok_or(t("apps.member_own_node"))?
        } else {
            hosts.iter().find(|host| gateways.contains(host)).ok_or(t("apps.no_receiver_host"))?
        };
        let url = self.url_of(host).ok_or_else(|| fill("apps.no_host_address", &[("host", host.as_str())]))?;
        let deadline = Instant::now() + MEMBER_WAIT;
        loop {
            let mut client = Client::new(owner(&self.data)?, &url, Some(host.clone())).map_err(|e| e.to_string())?;
            match client.connect().await {
                Ok(()) => return Ok((client, host.clone())),
                Err(SdkError::Node { code, .. }) if code == "NOT_MEMBER" && Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(error) => {
                    return Err(fill(
                        "apps.login_at_host",
                        &[("host", host.as_str()), ("url", &url), ("error", &error.to_string())],
                    ));
                }
            }
        }
    }

    /// Hands `statement` to every host of `previous` it no longer lists (`/v4/app/update`): they stop at once.
    /// Returns (told, not reached); a host that does not host the app (any more) counts as told.
    async fn retire(&self, previous: Option<&AppVersion>, statement: &Statement, hosts: &[Id]) -> (Vec<Id>, Vec<Id>) {
        let (mut told, mut unreached) = (Vec::new(), Vec::new());
        let Some(previous) = previous else { return (told, unreached) };
        for id in previous.manifest.hosts.iter().filter(|id| !hosts.contains(id)).take(64) {
            let Some(source) = self.url_of(id).and_then(|url| BlobSource::new(&url).ok()) else {
                unreached.push(id.clone());
                continue;
            };
            match bridge_sdk::announce_app(&source, statement).await {
                Ok(_) => told.push(id.clone()),
                Err(SdkError::Node { code, .. }) if code == "NOT_FOUND" || code == "REPLAY" => told.push(id.clone()),
                Err(_) => unreached.push(id.clone()),
            }
        }
        (told, unreached)
    }

    /// The newest version of `app` any host knows (the owner node first, then web hosts of the log).
    pub(crate) async fn current(&self, app: &Id) -> Option<AppVersion> {
        let mut candidates: Vec<Id> = vec![self.admin.node_id().clone()];
        for (id, _) in self.state.gateways(now()) {
            if is_web_host(&self.state, &id, now()) && !candidates.contains(&id) {
                candidates.push(id);
            }
        }
        let mut best: Option<AppVersion> = None;
        for id in candidates.into_iter().take(MAX_ASKED) {
            let Some(source) = self.url_of(&id).and_then(|url| BlobSource::new(&url).ok()) else { continue };
            if let Ok(found) = bridge_sdk::fetch_app(&source, app, self.admin.net()).await {
                if best.as_ref().is_none_or(|best| found.manifest.version > best.manifest.version) {
                    best = Some(found);
                }
            }
        }
        best
    }

    /// Hands `statement` to the log: the admin key submits it; a member logs in at a gateway and hands it in there
    /// (`/v4/names/submit`: names and the deletion of its own apps, docs/07 §11.4).
    pub(crate) async fn submit(&self, statement: &Statement) -> Result<Submitted, String> {
        if !self.member {
            return self.admin.submit(statement).await;
        }
        let mut last = t("apps.no_gateway").to_owned();
        for (gateway, _) in self.state.gateways(now()).into_iter().take(MAX_ASKED) {
            let Some(url) = self.url_of(&gateway) else { continue };
            let mut client = Client::new(owner(&self.data)?, &url, Some(gateway.clone())).map_err(|e| e.to_string())?;
            if let Err(error) = client.connect().await {
                last = error.to_string();
                continue;
            }
            let http = bridge_transport::HttpClient::new(&url, Duration::from_secs(60)).map_err(|e| e.to_string())?;
            let body = statement.canonical_bytes().to_vec();
            match http.post("/v4/names/submit", client.session_token(), body).await {
                Ok(answer) if answer.status == 200 => {
                    let index = parse_strict(&answer.body, 4096)
                        .ok()
                        .and_then(|value| value.get("index").and_then(Value::as_u64))
                        .unwrap_or(0);
                    return Ok(Submitted { index, hash: statement.hash() });
                }
                Ok(answer) => last = format!("{gateway}: {} {}", answer.status, String::from_utf8_lossy(&answer.body)),
                Err(error) => last = format!("{gateway}: {error}"),
            }
        }
        Err(last)
    }
}

/// How long `app delete` waits until the log has the deletion.
const DELETE_WAIT: Duration = Duration::from_secs(30);

/// `app delete` (docs/07 §10): a `retire` entry signed with the app key and the owner key of the folder, handed to the
/// owner node; once the log has it, the app key is removed. Returns the names that ended with the app.
pub async fn delete<'a>(data: &Path, app: &Id, at: impl Into<At<'a>>) -> Result<Vec<String>, String> {
    let (key, _) = load(data, app)?;
    let owner_key = owner(data)?;
    let owner = Owner::open(data, at.into()).await?;
    let at = now();
    let names: Vec<String> =
        owner.state.names_for(app, at).into_iter().map(|resolved| resolved.info.name.name.clone()).collect();
    if !owner.state.is_retired(app, at) {
        let body = Retire::new(&key, &owner_key, at).map_err(|e| fill("apps.delete", &[("error", &e.to_string())]))?;
        let statement = body
            .sign_retire(owner.admin.net(), at, &key, &owner_key)
            .map_err(|e| fill("apps.delete", &[("error", &e.to_string())]))?;
        owner.submit(&statement).await.map_err(|e| fill("apps.delete", &[("error", &e.to_string())]))?;
        let deadline = Instant::now() + DELETE_WAIT;
        loop {
            let (_, state) = owner.admin.load_state().await?;
            if state.is_retired(app, now()) {
                break;
            }
            if Instant::now() >= deadline {
                return Err(t("apps.delete_pending").into());
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    std::fs::remove_file(app_key_path(data, app)).map_err(|e| fill("apps.delete_key", &[("error", &e.to_string())]))?;
    let _ = std::fs::remove_file(version_path(data, app));
    Ok(names)
}

/// What `app publish` / `app hosts` did.
pub struct Done {
    /// The new version.
    pub version: u64,
    /// The host it was handed to.
    pub host: Id,
    /// Its address there.
    pub url: String,
    /// Served there right away.
    pub active: bool,
    /// All hosts of the version.
    pub hosts: Vec<Id>,
    /// Hosts of the previous version that were told they are no longer hosts.
    pub retired: Vec<Id>,
    /// Hosts of the previous version that could not be told (they stop when they learn the version otherwise).
    pub unreached: Vec<Id>,
}

/// `app publish`: a new version from `folder` (version +1; hosts as given, else those of the current version, else
/// the owner node).
pub async fn publish<'a>(
    data: &Path,
    app: &Id,
    folder: &Path,
    hosts: Vec<Id>,
    entry: Option<&str>,
    description: Option<&str>,
    at: impl Into<At<'a>>,
) -> Result<Done, String> {
    let (key, name) = load(data, app)?;
    publish_key(data, &key, name, folder, hosts, entry, description, at.into()).await
}

/// Like [`publish`] with the app key given (the owner backup keeps its own key, docs/12 §10).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_key(
    data: &Path,
    key: &Identity,
    name: String,
    folder: &Path,
    hosts: Vec<Id>,
    entry: Option<&str>,
    description: Option<&str>,
    at: At<'_>,
) -> Result<Done, String> {
    let app = key.id();
    let owner = Owner::open(data, at).await?;
    let current = owner.current(app).await;
    let hosts = if !hosts.is_empty() {
        hosts
    } else if let Some(current) = &current {
        current.manifest.hosts.clone()
    } else {
        vec![owner.admin.node_id().clone()]
    };
    owner.check_hosts(&hosts)?;
    let draft = AppDraft {
        name,
        description: description
            .map(str::to_owned)
            .or_else(|| current.as_ref().map(|current| current.manifest.description.clone()))
            .unwrap_or_default(),
        entry: entry.unwrap_or("index.html").to_owned(),
        version: current
            .as_ref()
            .map_or(1, |current| current.manifest.version.saturating_add(1))
            .max(last_published(data, app).saturating_add(1)),
        hosts: hosts.clone(),
    };
    let (client, host) = owner.client(&hosts).await?;
    let (statement, published) = client
        .publish_folder(key, folder, &draft)
        .await
        .map_err(|e| fill("apps.publish", &[("error", &e.to_string())]))?;
    remember_published(data, app, published.version);
    let (retired, unreached) = owner.retire(current.as_ref(), &statement, &hosts).await;
    let url = owner.url_of(&host).unwrap_or_default();
    Ok(Done { version: published.version, host, url, active: published.active, hosts, retired, unreached })
}

/// `app hosts`: a new version with the same files and changed hosts.
pub async fn change_hosts<'a>(
    data: &Path,
    app: &Id,
    add: Vec<Id>,
    remove: Vec<Id>,
    at: impl Into<At<'a>>,
) -> Result<Done, String> {
    let (key, _) = load(data, app)?;
    let owner = Owner::open(data, at.into()).await?;
    let current = owner.current(app).await.ok_or(t("apps.no_version"))?;
    let mut hosts: Vec<Id> = current.manifest.hosts.iter().filter(|host| !remove.contains(host)).cloned().collect();
    for host in add {
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() {
        return Err(t("apps.no_host").into());
    }
    // `app hosts` uploads nothing: the new hosts fetch the files from the hosts of the new version. Without one of the
    // current hosts among them nobody would have the files - and the old hosts stop at once (fail closed).
    if !hosts.iter().any(|host| current.manifest.hosts.contains(host)) {
        return Err(t("apps.keep_one_host").into());
    }
    owner.check_hosts(&hosts)?;
    republish(data, &owner, &key, &current, hosts).await
}

/// A version is renewed once it ends within this time (docs/07 §9): BridgeControll, which does it every few hours,
/// then has two months to run once.
pub const RENEW_BEFORE_MS: i64 = 60 * 24 * 3600 * 1000;
/// From this close to the end, hosts that no longer count (no `web` seal) are left out of a renewal. Before, the
/// renewal waits for them: a host without its seal for a while is not dropped for good.
pub const RENEW_WITHOUT_LOST_HOSTS_MS: i64 = 14 * 24 * 3600 * 1000;

/// `app renew` (docs/07 §9): if the current version of `app` ends within [`RENEW_BEFORE_MS`], a new version with the
/// same files, hosts and texts, valid for a year again - visitors notice nothing. `Ok(None)`: not due yet.
pub async fn renew<'a>(data: &Path, app: &Id, at: impl Into<At<'a>>) -> Result<Option<Done>, String> {
    renew_at(data, app, at.into(), now()).await
}

/// [`renew`] as if it were `at` (only for the decision whether it is due; the new version is signed with the clock).
async fn renew_at(data: &Path, app: &Id, reach: At<'_>, at: i64) -> Result<Option<Done>, String> {
    let (key, _) = load(data, app)?;
    let owner = Owner::open(data, reach).await?;
    let current = owner.current(app).await.ok_or(t("apps.no_version"))?;
    let left = current.statement.times().1.saturating_sub(at);
    if left > RENEW_BEFORE_MS {
        return Ok(None);
    }
    let counting: Vec<Id> =
        current.manifest.hosts.iter().filter(|host| is_web_host(&owner.state, host, now())).cloned().collect();
    if counting.len() < current.manifest.hosts.len() && left > RENEW_WITHOUT_LOST_HOSTS_MS {
        let lost: Vec<&str> =
            current.manifest.hosts.iter().filter(|host| !counting.contains(host)).map(Id::as_str).collect();
        return Err(fill("apps.renew_waits", &[("hosts", &lost.join(", "))]));
    }
    if counting.is_empty() {
        return Err(t("apps.no_host").into());
    }
    owner.check_hosts(&counting)?;
    republish(data, &owner, &key, &current, counting).await.map(Some)
}

/// A new version of `current` with `hosts`, the same files and texts. Nothing is uploaded: hosts new to it fetch the
/// files from the others; hosts it leaves out are told to stop.
async fn republish(
    data: &Path,
    owner: &Owner,
    key: &Identity,
    current: &AppVersion,
    hosts: Vec<Id>,
) -> Result<Done, String> {
    let manifest: &AppManifest = &current.manifest;
    let draft = AppDraft {
        name: manifest.name.clone(),
        description: manifest.description.clone(),
        entry: manifest.entry.clone(),
        version: manifest.version.saturating_add(1).max(last_published(data, key.id()).saturating_add(1)),
        hosts: hosts.clone(),
    };
    let (client, host) = owner.client(&hosts).await?;
    let statement = client.sign_app(key, &draft, manifest.files.clone()).map_err(|e| e.to_string())?;
    let published =
        client.publish_app(&statement).await.map_err(|e| fill("apps.publish", &[("error", &e.to_string())]))?;
    remember_published(data, key.id(), published.version);
    let (retired, unreached) = owner.retire(Some(current), &statement, &hosts).await;
    let url = owner.url_of(&host).unwrap_or_default();
    Ok(Done { version: published.version, host, url, active: published.active, hosts, retired, unreached })
}

#[cfg(test)]
mod tests {
    use bridge_tests::apps::{app_folder, gone, served};
    use bridge_tests::net::TestNet;

    use super::*;

    /// The commands end to end: the owner node's folder makes an app, publishes it (the owner key is admitted as a
    /// member on the way), adds a host (it fetches the files itself) and removes the owner node (it stops).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn create_publish_and_change_hosts() -> Result<(), String> {
        let net = TestNet::create(bridge_net::JoinMode::Invite).await?;
        let data = net.owner.dir.path().to_path_buf();
        let (folder, _) = app_folder(100)?;
        let app = create(&data, "Spiel")?;
        let url = Some(net.owner.url.as_str());
        // Without a web seal the owner node may not host.
        let refused = publish(&data, &app, folder.path(), Vec::new(), None, None, url).await;
        assert!(refused.as_ref().err().is_some_and(|error| error.contains("web")), "{:?}", refused.as_ref().err());
        let services = bridge_node::admin::parse_services("gateway,log,witness,web")?;
        net.admin.seal(&net.owner.url, &net.owner.id(), 3, services).await?;
        let done = publish(&data, &app, folder.path(), Vec::new(), None, Some("Ein Test"), url).await?;
        assert_eq!((done.version, done.active, done.hosts.clone()), (1, true, vec![net.owner.id()]));
        let entry = b"<!doctype html><h1>Hallo Bridge-App</h1>";
        served(&format!("{}/app/{app}/", net.owner.url), entry).await?;
        // A second publish counts up and keeps the hosts.
        assert_eq!(publish(&data, &app, folder.path(), Vec::new(), None, None, url).await?.version, 2);
        // Add a host: it fetches the version itself.
        let host = net.add_node(&[]).await?;
        net.seal_as(&host, "gateway,web").await?;
        let added = change_hosts(&data, &app, vec![host.id()], Vec::new(), url).await?;
        assert_eq!((added.version, added.hosts.len()), (3, 2));
        served(&format!("{}/app/{app}/", host.url), entry).await?;
        // Remove the owner node: published at the remaining host, the owner node stops.
        let removed = change_hosts(&data, &app, Vec::new(), vec![net.owner.id()], url).await?;
        assert_eq!((removed.version, removed.host.clone()), (4, host.id()));
        gone(&format!("{}/app/{app}/", net.owner.url)).await?;
        served(&format!("{}/app/{app}/", host.url), entry).await?;
        assert!(change_hosts(&data, &app, Vec::new(), vec![host.id()], url).await.is_err(), "no host left");
        // A complete switch in one step would leave nobody with the files (`app hosts` uploads nothing): refused.
        let other = net.add_node(&[]).await?;
        net.seal_as(&other, "gateway,web").await?;
        let at_once = change_hosts(&data, &app, vec![other.id()], vec![host.id()], url).await;
        assert!(
            at_once.as_ref().err().is_some_and(|error| error.contains("current host must stay")),
            "{:?}",
            at_once.err()
        );
        // Add first, then remove: the removed host is told and stops at once.
        assert_eq!(change_hosts(&data, &app, vec![other.id()], Vec::new(), url).await?.version, 5);
        served(&format!("{}/app/{app}/", other.url), entry).await?;
        let moved = change_hosts(&data, &app, Vec::new(), vec![host.id()], url).await?;
        assert_eq!((moved.version, moved.hosts.clone()), (6, vec![other.id()]));
        assert_eq!((moved.retired.clone(), moved.unreached.len()), (vec![host.id()], 0));
        gone(&format!("{}/app/{app}/", host.url)).await?;
        served(&format!("{}/app/{app}/", other.url), entry).await?;
        Ok(())
    }

    #[test]
    fn app_key_file_roundtrip_and_checks() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let app = create(dir.path(), "Mein Spiel")?;
        let (key, name) = load(dir.path(), &app)?;
        assert_eq!((key.id(), name.as_str()), (&app, "Mein Spiel"));
        assert!(create(dir.path(), "").is_err());
        assert!(create(dir.path(), &"x".repeat(65)).is_err());
        // Another app's file under this ID: refused.
        let other = create(dir.path(), "Andere")?;
        std::fs::copy(app_key_path(dir.path(), &other), app_key_path(dir.path(), &app)).map_err(|e| e.to_string())?;
        assert!(load(dir.path(), &app).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode =
                std::fs::metadata(app_key_path(dir.path(), &other)).map_err(|e| e.to_string())?.permissions().mode();
            assert_eq!(mode & 0o077, 0, "only the owner may read the app key");
        }
        Ok(())
    }

    /// A member's node folder (docs/07 §11.4): no admin key - its node names the owner key as keeper, `app publish`
    /// uploads at that node (no gateway), `app delete` goes through a gateway. Before the node may host: refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_member_folder_publishes_at_its_own_node() -> Result<(), String> {
        let net = TestNet::create(bridge_net::JoinMode::Invite).await?;
        let services = bridge_node::admin::parse_services("gateway,log,witness,web")?;
        net.admin.seal(&net.owner.url, &net.owner.id(), 3, services).await?;
        let (node, keeper) = net.add_member_node().await?;
        let data = node.dir.path().to_path_buf();
        assert_eq!(owner(&data)?.id(), keeper.id(), "the folder's owner key is the node's keeper");
        let url = Some(node.url.as_str());
        let (folder, _) = app_folder(100)?;
        let app = create(&data, "Meine Seite")?;
        // Without the node's address: no way to publish.
        assert!(publish(&data, &app, folder.path(), Vec::new(), None, None, At::default()).await.is_err());
        net.kept(&node, &keeper).await?;
        net.synced(&node).await?;
        // The node hosts nothing yet (no web seal): refused with the member's explanation.
        let refused = publish(&data, &app, folder.path(), Vec::new(), None, None, url).await;
        assert_eq!(refused.err().as_deref(), Some(t("apps.member_host_without_web")));
        net.admin.seal(&node.url, &node.id(), 1, bridge_node::admin::parse_services("web")?).await?;
        net.synced(&node).await?;
        let done = publish(&data, &app, folder.path(), Vec::new(), None, None, url).await?;
        assert_eq!((done.version, done.hosts.clone()), (1, vec![node.id()]));
        let entry = b"<!doctype html><h1>Hallo Bridge-App</h1>";
        served(&format!("{}/app/{app}/", node.url), entry).await?;
        // The own node must stay a host.
        let refused = publish(&data, &app, folder.path(), vec![net.owner.id()], None, None, url).await;
        assert_eq!(refused.err().as_deref(), Some(t("apps.member_own_node")));
        // Deleting goes through the owner node (a gateway).
        delete(&data, &app, url).await?;
        gone(&format!("{}/app/{app}/", node.url)).await?;
        Ok(())
    }

    /// The note of the last published version: read bounded, anything else than a number counts as none, and it is
    /// no app key in the list.
    #[test]
    fn the_last_published_version_is_noted() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let app = create(dir.path(), "Seite")?;
        assert_eq!(last_published(dir.path(), &app), 0);
        remember_published(dir.path(), &app, 7);
        assert_eq!(last_published(dir.path(), &app), 7);
        assert_eq!(list(dir.path(), 10)?.len(), 1, "the note is no app key");
        for bad in ["x".repeat(100), "-3".into(), "99999999999999999999999".into(), String::new()] {
            std::fs::write(version_path(dir.path(), &app), bad.as_bytes()).map_err(|e| e.to_string())?;
            assert_eq!(last_published(dir.path(), &app), 0, "{bad}");
        }
        Ok(())
    }

    #[test]
    fn app_keys_are_listed() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        assert!(list(dir.path(), 10)?.is_empty(), "no folder yet");
        let b = create(dir.path(), "Zweite")?;
        let a = create(dir.path(), "Erste")?;
        std::fs::write(dir.path().join(APPS_DIR).join("kaputt.json"), b"{}").map_err(|e| e.to_string())?;
        std::fs::write(dir.path().join(APPS_DIR).join(format!("{}.json", Id::of_sign_key(&[9; 32]))), b"{}")
            .map_err(|e| e.to_string())?;
        let listed = list(dir.path(), 10)?;
        assert_eq!(listed, vec![(a, "Erste".to_owned()), (b, "Zweite".to_owned())]);
        assert_eq!(list(dir.path(), 1)?.len(), 1, "bounded");
        Ok(())
    }

    /// `app renew` (docs/07 §9): nothing while the version is young; two months before its end a new version with the
    /// same files and hosts, valid for a year again. A host that lost its web seal is waited for until two weeks before
    /// the end, then left out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_version_is_renewed_before_it_ends() -> Result<(), String> {
        const DAY: i64 = 24 * 3600 * 1000;
        let net = TestNet::create(bridge_net::JoinMode::Invite).await?;
        let data = net.owner.dir.path().to_path_buf();
        let url = Some(net.owner.url.as_str());
        let services = bridge_node::admin::parse_services("gateway,log,witness,web")?;
        net.admin.seal(&net.owner.url, &net.owner.id(), 3, services).await?;
        let host = net.add_node(&[]).await?;
        net.seal_as(&host, "gateway,web").await?;
        let (folder, _) = app_folder(100)?;
        let app = create(&data, "Spiel")?;
        let first = publish(&data, &app, folder.path(), vec![net.owner.id(), host.id()], None, None, url).await?;
        assert_eq!(first.version, 1);
        let ends = |data: PathBuf, app: Id| async move {
            let owner = Owner::open(&data, url.into()).await?;
            let current = owner.current(&app).await.ok_or("no version")?;
            Ok::<_, String>((current.manifest.version, current.statement.times().1))
        };
        assert!(renew(&data, &app, url).await?.is_none(), "a fresh version is not due");
        let (_, end) = ends(data.clone(), app.clone()).await?;
        assert!(renew_at(&data, &app, url.into(), end - RENEW_BEFORE_MS - DAY).await?.is_none(), "not yet");

        let renewed = renew_at(&data, &app, url.into(), end - 30 * DAY).await?.ok_or("due 30 days before the end")?;
        assert_eq!((renewed.version, renewed.hosts.clone()), (2, vec![net.owner.id(), host.id()]));
        let entry = b"<!doctype html><h1>Hallo Bridge-App</h1>";
        served(&format!("{}/app/{app}/", net.owner.url), entry).await?;
        served(&format!("{}/app/{app}/", host.url), entry).await?;
        let (version, new_end) = ends(data.clone(), app.clone()).await?;
        assert!(version == 2 && new_end > end, "valid for longer: {new_end} > {end}");

        // The host loses its web seal: a month before the end the renewal waits for it ...
        net.seal_as(&host, "gateway").await?;
        let waits = renew_at(&data, &app, url.into(), new_end - 30 * DAY).await;
        assert!(waits.as_ref().err().is_some_and(|error| error.contains(host.id().as_str())), "{:?}", waits.err());
        assert_eq!(ends(data.clone(), app.clone()).await?.0, 2, "nothing published");
        // ... ten days before it goes on without it; the host is told to stop.
        let without = renew_at(&data, &app, url.into(), new_end - 10 * DAY).await?.ok_or("due without the host")?;
        assert_eq!(
            (without.version, without.hosts.clone(), without.retired.clone()),
            (3, vec![net.owner.id()], vec![host.id()])
        );
        served(&format!("{}/app/{app}/", net.owner.url), entry).await?;
        gone(&format!("{}/app/{app}/", host.url)).await?;
        // An app the folder has no key for is refused, nothing else happens.
        let stranger = Identity::generate(&mut OsRng);
        assert!(renew(&data, stranger.id(), url).await.is_err());
        Ok(())
    }
}
