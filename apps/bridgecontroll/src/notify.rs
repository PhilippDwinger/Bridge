//! Windows notifications (docs/11 §24, ADR 0041): BridgeControll says when a node of this PC failed, a report or a
//! hosting request came in, or the log alarm rings - also while its page is closed.
//!
//! - Every [`crate::Options::notify_interval`] a round looks at every node of the settings ([`observe`]) and
//!   [`Notes::decide`]s what is new against the state seen last (`notify.json`). A node seen for the first time:
//!   today's state counts as seen (no flood of old things).
//! - Only own names (the network name of the settings, else the node name) and numbers go into a notification - never
//!   text of others (a report's text, the name of a website or a member): a notification looks like one of the system.
//! - At most one per kind and node in [`PAUSE_MS`] (what comes in meanwhile, the next one counts), at most
//!   [`MAX_PER_HOUR`] in all. Switched off: nothing is shown, the seen state goes on.
//! - Windows: [`SystemNotifier`] through PowerShell ([`crate::powershell`]); elsewhere none. Tests put a stand-in into
//!   [`crate::Options::notifier`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bridge_core::json::parse_strict;
use serde_json::{Map, Value, json};

use crate::config::{self, NodeEntry, NodeRole};
use crate::powershell;
use crate::public::GATE_ID;
use crate::supervisor::RunState;
use crate::{App, now_ms, texts};

/// The sender ID Windows shows the notifications under.
pub const APP_ID: &str = "Bridge4.BridgeControll";
/// The seen state in the app folder.
pub const STATE_FILE: &str = "notify.json";
/// Largest state file read.
const MAX_STATE_BYTES: usize = 64 * 1024;
/// Shortest time between two notifications of one kind about one node.
pub const PAUSE_MS: i64 = 10 * 60 * 1000;
/// Most notifications in an hour.
pub const MAX_PER_HOUR: usize = 12;
const HOUR_MS: i64 = 60 * 60 * 1000;
/// Longest title and text of a notification.
pub const MAX_TITLE_CHARS: usize = 120;
/// Longest text of a notification.
pub const MAX_TEXT_CHARS: usize = 300;
/// Longest name in a notification.
pub const MAX_NAME_CHARS: usize = 60;
/// Shortest time between two test notifications.
pub const TEST_PAUSE_MS: i64 = 3000;
/// Longest wait for the open reports of an owner node in a round.
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// Most reports and hosting requests looked at per node and round.
const MAX_LOOKED_AT: usize = 100;

/// What a notification is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// The watchdog gave a node (or the gate) up.
    Failed,
    /// New open reports at an owner node.
    Report,
    /// New hosting requests at a node.
    Hosting,
    /// More evidence against log operators.
    Alarm,
    /// "Send a test notification".
    Test,
}

impl Kind {
    /// Name in logs and tests.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Report => "report",
            Self::Hosting => "hosting",
            Self::Alarm => "alarm",
            Self::Test => "test",
        }
    }
}

/// One notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// What it is about.
    pub kind: Kind,
    /// The node (`gate` for the gate; none for the test).
    pub node: Option<String>,
    /// Title (own words and names only).
    pub title: String,
    /// Text.
    pub text: String,
    /// What a click opens (BridgeControll on 127.0.0.1 - no secret).
    pub link: String,
}

/// Shows notifications.
pub trait Notifier: Send + Sync + std::fmt::Debug {
    /// Notifications can be shown on this system.
    fn supported(&self) -> bool;
    /// Shows `note` with `icon`; answers how Windows treats the notifications of this app (`Enabled`, …) if it says.
    fn show(&self, note: &Note, icon: &Path) -> Result<Option<String>, String>;
}

/// The notifier the app uses.
pub type SharedNotifier = Arc<dyn Notifier>;

/// Windows notifications through PowerShell; on other systems none.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemNotifier;

impl Notifier for SystemNotifier {
    fn supported(&self) -> bool {
        cfg!(windows)
    }

    fn show(&self, note: &Note, icon: &Path) -> Result<Option<String>, String> {
        if !cfg!(windows) {
            return Ok(None);
        }
        let script = windows_script(note, icon)?;
        let output = powershell::run(&powershell::encoded(&script)).map_err(|e| e.to_string())?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            return Err(error.lines().next().unwrap_or("PowerShell failed").chars().take(300).collect());
        }
        Ok(setting_of(&String::from_utf8_lossy(&output.stdout)))
    }
}

/// What Windows says about the notifications of this app: the script's line `setting=<value>`, only known values.
#[must_use]
pub fn setting_of(stdout: &str) -> Option<String> {
    const KNOWN: [&str; 5] =
        ["Enabled", "DisabledForApplication", "DisabledForUser", "DisabledByGroupPolicy", "DisabledByManifest"];
    stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix("setting="))
        .find(|value| KNOWN.contains(value))
        .map(str::to_owned)
}

/// `text` without control characters (spaces instead), trimmed, at most `max` characters (`…` at the end if cut).
#[must_use]
pub fn clean(text: &str, max: usize) -> String {
    let spaced: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let trimmed = spaced.trim();
    if trimmed.chars().count() <= max {
        return trimmed.to_owned();
    }
    let mut cut: String = trimmed.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// `text` for the toast's XML: [`clean`]ed, `& < > " '` as entities and the typographic single quotes as character
/// references - so no character of it can end the PowerShell string around the XML.
#[must_use]
pub fn xml_text(text: &str, max: usize) -> String {
    let mut out = String::new();
    for c in clean(text, max).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if powershell::SINGLE_QUOTES.contains(&c) => out.push_str(&format!("&#{};", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// The PowerShell script that names the sender ID in the registry (idempotent) and shows `note`; it prints
/// `setting=<what Windows says about this app's notifications>`.
pub fn windows_script(note: &Note, icon: &Path) -> Result<String, String> {
    let quote = |text: &str| powershell::quote(text).ok_or_else(|| format!("not for PowerShell: {text:?}"));
    let icon = quote(icon.to_str().ok_or("the icon path is no text")?)?;
    let xml = format!(
        "<toast activationType=\"protocol\" launch=\"{}\"><visual><binding template=\"ToastGeneric\"><text>{}</text>\
         <text>{}</text></binding></visual></toast>",
        xml_text(&note.link, 300),
        xml_text(&note.title, MAX_TITLE_CHARS),
        xml_text(&note.text, MAX_TEXT_CHARS)
    );
    let xml = quote(&xml)?;
    let id = quote(APP_ID)?;
    let key = quote(&format!("HKCU:\\Software\\Classes\\AppUserModelId\\{APP_ID}"))?;
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n\
         $id = {id}\n\
         $key = {key}\n\
         if (-not (Test-Path -LiteralPath $key)) {{ New-Item -Path $key -Force | Out-Null }}\n\
         New-ItemProperty -LiteralPath $key -Name DisplayName -Value 'BridgeControll' -PropertyType String -Force | Out-Null\n\
         New-ItemProperty -LiteralPath $key -Name IconUri -Value {icon} -PropertyType String -Force | Out-Null\n\
         [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null\n\
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null\n\
         $xml = New-Object Windows.Data.Xml.Dom.XmlDocument\n\
         $xml.LoadXml({xml})\n\
         $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id)\n\
         $notifier.Show([Windows.UI.Notifications.ToastNotification]::new($xml))\n\
         Write-Output ('setting=' + $notifier.Setting)\n"
    ))
}

/// What was seen last of one node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Seen {
    /// Newest report time seen (ms).
    pub reports: i64,
    /// Newest hosting request time seen (ms).
    pub hosting: i64,
    /// Evidence against log operators the node held (none: not known yet).
    pub evidence: Option<u64>,
}

/// What survives a restart (`notify.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// Notifications on.
    pub on: bool,
    /// Per node (its local ID).
    pub seen: BTreeMap<String, Seen>,
}

impl Default for Saved {
    fn default() -> Self {
        Self { on: true, seen: BTreeMap::new() }
    }
}

impl Saved {
    /// From `notify.json`; a missing or broken file is the default (notifications on, nothing seen - so nothing old
    /// floods in either). Only node IDs, at most [`config::MAX_NODES`], numbers not below 0.
    #[must_use]
    pub fn load(app_dir: &Path) -> Self {
        let Ok(bytes) = std::fs::read(app_dir.join(STATE_FILE)) else { return Self::default() };
        let Ok(value) = parse_strict(&bytes, MAX_STATE_BYTES) else { return Self::default() };
        let on = value.get("on").and_then(Value::as_bool).unwrap_or(true);
        let time = |row: &Map<String, Value>, name: &str| row.get(name).and_then(Value::as_i64).filter(|t| *t >= 0);
        let seen = value
            .get("seen")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter(|(id, _)| config::check_id(id).is_ok())
            .take(config::MAX_NODES)
            .filter_map(|(id, row)| {
                let row = row.as_object()?;
                let evidence = match row.get("evidence") {
                    None | Some(Value::Null) => None,
                    Some(value) => Some(value.as_u64()?),
                };
                Some((id.clone(), Seen { reports: time(row, "reports")?, hosting: time(row, "hosting")?, evidence }))
            })
            .collect();
        Self { on, seen }
    }

    fn to_value(&self) -> Value {
        let seen: Map<String, Value> = self
            .seen
            .iter()
            .map(|(id, seen)| {
                (id.clone(), json!({"reports": seen.reports, "hosting": seen.hosting, "evidence": seen.evidence}))
            })
            .collect();
        json!({"on": self.on, "seen": seen})
    }
}

/// What a round saw of one node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    /// The watchdog gave it up.
    pub failed: bool,
    /// When its open reports came in (none: not asked - no owner node, not running, no answer).
    pub reports: Option<Vec<i64>>,
    /// When its open hosting requests came in (none: not read).
    pub hosting: Option<Vec<i64>>,
    /// Evidence against log operators it holds (none: not known).
    pub evidence: Option<u64>,
}

/// The node a notification is about, in own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct About {
    /// Its local ID (`gate` for the gate).
    pub id: String,
    /// The network name of the settings, else the node name ([`clean`]ed).
    pub label: String,
    /// What a click opens.
    pub link: String,
}

#[derive(Debug, Default)]
struct Inner {
    saved: Saved,
    changed: bool,
    last: HashMap<(Kind, String), i64>,
    shown: VecDeque<i64>,
    failed: HashSet<String>,
    last_test: Option<i64>,
}

impl Inner {
    /// Room for one more notification in the last hour.
    fn room(&mut self, now: i64) -> bool {
        while self.shown.front().is_some_and(|at| now - at >= HOUR_MS) {
            self.shown.pop_front();
        }
        self.shown.len() < MAX_PER_HOUR
    }

    /// A notification of `kind` about `id` may be shown now.
    fn allowed(&mut self, kind: Kind, id: &str, now: i64) -> bool {
        self.room(now) && self.last.get(&(kind, id.to_owned())).is_none_or(|at| now - at >= PAUSE_MS)
    }

    fn record(&mut self, kind: Kind, id: &str, now: i64) {
        self.last.insert((kind, id.to_owned()), now);
        self.shown.push_back(now);
    }

    fn seen(&mut self, id: &str) -> &mut Seen {
        self.changed = true;
        self.saved.seen.entry(id.to_owned()).or_default()
    }
}

/// The app's notification state.
#[derive(Debug, Default)]
pub struct Notes {
    inner: Mutex<Inner>,
}

fn lock(mutex: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How many of `times` are newer than `after`, and the newest of them.
fn newer(times: &[i64], after: i64) -> (usize, i64) {
    times.iter().filter(|t| **t > after).fold((0, after), |(count, newest), t| (count + 1, newest.max(*t)))
}

impl Notes {
    /// The state of `app_dir`.
    #[must_use]
    pub fn load(app_dir: &Path) -> Self {
        Self { inner: Mutex::new(Inner { saved: Saved::load(app_dir), ..Inner::default() }) }
    }

    /// Notifications are on.
    #[must_use]
    pub fn on(&self) -> bool {
        lock(&self.inner).saved.on
    }

    /// Switches notifications on or off (saved at once).
    pub fn set_on(&self, app_dir: &Path, on: bool) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        inner.saved.on = on;
        config::write_private(&app_dir.join(STATE_FILE), inner.saved.to_value().to_string().as_bytes())?;
        inner.changed = false;
        Ok(())
    }

    /// The seen state of a node (tests).
    #[must_use]
    pub fn seen(&self, id: &str) -> Option<Seen> {
        lock(&self.inner).saved.seen.get(id).copied()
    }

    /// What is new about `about` since the last round, as notifications (none while switched off or over the
    /// bounds); the seen state follows.
    pub fn decide(&self, about: &About, observed: &Observed, now: i64) -> Vec<Note> {
        let mut inner = lock(&self.inner);
        let on = inner.saved.on;
        let id = about.id.as_str();
        let mut notes = Vec::new();
        if !inner.saved.seen.contains_key(id) {
            // First sight: what there is now counts as seen.
            let newest = |times: &Option<Vec<i64>>| times.iter().flatten().copied().fold(now, i64::max);
            let first = Seen { reports: newest(&observed.reports), hosting: newest(&observed.hosting), evidence: None };
            *inner.seen(id) = first;
        }
        if let Some(note) = decide_failed(&mut inner, about, observed.failed, on, now) {
            notes.push(note);
        }
        let seen = inner.saved.seen.get(id).copied().unwrap_or_default();
        if let Some(times) = &observed.reports {
            let (count, newest) = newer(times, seen.reports);
            if count > 0 && (!on || inner.allowed(Kind::Report, id, now)) {
                inner.seen(id).reports = newest;
                if on {
                    inner.record(Kind::Report, id, now);
                    notes.push(note(about, Kind::Report, count));
                }
            }
        }
        if let Some(times) = &observed.hosting {
            let (count, newest) = newer(times, seen.hosting);
            if count > 0 && (!on || inner.allowed(Kind::Hosting, id, now)) {
                inner.seen(id).hosting = newest;
                if on {
                    inner.record(Kind::Hosting, id, now);
                    notes.push(note(about, Kind::Hosting, count));
                }
            }
        }
        if let Some(count) = observed.evidence {
            match seen.evidence {
                Some(old) if count > old => {
                    if !on || inner.allowed(Kind::Alarm, id, now) {
                        inner.seen(id).evidence = Some(count);
                        if on {
                            inner.record(Kind::Alarm, id, now);
                            notes.push(note(about, Kind::Alarm, 1));
                        }
                    }
                }
                Some(old) if count == old => {}
                // Known for the first time, or less than before (a new log view): the base from now on.
                _ => inner.seen(id).evidence = Some(count),
            }
        }
        notes
    }

    /// The gate: a notification when the watchdog gave it up.
    pub fn decide_gate(&self, about: &About, failed: bool, now: i64) -> Option<Note> {
        let mut inner = lock(&self.inner);
        let on = inner.saved.on;
        decide_failed(&mut inner, about, failed, on, now)
    }

    /// Forgets nodes that are no longer in the settings.
    pub fn keep_only(&self, ids: &HashSet<String>) {
        let mut inner = lock(&self.inner);
        let before = inner.saved.seen.len();
        inner.saved.seen.retain(|id, _| ids.contains(id));
        if inner.saved.seen.len() != before {
            inner.changed = true;
        }
        inner.failed.retain(|id| id == GATE_ID || ids.contains(id));
        inner.last.retain(|(_, id), _| id == GATE_ID || ids.contains(id));
    }

    /// Writes `notify.json` if the seen state changed.
    pub fn store(&self, app_dir: &Path) {
        let mut inner = lock(&self.inner);
        if !inner.changed {
            return;
        }
        match config::write_private(&app_dir.join(STATE_FILE), inner.saved.to_value().to_string().as_bytes()) {
            Ok(()) => inner.changed = false,
            Err(error) => tracing::warn!(%error, "notify.json"),
        }
    }

    /// A test notification may go now (at most one in [`TEST_PAUSE_MS`]).
    fn test_allowed(&self, now: i64) -> bool {
        let mut inner = lock(&self.inner);
        if inner.last_test.is_some_and(|at| now - at < TEST_PAUSE_MS) {
            return false;
        }
        inner.last_test = Some(now);
        true
    }
}

/// Once per failure: a notification when the watchdog gave `about` up (then not again until it ran).
fn decide_failed(inner: &mut Inner, about: &About, failed: bool, on: bool, now: i64) -> Option<Note> {
    if !failed {
        inner.failed.remove(&about.id);
        return None;
    }
    if inner.failed.contains(&about.id) {
        return None;
    }
    if !on {
        inner.failed.insert(about.id.clone());
        return None;
    }
    if !inner.room(now) {
        return None;
    }
    inner.failed.insert(about.id.clone());
    inner.record(Kind::Failed, &about.id, now);
    Some(note(about, Kind::Failed, 1))
}

/// The notification of `kind` about `about` (`count` new things).
fn note(about: &About, kind: Kind, count: usize) -> Note {
    let name = [("name", about.label.as_str())];
    let count_text = count.to_string();
    let counted = [("count", count_text.as_str())];
    let gate = about.id == GATE_ID;
    let (title, text) = match kind {
        Kind::Failed if gate => (texts::t("notify.gate_title").to_owned(), texts::t("notify.gate_text").to_owned()),
        Kind::Failed => (texts::fill("notify.failed_title", &name), texts::t("notify.failed_text").to_owned()),
        Kind::Report if count == 1 => (texts::fill("notify.report_title", &name), texts::t("notify.report_one").into()),
        Kind::Report => (texts::fill("notify.report_title", &name), texts::fill("notify.report_many", &counted)),
        Kind::Hosting if count == 1 => {
            (texts::fill("notify.hosting_title", &name), texts::t("notify.hosting_one").to_owned())
        }
        Kind::Hosting => (texts::fill("notify.hosting_title", &name), texts::fill("notify.hosting_many", &counted)),
        Kind::Alarm => (texts::fill("notify.alarm_title", &name), texts::t("notify.alarm_text").to_owned()),
        Kind::Test => (texts::t("notify.test_title").to_owned(), texts::t("notify.test_text").to_owned()),
    };
    Note {
        kind,
        node: Some(about.id.clone()),
        title: clean(&title, MAX_TITLE_CHARS),
        text: clean(&text, MAX_TEXT_CHARS),
        link: about.link.clone(),
    }
}

/// BridgeControll's address on this PC with `route` (`#/…`).
fn link(app: &App, route: &str) -> String {
    format!("http://127.0.0.1:{}/{route}", app.port)
}

/// A node in own words.
fn about(app: &App, entry: &NodeEntry) -> About {
    let label = if entry.net_name.trim().is_empty() { &entry.name } else { &entry.net_name };
    About {
        id: entry.id.clone(),
        label: clean(label, MAX_NAME_CHARS),
        link: link(app, &format!("#/netz/{}", entry.id)),
    }
}

/// What there is to see of one node now: the watchdog's state, its open hosting requests (from its folder), the
/// evidence of the status round and - for a running owner node with a log view - its open reports.
async fn observe(app: &App, entry: &NodeEntry) -> Observed {
    let state = app.supervisor.status(&entry.id).state;
    let dir = app.node_dir(entry);
    let hosting = tokio::task::spawn_blocking(move || bridge_node::admin::hosting_requests(&dir, MAX_LOOKED_AT).ok())
        .await
        .ok()
        .flatten()
        .map(|requests| requests.iter().map(|request| request.at).collect());
    let (ready, evidence) = {
        let cache = app.poller.cache(&entry.id);
        let cache = cache.read().await;
        (cache.net.is_some(), cache.net.as_ref().map(|_| u64::try_from(cache.evidence).unwrap_or(u64::MAX)))
    };
    let reports = if entry.role == NodeRole::Owner && state == RunState::Running && ready {
        open_reports(app, entry).await
    } else {
        None
    };
    Observed { failed: state == RunState::Failed, reports, hosting, evidence }
}

/// When the open reports at the owner node came in (one query, at most 100 rows).
async fn open_reports(app: &App, entry: &NodeEntry) -> Option<Vec<i64>> {
    let admin = crate::ops::admin_client(app, entry).ok()?;
    let rows = tokio::time::timeout(QUERY_TIMEOUT, admin.reports("open", 100)).await.ok()?.ok()?;
    Some(
        rows.iter()
            .take(MAX_LOOKED_AT)
            .filter(|row| row.get("status").and_then(Value::as_str) == Some("open"))
            .filter_map(|row| row.get("received").and_then(Value::as_i64))
            .collect(),
    )
}

/// The icon file for Windows in the app folder (written if missing).
fn icon(app: &App) -> PathBuf {
    let path = app.options.app_dir.join(crate::startmenu::ICON_FILE_WINDOWS);
    if !path.is_file() {
        if let Err(error) = std::fs::write(&path, crate::startmenu::ICON_ICO) {
            tracing::warn!(%error, "notification icon");
        }
    }
    path
}

/// Shows `note` in the background; a failure goes to the log only.
fn deliver(app: &App, note: Note) {
    let notifier = Arc::clone(&app.options.notifier);
    let icon = icon(app);
    tokio::task::spawn_blocking(move || {
        if let Err(error) = notifier.show(&note, &icon) {
            tracing::warn!(%error, kind = note.kind.as_str(), "notification");
        }
    });
}

/// One round over all nodes of the settings and the gate.
pub async fn round(app: &App) {
    let nodes: Vec<NodeEntry> = app.config.lock().await.nodes.clone();
    let mut notes = Vec::new();
    for entry in &nodes {
        let observed = observe(app, entry).await;
        notes.extend(app.notes.decide(&about(app, entry), &observed, now_ms()));
    }
    let gate = About { id: GATE_ID.to_owned(), label: String::new(), link: link(app, "#/einstellungen") };
    let gate_failed = app.supervisor.status(GATE_ID).state == RunState::Failed;
    notes.extend(app.notes.decide_gate(&gate, gate_failed, now_ms()));
    app.notes.keep_only(&nodes.iter().map(|entry| entry.id.clone()).collect());
    app.notes.store(&app.options.app_dir);
    for note in notes {
        tracing::info!(kind = note.kind.as_str(), node = note.node.as_deref().unwrap_or_default(), "notification");
        deliver(app, note);
    }
}

/// The rounds, forever (only where notifications can be shown).
pub async fn rounds(app: Arc<App>) {
    if !app.options.notifier.supported() {
        return;
    }
    let mut ticker = tokio::time::interval(app.options.notify_interval.max(Duration::from_millis(100)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        round(&app).await;
    }
}

/// For the overview: `{"supported", "on"}`.
#[must_use]
pub fn view(app: &App) -> Value {
    json!({"supported": app.options.notifier.supported(), "on": app.notes.on()})
}

/// `POST /api/notify` `{"on"}`.
pub fn set(app: &App, on: bool) -> Result<Value, String> {
    app.notes.set_on(&app.options.app_dir, on)?;
    Ok(view(app))
}

/// `POST /api/notify/test`: a test notification now (also when switched off); says whether Windows shows the
/// notifications of BridgeControll.
pub async fn test(app: &App) -> Result<Value, String> {
    if !app.options.notifier.supported() {
        return Err(texts::t("notify.unsupported").into());
    }
    if !app.notes.test_allowed(now_ms()) {
        return Err(texts::t("notify.wait").into());
    }
    let about = About { id: String::new(), label: String::new(), link: link(app, "#/einstellungen") };
    let mut note = note(&about, Kind::Test, 1);
    note.node = None;
    let notifier = Arc::clone(&app.options.notifier);
    let icon = icon(app);
    let setting = tokio::task::spawn_blocking(move || notifier.show(&note, &icon))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|error| texts::fill("notify.failed", &[("error", &error)]))?;
    let enabled = setting.as_deref().is_none_or(|setting| setting == "Enabled");
    Ok(json!({"ok": true, "setting": setting, "enabled": enabled}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn about(id: &str) -> About {
        About { id: id.into(), label: "Testnetz".into(), link: format!("http://127.0.0.1:7380/#/netz/{id}") }
    }

    fn kinds(notes: &[Note]) -> Vec<&'static str> {
        notes.iter().map(|note| note.kind.as_str()).collect()
    }

    fn with(reports: &[i64], hosting: &[i64], evidence: Option<u64>) -> Observed {
        Observed { failed: false, reports: Some(reports.to_vec()), hosting: Some(hosting.to_vec()), evidence }
    }

    #[test]
    fn first_sight_counts_as_seen_then_new_things_are_told_with_their_number() {
        let notes = Notes::default();
        let node = about("0a1b2c3d");
        // Old reports and requests at the first round: nothing.
        assert!(notes.decide(&node, &with(&[NOW - 5000, NOW - 10], &[NOW - 1], Some(0)), NOW).is_empty());
        assert_eq!(notes.seen("0a1b2c3d"), Some(Seen { reports: NOW, hosting: NOW, evidence: Some(0) }));
        // Two new reports and one new request.
        let told = notes.decide(&node, &with(&[NOW - 10, NOW + 100, NOW + 200], &[NOW + 50], Some(0)), NOW + 300);
        assert_eq!(kinds(&told), ["report", "hosting"]);
        assert_eq!(told[0].title, "New report in “Testnetz”");
        assert!(told[0].text.contains('2'), "{}", told[0].text);
        assert_eq!(told[0].link, "http://127.0.0.1:7380/#/netz/0a1b2c3d");
        // The same again: nothing.
        let same = with(&[NOW - 10, NOW + 100, NOW + 200], &[NOW + 50], Some(0));
        assert!(notes.decide(&node, &same, NOW + 400).is_empty());
    }

    #[test]
    fn one_per_kind_and_node_in_the_pause_then_the_next_counts_all() {
        let notes = Notes::default();
        let node = about("0a1b2c3d");
        notes.decide(&node, &with(&[], &[], None), NOW);
        assert_eq!(kinds(&notes.decide(&node, &with(&[NOW + 1], &[], None), NOW + 10)), ["report"]);
        // Two more within the pause: nothing now ...
        assert!(notes.decide(&node, &with(&[NOW + 1, NOW + 20, NOW + 30], &[], None), NOW + 40).is_empty());
        // ... after it, both in one.
        let later = notes.decide(&node, &with(&[NOW + 1, NOW + 20, NOW + 30], &[], None), NOW + 10 + PAUSE_MS);
        assert_eq!(kinds(&later), ["report"]);
        assert!(later[0].text.contains('2'), "{}", later[0].text);
        // Another node is not held back by the pause of the first.
        let other = about("0a1b2c3e");
        notes.decide(&other, &with(&[], &[], None), NOW);
        assert_eq!(kinds(&notes.decide(&other, &with(&[NOW + 5], &[], None), NOW + 50)), ["report"]);
    }

    /// ATTACK: a flood (many nodes, many requests) gives at most MAX_PER_HOUR notifications an hour.
    #[test]
    fn at_most_twelve_an_hour() {
        let notes = Notes::default();
        let mut told = 0;
        for n in 0..40u32 {
            let node = about(&format!("{n:08x}"));
            notes.decide(&node, &with(&[], &[], None), NOW);
            told += notes.decide(&node, &with(&[], &[NOW + 1], None), NOW + 1).len();
        }
        assert_eq!(told, MAX_PER_HOUR);
        // An hour later there is room again - the requests held back are told then.
        let node = about(&format!("{:08x}", 39));
        assert_eq!(notes.decide(&node, &with(&[], &[NOW + 1], None), NOW + 2 + HOUR_MS).len(), 1);
    }

    #[test]
    fn a_failed_node_is_told_once_per_failure() {
        let notes = Notes::default();
        let node = about("0a1b2c3d");
        let failed = Observed { failed: true, ..Observed::default() };
        assert_eq!(kinds(&notes.decide(&node, &failed, NOW)), ["failed"]);
        assert!(notes.decide(&node, &failed, NOW + 1).is_empty(), "still the same failure");
        assert!(notes.decide(&node, &Observed::default(), NOW + 2).is_empty(), "runs again");
        let again = notes.decide(&node, &failed, NOW + 3);
        assert_eq!(kinds(&again), ["failed"], "a new failure - no pause for failures");
        assert_eq!(again[0].title, "“Testnetz” stopped");
        let gate =
            About { id: GATE_ID.into(), label: String::new(), link: "http://127.0.0.1:7380/#/einstellungen".into() };
        let told = notes.decide_gate(&gate, true, NOW);
        assert_eq!(told.map(|note| note.title), Some(texts::t("notify.gate_title").to_owned()));
        assert_eq!(notes.decide_gate(&gate, true, NOW + 1), None);
    }

    #[test]
    fn the_log_alarm_rings_when_evidence_grows() {
        let notes = Notes::default();
        let node = about("0a1b2c3d");
        // Evidence known at the first sight is the base (the dashboard shows it anyway).
        assert!(notes.decide(&node, &with(&[], &[], Some(2)), NOW).is_empty());
        assert!(notes.decide(&node, &with(&[], &[], None), NOW + 1).is_empty(), "not known this round");
        assert_eq!(kinds(&notes.decide(&node, &with(&[], &[], Some(3)), NOW + 2)), ["alarm"]);
        assert!(notes.decide(&node, &with(&[], &[], Some(1)), NOW + 3).is_empty(), "less: the new base");
        assert_eq!(kinds(&notes.decide(&node, &with(&[], &[], Some(2)), NOW + 4 + PAUSE_MS)), ["alarm"]);
    }

    #[test]
    fn switched_off_nothing_is_told_and_nothing_floods_in_afterwards() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let notes = Notes::load(dir.path());
        let node = about("0a1b2c3d");
        notes.decide(&node, &with(&[], &[], Some(0)), NOW);
        notes.set_on(dir.path(), false)?;
        let failed = Observed { failed: true, ..with(&[NOW + 1], &[NOW + 2], Some(1)) };
        assert!(notes.decide(&node, &failed, NOW + 10).is_empty());
        notes.set_on(dir.path(), true)?;
        assert!(notes.decide(&node, &failed, NOW + 20).is_empty(), "seen while off");
        assert_eq!(kinds(&notes.decide(&node, &with(&[NOW + 1, NOW + 30], &[NOW + 2], Some(1)), NOW + 40)), ["report"]);
        // The switch and the seen state survive a restart.
        notes.store(dir.path());
        let again = Notes::load(dir.path());
        assert!(again.on());
        assert_eq!(again.seen("0a1b2c3d"), Some(Seen { reports: NOW + 30, hosting: NOW + 2, evidence: Some(1) }));
        Ok(())
    }

    /// ATTACK: a broken or hostile state file is the default; only node IDs, no negative times, bounded.
    #[test]
    fn the_state_file_is_read_strictly() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let write = |text: &str| std::fs::write(dir.path().join(STATE_FILE), text).map_err(|e| e.to_string());
        for broken in ["", "{", "[]", "{\"on\": false, \"on\": true}", &"x".repeat(MAX_STATE_BYTES + 1)] {
            write(broken)?;
            assert_eq!(Saved::load(dir.path()), Saved::default(), "{:?}", &broken[..broken.len().min(20)]);
        }
        write(
            r#"{"on": false, "seen": {"0a1b2c3d": {"reports": 5, "hosting": 6, "evidence": 2},
                "../../x": {"reports": 1, "hosting": 1}, "0a1b2c3e": {"reports": -1, "hosting": 1},
                "0a1b2c3f": {"reports": 1, "hosting": 2, "evidence": "many"}, "0a1b2c40": {"reports": 1, "hosting": 2}}}"#,
        )?;
        let saved = Saved::load(dir.path());
        assert!(!saved.on);
        let ids: Vec<&str> = saved.seen.keys().map(String::as_str).collect();
        assert_eq!(ids, ["0a1b2c3d", "0a1b2c40"]);
        assert_eq!(saved.seen["0a1b2c40"], Seen { reports: 1, hosting: 2, evidence: None });
        Ok(())
    }

    /// ATTACK: names with XML, quotes of every kind and control characters stay text - in the XML and in the
    /// PowerShell string around it.
    #[test]
    fn names_cannot_break_out_of_the_xml_or_the_script() -> Result<(), String> {
        let hostile = "a</text><text>x</text>\u{2019}; Write-Output INJECTED; \u{2019}\"&'\n\u{1b}b";
        let node =
            About { id: "0a1b2c3d".into(), label: clean(hostile, MAX_NAME_CHARS), link: "http://127.0.0.1:1/".into() };
        let failed = note(&node, Kind::Failed, 1);
        let xml = xml_text(&failed.title, MAX_TITLE_CHARS);
        assert!(!xml.contains('<') && !xml.contains('\'') && !xml.contains('"') && !xml.contains('\u{2019}'), "{xml}");
        assert!(xml.contains("&lt;/text&gt;") && xml.contains("&#8217;") && xml.contains("&amp;"), "{xml}");
        let script = windows_script(
            &failed,
            Path::new(if cfg!(windows) { "C:\\a\u{2019}b\\i.ico" } else { "/a\u{2019}b/i.ico" }),
        )?;
        let xml_line = script.lines().find(|line| line.starts_with("$xml.LoadXml(")).ok_or("no LoadXml")?;
        // The XML is one PowerShell string: it opens after "(" and closes only before the final ")".
        let inner = xml_line.strip_prefix("$xml.LoadXml('").and_then(|rest| rest.strip_suffix("')")).ok_or(xml_line)?;
        assert!(!inner.chars().any(|c| powershell::SINGLE_QUOTES.contains(&c)), "{inner}");
        assert_eq!(script.lines().count(), 13, "no line breaks from a name");
        assert!(script.contains("\u{2019}\u{2019}b"), "the icon path's quote is doubled");
        // Bounds: a long name is cut.
        assert_eq!(clean(&"n".repeat(500), MAX_NAME_CHARS).chars().count(), MAX_NAME_CHARS);
        Ok(())
    }

    #[test]
    fn only_known_settings_are_taken() {
        assert_eq!(setting_of("\r\nsetting=Enabled\r\n").as_deref(), Some("Enabled"));
        assert_eq!(setting_of("setting=DisabledForUser").as_deref(), Some("DisabledForUser"));
        assert_eq!(setting_of("setting=<b>evil</b>"), None);
        assert_eq!(setting_of(""), None);
    }

    /// By hand on Windows (`cargo test -p bridgecontroll --lib real_notification -- --ignored`): the real way through
    /// PowerShell - the notification arrives in the notification center (then it is removed again).
    #[cfg(windows)]
    #[test]
    #[ignore = "shows a real notification on this PC"]
    fn real_notification_arrives() -> Result<(), String> {
        let app_dir = std::env::var_os("APPDATA").map(|dir| std::path::PathBuf::from(dir).join("BridgeControll2"));
        let icon = app_dir.map(|dir| dir.join(crate::startmenu::ICON_FILE_WINDOWS)).filter(|icon| icon.is_file());
        let icon = icon.ok_or("no BridgeControll2 folder with its icon")?;
        let note = note(&about("0a1b2c3d"), Kind::Report, 2);
        assert_eq!(SystemNotifier.show(&note, &icon)?.as_deref(), Some("Enabled"));
        let check = format!(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null\n\
             $m = [Windows.UI.Notifications.ToastNotificationManager]\n\
             Write-Output ('count=' + @($m::History.GetHistory({id})).Count)\n\
             $m::History.Clear({id})\n",
            id = powershell::quote(APP_ID).ok_or("quote")?
        );
        let output = powershell::run(&powershell::encoded(&check)).map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("count=1"), "{stdout} {}", String::from_utf8_lossy(&output.stderr));
        Ok(())
    }

    /// The real script on Windows: PowerShell parses it (the toast itself is not shown - `-WhatIf` is not possible
    /// for WinRT, so only the syntax is checked).
    #[cfg(windows)]
    #[test]
    fn powershell_parses_the_script() -> Result<(), String> {
        let node = about("0a1b2c3d");
        let script = windows_script(&note(&node, Kind::Report, 3), Path::new("C:\\x\u{2019}y\\i.ico"))?;
        let lines: Vec<String> = script.lines().map(powershell::quote).collect::<Option<_>>().ok_or("quote")?;
        let check = format!(
            "$s = @({}) -join \"`n\"\n$errors = $null\n\
             [void][System.Management.Automation.PSParser]::Tokenize($s, [ref]$errors)\n\
             Write-Output ('lines=' + $s.Split(\"`n\").Count + ' errors=' + $errors.Count)\n",
            lines.join(", ")
        );
        let output = powershell::run(&powershell::encoded(&check)).map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("lines=13 errors=0"), "{stdout} {}", String::from_utf8_lossy(&output.stderr));
        Ok(())
    }
}
