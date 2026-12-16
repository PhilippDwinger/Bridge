//! The Bridge PIN in BridgeControll (docs/11 §27, ADR 0044): the admin key of an owner node can be locked with a PIN.
//!
//! - **Locked** (after the start, "Lock now", or [`Pins::lock_after`] without an action of the screens): the key is
//!   not in memory. Every admin action answers `423` with the node ([`locked_error`] - the screens ask for the PIN in
//!   the system layer and try again). Background work that needs the key waits (owner backup, report notifications,
//!   a new seal after an address change, renewing the owner node's websites).
//! - **Unlocked**: the opened key lives only here, in memory ([`AdminSecret`] wipes itself), until the time is up.
//!   Every `POST` of the screens moves the time on ([`Pins::touch`]); polling does not.
//! - **Wrong PINs**: from the 5th wrong one in a row, the next check waits 30 s, then twice as long each time, at most
//!   15 min. One PIN check at a time (Argon2id takes 64 MiB and a fraction of a second).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bridge_core::Mnemonic;
use bridge_core::json::parse_strict;
use bridge_core::pin::PinProblem;
use bridge_node::admin_pin::{self, AdminSecret, PinError};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::config::{NodeEntry, NodeRole};
use crate::ops::{admin_client, entry_of, patient};
use crate::{App, texts};

/// The setting in the app folder.
pub const STATE_FILE: &str = "pin.json";
/// The choices of "Lock after" (minutes).
pub const MINUTES: [u32; 4] = [5, 15, 60, 240];
/// The default of "Lock after".
pub const DEFAULT_MINUTES: u32 = 15;
/// Wrong PINs in a row without waiting.
const FREE_TRIES: u32 = 4;
/// The first wait after too many wrong PINs.
const FIRST_WAIT: Duration = Duration::from_secs(30);
/// The longest wait.
const MAX_WAIT: Duration = Duration::from_secs(15 * 60);
/// Longest PIN or word line taken from a body.
const MAX_INPUT_CHARS: usize = 1024;
/// The marker of [`locked_error`]: `<text> [[bridge-pin:<node>]]`.
const MARK: &str = " [[bridge-pin:";
/// How often expired keys are dropped.
const TICK: Duration = Duration::from_secs(5);

struct Unlocked {
    secret: AdminSecret,
    until: Instant,
}

#[derive(Default)]
struct Tries {
    wrong: u32,
    blocked_until: Option<Instant>,
}

/// The PINs of this PC's owner nodes: what is unlocked, the wrong tries, "Lock after".
pub struct Pins {
    open: Mutex<HashMap<String, Unlocked>>,
    tries: Mutex<HashMap<String, Tries>>,
    minutes: Mutex<u32>,
    checking: tokio::sync::Semaphore,
    app_dir: PathBuf,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Pins {
    /// The state of `app_dir`: nothing unlocked, "Lock after" from `pin.json` (missing or broken: the default).
    #[must_use]
    pub fn load(app_dir: &Path) -> Self {
        let minutes = std::fs::read(app_dir.join(STATE_FILE))
            .ok()
            .and_then(|bytes| parse_strict(&bytes, 1024).ok())
            .and_then(|value| value.get("minutes").and_then(Value::as_u64))
            .and_then(|minutes| u32::try_from(minutes).ok())
            .filter(|minutes| MINUTES.contains(minutes))
            .unwrap_or(DEFAULT_MINUTES);
        Self {
            open: Mutex::new(HashMap::new()),
            tries: Mutex::new(HashMap::new()),
            minutes: Mutex::new(minutes),
            checking: tokio::sync::Semaphore::new(1),
            app_dir: app_dir.to_path_buf(),
        }
    }

    /// "Lock after" in minutes.
    #[must_use]
    pub fn minutes(&self) -> u32 {
        *guard(&self.minutes)
    }

    /// "Lock after".
    #[must_use]
    pub fn lock_after(&self) -> Duration {
        Duration::from_secs(u64::from(self.minutes()) * 60)
    }

    /// The opened key of node `id`, if it is unlocked now.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<AdminSecret> {
        let mut open = guard(&self.open);
        match open.get(id) {
            Some(unlocked) if unlocked.until > Instant::now() => Some(unlocked.secret.clone()),
            Some(_) => {
                open.remove(id);
                None
            }
            None => None,
        }
    }

    /// When node `id` locks again (`None`: locked).
    fn until(&self, id: &str) -> Option<Instant> {
        guard(&self.open).get(id).map(|unlocked| unlocked.until).filter(|until| *until > Instant::now())
    }

    fn put(&self, id: &str, secret: AdminSecret) -> Instant {
        let until = Instant::now() + self.lock_after();
        guard(&self.open).insert(id.to_owned(), Unlocked { secret, until });
        until
    }

    /// Locks node `id` now (the key in memory is wiped).
    pub fn forget(&self, id: &str) {
        guard(&self.open).remove(id);
    }

    /// An action of the screens: everything unlocked stays so for another [`Self::lock_after`].
    pub fn touch(&self) {
        let now = Instant::now();
        let until = now + self.lock_after();
        let mut open = guard(&self.open);
        open.retain(|_, unlocked| unlocked.until > now);
        for unlocked in open.values_mut() {
            unlocked.until = until;
        }
    }

    /// Drops every key whose time is up at `now`; returns how many.
    pub fn expire(&self, now: Instant) -> usize {
        let mut open = guard(&self.open);
        let before = open.len();
        open.retain(|_, unlocked| unlocked.until > now);
        before - open.len()
    }

    /// How long node `id` must still wait before the next PIN check.
    fn wait_left(&self, id: &str, now: Instant) -> Option<Duration> {
        guard(&self.tries)
            .get(id)
            .and_then(|tries| tries.blocked_until)
            .and_then(|until| until.checked_duration_since(now))
    }

    fn wrong(&self, id: &str, now: Instant) {
        let mut tries = guard(&self.tries);
        let entry = tries.entry(id.to_owned()).or_default();
        entry.wrong = entry.wrong.saturating_add(1);
        if entry.wrong > FREE_TRIES {
            let doublings = (entry.wrong - FREE_TRIES - 1).min(10);
            entry.blocked_until = Some(now + FIRST_WAIT.saturating_mul(1 << doublings).min(MAX_WAIT));
        }
    }

    fn right(&self, id: &str) {
        guard(&self.tries).remove(id);
    }

    fn save_minutes(&self, minutes: u32) -> Result<(), String> {
        crate::config::write_private(
            &self.app_dir.join(STATE_FILE),
            json!({"minutes": minutes}).to_string().as_bytes(),
        )?;
        *guard(&self.minutes) = minutes;
        Ok(())
    }

    /// The PIN state of owner node `id` (data folder `dir`) for the dashboard: `until` in whole minutes, `wait` in
    /// seconds rounded up to 5 - coarse on purpose, so the screens (which draw anew when the data changes) do not
    /// redraw the dashboard on every poll.
    #[must_use]
    pub fn view(&self, id: &str, dir: &Path) -> Value {
        let now = Instant::now();
        let minutes = |duration: Duration| duration.as_secs().div_ceil(60);
        let seconds = |duration: Duration| duration.as_secs().div_ceil(5).max(1) * 5;
        json!({
            "set": admin_pin::is_locked(dir),
            "unlocked": self.until(id).is_some(),
            "until": self.until(id).map(|until| minutes(until.saturating_duration_since(now))),
            "minutes": self.minutes(),
            "choices": MINUTES,
            "wait": self.wait_left(id, now).map(seconds),
        })
    }
}

/// The error of an admin action while the key of owner node `id` is locked (the API answers `423`, [`split_locked`]).
#[must_use]
pub fn locked_error(id: &str) -> String {
    format!("{}{MARK}{id}]]", texts::t("pin.locked"))
}

/// The text and node of a [`locked_error`] (also inside a longer error).
#[must_use]
pub fn split_locked(error: &str) -> Option<(String, String)> {
    let start = error.find(MARK)?;
    let rest = &error[start + MARK.len()..];
    let id = rest.split("]]").next().filter(|id| crate::config::check_id(id).is_ok())?;
    Some((texts::t("pin.locked").to_owned(), id.to_owned()))
}

/// An error as the screens show it outside an action (backup state, website rows): a locked key reads "Waiting for
/// your Bridge PIN".
#[must_use]
pub fn readable(error: &str) -> String {
    if split_locked(error).is_some() { texts::t("pin.waiting").to_owned() } else { error.to_owned() }
}

/// The opened admin key of `entry` for the library functions: `None` without a PIN (or not an owner node), the key if
/// unlocked, else the [`locked_error`].
pub fn key_for(app: &App, entry: &NodeEntry) -> Result<Option<AdminSecret>, String> {
    if entry.role != NodeRole::Owner {
        return Ok(None);
    }
    if let Some(secret) = app.pins.get(&entry.id) {
        return Ok(Some(secret));
    }
    if admin_pin::is_locked(&app.node_dir(entry)) {
        return Err(locked_error(&entry.id));
    }
    Ok(None)
}

/// Drops expired keys every few seconds.
pub async fn rounds(app: Arc<App>) {
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let dropped = app.pins.expire(Instant::now());
        if dropped > 0 {
            tracing::info!(dropped, "Bridge PIN: locked again");
        }
    }
}

fn input(body: &Map<String, Value>, name: &str) -> Result<Zeroizing<String>, String> {
    let value = body.get(name).and_then(Value::as_str).unwrap_or_default();
    if value.chars().count() > MAX_INPUT_CHARS {
        return Err(texts::t("pin.too_long").into());
    }
    Ok(Zeroizing::new(value.to_owned()))
}

fn rule_text(problem: PinProblem) -> String {
    match problem {
        PinProblem::TooShort => texts::t("pin.rule_short"),
        PinProblem::TooLong => texts::t("pin.rule_long"),
        PinProblem::Control => texts::t("pin.rule_control"),
        PinProblem::OneCharacter => texts::t("pin.rule_one"),
        PinProblem::Sequence => texts::t("pin.rule_sequence"),
    }
    .to_owned()
}

fn check_new(pin: &str) -> Result<(), String> {
    bridge_core::pin::check_pin(pin).map_err(rule_text)
}

async fn owner(app: &App, id: &str) -> Result<NodeEntry, String> {
    let entry = entry_of(app, id).await?;
    if entry.role != NodeRole::Owner {
        return Err(texts::t("pin.owner_only").into());
    }
    Ok(entry)
}

/// Runs a check of a PIN or the words for node `id` (one at a time, not while it must wait): wrong ones are counted.
async fn checked<T, F>(app: &App, id: &str, work: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, PinError> + Send + 'static,
    T: Send + 'static,
{
    let _turn = app.pins.checking.acquire().await.map_err(|e| e.to_string())?;
    let now = Instant::now();
    if let Some(left) = app.pins.wait_left(id, now) {
        return Err(texts::fill("pin.wait", &[("seconds", &left.as_secs().max(1).to_string())]));
    }
    match tokio::task::spawn_blocking(work).await.map_err(|e| e.to_string())? {
        Ok(value) => {
            app.pins.right(id);
            Ok(value)
        }
        Err(PinError::Wrong) => {
            app.pins.wrong(id, Instant::now());
            match app.pins.wait_left(id, Instant::now()) {
                Some(left) => Err(texts::fill("pin.wrong_wait", &[("seconds", &left.as_secs().max(1).to_string())])),
                None => Err(texts::t("pin.wrong").into()),
            }
        }
        Err(PinError::Weak(problem)) => Err(rule_text(problem)),
        Err(PinError::Other(error)) => Err(error),
    }
}

fn opened(app: &App, entry: &NodeEntry, secret: AdminSecret) -> Value {
    app.pins.put(&entry.id, secret);
    json!({"ok": true, "pin": app.pins.view(&entry.id, &app.node_dir(entry))})
}

/// `POST /api/nodes/<id>/pin-unlock` `{"pin"}`.
pub async fn unlock(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = owner(app, id).await?;
    let pin = input(body, "pin")?;
    let dir = app.node_dir(&entry);
    let secret = checked(app, &entry.id, move || admin_pin::unlock(&dir, &pin)).await?;
    tracing::info!(node = %entry.id, "Bridge PIN: unlocked");
    Ok(opened(app, &entry, secret))
}

/// `POST /api/nodes/<id>/pin-lock`.
pub async fn lock(app: &App, id: &str) -> Result<Value, String> {
    let entry = owner(app, id).await?;
    app.pins.forget(&entry.id);
    Ok(json!({"ok": true, "pin": app.pins.view(&entry.id, &app.node_dir(&entry))}))
}

/// `POST /api/nodes/<id>/pin-set` `{"pin","old"?}`: a first PIN (the owner node must run: the master card from its log
/// for `rescue`) or a new one instead of `old`.
pub async fn set(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = owner(app, id).await?;
    let pin = input(body, "pin")?;
    check_new(&pin)?;
    let dir = app.node_dir(&entry);
    if admin_pin::is_locked(&dir) {
        let old = input(body, "old")?;
        if old.is_empty() {
            return Err(texts::t("pin.old_missing").into());
        }
        let secret = checked(app, &entry.id, move || {
            let secret = admin_pin::unlock(&dir, &old)?;
            admin_pin::change(&dir, &secret, &pin)
        })
        .await?;
        tracing::info!(node = %entry.id, "Bridge PIN: changed");
        return Ok(opened(app, &entry, secret));
    }
    crate::ops::wait_ready(&entry).await.map_err(|_| texts::t("pin.needs_running").to_owned())?;
    let admin = admin_client(app, &entry)?;
    let (_, state) = patient(|| admin.load_state()).await?;
    let card = &state.manifest().card;
    if card.id() != admin.net() {
        return Err(texts::t("pin.no_master_card").into());
    }
    let receive = *card.receive_public();
    let secret = tokio::task::spawn_blocking(move || admin_pin::lock(&dir, &pin, &receive))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|error| match error {
            PinError::Weak(problem) => rule_text(problem),
            other => other.to_string(),
        })?;
    tracing::info!(node = %entry.id, "Bridge PIN: set");
    Ok(opened(app, &entry, secret))
}

/// `POST /api/nodes/<id>/pin-remove` `{"pin"}`: the admin key without PIN again.
pub async fn remove(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = owner(app, id).await?;
    let pin = input(body, "pin")?;
    let dir = app.node_dir(&entry);
    checked(app, &entry.id, move || admin_pin::remove(&dir, &pin)).await?;
    app.pins.forget(&entry.id);
    tracing::info!(node = %entry.id, "Bridge PIN: removed");
    Ok(json!({"ok": true, "pin": app.pins.view(&entry.id, &app.node_dir(&entry))}))
}

/// `POST /api/nodes/<id>/pin-forgot` `{"words","pin"}`: a new PIN with the 24 words.
pub async fn forgot(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = owner(app, id).await?;
    let pin = input(body, "pin")?;
    check_new(&pin)?;
    let words = input(body, "words")?;
    let normalized = Zeroizing::new(words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase());
    let master = Mnemonic::parse(&normalized)
        .and_then(|words| words.to_identity())
        .map_err(|_| texts::t("restore.bad_words").to_owned())?;
    let dir = app.node_dir(&entry);
    let secret = checked(app, &entry.id, move || {
        let secret = admin_pin::rescue(&dir, &master)?;
        admin_pin::change(&dir, &secret, &pin)
    })
    .await?;
    tracing::info!(node = %entry.id, "Bridge PIN: new PIN with the 24 words");
    Ok(opened(app, &entry, secret))
}

/// `POST /api/pin/minutes` `{"minutes"}`: "Lock after".
pub fn set_minutes(app: &App, body: &Map<String, Value>) -> Result<Value, String> {
    let minutes = body
        .get("minutes")
        .and_then(Value::as_u64)
        .and_then(|minutes| u32::try_from(minutes).ok())
        .filter(|minutes| MINUTES.contains(minutes))
        .ok_or(texts::t("pin.minutes"))?;
    app.pins.save_minutes(minutes)?;
    app.pins.touch();
    Ok(json!({"ok": true, "minutes": minutes}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> Result<AdminSecret, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let admin = bridge_core::Identity::generate(&mut rand_core::OsRng);
        let net = bridge_core::Identity::generate(&mut rand_core::OsRng);
        let (sign, receive) = admin.secret_bytes();
        let content = json!({
            "v": 4, "t": "admin-key", "net": net.id().as_str(), "node": net.id().as_str(), "url": "http://127.0.0.1:1",
            "sign": bridge_core::encoding::b64(sign.as_slice()), "box": bridge_core::encoding::b64(receive.as_slice()),
        });
        bridge_node::keyfile::write_new_secret(&dir.path().join("admin-key.json"), content.to_string().as_bytes())?;
        match admin_pin::read(dir.path())? {
            admin_pin::AdminKeyFile::Plain(secret, _) => Ok(secret),
            admin_pin::AdminKeyFile::Locked(_) => Err("locked".into()),
        }
    }

    #[test]
    fn keys_go_when_their_time_is_up() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let pins = Pins::load(dir.path());
        assert_eq!(pins.minutes(), DEFAULT_MINUTES);
        pins.put("aaaa0001", secret()?);
        assert!(pins.get("aaaa0001").is_some());
        assert_eq!(pins.expire(Instant::now()), 0, "not yet");
        assert_eq!(pins.expire(Instant::now() + pins.lock_after() + Duration::from_secs(1)), 1, "time is up");
        assert!(pins.get("aaaa0001").is_none(), "locked again");
        // An action moves the time on; locking wipes at once.
        pins.put("aaaa0002", secret()?);
        pins.touch();
        assert!(
            pins.until("aaaa0002")
                .is_some_and(|until| until > Instant::now() + pins.lock_after() - Duration::from_secs(5))
        );
        pins.forget("aaaa0002");
        assert!(pins.get("aaaa0002").is_none());
        Ok(())
    }

    #[test]
    fn wrong_pins_make_it_wait_longer() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let pins = Pins::load(dir.path());
        let now = Instant::now();
        for _ in 0..FREE_TRIES {
            pins.wrong("aaaa0001", now);
        }
        assert_eq!(pins.wait_left("aaaa0001", now), None, "four wrong ones are free");
        pins.wrong("aaaa0001", now);
        assert_eq!(pins.wait_left("aaaa0001", now), Some(FIRST_WAIT));
        pins.wrong("aaaa0001", now);
        assert_eq!(pins.wait_left("aaaa0001", now), Some(FIRST_WAIT * 2));
        for _ in 0..40 {
            pins.wrong("aaaa0001", now);
        }
        assert_eq!(pins.wait_left("aaaa0001", now), Some(MAX_WAIT), "at most 15 minutes");
        assert_eq!(pins.wait_left("aaaa0002", now), None, "per node");
        pins.right("aaaa0001");
        assert_eq!(pins.wait_left("aaaa0001", now), None, "the right PIN starts over");
        Ok(())
    }

    #[test]
    fn minutes_from_the_file_only_if_allowed() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        for (text, want) in
            [(r#"{"minutes":60}"#, 60), (r#"{"minutes":7}"#, 15), ("broken", 15), (r#"{"minutes":-5}"#, 15)]
        {
            std::fs::write(dir.path().join(STATE_FILE), text).map_err(|e| e.to_string())?;
            assert_eq!(Pins::load(dir.path()).minutes(), want, "{text}");
        }
        Ok(())
    }

    #[test]
    fn the_locked_marker_survives_wrapping() {
        let error = format!("Could not publish: {}", locked_error("abcd1234"));
        assert_eq!(split_locked(&error).map(|(_, id)| id), Some("abcd1234".to_owned()));
        assert_eq!(readable(&error), texts::t("pin.waiting"));
        assert_eq!(split_locked("plain error"), None);
        assert_eq!(split_locked("x [[bridge-pin:../../]]"), None, "only a node ID");
        assert_eq!(readable("plain error"), "plain error");
    }
}
