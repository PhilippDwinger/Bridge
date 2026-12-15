//! The Bridge PIN of the admin key (docs/11 §27, ADR 0044).
//!
//! With a PIN, `admin-key.json` holds `{"v":4,"t":"admin-key-locked","net","node","url","admin","pin","rescue"}`
//! instead of the admin key: `pin` is the key's content sealed with a key from the PIN (`bridge_core::pin`), `rescue`
//! the same content sealed for the master key (`bridge_core::backup::seal`) - only the 24 words open it ("Forgot
//! PIN"). The readable fields say which network and node the key belongs to without the PIN; they are bound to the
//! sealed content. On Windows the whole file is protected by DPAPI on top (ADR 0040, [`keyfile`]).
//!
//! Nothing here keeps a key: [`unlock`] hands the opened content to the caller (BridgeControll keeps it in memory until
//! it locks again, the CLI for one command).

use std::path::Path;

use bridge_core::encoding::{b64, b64_fixed, b64_var};
use bridge_core::json::{canonical, parse_strict};
use bridge_core::pin::{self, PinSealed};
use bridge_core::{CoreError, Id, Identity};
use rand_core::OsRng;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::admin::ADMIN_KEY_FILE;
use crate::keyfile;
use crate::texts::{fill, t};

/// Type of a locked admin key file.
pub const LOCKED_KIND: &str = "admin-key-locked";
/// Domain of the PIN seal.
const DOMAIN: &str = "admin-pin";
/// Largest `rescue` field (the admin key is about 300 bytes).
const MAX_RESCUE_BYTES: usize = 4096;
/// Largest admin key file content.
const MAX_FILE_BYTES: usize = 16 * 1024;

/// The opened content of an admin key file (`{"v":4,"t":"admin-key",…}`), wiped on drop.
#[derive(Clone)]
pub struct AdminSecret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for AdminSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminSecret(…)")
    }
}

impl AdminSecret {
    /// The content.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// What an admin key file says without its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminInfo {
    /// Network ID.
    pub net: Id,
    /// ID of the owner node.
    pub node: Id,
    /// Stored address of the owner node.
    pub url: String,
    /// ID of the admin key.
    pub admin: Id,
    /// Locked with a Bridge PIN.
    pub locked: bool,
}

/// Why a key could not be opened or changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    /// The PIN (or the words) do not open it.
    Wrong,
    /// The new PIN breaks a rule (docs/11 §27.3).
    Weak(pin::PinProblem),
    /// Locked, but the action needs it plain (or the other way round), or no file - with the reason.
    Other(String),
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wrong => f.write_str(t("pin.wrong")),
            Self::Weak(problem) => f.write_str(&fill("pin.weak", &[("rule", problem.as_str())])),
            Self::Other(reason) => f.write_str(reason),
        }
    }
}

impl From<String> for PinError {
    fn from(reason: String) -> Self {
        Self::Other(reason)
    }
}

/// The admin key file of a folder, read and checked.
pub enum AdminKeyFile {
    /// Without PIN: the key itself.
    Plain(AdminSecret, AdminInfo),
    /// With PIN.
    Locked(Locked),
}

/// A locked admin key file.
pub struct Locked {
    info: AdminInfo,
    sealed: PinSealed,
    rescue: Vec<u8>,
    raw: Zeroizing<Vec<u8>>,
}

impl Locked {
    /// The readable fields.
    #[must_use]
    pub fn info(&self) -> &AdminInfo {
        &self.info
    }
}

impl AdminKeyFile {
    /// The readable fields.
    #[must_use]
    pub fn info(&self) -> &AdminInfo {
        match self {
            Self::Plain(_, info) => info,
            Self::Locked(locked) => &locked.info,
        }
    }
}

fn damaged(path: &Path, what: &str) -> String {
    fill("admin.damaged", &[("file", &path.display().to_string()), ("what", what)])
}

fn text_field(object: &Map<String, Value>, name: &str) -> Option<String> {
    object.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// The identity and readable fields of a plain admin key's content (strictly checked).
pub(crate) fn parse_plain(bytes: &[u8], path: &Path) -> Result<(Identity, AdminInfo), String> {
    let Value::Object(object) = parse_strict(bytes, 2048).map_err(|_| damaged(path, t("admin.damaged_json")))? else {
        return Err(damaged(path, t("admin.damaged_object")));
    };
    if object.get("v") != Some(&json!(4)) || object.get("t") != Some(&json!("admin-key")) {
        return Err(damaged(path, t("admin.damaged_kind")));
    }
    let text = |name: &str| text_field(&object, name).unwrap_or_default();
    let sign = Zeroizing::new(b64_fixed::<32>(&text("sign"), "sign").map_err(|_| damaged(path, "sign"))?);
    let receive = Zeroizing::new(b64_fixed::<32>(&text("box"), "box").map_err(|_| damaged(path, "box"))?);
    let identity = Identity::from_secret_bytes(&sign, &receive);
    let info = AdminInfo {
        net: Id::parse(&text("net")).map_err(|_| damaged(path, "net"))?,
        node: Id::parse(&text("node")).map_err(|_| damaged(path, "node"))?,
        url: text("url"),
        admin: identity.id().clone(),
        locked: false,
    };
    Ok((identity, info))
}

/// The associated data of the PIN seal: the readable fields, canonical.
fn bound(info: &AdminInfo) -> Result<Vec<u8>, String> {
    canonical(&json!({
        "admin": info.admin.as_str(),
        "net": info.net.as_str(),
        "node": info.node.as_str(),
        "url": info.url,
    }))
    .map_err(|e| e.to_string())
}

fn parse_locked(object: &Map<String, Value>, raw: Zeroizing<Vec<u8>>, path: &Path) -> Result<Locked, String> {
    const FIELDS: [&str; 8] = ["v", "t", "net", "node", "url", "admin", "pin", "rescue"];
    if object.len() != FIELDS.len() || !FIELDS.iter().all(|name| object.contains_key(*name)) {
        return Err(damaged(path, "fields"));
    }
    let id =
        |name: &str| text_field(object, name).and_then(|text| Id::parse(&text).ok()).ok_or_else(|| damaged(path, name));
    let info = AdminInfo {
        net: id("net")?,
        node: id("node")?,
        url: text_field(object, "url").ok_or_else(|| damaged(path, "url"))?,
        admin: id("admin")?,
        locked: true,
    };
    let sealed = PinSealed::from_value(object.get("pin").unwrap_or(&Value::Null)).map_err(|_| damaged(path, "pin"))?;
    // A sealed backup is at least its header (53 bytes) and tag (16 bytes) long.
    let rescue = text_field(object, "rescue")
        .and_then(|text| b64_var(&text, "rescue", MAX_RESCUE_BYTES).ok())
        .filter(|rescue| rescue.len() > 69)
        .ok_or_else(|| damaged(path, "rescue"))?;
    Ok(Locked { info, sealed, rescue, raw })
}

/// Reads the admin key file of `data_dir` (plain or locked).
pub fn read(data_dir: &Path) -> Result<AdminKeyFile, String> {
    let path = data_dir.join(ADMIN_KEY_FILE);
    let secret = keyfile::read_required(&path).map_err(|e| {
        fill("admin.key_unreadable", &[("file", &path.display().to_string()), ("error", &e.to_string())])
    })?;
    let bytes = Zeroizing::new(secret.bytes().to_vec());
    let Value::Object(object) =
        parse_strict(&bytes, MAX_FILE_BYTES).map_err(|_| damaged(&path, t("admin.damaged_json")))?
    else {
        return Err(damaged(&path, t("admin.damaged_object")));
    };
    if object.get("v") == Some(&json!(4)) && object.get("t") == Some(&json!(LOCKED_KIND)) {
        let locked = parse_locked(&object, bytes, &path)?;
        secret.valid();
        return Ok(AdminKeyFile::Locked(locked));
    }
    let (_, info) = parse_plain(&bytes, &path)?;
    secret.valid();
    Ok(AdminKeyFile::Plain(AdminSecret(bytes), info))
}

/// The readable fields of the admin key of `data_dir` - no PIN needed.
pub fn info(data_dir: &Path) -> Result<AdminInfo, String> {
    read(data_dir).map(|file| file.info().clone())
}

/// Whether the admin key of `data_dir` is locked with a PIN (`false` without a readable key).
#[must_use]
pub fn is_locked(data_dir: &Path) -> bool {
    data_dir.join(ADMIN_KEY_FILE).exists() && info(data_dir).is_ok_and(|info| info.locked)
}

/// The opened content - checked: a plain admin key with exactly the readable fields of the file.
fn checked(content: Zeroizing<Vec<u8>>, info: &AdminInfo, path: &Path) -> Result<AdminSecret, PinError> {
    let (_, opened) = parse_plain(&content, path)?;
    if opened.net != info.net || opened.node != info.node || opened.url != info.url || opened.admin != info.admin {
        return Err(PinError::Other(damaged(path, "fields")));
    }
    Ok(AdminSecret(content))
}

fn locked_file(data_dir: &Path) -> Result<Locked, PinError> {
    match read(data_dir)? {
        AdminKeyFile::Locked(locked) => Ok(locked),
        AdminKeyFile::Plain(..) => Err(PinError::Other(t("pin.not_set").to_owned())),
    }
}

fn open_with_pin(locked: &Locked, pin: &str, path: &Path) -> Result<AdminSecret, PinError> {
    let content = pin::open(pin, &locked.sealed, DOMAIN, &bound(&locked.info)?).map_err(|error| match error {
        CoreError::CannotOpen => PinError::Wrong,
        other => PinError::Other(damaged(path, &other.to_string())),
    })?;
    checked(content, &locked.info, path)
}

/// Opens the locked admin key of `data_dir` with `pin`.
pub fn unlock(data_dir: &Path, pin: &str) -> Result<AdminSecret, PinError> {
    let locked = locked_file(data_dir)?;
    open_with_pin(&locked, pin, &data_dir.join(ADMIN_KEY_FILE))
}

/// Opens the locked admin key of `data_dir` with the master key (from the 24 words) - "Forgot PIN".
pub fn rescue(data_dir: &Path, master: &Identity) -> Result<AdminSecret, PinError> {
    let locked = locked_file(data_dir)?;
    if master.id() != &locked.info.net {
        return Err(PinError::Wrong);
    }
    let content = bridge_core::backup::open(&locked.rescue, &locked.info.net, master).map_err(|_| PinError::Wrong)?;
    checked(Zeroizing::new(content), &locked.info, &data_dir.join(ADMIN_KEY_FILE))
}

fn locked_content(
    info: &AdminInfo,
    secret: &AdminSecret,
    new_pin: &str,
    rescue: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PinError> {
    pin::check_pin(new_pin).map_err(PinError::Weak)?;
    let sealed = pin::seal(new_pin, secret.bytes(), DOMAIN, &bound(info)?, &mut OsRng).map_err(|e| e.to_string())?;
    let value = json!({
        "v": 4,
        "t": LOCKED_KIND,
        "net": info.net.as_str(),
        "node": info.node.as_str(),
        "url": info.url,
        "admin": info.admin.as_str(),
        "pin": sealed.to_value(),
        "rescue": b64(rescue),
    });
    Ok(Zeroizing::new(value.to_string().into_bytes()))
}

/// Sets a PIN on the plain admin key of `data_dir`; `master_receive` is the receiving key of the master card (from the
/// genesis manifest) for `rescue`. Returns the opened key.
pub fn lock(data_dir: &Path, new_pin: &str, master_receive: &[u8; 32]) -> Result<AdminSecret, PinError> {
    let path = data_dir.join(ADMIN_KEY_FILE);
    let AdminKeyFile::Plain(secret, info) = read(data_dir)? else {
        return Err(PinError::Other(t("pin.already_set").to_owned()));
    };
    pin::check_pin(new_pin).map_err(PinError::Weak)?;
    let rescue = bridge_core::backup::seal(secret.bytes(), &info.net, master_receive, &mut OsRng)
        .map_err(|e| PinError::Other(e.to_string()))?;
    let mut locked_info = info.clone();
    locked_info.locked = true;
    let content = locked_content(&locked_info, &secret, new_pin, &rescue)?;
    keyfile::replace_secret(&path, secret.bytes(), &content)?;
    Ok(secret)
}

/// Replaces the PIN of the locked admin key of `data_dir`: opened with `secret` (from the old PIN or the words),
/// sealed again with `new_pin`; `rescue` stays. Returns the opened key.
pub fn change(data_dir: &Path, secret: &AdminSecret, new_pin: &str) -> Result<AdminSecret, PinError> {
    let path = data_dir.join(ADMIN_KEY_FILE);
    let locked = locked_file(data_dir)?;
    let secret = checked(Zeroizing::new(secret.bytes().to_vec()), &locked.info, &path)?;
    let content = locked_content(&locked.info, &secret, new_pin, &locked.rescue)?;
    keyfile::replace_secret(&path, &locked.raw, &content)?;
    Ok(secret)
}

/// Takes the PIN off the admin key of `data_dir` (opened with `pin`): the plain key again (DPAPI only, ADR 0040).
pub fn remove(data_dir: &Path, pin: &str) -> Result<(), PinError> {
    let path = data_dir.join(ADMIN_KEY_FILE);
    let locked = locked_file(data_dir)?;
    let secret = open_with_pin(&locked, pin, &path)?;
    keyfile::replace_secret(&path, &locked.raw, secret.bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use bridge_core::Mnemonic;

    use super::*;

    fn e(error: impl std::fmt::Display) -> String {
        error.to_string()
    }

    /// A folder with a plain admin key of the network of `master`; returns its content.
    fn folder(master: &Identity) -> Result<(tempfile::TempDir, Vec<u8>), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let admin = Identity::generate(&mut OsRng);
        let node = Identity::generate(&mut OsRng);
        let content = json!({
            "v": 4, "t": "admin-key", "net": master.id().as_str(), "node": node.id().as_str(),
            "url": "http://127.0.0.1:7600",
            "sign": b64(admin.secret_bytes().0.as_slice()), "box": b64(admin.secret_bytes().1.as_slice()),
        })
        .to_string()
        .into_bytes();
        keyfile::write_new_secret(&dir.path().join(ADMIN_KEY_FILE), &content)?;
        Ok((dir, content))
    }

    fn raw(dir: &Path) -> Result<Value, String> {
        let secret = keyfile::read_required(&dir.join(ADMIN_KEY_FILE)).map_err(e)?;
        parse_strict(secret.bytes(), MAX_FILE_BYTES).map_err(e)
    }

    fn rewrite(dir: &Path, value: &Value) -> Result<(), String> {
        let path = dir.join(ADMIN_KEY_FILE);
        let old = keyfile::read_required(&path).map_err(e)?.bytes().to_vec();
        keyfile::replace_secret(&path, &old, value.to_string().as_bytes())
    }

    #[test]
    fn lock_unlock_change_remove() -> Result<(), String> {
        let words = Mnemonic::generate(&mut OsRng);
        let master = words.to_identity().map_err(e)?;
        let (dir, content) = folder(&master)?;
        let before = info(dir.path())?;
        assert!(!before.locked && !is_locked(dir.path()));

        let opened = lock(dir.path(), "tulpe-77", &master.receive_public()).map_err(e)?;
        assert_eq!(opened.bytes(), content.as_slice());
        assert!(is_locked(dir.path()));
        let now = info(dir.path())?;
        assert_eq!(
            (&now.net, &now.node, &now.url, &now.admin),
            (&before.net, &before.node, &before.url, &before.admin)
        );
        // The file holds no plain secret.
        let file = raw(dir.path())?.to_string();
        let sign = parse_strict(&content, 2048).map_err(e)?["sign"].as_str().unwrap_or_default().to_owned();
        assert!(!file.contains(&sign), "no plain key in the locked file");

        assert_eq!(unlock(dir.path(), "tulpe-77").map_err(e)?.bytes(), content.as_slice());
        assert_eq!(unlock(dir.path(), "tulpe-78").err(), Some(PinError::Wrong));
        assert_eq!(rescue(dir.path(), &master).map_err(e)?.bytes(), content.as_slice(), "the 24 words open it");
        let other = Mnemonic::generate(&mut OsRng).to_identity().map_err(e)?;
        assert_eq!(rescue(dir.path(), &other).err(), Some(PinError::Wrong), "other words");
        assert!(matches!(lock(dir.path(), "tulpe-99", &master.receive_public()), Err(PinError::Other(_))), "set twice");

        // Change with the opened key: the old PIN stops working, the words still do.
        let opened = rescue(dir.path(), &master).map_err(e)?;
        assert!(matches!(change(dir.path(), &opened, "123456"), Err(PinError::Weak(_))));
        change(dir.path(), &opened, "neue-pin-1").map_err(e)?;
        assert_eq!(unlock(dir.path(), "tulpe-77").err(), Some(PinError::Wrong));
        assert_eq!(unlock(dir.path(), "neue-pin-1").map_err(e)?.bytes(), content.as_slice());
        assert!(rescue(dir.path(), &master).is_ok());

        // Remove: the plain key again.
        assert_eq!(remove(dir.path(), "falsch-123").err(), Some(PinError::Wrong));
        remove(dir.path(), "neue-pin-1").map_err(e)?;
        assert!(!is_locked(dir.path()));
        assert!(matches!(read(dir.path())?, AdminKeyFile::Plain(..)));
        assert_eq!(raw(dir.path())?, parse_strict(&content, 2048).map_err(e)?);
        assert!(matches!(unlock(dir.path(), "neue-pin-1"), Err(PinError::Other(_))), "no PIN any more");
        Ok(())
    }

    #[test]
    fn attacks_on_the_locked_file() -> Result<(), String> {
        let master = Mnemonic::generate(&mut OsRng).to_identity().map_err(e)?;
        let (dir, _) = folder(&master)?;
        assert!(matches!(lock(dir.path(), "000000", &master.receive_public()), Err(PinError::Weak(_))));
        assert!(!is_locked(dir.path()), "a weak PIN changes nothing");
        lock(dir.path(), "tulpe-77", &master.receive_public()).map_err(e)?;
        let good = raw(dir.path())?;

        // A readable field changed (another node or address): the PIN no longer opens it.
        let mut changed = good.clone();
        changed["url"] = json!("http://evil.example:7600");
        rewrite(dir.path(), &changed)?;
        assert_eq!(unlock(dir.path(), "tulpe-77").err(), Some(PinError::Wrong));
        // A rescue sealed with the right words but another content: refused (fields do not match).
        let other = Mnemonic::generate(&mut OsRng).to_identity().map_err(e)?;
        let (other_dir, _) = folder(&other)?;
        lock(other_dir.path(), "tulpe-77", &other.receive_public()).map_err(e)?;
        let mut swapped = good.clone();
        swapped["rescue"] = raw(other_dir.path())?["rescue"].clone();
        rewrite(dir.path(), &swapped)?;
        assert_eq!(rescue(dir.path(), &master).err(), Some(PinError::Wrong), "a rescue of another network");
        // Huge parameters, extra or missing fields: damaged, never computed.
        for (name, value) in [("pin", json!({"kdf": "argon2id"})), ("rescue", json!(5)), ("admin", json!("x"))] {
            let mut broken = good.clone();
            broken[name] = value;
            rewrite(dir.path(), &broken)?;
            assert!(read(dir.path()).is_err(), "{name}");
            assert!(!is_locked(dir.path()));
        }
        let mut extra = good.clone();
        extra["more"] = json!(1);
        rewrite(dir.path(), &extra)?;
        assert!(read(dir.path()).is_err(), "extra field");
        let mut huge = good.clone();
        huge["pin"]["m"] = json!(4u64 * 1024 * 1024);
        rewrite(dir.path(), &huge)?;
        assert!(read(dir.path()).is_err(), "4 GiB of memory asked for");
        rewrite(dir.path(), &good)?;
        assert!(unlock(dir.path(), "tulpe-77").is_ok(), "the good file still opens");
        Ok(())
    }
}
