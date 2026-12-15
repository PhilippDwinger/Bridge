//! The secret files of a data folder: the node's identity (`node-key.json`), its TLS identity for the LAN
//! (`node-tls.pem`, docs/06 §2) and the other keys of the folder (admin, owner, apps - their formats live with their
//! modules, they are read and written here). Created once and never overwritten: a broken file stops the node instead
//! of silently creating a new identity (Z8). For the TLS file that matters as much as for the key: its fingerprint is
//! in the node's seals and in join links - a new certificate would make them all point to nothing.
//!
//! On disk (ADR 0040, docs/02 §5): on Windows protected by the key store of the signed-in user
//! (`{"v":4,"t":"protected","by":"windows-user","data"}` around the content), elsewhere plain and readable only by the
//! owner (Unix 0600). Reading takes both; a plain file of the folder is written protected once its content proved
//! valid ([`Secret::valid`]). Keys at paths the user chooses that the SDKs read too (agents, the AI service) stay plain:
//! the SDKs have no key store ([`load_or_create_shared`]).

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use bridge_transport::TlsIdentity;

use bridge_core::crypto::{os_protect, os_store, os_unprotect};
use bridge_core::encoding::{b64, b64_fixed, b64_var};
use bridge_core::json::parse_strict;
use bridge_core::{CoreError, Identity};
use rand_core::OsRng;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// File name inside the data folder.
pub const KEY_FILE: &str = "node-key.json";
/// File of the TLS certificate and its private key (LAN) inside the data folder.
pub const TLS_FILE: &str = "node-tls.pem";
/// The member key of the person behind the node in its data folder (docs/07 §11.1): the node names it as its keeper.
/// The same file is the owner key of the CLI and BridgeControll.
pub const KEEPER_KEY_FILE: &str = "owner-key.json";
/// Upper bound for the content of a secret file (certificate + P-256 key are about 1 KiB, a key about 300 bytes).
pub const MAX_SECRET_BYTES: usize = 16 * 1024;
/// Upper bound for a secret file on disk (protected, it is about twice its content plus a few hundred bytes).
const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;
/// The type of a protected secret file.
const PROTECTED: &str = "protected";
/// The key stores a protected file may name (`by`).
const KEY_STORES: [&str; 1] = ["windows-user"];

/// Why a secret file could not be read.
#[derive(Debug)]
pub enum SecretError {
    /// The file could not be read (no access, a folder, ...).
    Unreadable(std::io::Error),
    /// Larger than the limits.
    TooLarge,
    /// A protected file whose frame is broken.
    Damaged(&'static str),
    /// Protected by the key store of another user, PC or system - or its blob was changed.
    Foreign,
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(error) => write!(f, "cannot read it: {error}"),
            Self::TooLarge => f.write_str("too large"),
            Self::Damaged(what) => write!(f, "broken protection: {what}"),
            Self::Foreign => f.write_str(
                "protected by Windows for another user or PC (a copied folder?) and cannot be opened here - restore \
                 it from the owner backup",
            ),
        }
    }
}

/// The content of a secret file, and whether it is still plain on disk.
pub struct Secret {
    path: PathBuf,
    content: Zeroizing<Vec<u8>>,
    plain: bool,
}

impl Secret {
    /// The content (plain).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.content
    }

    /// To call once the content proved valid: a plain file is written protected from now on where this system has a
    /// key store. Best effort - if that fails the plain file stays as it was (a warning in the log), never a lost key.
    pub fn valid(self) {
        if self.plain && os_store().is_some() {
            if let Err(error) = protect_in_place(&self.path, &self.content) {
                tracing::warn!(file = %self.path.display(), %error, "the secret file stays unprotected");
            }
        }
    }
}

/// Reads a secret file: `Ok(None)` if there is none. A protected file is opened (only by the user who wrote it); a
/// plain one comes as it is - call [`Secret::valid`] once its content proved valid.
pub fn read_secret(path: &Path) -> Result<Option<Secret>, SecretError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(SecretError::Unreadable(error)),
    };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_SECRET_FILE_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(SecretError::Unreadable)?;
    if bytes.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::TooLarge);
    }
    let (content, plain) = match unwrap_protected(&bytes)? {
        Some(content) => (content, false),
        None if bytes.len() > MAX_SECRET_BYTES => return Err(SecretError::TooLarge),
        None => (bytes, true),
    };
    Ok(Some(Secret { path: path.to_path_buf(), content, plain }))
}

/// Like [`read_secret`] for a file that must be there.
pub fn read_required(path: &Path) -> Result<Secret, SecretError> {
    read_secret(path)?.ok_or_else(|| SecretError::Unreadable(std::io::ErrorKind::NotFound.into()))
}

/// The content of a protected file; `None` if `bytes` are no protected file (a plain key is JSON of another type, a
/// plain TLS file is PEM text).
fn unwrap_protected(bytes: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError> {
    let Ok(Value::Object(object)) = parse_strict(bytes, MAX_SECRET_FILE_BYTES) else {
        return Ok(None);
    };
    if object.get("t") != Some(&json!(PROTECTED)) {
        return Ok(None);
    }
    if object.get("v") != Some(&json!(4)) || object.len() != 4 {
        return Err(SecretError::Damaged("version or fields"));
    }
    let by = object.get("by").and_then(Value::as_str).unwrap_or_default();
    if !KEY_STORES.contains(&by) {
        return Err(SecretError::Damaged("unknown key store"));
    }
    let data = object.get("data").and_then(Value::as_str).unwrap_or_default();
    let blob = b64_var(data, "data", MAX_SECRET_FILE_BYTES).map_err(|_| SecretError::Damaged("data"))?;
    if os_store() != Some(by) {
        return Err(SecretError::Foreign);
    }
    let content = os_unprotect(&blob).map_err(|error| match error {
        CoreError::TooLarge(_) => SecretError::TooLarge,
        _ => SecretError::Foreign,
    })?;
    if content.len() > MAX_SECRET_BYTES {
        return Err(SecretError::TooLarge);
    }
    if is_protected(&content) {
        return Err(SecretError::Damaged("protected twice"));
    }
    Ok(Some(content))
}

/// Whether `bytes` are a protected file (its frame, whatever is inside).
fn is_protected(bytes: &[u8]) -> bool {
    matches!(parse_strict(bytes, MAX_SECRET_FILE_BYTES), Ok(Value::Object(object))
        if object.get("t") == Some(&json!(PROTECTED)))
}

/// A protected file around `content`.
fn protected_file(content: &[u8]) -> Result<Vec<u8>, String> {
    let store = os_store().ok_or("no key store on this system")?;
    let blob = os_protect(content).map_err(|e| format!("protecting it: {e}"))?;
    Ok(json!({"v": 4, "t": PROTECTED, "by": store, "data": b64(&blob)}).to_string().into_bytes())
}

/// Writes a plain secret file anew, protected: under a temporary name, read back and compared, the old file checked
/// to be unchanged, then renamed over it (an atomic replace). Any failure leaves the old file as it was.
fn protect_in_place(path: &Path, content: &[u8]) -> Result<(), String> {
    let protected = protected_file(content)?;
    let temporary = path.with_extension("protecting");
    let _ = fs::remove_file(&temporary);
    let result = (|| {
        {
            let mut file = create_private(&temporary).map_err(|e| e.to_string())?;
            file.write_all(&protected).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }
        let back = read_required(&temporary).map_err(|e| e.to_string())?;
        if back.plain || back.bytes() != content {
            return Err("read back differs".into());
        }
        let now = Zeroizing::new(fs::read(path).map_err(|e| e.to_string())?);
        if now.as_slice() != content {
            return Err("changed meanwhile".into());
        }
        fs::rename(&temporary, path).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Replaces the content of an existing secret file of a data folder (the Bridge PIN locks and unlocks the admin key,
/// docs/11 §27): only if it still holds `expected` (else nothing changes), written protected where this system has a
/// key store (ADR 0040), to a temporary file first that is read back and compared, then renamed over the old one -
/// a crash leaves the old file or the new one, never half of either.
pub fn replace_secret(path: &Path, expected: &[u8], content: &[u8]) -> Result<(), String> {
    check_content(path, content)?;
    let failed = |error: String| format!("cannot write {}: {error}", path.display());
    let current = read_required(path).map_err(|e| failed(e.to_string()))?;
    if current.bytes() != expected {
        return Err(failed("changed meanwhile".into()));
    }
    let bytes: Zeroizing<Vec<u8>> =
        if os_store().is_some() { Zeroizing::new(protected_file(content)?) } else { Zeroizing::new(content.to_vec()) };
    let temporary = path.with_extension("replacing");
    let _ = fs::remove_file(&temporary);
    let result = (|| {
        {
            let mut file = create_private(&temporary).map_err(|e| e.to_string())?;
            file.write_all(&bytes).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }
        let back = read_required(&temporary).map_err(|e| e.to_string())?;
        if back.bytes() != content || (back.plain && os_store().is_some()) {
            return Err("read back differs".to_owned());
        }
        fs::rename(&temporary, path).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(failed)
}

/// Loads the node identity, or creates it if there is none yet.
pub fn load_or_create(data_dir: &Path) -> Result<Identity, String> {
    load_or_create_at(&data_dir.join(KEY_FILE))
}

/// Loads an identity from a secret file of a data folder (`{"v":4,"t":"secret","sign","box"}`), or creates it there
/// (protected where possible). A damaged file is an error, never replaced (Z8).
pub fn load_or_create_at(path: &Path) -> Result<Identity, String> {
    load_or_make(path, true)
}

/// Like [`load_or_create_at`] for a key at a path the user chose that the SDKs read as well (agents, the AI service):
/// made plain and never protected - a protected one (e.g. the folder's `owner-key.json`) is read all the same.
pub fn load_or_create_shared(path: &Path) -> Result<Identity, String> {
    load_or_make(path, false)
}

fn load_or_make(path: &Path, protect: bool) -> Result<Identity, String> {
    match read_secret(path) {
        Ok(Some(secret)) => {
            let identity =
                parse(secret.bytes()).map_err(|e| format!("{} is damaged ({e}); not starting", path.display()))?;
            if protect {
                secret.valid();
            }
            Ok(identity)
        }
        Ok(None) => {
            let identity = Identity::generate(&mut OsRng);
            let (sign, receive) = identity.secret_bytes();
            let content = Zeroizing::new(
                json!({"v": 4, "t": "secret", "sign": b64(sign.as_slice()), "box": b64(receive.as_slice())})
                    .to_string(),
            );
            if protect {
                write_new_secret(path, content.as_bytes())?;
            } else {
                write_new_plain_secret(path, content.as_bytes())?;
            }
            Ok(identity)
        }
        Err(error) => Err(problem(path, &error, "; not starting")),
    }
}

/// The message for a secret file that could not be read.
fn problem(path: &Path, error: &SecretError, then: &str) -> String {
    match error {
        SecretError::Unreadable(error) => format!("cannot read {}: {error}", path.display()),
        SecretError::Foreign => format!("{}: {error}{then}", path.display()),
        _ => format!("{} is damaged ({error}){then}", path.display()),
    }
}

/// Loads the node's TLS identity (LAN), or creates it once. A damaged file stops the node and is kept as it is:
/// replacing it would change the fingerprint that seals and join links pin.
pub fn load_or_create_tls(data_dir: &Path) -> Result<TlsIdentity, String> {
    let path = data_dir.join(TLS_FILE);
    let damaged = |reason: &str| {
        format!(
            "{} is damaged ({reason}); not starting. It holds the node's TLS certificate, whose fingerprint is in its \
             seals and join links: restore it from a backup - or delete it to get a new certificate, then seal the \
             node again and hand out new join links",
            path.display()
        )
    };
    match read_secret(&path) {
        Ok(Some(secret)) => {
            let text = std::str::from_utf8(secret.bytes()).map_err(|_| damaged("not text"))?;
            let identity = TlsIdentity::from_pem(text).map_err(|e| damaged(&e.to_string()))?;
            secret.valid();
            Ok(identity)
        }
        Ok(None) => {
            let identity = TlsIdentity::generate().map_err(|e| format!("TLS certificate: {e}"))?;
            write_new_secret(&path, identity.to_pem().as_bytes())?;
            Ok(identity)
        }
        Err(SecretError::Unreadable(error)) => Err(format!("cannot read {}: {error}", path.display())),
        Err(error) => Err(damaged(&error.to_string())),
    }
}

/// Loads an identity from a secret file if there is one (`Ok(None)` if not) - never creates one.
pub fn load_existing(path: &Path) -> Result<Option<Identity>, String> {
    let Some(secret) = read_secret(path).map_err(|e| problem(path, &e, ""))? else {
        return Ok(None);
    };
    let identity = parse(secret.bytes()).map_err(|e| format!("{} is damaged ({e})", path.display()))?;
    secret.valid();
    Ok(Some(identity))
}

/// The identity in the bytes of a secret file (`{"v":4,"t":"secret","sign","box"}`) - e.g. a restored backup.
pub fn identity_of(bytes: &[u8]) -> Result<Identity, String> {
    parse(bytes).map_err(|e| crate::texts::fill("admin.key_file", &[("error", &e.to_string())]))
}

fn parse(bytes: &[u8]) -> Result<Identity, CoreError> {
    let Value::Object(object) = parse_strict(bytes, 1024)? else {
        return Err(CoreError::BadFormat("not an object".into()));
    };
    if object.get("v") != Some(&json!(4)) || object.get("t") != Some(&json!("secret")) {
        return Err(CoreError::BadFormat("wrong version or type".into()));
    }
    let text = |name: &str| object.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
    let sign = Zeroizing::new(b64_fixed::<32>(&text("sign"), "sign")?);
    let receive = Zeroizing::new(b64_fixed::<32>(&text("box"), "box")?);
    Ok(Identity::from_secret_bytes(&sign, &receive))
}

/// Writes a new secret file of a data folder (never replaces one): protected where this system has a key store (ADR
/// 0040), else plain - readable only by its owner from the first byte on, written to a temporary name first and then
/// renamed, so a crash never leaves half a file under the real name.
pub fn write_new_secret(path: &Path, content: &[u8]) -> Result<(), String> {
    check_content(path, content)?;
    if os_store().is_some() {
        let protected = protected_file(content).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        return write_new(path, &protected);
    }
    write_new(path, content)
}

/// Writes a new plain secret file (never replaces one) - for keys the SDKs read as well; they have no key store.
pub fn write_new_plain_secret(path: &Path, content: &[u8]) -> Result<(), String> {
    check_content(path, content)?;
    write_new(path, content)
}

fn check_content(path: &Path, content: &[u8]) -> Result<(), String> {
    if content.len() > MAX_SECRET_BYTES {
        return Err(format!("cannot write {}: too large", path.display()));
    }
    if is_protected(content) {
        return Err(format!("cannot write {}: already protected (its content is needed)", path.display()));
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    let temporary = path.with_extension("new");
    // A leftover from a crash during creation was never used (the rename did not happen) - safe to replace.
    let _ = fs::remove_file(&temporary);
    {
        let mut file = create_private(&temporary).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        file.write_all(bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        file.sync_all().map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    fs::rename(&temporary, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Creates the file readable only by its owner from the first byte on (Unix: mode 0600).
#[cfg(unix)]
fn create_private(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

/// Windows: the data folder lives in the user's profile, which only the user (and admins) can read; the content is
/// protected by DPAPI on top (ADR 0040).
#[cfg(not(unix))]
fn create_private(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(error: impl std::fmt::Display) -> String {
        error.to_string()
    }

    /// The content of a plain node key (as files were before ADR 0040, and as the SDKs write them).
    fn plain_key() -> (Identity, Vec<u8>) {
        let identity = Identity::generate(&mut OsRng);
        let (sign, receive) = identity.secret_bytes();
        let content = json!({"v": 4, "t": "secret", "sign": b64(sign.as_slice()), "box": b64(receive.as_slice())});
        (identity, content.to_string().into_bytes())
    }

    fn is_plain_key(bytes: &[u8]) -> bool {
        String::from_utf8_lossy(bytes).contains("\"sign\"")
    }

    #[test]
    fn created_once_then_loaded_and_never_replaced() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let first = load_or_create(dir.path())?;
        let second = load_or_create(dir.path())?;
        assert_eq!(first.id(), second.id());
        fs::write(dir.path().join(KEY_FILE), b"{broken").map_err(e)?;
        assert!(load_or_create(dir.path()).is_err(), "a damaged key file stops the node");
        assert_eq!(fs::read(dir.path().join(KEY_FILE)).map_err(e)?, b"{broken", "and is kept");
        Ok(())
    }

    /// ADR 0040: new secret files are protected where the system has a key store, plain (0600) elsewhere.
    #[test]
    fn new_secret_files_are_protected_where_the_system_can() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let identity = load_or_create(dir.path())?;
        let on_disk = fs::read(dir.path().join(KEY_FILE)).map_err(e)?;
        if os_store().is_some() {
            assert!(
                is_protected(&on_disk) && !is_plain_key(&on_disk),
                "protected: {}",
                String::from_utf8_lossy(&on_disk)
            );
        } else {
            assert!(is_plain_key(&on_disk));
        }
        assert_eq!(load_existing(&dir.path().join(KEY_FILE))?.map(|i| i.id().clone()), Some(identity.id().clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(dir.path().join(KEY_FILE)).map_err(e)?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        Ok(())
    }

    /// A plain file of an older version keeps its identity and is protected once it proved valid.
    #[test]
    fn a_plain_file_is_protected_once_it_proved_valid() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let (identity, content) = plain_key();
        let path = dir.path().join(KEY_FILE);
        fs::write(&path, &content).map_err(e)?;
        assert_eq!(load_or_create(dir.path())?.id(), identity.id());
        let on_disk = fs::read(&path).map_err(e)?;
        assert_eq!(is_protected(&on_disk), os_store().is_some(), "protected where the system can, else unchanged");
        assert_eq!(load_or_create(dir.path())?.id(), identity.id(), "the same identity after that");
        assert_eq!(read_required(&path).map_err(e)?.bytes(), content.as_slice(), "the content byte for byte");
        assert!(!path.with_extension("protecting").exists(), "no leftover");
        Ok(())
    }

    /// If the protected copy cannot be written, the plain file stays and the key still loads.
    #[test]
    fn a_failed_protection_leaves_the_plain_file() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let (identity, content) = plain_key();
        let path = dir.path().join(KEY_FILE);
        fs::write(&path, &content).map_err(e)?;
        fs::create_dir(path.with_extension("protecting")).map_err(e)?;
        assert_eq!(load_or_create(dir.path())?.id(), identity.id());
        assert_eq!(fs::read(&path).map_err(e)?, content, "unchanged");
        Ok(())
    }

    /// Keys for the SDKs stay plain: made plain, never protected when read - and a protected key reads all the same.
    #[test]
    fn shared_keys_stay_plain() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let path = dir.path().join("agent.json");
        let agent = load_or_create_shared(&path)?;
        assert_eq!(load_or_create_shared(&path)?.id(), agent.id());
        assert!(is_plain_key(&fs::read(&path).map_err(e)?), "plain after making and reading");
        let owner = load_or_create_at(&dir.path().join(KEEPER_KEY_FILE))?;
        assert_eq!(load_or_create_shared(&dir.path().join(KEEPER_KEY_FILE))?.id(), owner.id());
        Ok(())
    }

    /// Attacks and damage: protected files that are not ours, broken or too large are refused - and never touched.
    #[test]
    fn foreign_and_broken_protected_files_are_refused_and_kept() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let path = dir.path().join(KEY_FILE);
        let frame = |by: &str, data: &str| json!({"v": 4, "t": "protected", "by": by, "data": data}).to_string();
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("unknown key store", frame("macos-keychain", "AAAA").into_bytes()),
            ("data not base64", frame("windows-user", "!!").into_bytes()),
            ("no data", json!({"v": 4, "t": "protected", "by": "windows-user"}).to_string().into_bytes()),
            (
                "other version",
                json!({"v": 5, "t": "protected", "by": "windows-user", "data": "AAAA"}).to_string().into_bytes(),
            ),
            (
                "extra field",
                json!({"v": 4, "t": "protected", "by": "windows-user", "data": "AAAA", "x": 1})
                    .to_string()
                    .into_bytes(),
            ),
            ("no DPAPI blob", frame("windows-user", &b64(b"not a blob")).into_bytes()),
            ("empty blob", frame("windows-user", "").into_bytes()),
            ("too large", vec![b' '; MAX_SECRET_FILE_BYTES + 1]),
            (
                "plain but too large",
                [b"{\"v\":4,\"t\":\"secret\",\"pad\":\"".as_slice(), &[b'a'; MAX_SECRET_BYTES], b"\"}"].concat(),
            ),
        ];
        if os_store().is_some() {
            let (_, content) = plain_key();
            let good = protected_file(&content)?;
            let blob = parse_strict(&good, MAX_SECRET_FILE_BYTES)
                .ok()
                .and_then(|value| value.get("data").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_default();
            let mut changed = b64_var(&blob, "data", MAX_SECRET_FILE_BYTES).map_err(e)?;
            let middle = changed.len() / 2;
            changed[middle] ^= 1;
            cases.push(("changed blob", frame("windows-user", &b64(&changed)).into_bytes()));
            let twice = protected_file(&good);
            assert!(twice.is_ok(), "the frame alone can be protected");
            cases.push(("protected twice", twice?));
            assert!(write_new_secret(&dir.path().join("x.json"), &good).is_err(), "never written protected twice");
        } else {
            cases.push(("protected by Windows", frame("windows-user", "AAAA").into_bytes()));
        }
        for (name, bytes) in cases {
            fs::write(&path, &bytes).map_err(e)?;
            let error = load_or_create(dir.path()).err().ok_or(format!("{name}: accepted"))?;
            assert!(error.contains(KEY_FILE) && error.contains("not starting"), "{name}: {error}");
            assert!(load_existing(&path).is_err(), "{name}: load_existing");
            assert_eq!(fs::read(&path).map_err(e)?, bytes, "{name}: the file is kept");
        }
        Ok(())
    }

    /// The message for a copied folder says what happened and what helps.
    #[test]
    fn a_foreign_file_says_where_to_get_the_key_back() {
        let text = problem(Path::new("node-key.json"), &SecretError::Foreign, "; not starting");
        assert!(text.contains("another user or PC") && text.contains("owner backup") && text.ends_with("not starting"));
    }

    #[test]
    fn tls_identity_is_created_once_private_and_never_replaced() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(e)?;
        let first = load_or_create_tls(dir.path())?;
        assert_eq!(load_or_create_tls(dir.path())?.fingerprint(), first.fingerprint(), "the same after a restart");
        let path = dir.path().join(TLS_FILE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).map_err(e)?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "only the owner may read the private key");
        }
        let good = fs::read(&path).map_err(e)?;
        assert_eq!(is_protected(&good), os_store().is_some(), "protected where the system can");
        let plain = read_required(&path).map_err(e)?.bytes().to_vec();
        let other = TlsIdentity::generate().map_err(e)?.to_pem();
        let mut too_large = plain.clone();
        too_large.extend(std::iter::repeat_n(b'\n', 20 * 1024));
        let cert_only = String::from_utf8_lossy(&plain).split("-----BEGIN PRIVATE KEY-----").next().map(str::to_owned);
        let foreign_key = format!(
            "{}{}",
            cert_only.clone().unwrap_or_default(),
            other.split("-----END CERTIFICATE-----\n").nth(1).unwrap_or_default()
        );
        let cases: [(&str, Vec<u8>); 6] = [
            ("garbage", b"-----BEGIN nonsense".to_vec()),
            ("empty", Vec::new()),
            ("certificate only", cert_only.unwrap_or_default().into_bytes()),
            ("key of another certificate", foreign_key.into_bytes()),
            ("not UTF-8", vec![0xff, 0xfe, 0x00]),
            ("too large", too_large),
        ];
        for (name, bytes) in cases {
            fs::write(&path, &bytes).map_err(e)?;
            let error = load_or_create_tls(dir.path()).err().ok_or(format!("{name}: accepted"))?;
            assert!(error.contains(TLS_FILE) && error.contains("not starting"), "{name}: {error}");
            assert_eq!(fs::read(&path).map_err(e)?, bytes, "{name}: the file is kept");
        }
        fs::write(&path, &good).map_err(e)?;
        assert_eq!(load_or_create_tls(dir.path())?.fingerprint(), first.fingerprint(), "restored from a backup");
        fs::remove_file(&path).map_err(e)?;
        fs::write(&path, &plain).map_err(e)?;
        assert_eq!(load_or_create_tls(dir.path())?.fingerprint(), first.fingerprint(), "a plain (older) file");
        assert_eq!(is_protected(&fs::read(&path).map_err(e)?), os_store().is_some(), "and protected from then on");
        Ok(())
    }
}
