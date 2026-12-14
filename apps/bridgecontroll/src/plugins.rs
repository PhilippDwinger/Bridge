//! Plugins of a node in BridgeControll (docs/09 §12): the list in its dashboard, the kill switch, switching on again,
//! checking and installing - straight on the node's folder, like `bridge-node plugin list|disable|enable|install`.
//!
//! - Switching off is a plain call; switching on and installing are dangerous routes (`ui/danger.json`): only through
//!   the confirmation of the system layer.
//! - Installing takes two steps: `plugin-check` reads both files and checks them like the node (nothing written), the
//!   confirmation shows what it found, and `plugin-install` installs only if the statement is still the one checked
//!   (its SHA-256; it holds the module's hash). The node checks everything again.
//! - The files are read within the node's bounds; files below BridgeControll's own folder (keys) are not taken.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use bridge_core::Id;
use bridge_core::crypto::sha256;
use bridge_core::encoding::b64;
use bridge_node::plugins::{self, MAX_MANIFEST_BYTES, MAX_MODULE_BYTES, PluginManifest};
use serde_json::{Map, Value, json};

use crate::config::NodeEntry;
use crate::ops::entry_of;
use crate::{App, now_ms, texts};

/// Longest file path accepted (like a folder of a website).
pub const MAX_PATH_CHARS: usize = 1024;

fn text<'a>(body: &'a Map<String, Value>, name: &str) -> &'a str {
    body.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// A plugin as the dashboard and the confirmation show it.
fn row(manifest: &PluginManifest) -> Value {
    json!({
        "id": manifest.plugin.as_str(), "name": manifest.name, "version": manifest.version,
        "capabilities": manifest.capabilities(), "fuel": manifest.fuel, "memory": manifest.memory, "kv": manifest.kv,
    })
}

/// The plugins of a node for its dashboard: each with `off` (its kill switch) and `banned` (by its network).
pub async fn view(app: &App, entry: &NodeEntry) -> Value {
    let dir = app.node_dir(entry);
    let now = now_ms();
    let list = tokio::task::spawn_blocking(move || plugins::list(&dir, now)).await.unwrap_or_default();
    let cache = app.poller.cache(&entry.id);
    let cache = cache.read().await;
    let state = cache.net.as_ref().map(|view| &view.state);
    let rows: Vec<Value> = list
        .iter()
        .map(|(manifest, off)| {
            let mut row = row(manifest);
            row["off"] = json!(off);
            row["banned"] = json!(state.is_some_and(|state| state.is_banned(&manifest.plugin, now)));
            row
        })
        .collect();
    json!(rows)
}

/// `POST /api/nodes/<id>/plugin-off` or `plugin-on` `{"plugin"}`: the kill switch (docs/09 §12).
pub async fn switch(app: &App, id: &str, body: &Map<String, Value>, off: bool) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let plugin = Id::parse(text(body, "plugin")).map_err(|_| texts::t("plugins.bad_id").to_owned())?;
    let dir = app.node_dir(&entry);
    tokio::task::spawn_blocking(move || plugins::set_disabled(&dir, &plugin, off))
        .await
        .map_err(|e| e.to_string())??;
    Ok(json!({"ok": true, "off": off}))
}

/// `POST /api/nodes/<id>/plugin-check` `{"manifest","wasm"}` (paths on this PC): what installing would do. Writes
/// nothing; `statement` names the checked statement for [`install`].
pub async fn check(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let (statement, module) = files(app, body).await?;
    let digest = b64(&sha256(&statement));
    let dir = app.node_dir(&entry);
    let checked = tokio::task::spawn_blocking(move || plugins::check(&dir, &statement, &module, now_ms()))
        .await
        .map_err(|e| e.to_string())??;
    Ok(json!({
        "ok": true, "plugin": row(&checked.manifest), "previous": checked.previous.as_ref().map(row),
        "more": checked.more, "statement": digest,
    }))
}

/// `POST /api/nodes/<id>/plugin-install` `{"manifest","wasm","statement","allow_new"}`: installs or updates the plugin
/// checked before - only if the statement is still that one; more capabilities only with `"allow_new": true`.
pub async fn install(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let allow_new = body.get("allow_new").and_then(Value::as_bool).unwrap_or(false);
    let (statement, module) = files(app, body).await?;
    if b64(&sha256(&statement)) != text(body, "statement") {
        return Err(texts::t("plugins.changed").into());
    }
    let dir = app.node_dir(&entry);
    let installed =
        tokio::task::spawn_blocking(move || plugins::install(&dir, &statement, &module, allow_new, now_ms()))
            .await
            .map_err(|e| e.to_string())??;
    tracing::info!(node = %entry.id, plugin = %installed.plugin, version = installed.version, "plugin installed");
    Ok(json!({
        "ok": true, "plugin": installed.plugin.as_str(), "version": installed.version, "previous": installed.previous,
    }))
}

/// The statement and the module named in `body`, read within bounds.
async fn files(app: &App, body: &Map<String, Value>) -> Result<(Vec<u8>, Vec<u8>), String> {
    let manifest = file_path(text(body, "manifest"))?;
    let wasm = file_path(text(body, "wasm"))?;
    let app_dir = app.options.app_dir.clone();
    tokio::task::spawn_blocking(move || {
        Ok((read_file(&manifest, MAX_MANIFEST_BYTES, &app_dir)?, read_file(&wasm, MAX_MODULE_BYTES, &app_dir)?))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A file path as typed or copied ("Copy as path" adds quotes): absolute, at most [`MAX_PATH_CHARS`], no control
/// characters.
pub fn file_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    let unquoted = trimmed.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap_or(trimmed).trim();
    if unquoted.is_empty() {
        return Err(texts::t("plugins.path_missing").into());
    }
    let path = PathBuf::from(unquoted);
    if unquoted.chars().count() > MAX_PATH_CHARS || unquoted.chars().any(char::is_control) || !path.is_absolute() {
        return Err(texts::t("plugins.path_bad").into());
    }
    Ok(path)
}

/// Reads a regular file of at most `max` bytes that is not below `app_dir`.
fn read_file(path: &Path, max: usize, app_dir: &Path) -> Result<Vec<u8>, String> {
    let shown = path.display().to_string();
    let missing = || texts::fill("plugins.no_file", &[("path", &shown)]);
    let resolved = std::fs::canonicalize(path).map_err(|_| missing())?;
    let app_dir = std::fs::canonicalize(app_dir).unwrap_or_else(|_| app_dir.to_path_buf());
    if resolved.starts_with(&app_dir) {
        return Err(texts::t("plugins.key_folder").into());
    }
    let file = std::fs::File::open(&resolved).map_err(|_| missing())?;
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(missing());
    }
    let mut bytes = Vec::new();
    file.take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| missing())?;
    if bytes.len() > max {
        return Err(texts::fill("plugins.too_large", &[("path", &shown)]));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_paths_are_full_paths_within_bounds() {
        let absolute = if cfg!(windows) { r"C:\Users\x\plugin.json" } else { "/home/x/plugin.json" };
        assert_eq!(file_path(absolute), Ok(PathBuf::from(absolute)));
        assert_eq!(file_path(&format!(" \"{absolute}\" ")), Ok(PathBuf::from(absolute)), "Copy as path");
        for bad in ["", "  ", "\"\"", "plugin.json", "./plugin.json", "..\\plugin.json"] {
            assert!(file_path(bad).is_err(), "{bad:?}");
        }
        assert!(file_path(&format!("{absolute}\n")).is_ok(), "a trailing line break is trimmed");
        assert!(file_path(&format!("{absolute}\nx")).is_err(), "control characters");
        assert!(file_path(&format!("{absolute}{}", "a".repeat(MAX_PATH_CHARS))).is_err(), "too long");
    }

    /// ATTACK: no file of BridgeControll's own folder (its keys), nothing beyond the bound, no folder as file.
    #[test]
    fn reading_refuses_own_files_large_files_and_folders() -> Result<(), String> {
        let app_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let outside = tempfile::tempdir().map_err(|e| e.to_string())?;
        let key = app_dir.path().join("nodes").join("key.json");
        std::fs::create_dir_all(key.parent().ok_or("parent")?).map_err(|e| e.to_string())?;
        std::fs::write(&key, b"{}").map_err(|e| e.to_string())?;
        assert_eq!(read_file(&key, 64, app_dir.path()), Err(texts::t("plugins.key_folder").to_owned()));
        let file = outside.path().join("plugin.json");
        std::fs::write(&file, vec![b'x'; 65]).map_err(|e| e.to_string())?;
        assert_eq!(read_file(&file, 65, app_dir.path()).map(|bytes| bytes.len()), Ok(65));
        assert!(read_file(&file, 64, app_dir.path()).is_err_and(|error| error.contains("plugin.json")), "too large");
        assert!(read_file(outside.path(), 64, app_dir.path()).is_err(), "a folder is no file");
        assert!(read_file(&outside.path().join("none.wasm"), 64, app_dir.path()).is_err(), "missing");
        Ok(())
    }
}
