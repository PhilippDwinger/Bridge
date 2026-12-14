//! `bridge-node plugin key|sign|install|list|disable|enable` (docs/09 §12). User-facing texts are German.

use std::path::Path;

use bridge_core::Id;
use bridge_node::keyfile;
use bridge_node::plugins::{self, PluginSpec};

fn now() -> i64 {
    use bridge_node::Clock as _;
    bridge_node::SystemClock.now_ms()
}

fn read(path: &str, max: u64) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?.len();
    if size > max {
        return Err(format!("{path}: too large"));
    }
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// Shows the plugin ID of a key file (made on first use).
pub fn key(path: &Path) -> Result<Id, String> {
    Ok(keyfile::load_or_create_at(path)?.id().clone())
}

/// Signs a plugin statement for a module; returns its JSON.
pub fn sign(key_path: &Path, spec: &PluginSpec, wasm: &str) -> Result<Vec<u8>, String> {
    let key = keyfile::load_or_create_at(key_path)?;
    let module = read(wasm, bridge_wasm_max())?;
    let manifest = plugins::new_manifest(&key, spec, &module, now())?;
    Ok(manifest.sign(&key, now())?.canonical_bytes().to_vec())
}

fn bridge_wasm_max() -> u64 {
    4 * 1024 * 1024
}

/// Installs or updates a plugin in a node's data folder.
pub fn install(data: &Path, manifest: &str, wasm: &str, allow_new: bool) -> Result<plugins::Installed, String> {
    let statement = read(manifest, 64 * 1024)?;
    let module = read(wasm, bridge_wasm_max())?;
    plugins::install(data, &statement, &module, allow_new, now())
}

/// The installed plugins as lines.
pub fn list(data: &Path) -> Vec<String> {
    plugins::list(data, now())
        .into_iter()
        .map(|(manifest, disabled)| {
            let capabilities = manifest.capabilities();
            format!(
                "{}  {} v{}  capabilities: {}{}",
                manifest.plugin,
                manifest.name,
                manifest.version,
                if capabilities.is_empty() { "none".to_owned() } else { capabilities.join(",") },
                if disabled { "  [OFF]" } else { "" }
            )
        })
        .collect()
}

/// Switches a plugin off or on.
pub fn set_disabled(data: &Path, id: &str, disabled: bool) -> Result<(), String> {
    let id = Id::parse(id).map_err(|_| "--id: a plugin ID".to_owned())?;
    plugins::set_disabled(data, &id, disabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plugin with `kv` and `caller` and no other import.
    fn module() -> Result<Vec<u8>, String> {
        wat::parse_str(
            r#"(module
              (import "bridge" "kv_get" (func (param i32 i32 i32 i32) (result i32)))
              (import "bridge" "caller" (func (param i32 i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "alloc") (param i32) (result i32) i32.const 1024)
              (func (export "handle") (param i32 i32) (result i64) i64.const 0))"#,
        )
        .map_err(|e| e.to_string())
    }

    /// Signed, installed, listed with its capabilities in words, switched off - and the list skips what is no plugin.
    #[test]
    fn the_list_names_capabilities_and_skips_what_is_no_plugin() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let (data, files) = (dir.path().join("node"), dir.path().join("files"));
        std::fs::create_dir_all(&files).map_err(|e| e.to_string())?;
        let (wasm, manifest) = (files.join("plugin.wasm"), files.join("plugin.json"));
        std::fs::write(&wasm, module()?).map_err(|e| e.to_string())?;
        let spec = PluginSpec {
            name: "Counter".into(),
            version: 1,
            capabilities: vec!["kv".into(), "caller".into()],
            fuel: 1_000_000,
            kv: 1024,
        };
        let wasm_text = wasm.display().to_string();
        let id = key(&files.join("key.json"))?;
        std::fs::write(&manifest, sign(&files.join("key.json"), &spec, &wasm_text)?).map_err(|e| e.to_string())?;
        install(&data, &manifest.display().to_string(), &wasm_text, false)?;
        assert_eq!(list(&data), vec![format!("{id}  Counter v1  capabilities: kv,caller")]);
        set_disabled(&data, id.as_str(), true)?;
        assert_eq!(list(&data), vec![format!("{id}  Counter v1  capabilities: kv,caller  [OFF]")]);

        // ATTACK: a folder that is no plugin ID, and a plugin folder whose statement is damaged, are not listed.
        let plugins_dir = data.join(plugins::PLUGINS_DIR);
        std::fs::create_dir_all(plugins_dir.join("..evil")).map_err(|e| e.to_string())?;
        let damaged = plugins_dir.join(key(&files.join("other.json"))?.as_str());
        std::fs::create_dir_all(&damaged).map_err(|e| e.to_string())?;
        std::fs::write(damaged.join(plugins::MANIFEST_FILE), b"{\"plugin\": 1}").map_err(|e| e.to_string())?;
        assert_eq!(list(&data).len(), 1);
        assert!(set_disabled(&data, "../keys", false).is_err(), "only a plugin ID");
        Ok(())
    }
}
