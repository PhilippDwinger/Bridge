//! Plugins in BridgeControll (docs/09 §12): checked first (nothing written), installed with the checked statement,
//! listed in the dashboard, switched off and on, updated - and the refusals: no full path, a file of BridgeControll's
//! own folder, files changed between check and install, more capabilities without allowance, the same version again, a
//! module that does not match its statement, an unknown plugin ID.

use crate::common;

use std::path::Path;
use std::time::Duration;

use bridge_core::Identity;
use bridge_node::plugins::{self, PluginSpec};
use common::{TestResult, start_with, wait_for};
use rand_core::OsRng;
use serde_json::{Value, json};

/// A plugin module that may read its own storage (capability `kv`); `answer` makes another module.
fn module(answer: i64) -> Result<Vec<u8>, String> {
    wat::parse_str(format!(
        r#"(module
          (import "bridge" "kv_get" (func (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "alloc") (param i32) (result i32) i32.const 1024)
          (func (export "handle") (param i32 i32) (result i64) i64.const {answer}))"#
    ))
    .map_err(|e| e.to_string())
}

/// Writes `plugin.json` and `plugin.wasm` of `version` with `capabilities` into `dir`; returns both paths as text.
fn write_plugin(
    dir: &Path,
    key: &Identity,
    version: u64,
    capabilities: &[&str],
    wasm: &[u8],
) -> Result<(String, String), String> {
    let spec = PluginSpec {
        name: "Zähler".into(),
        version,
        capabilities: capabilities.iter().map(|c| (*c).to_owned()).collect(),
        fuel: 1_000_000,
        kv: 4096,
    };
    let now = bridge_node::Clock::now_ms(&bridge_node::SystemClock);
    let statement = plugins::new_manifest(key, &spec, wasm, now)?.sign(key, now)?.canonical_bytes().to_vec();
    let (manifest, module) = (dir.join("plugin.json"), dir.join("plugin.wasm"));
    std::fs::write(&manifest, statement).map_err(|e| e.to_string())?;
    std::fs::write(&module, wasm).map_err(|e| e.to_string())?;
    Ok((manifest.display().to_string(), module.display().to_string()))
}

async fn listed(app: &common::TestApp, owner: &str) -> Result<Vec<Value>, String> {
    let (status, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    assert_eq!(status, 200, "{dash}");
    dash["plugins"].as_array().cloned().ok_or(format!("no plugin list: {dash}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_list_switch_and_update_a_plugin() -> TestResult {
    let app = start_with(|options| options.poll_interval = Duration::from_secs(1)).await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    wait_for(60, "owner ready", || async {
        let row = app.row(&owner).await?;
        Ok((row["run"]["state"] == "ready").then_some(()))
    })
    .await?;
    let call = |name: &str| format!("/api/nodes/{owner}/plugin-{name}");
    assert_eq!(listed(&app, &owner).await?, Vec::<Value>::new(), "no plugin yet");

    let files = tempfile::tempdir().map_err(|e| e.to_string())?;
    let key = Identity::generate(&mut OsRng);
    let id = key.id().as_str().to_owned();
    let wasm = module(0)?;
    let (manifest, program) = write_plugin(files.path(), &key, 1, &["kv"], &wasm)?;

    // The check tells what installing would do and writes nothing.
    let checked = app.ok(&call("check"), &json!({"manifest": format!("\"{manifest}\""), "wasm": program})).await?;
    assert_eq!(checked["plugin"]["id"], id.as_str());
    assert_eq!(checked["plugin"]["name"], "Zähler");
    assert_eq!(checked["plugin"]["capabilities"], json!(["kv"]));
    assert_eq!((checked["previous"].clone(), checked["more"].clone()), (Value::Null, json!(false)));
    let statement = checked["statement"].as_str().ok_or("statement")?.to_owned();
    assert_eq!(listed(&app, &owner).await?, Vec::<Value>::new(), "a check installs nothing");

    // ATTACK: the files change between check and confirmation - nothing is installed.
    let other = module(1)?;
    let (_, _) = write_plugin(files.path(), &key, 1, &["kv"], &other)?;
    let (status, answer) =
        app.post(&call("install"), &json!({"manifest": manifest, "wasm": program, "statement": statement})).await?;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["error"].as_str().is_some_and(|e| e.contains("changed")), "{answer}");
    assert_eq!(listed(&app, &owner).await?, Vec::<Value>::new());

    // Checked again, installed with that statement.
    let checked = app.ok(&call("check"), &json!({"manifest": manifest, "wasm": program})).await?;
    let statement = checked["statement"].as_str().ok_or("statement")?.to_owned();
    let installed =
        app.ok(&call("install"), &json!({"manifest": manifest, "wasm": program, "statement": statement})).await?;
    assert_eq!((installed["plugin"].clone(), installed["version"].clone()), (json!(id), json!(1)));
    let list = listed(&app, &owner).await?;
    assert_eq!(list.len(), 1);
    assert_eq!(
        (list[0]["id"].clone(), list[0]["version"].clone(), list[0]["off"].clone(), list[0]["banned"].clone()),
        (json!(id), json!(1), json!(false), json!(false))
    );
    assert_eq!((list[0]["kv"].clone(), list[0]["fuel"].clone()), (json!(4096), json!(1_000_000)));

    // ATTACK: the same version again is no update.
    let (status, answer) = app.post(&call("check"), &json!({"manifest": manifest, "wasm": program})).await?;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["error"].as_str().is_some_and(|e| e.contains("not higher")), "{answer}");

    // Kill switch and on again.
    app.ok(&call("off"), &json!({"plugin": id})).await?;
    assert_eq!(listed(&app, &owner).await?[0]["off"], true);
    app.ok(&call("on"), &json!({"plugin": id})).await?;
    assert_eq!(listed(&app, &owner).await?[0]["off"], false);

    // An update with more capabilities: the check says so; without the allowance nothing changes.
    let (manifest, program) = write_plugin(files.path(), &key, 2, &["kv", "log"], &wasm)?;
    let checked = app.ok(&call("check"), &json!({"manifest": manifest, "wasm": program})).await?;
    assert_eq!((checked["more"].clone(), checked["previous"]["version"].clone()), (json!(true), json!(1)));
    let request = json!({"manifest": manifest, "wasm": program, "statement": checked["statement"]});
    let (status, answer) = app.post(&call("install"), &request).await?;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["error"].as_str().is_some_and(|e| e.contains("more capabilities")), "{answer}");
    assert_eq!(listed(&app, &owner).await?[0]["version"], 1);
    let mut allowed = request.clone();
    allowed["allow_new"] = json!(true);
    let installed = app.ok(&call("install"), &allowed).await?;
    assert_eq!((installed["version"].clone(), installed["previous"].clone()), (json!(2), json!(1)));
    assert_eq!(listed(&app, &owner).await?[0]["capabilities"], json!(["kv", "log"]));
    app.shutdown().await;
    Ok(())
}

/// ATTACK: paths that are no full path, files of BridgeControll's own folder (its keys), a module that does not match
/// the statement, missing files, an ID that is none - all refused with a reason, nothing installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plugin_calls_refuse_bad_paths_own_files_and_foreign_modules() -> TestResult {
    let app = start_with(|options| options.poll_interval = Duration::from_secs(1)).await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    let call = |name: &str| format!("/api/nodes/{owner}/plugin-{name}");
    let files = tempfile::tempdir().map_err(|e| e.to_string())?;
    let key = Identity::generate(&mut OsRng);
    let (manifest, program) = write_plugin(files.path(), &key, 1, &["kv"], &module(0)?)?;

    let refused = |body: Value, name: &'static str, needle: &'static str| {
        let (app, call) = (&app, call(name));
        async move {
            let (status, answer) = app.post(&call, &body).await?;
            if status != 400 || !answer["error"].as_str().is_some_and(|e| e.contains(needle)) {
                return Err(format!("{name} {body}: {status} {answer} (expected 400 with {needle:?})"));
            }
            Ok::<_, String>(())
        }
    };
    refused(json!({"manifest": "plugin.json", "wasm": program}), "check", "full path").await?;
    refused(json!({"manifest": manifest, "wasm": ""}), "check", "full path").await?;
    refused(json!({"manifest": format!("{manifest}\nx"), "wasm": program}), "check", "full path").await?;
    refused(json!({"manifest": format!("C:\\{}", "a".repeat(1100)), "wasm": program}), "check", "full path").await?;
    let missing = files.path().join("none.wasm").display().to_string();
    refused(json!({"manifest": manifest, "wasm": missing}), "check", "no file").await?;
    refused(json!({"manifest": manifest, "wasm": files.path().display().to_string()}), "check", "no file").await?;

    // A file below BridgeControll's folder (settings, node folders with their keys) is never read - even a real plugin
    // placed in the owner's node folder.
    let inside = app.dir.path().join("app").join("nodes").join(&owner).join("plugin.json");
    std::fs::copy(&manifest, &inside).map_err(|e| e.to_string())?;
    let inside = inside.display().to_string();
    refused(json!({"manifest": inside, "wasm": program}), "check", "own folder").await?;
    refused(json!({"manifest": inside, "wasm": program, "statement": "x"}), "install", "own folder").await?;

    // A module that is not the one of the statement.
    std::fs::write(files.path().join("plugin.wasm"), module(7)?).map_err(|e| e.to_string())?;
    refused(json!({"manifest": manifest, "wasm": program}), "check", "does not match").await?;
    // A statement that is no statement.
    std::fs::write(files.path().join("plugin.json"), b"{\"not\": \"a statement\"}").map_err(|e| e.to_string())?;
    let (status, _) = app.post(&call("check"), &json!({"manifest": manifest, "wasm": program})).await?;
    assert_eq!(status, 400);

    // The switch takes only a plugin ID; an ID that is not installed is refused too.
    refused(json!({"plugin": "../../keys"}), "off", "no plugin ID").await?;
    refused(json!({"plugin": ""}), "on", "no plugin ID").await?;
    let (status, answer) = app.post(&call("off"), &json!({"plugin": key.id().as_str()})).await?;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["error"].as_str().is_some_and(|e| e.contains("not installed")), "{answer}");
    app.shutdown().await;
    Ok(())
}
