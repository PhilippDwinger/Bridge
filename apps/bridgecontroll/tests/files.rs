//! Files in the network (docs/09 §4b): a network on one PC, its owner node a storage node - only "One copy" can be
//! chosen; store, list, save into Downloads (same content, never over a file), check, renew, repair, remove; bent
//! paths, levels and map files are refused.

use crate::common;

use common::{TestApp, TestResult, start_with, wait_for};
use serde_json::{Value, json};

async fn files(app: &TestApp, owner: &str) -> Result<Value, String> {
    let (status, view) = app.get(&format!("/api/nodes/{owner}/files")).await?;
    if status != 200 {
        return Err(format!("files {status}: {view}"));
    }
    Ok(view)
}

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_goes_into_the_network_and_back() -> TestResult {
    let downloads = tempfile::tempdir().map_err(|e| e.to_string())?;
    let target = downloads.path().join("Downloads");
    let app = start_with(|options| options.downloads = target.clone()).await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    wait_for(30, "owner ready", || async {
        let row = app.row(&owner).await?;
        Ok((row["run"]["state"] == "ready" && row["net"]["witnessed"] == true).then_some(()))
    })
    .await?;
    let base = format!("/api/nodes/{owner}");

    // No storage node yet: nothing can be stored.
    assert_eq!(files(&app, &owner).await?["computers"], 0);
    let source = downloads.path().join("Urlaub.bin");
    std::fs::write(&source, content(200_000)).map_err(|e| e.to_string())?;
    let path = source.display().to_string();
    let (status, _) = app.post(&format!("{base}/file-store"), &json!({"path": path, "k": 1, "m": 0})).await?;
    assert_eq!(status, 400);

    // The owner node becomes a storage node: one computer - only "One copy".
    app.ok(&format!("{base}/storage-seal"), &json!({})).await?;
    let view = wait_for(30, "one storage computer", || async {
        Ok(files(&app, &owner).await.ok().filter(|v| v["computers"] == 1))
    })
    .await?;
    let ok: Vec<(u64, u64)> = view["levels"]
        .as_array()
        .ok_or("levels")?
        .iter()
        .filter(|level| level["ok"] == true)
        .map(|level| (level["k"].as_u64().unwrap_or(0), level["m"].as_u64().unwrap_or(0)))
        .collect();
    assert_eq!(ok, vec![(1, 0)], "{view}");
    let (status, answer) = app.post(&format!("{base}/file-store"), &json!({"path": path, "k": 6, "m": 4})).await?;
    assert!(status == 400 && answer.to_string().contains("10 storage nodes"), "{answer}");
    let (status, _) = app.post(&format!("{base}/file-store"), &json!({"path": path, "k": 3, "m": 3})).await?;
    assert_eq!(status, 400, "not a listed level");

    // Bent paths.
    let folder = downloads.path().display().to_string();
    let missing = downloads.path().join("nichts.bin").display().to_string();
    let empty = downloads.path().join("leer.bin");
    std::fs::write(&empty, b"").map_err(|e| e.to_string())?;
    for bad in ["Urlaub.bin", "", folder.as_str(), missing.as_str(), &empty.display().to_string()] {
        let (status, answer) = app.post(&format!("{base}/file-store"), &json!({"path": bad, "k": 1, "m": 0})).await?;
        assert_eq!(status, 400, "{bad}: {answer}");
    }

    // Store, list.
    let stored = app.ok(&format!("{base}/file-store"), &json!({"path": path, "k": 1, "m": 0})).await?;
    let file = stored["file"]["id"].as_str().ok_or("no id")?.to_owned();
    let view = files(&app, &owner).await?;
    let row = &view["files"][0];
    assert_eq!(
        (row["name"].clone(), row["size"].clone(), row["damaged"].clone()),
        (json!("Urlaub.bin"), json!(200_000), json!(false))
    );
    let (_, dash) = app.get(&format!("{base}/dashboard")).await?;
    assert_eq!(dash["files"]["files"][0]["id"], json!(file), "in the dashboard too");
    let map_file = app.dir.path().join("app").join("files").join(&owner).join(format!("{file}.json"));
    let raw = std::fs::read(&map_file).map_err(|e| e.to_string())?;
    assert!(!raw.windows(10).any(|w| w == b"Urlaub.bin") || !cfg!(windows), "protected on Windows");

    // Save: into Downloads, never over a file.
    let saved = app.ok(&format!("{base}/file-save"), &json!({"file": file})).await?;
    let first = std::path::PathBuf::from(saved["path"].as_str().ok_or("no path")?);
    assert_eq!(first, target.join("Urlaub.bin"));
    assert_eq!(std::fs::read(&first).map_err(|e| e.to_string())?, content(200_000));
    let again = app.ok(&format!("{base}/file-save"), &json!({"file": file})).await?;
    assert_eq!(again["path"], json!(target.join("Urlaub (2).bin").display().to_string()));

    // Check, repair (nothing to do), renew a week later.
    let checked = app.ok(&format!("{base}/file-check"), &json!({"file": file})).await?;
    assert_eq!((checked["ok"].clone(), checked["all"].clone()), (json!(1), json!(1)), "{checked}");
    let repaired = app.ok(&format!("{base}/file-repair"), &json!({"file": file})).await?;
    assert_eq!(repaired["moved"], 0);
    let state = app.running.app();
    let entry = state.config.lock().await.nodes.iter().find(|entry| entry.id == owner).cloned().ok_or("entry")?;
    let created = row["renewed"].as_i64().ok_or("renewed")?;
    assert_eq!(bridgecontroll::files::renew_node(state, &entry, created + 1000).await, 0, "not due yet");
    let week = bridgecontroll::files::RENEW_AFTER_MS;
    assert_eq!(bridgecontroll::files::renew_node(state, &entry, created + week + 1).await, 1);
    let renewed = files(&app, &owner).await?["files"][0]["renewed"].as_i64().ok_or("renewed")?;
    assert!(renewed > created, "{renewed} > {created}");

    // Unknown and bent file IDs.
    for bad in ["", "../../config", "AAAAAAAAAAAAAAAAAAAAAA"] {
        let (status, _) = app.post(&format!("{base}/file-save"), &json!({"file": bad})).await?;
        assert_eq!(status, 400, "{bad}");
    }

    // A damaged map file shows as damaged and cannot be saved; remove forgets the maps.
    std::fs::write(map_file.with_file_name("BBBBBBBBBBBBBBBBBBBBBB.json"), b"{\"v\":1}").map_err(|e| e.to_string())?;
    app.ok(&format!("{base}/file-remove"), &json!({"file": file})).await?;
    assert!(!map_file.exists());
    let view = files(&app, &owner).await?;
    assert_eq!(view["files"].as_array().map(Vec::len), Some(1), "{view}");
    assert_eq!(view["files"][0]["damaged"], true);
    let (status, _) = app.post(&format!("{base}/file-save"), &json!({"file": "BBBBBBBBBBBBBBBBBBBBBB"})).await?;
    assert_eq!(status, 400);
    app.ok(&format!("{base}/file-remove"), &json!({"file": "BBBBBBBBBBBBBBBBBBBBBB"})).await?;
    let (status, _) = app.post(&format!("{base}/file-remove"), &json!({"file": file})).await?;
    assert_eq!(status, 400, "gone");
    assert_eq!(files(&app, &owner).await?["files"], json!([]));
    app.shutdown().await;
    Ok(())
}
