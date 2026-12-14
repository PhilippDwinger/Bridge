//! "Speicher fürs Netz" (docs/09 §4a) end to end - real node processes of this program: the view (limit, used, free
//! disk, folder), a new amount (the node starts again with `--storage-gib` and offers exactly that), the bounds (at
//! least 2 GiB, at most the free disk), the owner node sealed as storage node, and the refusals for a member's node.

use crate::common;

use std::time::Duration;

use common::{TestApp, TestResult, start, wait_for};
use serde_json::{Value, json};

const GIB: u64 = 1024 * 1024 * 1024;

/// What the node itself offers (`GET /v4/storage/space` on its port).
async fn space(app: &TestApp, id: &str) -> Result<Value, String> {
    let port = app.row(id).await?["listen_port"].as_u64().ok_or("no port")?;
    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().map_err(|e| e.to_string())?;
    let answer =
        client.get(format!("http://127.0.0.1:{port}/v4/storage/space")).send().await.map_err(|e| e.to_string())?;
    if answer.status().as_u16() != 200 {
        return Err(format!("space: {}", answer.status()));
    }
    let bytes = answer.bytes().await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

async fn ready(app: &TestApp, id: &str) -> Result<(), String> {
    wait_for(60, "node ready", || async {
        let row = app.row(id).await?;
        Ok((row["run"]["state"] == "ready" && row["net"].is_object()).then_some(()))
    })
    .await
}

fn services(dash: &Value) -> Vec<String> {
    dash["nodes"]
        .as_array()
        .and_then(|nodes| nodes.iter().find(|node| node["self"] == true))
        .and_then(|me| me["standing"]["services"].as_array())
        .map(|list| list.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_gives_the_network_what_is_set() -> TestResult {
    let app = start().await?;
    let (owner, _) = app.create_net("Speichernetz", "invite").await?;
    ready(&app, &owner).await?;

    // The view: the default, the bounds, what the node holds, where the data lies.
    let (status, view) = app.get(&format!("/api/nodes/{owner}/storage")).await?;
    assert_eq!(status, 200, "{view}");
    assert_eq!(
        (view["limit_gib"].clone(), view["default_gib"].clone(), view["min_gib"].clone()),
        (json!(20), json!(20), json!(2))
    );
    assert_eq!(view["running"], json!(true), "{view}");
    assert!(view["used"].is_u64() && view["disk_free"].is_u64(), "{view}");
    assert_eq!(view["disk_reserve"], json!(GIB));
    let folder = view["folder"].as_str().ok_or("no folder")?;
    assert!(folder.contains(&owner) && folder.ends_with("blobs"), "{folder}");
    assert!(std::path::Path::new(folder).is_dir(), "the folder is there before the first piece (Paddy, 15.11.)");
    let node = space(&app, &owner).await?;
    assert_eq!(node["total"], json!(20 * GIB), "{node}");
    assert_eq!(node["min_free_disk"], json!(GIB));
    let max = view["max_gib"].as_u64().ok_or("no max")?;

    // Attack and mistakes: below the minimum, above the free disk, no whole number, nothing.
    for (bad, says) in [
        (json!({"gib": 1}), "at least 2"),
        (json!({"gib": 0}), "at least 2"),
        (json!({"gib": max + 1}), "at most"),
        (json!({"gib": 4_294_967_296_u64}), "whole number"),
        (json!({"gib": "3"}), "whole number"),
        (json!({"gib": 2.5}), "JSON"), // the strict parser takes no fractions at all
        (json!({"gib": -3}), "whole number"),
        (json!({}), "whole number"),
    ] {
        let (status, answer) = app.post(&format!("/api/nodes/{owner}/storage"), &bad).await?;
        assert!(status == 400 && answer.to_string().contains(says), "{bad}: {status} {answer}");
    }
    let (_, view) = app.get(&format!("/api/nodes/{owner}/storage")).await?;
    assert_eq!(view["limit_gib"], json!(20), "nothing refused changed it");
    let (status, _) = app.get("/api/nodes/00000000/storage").await?;
    assert_eq!(status, 400, "an unknown node");

    // A new amount: saved, the node starts again and offers exactly that.
    assert!(max >= 2, "the test needs 3 GiB free disk (has {max} GiB to give)");
    let saved = app.ok(&format!("/api/nodes/{owner}/storage"), &json!({"gib": 2})).await?;
    assert_eq!((saved["gib"].clone(), saved["restarted"].clone()), (json!(2), json!(true)), "{saved}");
    let node: Value = wait_for(60, "the node with 2 GiB", || async {
        Ok(space(&app, &owner).await.ok().filter(|node| node["total"] == json!(2 * GIB)))
    })
    .await?;
    assert!(node["free"].as_u64().is_some_and(|free| free <= 2 * GIB), "{node}");
    ready(&app, &owner).await?;
    let (_, view) = app.get(&format!("/api/nodes/{owner}/storage")).await?;
    assert_eq!(view["limit_gib"], json!(2));
    let again = app.ok(&format!("/api/nodes/{owner}/storage"), &json!({"gib": 2})).await?;
    assert_eq!(again["restarted"], json!(false), "the same amount: no restart");

    // The owner node becomes a storage node of its network (level and the other services stay).
    let (_, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    let before = services(&dash);
    let sealed = app.ok(&format!("/api/nodes/{owner}/storage-seal"), &json!({})).await?;
    let (_, dash) = wait_for(30, "sealed with storage", || async {
        let (status, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
        Ok(services(&dash).contains(&"storage".to_owned()).then_some((status, dash)))
    })
    .await?;
    for service in &before {
        assert!(services(&dash).contains(service), "{service} kept: {dash}");
    }
    let me = dash["nodes"].as_array().and_then(|nodes| nodes.iter().find(|n| n["self"] == true)).ok_or("me")?;
    assert_eq!(me["standing"]["level"], json!(3), "{me}");
    if before.contains(&"storage".to_owned()) {
        assert_eq!(sealed["already"], json!(true));
    }
    let again = app.ok(&format!("/api/nodes/{owner}/storage-seal"), &json!({})).await?;
    assert_eq!(again["already"], json!(true));

    // A member's node: its own amount yes, sealing only by the owner.
    let invite = app.ok(&format!("/api/nodes/{owner}/invite"), &json!({"uses": 5, "days": 30})).await?;
    let member = app.join(invite["link"].as_str().ok_or("no link")?, "laptop").await?;
    ready(&app, &member).await?;
    let (status, view) = app.get(&format!("/api/nodes/{member}/storage")).await?;
    assert!(status == 200 && view["folder"].as_str().is_some_and(|f| f.contains(&member)), "{view}");
    let (status, answer) = app.post(&format!("/api/nodes/{member}/storage-seal"), &json!({})).await?;
    assert!(status == 400 && answer.to_string().contains("Only the owner"), "{status} {answer}");
    let saved = app.ok(&format!("/api/nodes/{member}/storage"), &json!({"gib": 3.min(max)})).await?;
    assert_eq!(saved["restarted"], json!(true));
    wait_for(60, "the member's node with its amount", || async {
        Ok(space(&app, &member).await.ok().filter(|node| node["total"] == json!(3.min(max) * GIB)).map(|_| ()))
    })
    .await?;
    app.shutdown().await;
    Ok(())
}
