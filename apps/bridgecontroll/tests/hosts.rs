//! "Mithosten" (docs/07 §8a) end to end - real node processes of this program: a website of the owner node gets a
//! second host (a node sealed with `web`), which fetches the files itself and serves them; the owner node always stays;
//! taking the host away stops it there. And the refusals: no `web` seal, bad IDs and lists, foreign apps, member nodes.

mod common;

use std::time::Duration;

use common::{TestApp, TestResult, start, wait_for};
use serde_json::{Value, json};

/// Whether the node `id` of this app hosts `app` and serves it (its own database, read while it runs).
fn hosts(app: &TestApp, id: &str, app_id: &str) -> Result<bool, String> {
    let dir = app.dir.path().join("app").join("nodes").join(id);
    Ok(bridge_node::admin::hosted_apps(&dir, 100)?
        .iter()
        .any(|hosted| hosted.app.as_str() == app_id && hosted.state == "serving"))
}

async fn dashboard_app(app: &TestApp, owner: &str) -> Result<Value, String> {
    let (_, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    dash["apps"].as_array().and_then(|apps| apps.first().cloned()).ok_or_else(|| format!("no app: {dash}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_node_hosts_a_website_too() -> TestResult {
    let app = start().await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    wait_for(60, "owner ready", || async {
        let row = app.row(&owner).await?;
        Ok((row["run"]["state"] == "ready" && row["me"]["level"] == 3).then_some(()))
    })
    .await?;
    let site = tempfile::tempdir().map_err(|e| e.to_string())?;
    std::fs::write(site.path().join("index.html"), b"<!doctype html><h1>Hallo Welt</h1>").map_err(|e| e.to_string())?;
    let done = app
        .ok(
            &format!("/api/nodes/{owner}/site-publish"),
            &json!({"folder": site.path().display().to_string(), "name": "Testseite", "address": "testseite"}),
        )
        .await?;
    let app_id = done["app"].as_str().ok_or_else(|| format!("no app: {done}"))?.to_owned();
    let owner_id = app.row(&owner).await?["node_id"].as_str().ok_or("no owner id")?.to_owned();
    let listed = wait_for(30, "the website in the dashboard", || async {
        let listed = dashboard_app(&app, &owner).await.ok();
        Ok(listed.filter(|listed| listed["state"] == "serving"))
    })
    .await?;
    assert_eq!(listed["host_ids"], json!([owner_id]), "{listed}");

    // A second node of this PC, not sealed with `web` yet: refused, nothing changes.
    let invite = app.ok(&format!("/api/nodes/{owner}/invite"), &json!({"uses": 5, "days": 30})).await?;
    let second = app.join(invite["link"].as_str().ok_or("no link")?, "laptop").await?;
    let second_id = wait_for(60, "second node ready", || async {
        let row = app.row(&second).await?;
        Ok((row["run"]["state"] == "ready" && row["net"].is_object())
            .then(|| row["node_id"].as_str().map(str::to_owned)))
    })
    .await?
    .ok_or("no node id")?;
    let path = format!("/api/nodes/{owner}/app-hosts");
    let (status, answer) = app.post(&path, &json!({"app": app_id, "hosts": [second_id]})).await?;
    assert!(status == 400 && answer.to_string().contains("Apps (web)"), "{status} {answer}");

    // Sealed with `web`: it hosts too (and fetches the files itself); the owner node stays without being named.
    app.ok(
        &format!("/api/nodes/{owner}/seal"),
        &json!({"local": second, "confirm": second_id, "level": 2, "services": ["gateway", "web"]}),
    )
    .await?;
    let changed = wait_for(30, "hosts saved", || async {
        let (status, answer) = app.post(&path, &json!({"app": app_id, "hosts": [second_id]})).await?;
        Ok((status == 200).then_some(answer))
    })
    .await?;
    assert_eq!((changed["changed"].clone(), changed["version"].clone()), (json!(true), json!(2)), "{changed}");
    assert_eq!(changed["hosts"], json!([owner_id, second_id]));
    wait_for(60, "the second node serves the website", || async { Ok(hosts(&app, &second, &app_id)?.then_some(())) })
        .await?;
    let port = app.row(&second).await?["listen_port"].as_u64().ok_or("no port")?;
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().map_err(|e| e.to_string())?;
    let page = client
        .get(format!("http://127.0.0.1:{port}/app/{app_id}/"))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    assert!(page.contains("Hallo Welt"), "{page}");
    let listed = wait_for(30, "two hosts in the dashboard", || async {
        let listed = dashboard_app(&app, &owner).await?;
        Ok((listed["hosts"] == 2).then_some(listed))
    })
    .await?;
    assert_eq!(listed["host_ids"], json!([owner_id, second_id]), "{listed}");
    let again = app.ok(&path, &json!({"app": app_id, "hosts": [owner_id, second_id, second_id]})).await?;
    assert_eq!(again["changed"], json!(false), "the same hosts (a double counts once): no new version");

    // Attack and mistakes: no list, bad IDs, too many, a made-up app, a member's node asking - all refused.
    let fake_app = owner_id.clone(); // a valid ID, but no app of the owner folder
    for (bad, says) in [
        (json!({"app": app_id}), "Liste"),
        (json!({"app": app_id, "hosts": "x"}), "Liste"),
        (json!({"app": app_id, "hosts": ["../../etc"]}), "Knoten-ID"),
        (json!({"app": app_id, "hosts": [5]}), "Knoten-ID"),
        (json!({"app": app_id, "hosts": vec![second_id.clone(); 65]}), "Höchstens 64"),
        (json!({"app": "kaputt", "hosts": []}), "App-ID"),
        (json!({"app": fake_app, "hosts": []}), "Schlüssel nicht im Ordner"),
    ] {
        let (status, answer) = app.post(&path, &bad).await?;
        assert!(status == 400 && answer.to_string().contains(says), "{bad}: {status} {answer}");
    }
    let (status, answer) =
        app.post(&format!("/api/nodes/{second}/app-hosts"), &json!({"app": app_id, "hosts": []})).await?;
    assert!(status == 400 && answer.to_string().contains("Owner"), "{status} {answer}");
    assert_eq!(dashboard_app(&app, &owner).await?["hosts"], json!(2), "nothing refused changed it");

    // Taken away again: the owner node alone; the second node stops serving it.
    let changed = app.ok(&path, &json!({"app": app_id, "hosts": []})).await?;
    assert_eq!((changed["changed"].clone(), changed["hosts"].clone()), (json!(true), json!([owner_id])), "{changed}");
    wait_for(60, "the second node stops", || async { Ok((!hosts(&app, &second, &app_id)?).then_some(())) }).await?;
    assert!(hosts(&app, &owner, &app_id)?, "the owner node goes on");
    app.shutdown().await;
    Ok(())
}
