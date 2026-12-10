//! Member websites (docs/07 §11, ADR 0037) end to end - two PCs, each its own BridgeControll with real node processes:
//! the owner's network (new networks: members from level 1) and a member on the other PC. The member's node gets a
//! member key of its own; once the owner sealed the node with `web` it enters that key as its keeper, who uploads a
//! website and a guest book at its own node, moderates the entries and deletes - only its own. The owner's rule
//! `apps.min_level` stops the member's websites while its level is too low. Refusals: an address, a level too low, another
//! person's app, bad levels, a member asking for the owner's switch.

mod common;

use std::time::Duration;

use bridgecontroll::Options;
use common::{TestApp, TestResult, start_with, wait_for};
use serde_json::{Value, json};

fn fast(options: &mut Options) {
    options.poll_interval = Duration::from_secs(1);
}

/// "Your websites" of a member's node, from its dashboard.
async fn sites(app: &TestApp, id: &str) -> Result<Value, String> {
    let (_, dash) = app.get(&format!("/api/nodes/{id}/dashboard")).await?;
    Ok(dash["sites"].clone())
}

/// Waits until the member's websites have `reason` (`None`: ready).
async fn sites_until(app: &TestApp, id: &str, reason: Option<&str>) -> Result<Value, String> {
    let wanted = reason.map_or(Value::Null, |reason| json!(reason));
    let last = std::sync::Mutex::new(Value::Null);
    let found = wait_for(90, &format!("member websites: {wanted}"), || async {
        let sites = sites(app, id).await?;
        let hit = sites.is_object() && sites["reason"] == wanted;
        *last.lock().map_err(|e| e.to_string())? = sites.clone();
        Ok(hit.then_some(sites))
    })
    .await;
    found.map_err(|error| {
        let log = std::fs::read_to_string(app.dir.path().join("app").join("logs").join(format!("{id}.log")))
            .unwrap_or_default();
        let tail: Vec<&str> = log.lines().collect();
        format!(
            "{error} - last: {} - node log: {}",
            last.lock().map(|last| last.to_string()).unwrap_or_default(),
            tail.iter().rev().take(40).rev().copied().collect::<Vec<_>>().join(" | ")
        )
    })
}

/// A GET; a `429` (requests per visitor, docs/04 §7) is waited out.
async fn get_page(url: &str) -> Result<(u16, String), String> {
    for _ in 0..20 {
        let answer = reqwest::get(url).await.map_err(|e| e.to_string())?;
        let status = answer.status().as_u16();
        if status != 429 {
            return Ok((status, answer.text().await.map_err(|e| e.to_string())?));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(format!("{url}: still rate limited after 20 s"))
}

/// A POST of JSON to a site's built-in `records`; a `429` is waited out.
async fn post_json(url: &str, body: &Value) -> Result<(u16, Value), String> {
    for _ in 0..20 {
        let answer = reqwest::Client::new().post(url).body(body.to_string()).send().await.map_err(|e| e.to_string())?;
        let status = answer.status().as_u16();
        if status != 429 {
            let text = answer.text().await.map_err(|e| e.to_string())?;
            return Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(format!("{url}: still rate limited after 20 s"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_on_another_pc_publishes_at_its_own_node() -> TestResult {
    let home = start_with(fast).await?;
    let (owner, _) = home.create_net("Testnetz", "invite").await?;
    wait_for(60, "owner ready", || async {
        let row = home.row(&owner).await?;
        Ok((row["run"]["state"] == "ready" && row["me"]["level"] == 3).then_some(()))
    })
    .await?;
    let owner_dash = format!("/api/nodes/{owner}/dashboard");
    let rule = wait_for(30, "the rule in the dashboard", || async {
        let (_, dash) = home.get(&owner_dash).await?;
        Ok(dash["net"]["apps_min_level"].as_u64())
    })
    .await?;
    assert_eq!(rule, 1, "new networks: member websites from level 1");

    // The member's PC: its node gets a member key of its own. Joined without "Host apps" the node has no level yet
    // (only probe nodes join as members) - nothing to enter, nothing to publish.
    let invite = home.ok(&format!("/api/nodes/{owner}/invite"), &json!({"uses": 5, "days": 30})).await?;
    let away = start_with(fast).await?;
    let member = away.join(invite["link"].as_str().ok_or("no link")?, "laptop").await?;
    let row = wait_for(60, "member node ready", || async {
        let row = away.row(&member).await?;
        Ok((row["run"]["state"] == "ready" && row["net"].is_object() && row["ausweis"].is_string()).then_some(row))
    })
    .await?;
    let member_dir = away.dir.path().join("app").join("nodes").join(&member);
    assert!(member_dir.join("owner-key.json").exists(), "the member key, put there before the start");
    let waiting = sites_until(&away, &member, Some("node")).await?;
    assert_eq!((waiting["level"].clone(), waiting["needed"].clone()), (Value::Null, json!(1)), "{waiting}");
    assert!(waiting["reason_text"].as_str().is_some_and(|text| text.contains("node card")), "{waiting}");
    let folder = tempfile::tempdir().map_err(|e| e.to_string())?;
    std::fs::write(folder.path().join("index.html"), b"<!doctype html><h1>Mein Laptop</h1>")
        .map_err(|e| e.to_string())?;
    let site = folder.path().display().to_string();
    let publish = format!("/api/nodes/{member}/site-publish");
    let (status, answer) = away.post(&publish, &json!({"folder": site, "name": "Laptop-Seite"})).await?;
    assert!(status == 400 && answer.to_string().contains("not a member"), "{status} {answer}");
    assert!(bridge_node_cli::apps::list(&member_dir, 10)?.is_empty(), "a refused upload leaves no app key");

    // The owner seals the node (its card from the member's dashboard) with `web`: the node enters its keeper, who has
    // level 1 now.
    let member_id = row["node_id"].as_str().ok_or("no node id")?.to_owned();
    home.ok(
        &format!("/api/nodes/{owner}/seal"),
        &json!({"ausweis": row["ausweis"], "confirm": member_id, "level": 1, "services": ["web"]}),
    )
    .await?;
    let ready = sites_until(&away, &member, None).await?;
    assert_eq!(
        (ready["ready"].clone(), ready["level"].clone(), ready["web"].clone()),
        (json!(true), json!(1), json!(true))
    );

    // Attack: an address is refused (step 2b) - before an app key is made.
    let (status, answer) =
        away.post(&publish, &json!({"folder": site, "name": "Laptop-Seite", "address": "laptop"})).await?;
    assert!(status == 400 && answer.to_string().contains("Addresses"), "{status} {answer}");
    assert!(bridge_node_cli::apps::list(&member_dir, 10)?.is_empty());

    // Upload at the own node: served by it, listed under "Your websites".
    let done = away.ok(&publish, &json!({"folder": site, "name": "Laptop-Seite"})).await?;
    assert_eq!(
        (done["new"].clone(), done["version"].clone(), done["resealed"].clone(), done["address"].clone()),
        (json!(true), json!(1), json!(false), Value::Null)
    );
    let app_id = done["app"].as_str().ok_or("no app id")?.to_owned();
    let port = row["listen_port"].as_u64().ok_or("no port")?;
    let page_url = format!("http://127.0.0.1:{port}/app/{app_id}/");
    wait_for(30, "the member node serves the website", || async {
        let (status, body) = get_page(&page_url).await?;
        Ok((status == 200 && body.contains("Mein Laptop")).then_some(()))
    })
    .await?;
    let listed = wait_for(30, "the website under Your websites", || async {
        let sites = sites(&away, &member).await?;
        Ok((sites["apps"][0]["state"] == "serving").then_some(sites))
    })
    .await?;
    assert_eq!((listed["apps"][0]["id"].clone(), listed["apps"][0]["version"].clone()), (json!(app_id), json!(1)));

    // A new version.
    std::fs::write(folder.path().join("index.html"), b"<!doctype html><h1>Version zwei</h1>")
        .map_err(|e| e.to_string())?;
    let second = away.ok(&publish, &json!({"folder": site, "app": app_id})).await?;
    assert_eq!((second["new"].clone(), second["version"].clone()), (json!(false), json!(2)));
    wait_for(30, "version 2 served", || async {
        let (status, body) = get_page(&page_url).await?;
        Ok((status == 200 && body.contains("Version zwei")).then_some(()))
    })
    .await?;

    // A guest book from the template: an entry by a visitor, moderated by the member (signed with its member key).
    let book = away
        .ok(
            &format!("/api/nodes/{member}/template-publish"),
            &json!({"template": "gaestebuch", "design": "bunt", "name": "Laptop-Buch",
                    "settings": {"title": "Hallo", "welcome": "Schreibt was!", "login_only": false}}),
        )
        .await?;
    let book_id = book["app"].as_str().ok_or("no book id")?.to_owned();
    let book_url = format!("http://127.0.0.1:{port}/app/{book_id}/");
    wait_for(30, "the guest book served", || async {
        let (status, _) = get_page(&book_url).await?;
        Ok((status == 200).then_some(()))
    })
    .await?;
    let (status, added) = post_json(
        &format!("{book_url}api/add"),
        &json!({"c": "pub-eintraege", "f": {"text": "Hallo!", "name": "Ben"}}),
    )
    .await?;
    assert_eq!(status, 200, "{added}");
    let entries = away.ok(&format!("/api/nodes/{member}/site-entries"), &json!({"app": book_id})).await?;
    assert_eq!(entries["total"], 1, "{entries}");
    let entry_id = entries["entries"][0]["id"].as_str().ok_or("no entry id")?.to_owned();
    away.ok(
        &format!("/api/nodes/{member}/site-entry-remove"),
        &json!({"app": book_id, "c": "pub-eintraege", "id": entry_id}),
    )
    .await?;
    let (_, left) = post_json(&format!("{book_url}api/list"), &json!({"c": "pub-eintraege"})).await?;
    assert_eq!(left["total"], 0, "{left}");

    // Only its own: the owner's website is not the member's to delete or moderate.
    let owner_folder = tempfile::tempdir().map_err(|e| e.to_string())?;
    std::fs::write(owner_folder.path().join("index.html"), b"<h1>Owner</h1>").map_err(|e| e.to_string())?;
    let owner_site = home
        .ok(
            &format!("/api/nodes/{owner}/site-publish"),
            &json!({"folder": owner_folder.path().display().to_string(), "name": "Owner-Seite"}),
        )
        .await?;
    let owner_app = owner_site["app"].as_str().ok_or("no owner app")?.to_owned();
    let (status, answer) = away.post(&format!("/api/nodes/{member}/site-delete"), &json!({"app": owner_app})).await?;
    assert!(status == 400 && answer.to_string().contains("key"), "{status} {answer}");
    let (status, answer) = away.post(&format!("/api/nodes/{member}/site-entries"), &json!({"app": owner_app})).await?;
    assert_eq!(status, 400, "{answer}");

    // The owner's switch: from level 2 the member (level 1) publishes nothing, and its websites stop at every host
    // (docs/07 §4); back at level 1 a new version brings the website back.
    let path = format!("/api/nodes/{owner}/apps-min-level");
    for bad in [json!({"level": 3}), json!({"level": -1}), json!({"level": "1"}), json!({})] {
        let (status, answer) = home.post(&path, &bad).await?;
        assert!(status == 400 && answer.to_string().contains("Level"), "{bad}: {status} {answer}");
    }
    let (status, _) = away.post(&format!("/api/nodes/{member}/apps-min-level"), &json!({"level": 0})).await?;
    assert_eq!(status, 400, "only the owner node sets the rule");
    let changed = home.ok(&path, &json!({"level": 2})).await?;
    assert_eq!((changed["changed"].clone(), changed["level"].clone()), (json!(true), json!(2)));
    let again = home.ok(&path, &json!({"level": 2})).await?;
    assert_eq!(again["changed"], false, "the same rule: no new manifest version");
    let blocked = sites_until(&away, &member, Some("level")).await?;
    assert_eq!(blocked["needed"], 2, "{blocked}");
    let (status, answer) = away.post(&publish, &json!({"folder": site, "app": app_id})).await?;
    assert!(status == 400 && answer.to_string().contains("from level 2"), "{status} {answer}");
    wait_for(30, "the website stops", || async {
        let (status, _) = get_page(&page_url).await?;
        Ok((status == 404).then_some(()))
    })
    .await?;
    home.ok(&path, &json!({"level": 1})).await?;
    sites_until(&away, &member, None).await?;
    std::fs::write(folder.path().join("index.html"), b"<!doctype html><h1>Wieder da</h1>")
        .map_err(|e| e.to_string())?;
    away.ok(&publish, &json!({"folder": site, "app": app_id})).await?;
    wait_for(30, "the website back", || async {
        let (status, body) = get_page(&page_url).await?;
        Ok((status == 200 && body.contains("Wieder da")).then_some(()))
    })
    .await?;

    // Delete: gone in the whole network, the key gone.
    let deleted = away.ok(&format!("/api/nodes/{member}/site-delete"), &json!({"app": app_id})).await?;
    assert_eq!(deleted["ok"], true, "{deleted}");
    wait_for(60, "the website gone", || async {
        let (status, _) = get_page(&page_url).await?;
        Ok((status == 404).then_some(()))
    })
    .await?;
    let keys = bridge_node_cli::apps::list(&member_dir, 10)?;
    assert_eq!(keys.iter().map(|(id, _)| id.as_str().to_owned()).collect::<Vec<_>>(), vec![book_id]);

    away.shutdown().await;
    home.shutdown().await;
    Ok(())
}
