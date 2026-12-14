//! "Mithosten" (docs/07 §8a) end to end - real node processes of this program: a website of the owner node gets a
//! second host (a node sealed with `web`), which fetches the files itself and serves them; the owner node always stays;
//! taking the host away stops it there. And the refusals: no `web` seal, bad IDs and lists, foreign apps, member nodes.
//!
//! Teil 47: the website stays up while one host runs - the owner node off, every way of opening it (the public link
//! through the gate, "View", the Bridge-Browser, the co-host's own public address).

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use bridgecontroll::public::FakeTailscale;
use common::{TestApp, TestResult, start, start_with, wait_for};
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

    // Attack and mistakes: no list, bad IDs, too many, a made-up app, another node asking for the owner's app (it may
    // choose hosts only for websites whose key is in its own folder, docs/07 §11.6 step 2b-2) - all refused.
    let fake_app = owner_id.clone(); // a valid ID, but no app of the owner folder
    for (bad, says) in [
        (json!({"app": app_id}), "list"),
        (json!({"app": app_id, "hosts": "x"}), "list"),
        (json!({"app": app_id, "hosts": ["../../etc"]}), "node ID"),
        (json!({"app": app_id, "hosts": [5]}), "node ID"),
        (json!({"app": app_id, "hosts": vec![second_id.clone(); 65]}), "At most 64"),
        (json!({"app": "kaputt", "hosts": []}), "app ID"),
        (json!({"app": fake_app, "hosts": []}), "does not have its key"),
    ] {
        let (status, answer) = app.post(&path, &bad).await?;
        assert!(status == 400 && answer.to_string().contains(says), "{bad}: {status} {answer}");
    }
    let (status, answer) =
        app.post(&format!("/api/nodes/{second}/app-hosts"), &json!({"app": app_id, "hosts": []})).await?;
    assert!(status == 400 && answer.to_string().contains("its key in this node"), "{status} {answer}");
    assert_eq!(dashboard_app(&app, &owner).await?["hosts"], json!(2), "nothing refused changed it");

    // Taken away again: the owner node alone; the second node stops serving it.
    let changed = app.ok(&path, &json!({"app": app_id, "hosts": []})).await?;
    assert_eq!((changed["changed"].clone(), changed["hosts"].clone()), (json!(true), json!([owner_id])), "{changed}");
    wait_for(60, "the second node stops", || async { Ok((!hosts(&app, &second, &app_id)?).then_some(())) }).await?;
    assert!(hosts(&app, &owner, &app_id)?, "the owner node goes on");
    app.shutdown().await;
    Ok(())
}

/// A page through plain HTTP: (status, body); a refused connection is status 0 with the error as body.
async fn fetch(url: &str) -> (u16, String) {
    let Ok(client) =
        reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(20)).build()
    else {
        return (0, "no client".into());
    };
    match client.get(url).send().await {
        Ok(answer) => {
            let status = answer.status().as_u16();
            (status, answer.text().await.unwrap_or_default())
        }
        Err(error) => (0, error.to_string()),
    }
}

/// Whether `url` serves the test website now (status 200 with its text); otherwise what came instead.
async fn serves_site(url: &str) -> Result<(), String> {
    let (status, page) = fetch(url).await;
    if status == 200 && page.contains("Hallo Welt") {
        return Ok(());
    }
    Err(format!("{url} → {status} {}", page.chars().take(200).collect::<String>()))
}

/// Whether the frame at `url` (`…/web/<name>/`) is there and the app it frames (`../../app/<id>/`) serves the site.
async fn serves_frame(url: &str, app_id: &str) -> Result<(), String> {
    let (status, frame) = fetch(url).await;
    if status != 200 || !frame.contains(&format!("../../app/{app_id}/")) {
        return Err(format!("{url} → {status} {}", frame.chars().take(200).collect::<String>()));
    }
    let base = url.trim_end_matches('/').rsplit_once("/web/").map(|(base, _)| base).unwrap_or_default();
    serves_site(&format!("{base}/app/{app_id}/")).await
}

/// The end of a node's own log (into a test's error, so a red run shows what the node did).
fn node_log(app: &TestApp, id: &str) -> String {
    let log =
        std::fs::read_to_string(app.dir.path().join("app").join(bridgecontroll::LOGS_DIR).join(format!("{id}.log")))
            .unwrap_or_else(|error| format!("(no node log: {error})"));
    let tail: Vec<&str> = log.lines().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect();
    format!("log of {id} (end):\n{}", tail.join("\n"))
}

/// Teil 47, Ziel 1 (Paddy's test, 08.12.2026): two nodes on one PC, the website made on the owner node, the second node
/// chosen as co-host ("Seal now" + "Hosts" as the dashboard does it), the owner node switched off - the website must
/// still open every way while the second node runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_website_stays_up_while_one_host_runs() -> TestResult {
    let _turn = common::PUBLIC_NODES.lock().await;
    let fake = Arc::new(FakeTailscale { host: Some("pc.tail1234.ts.net".into()), ..FakeTailscale::default() });
    let shared = Arc::clone(&fake);
    let app = start_with(move |options| {
        options.poll_interval = Duration::from_millis(500);
        options.tailscale = shared;
    })
    .await?;

    // The owner node with the website.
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
    assert_eq!(done["address_error"], Value::Null, "{done}");
    let app_id = done["app"].as_str().ok_or_else(|| format!("no app: {done}"))?.to_owned();

    // A second node of this PC: Mithosten as the dashboard does it - "Seal now" in the Hosts dialog (level 2,
    // gateway + web), then the hosts. (Both nodes go public only afterwards: public nodes reach each other through
    // their Funnel addresses - MagicDNS gives the PC's tailnet address -, which a test has not got.)
    let invite = app.ok(&format!("/api/nodes/{owner}/invite"), &json!({"uses": 5, "days": 30})).await?;
    let laptop = app.join(invite["link"].as_str().ok_or("no link")?, "Laptop").await?;
    let laptop_id = wait_for(60, "laptop ready", || async {
        let row = app.row(&laptop).await?;
        Ok((row["run"]["state"] == "ready" && row["net"].is_object())
            .then(|| row["node_id"].as_str().map(str::to_owned))
            .flatten())
    })
    .await?;
    app.ok(
        &format!("/api/nodes/{owner}/seal"),
        &json!({"local": laptop, "confirm": laptop_id, "level": 2, "services": ["gateway", "web"]}),
    )
    .await?;
    let path = format!("/api/nodes/{owner}/app-hosts");
    wait_for(30, "hosts saved", || async {
        let (status, answer) = app.post(&path, &json!({"app": app_id, "hosts": [laptop_id]})).await?;
        Ok((status == 200).then_some(answer))
    })
    .await?;
    wait_for(60, "the laptop serves the website", || async { Ok(hosts(&app, &laptop, &app_id)?.then_some(())) })
        .await
        .map_err(|error| format!("{error}\n{}\n{}", node_log(&app, &laptop), node_log(&app, &owner)))?;

    // Both public (Tailscale Funnel → gate → node): the owner node at `/bridge4/testnetz`, the laptop at
    // `/bridge4/testnetz/laptop` (as a second PC would be at its own address).
    app.ok(&format!("/api/nodes/{owner}/public"), &json!({"funnel_port": 443})).await?;
    app.ok(&format!("/api/nodes/{laptop}/public"), &json!({})).await?;
    let (_, overview) = app.get("/api/overview").await?;
    let gate = overview["public"]["gate_port"].as_u64().ok_or("no gate port")?;
    let first = format!("http://127.0.0.1:{gate}/bridge4/testnetz");
    wait_for(60, "both nodes ready again", || async {
        let (owner_row, laptop_row) = (app.row(&owner).await?, app.row(&laptop).await?);
        Ok((owner_row["run"]["state"] == "ready" && laptop_row["run"]["state"] == "ready").then_some(()))
    })
    .await?;
    let public = format!("{first}/web/testseite/");
    let laptop_site = format!("{first}/laptop/web/testseite/");
    wait_for(30, "the public link while the owner node runs", || async {
        Ok(serves_frame(&public, &app_id).await.is_ok().then_some(()))
    })
    .await?;
    // The co-host (level 2, `web`) shows the website at its own address (docs/11 §22) - and the gate knows it hosts it.
    wait_for(30, "the co-host shows its website", || async {
        Ok(serves_frame(&laptop_site, &app_id).await.is_ok().then_some(()))
    })
    .await?;
    let routes_file = app.dir.path().join("app").join("gate").join("routes.json");
    wait_for(30, "the gate knows the co-host's website", || async {
        let routes = bridge_gate::Routes::parse(&std::fs::read(&routes_file).map_err(|e| e.to_string())?)?;
        let laptop_route = routes.get("testnetz/laptop").cloned();
        Ok(laptop_route
            .filter(|route| route.sites.iter().any(|s| s.app == app_id && s.names == ["testseite"]))
            .map(|_| ()))
    })
    .await?;
    let (status, page) = fetch(&format!("{first}/laptop/")).await;
    assert!(status == 404 && page.contains("No websites here"), "its start page stays closed: {status}");

    // The owner's rule: "Only level 3" - the co-host shows nothing any more; back on.
    let (_, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    assert_eq!(dash["net"]["cohosts_public"], json!(true), "the default");
    let rule = format!("/api/nodes/{owner}/apps-public");
    let done = app.ok(&rule, &json!({"on": false})).await?;
    assert_eq!(done["changed"], json!(true), "{done}");
    wait_for(30, "the co-host stops showing it", || async { Ok((fetch(&laptop_site).await.0 == 404).then_some(())) })
        .await?;
    let (_, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    assert_eq!(dash["net"]["cohosts_public"], json!(false));
    assert_eq!(app.ok(&rule, &json!({"on": false})).await?["changed"], json!(false), "nothing to change");
    let (status, answer) = app.post(&rule, &json!({"on": "ja"})).await?;
    assert_eq!(status, 400, "{answer}");
    let (status, _) = app.post(&format!("/api/nodes/{laptop}/apps-public"), &json!({"on": true})).await?;
    assert_eq!(status, 400, "only the owner node");
    app.ok(&rule, &json!({"on": true})).await?;
    wait_for(30, "the co-host shows it again", || async {
        Ok(serves_frame(&laptop_site, &app_id).await.is_ok().then_some(()))
    })
    .await?;
    wait_for(30, "the gate knows the co-host's website again", || async {
        let routes = bridge_gate::Routes::parse(&std::fs::read(&routes_file).map_err(|e| e.to_string())?)?;
        Ok(routes.get("testnetz/laptop").filter(|route| !route.sites.is_empty()).map(|_| ()))
    })
    .await?;
    // The running gate reads the file every half second.
    tokio::time::sleep(bridge_gate::RELOAD_EVERY * 4).await;

    // The owner node off.
    app.ok(&format!("/api/nodes/{owner}/stop"), &json!({})).await?;
    wait_for(30, "owner node off", || async {
        let row = app.row(&owner).await?;
        Ok((row["run"]["state"] == "off").then_some(()))
    })
    .await?;
    assert!(hosts(&app, &laptop, &app_id)?, "the laptop still hosts the website");

    let routes_at_stop = std::fs::read_to_string(&routes_file).unwrap_or_default();
    // Every way of opening it. Collected, so the test says at once which ways fail.
    let mut failed: Vec<String> = Vec::new();
    // 1. "View" in the owner dashboard (opened in a browser of this PC).
    let (_, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    let listed = dash["apps"].as_array().and_then(|apps| apps.first().cloned()).unwrap_or(Value::Null);
    match listed["view"].as_str() {
        Some(view) => {
            if let Err(error) = serves_site(view).await {
                failed.push(format!("View: {error}"));
            }
        }
        None => failed.push(format!("View: no link ({listed})")),
    }
    // 2. "Public" in the owner dashboard: the frame with Bridge Login, through Tailscale and the gate.
    match listed["public"].as_str() {
        Some(link) => {
            let through_gate = link.replace("https://pc.tail1234.ts.net", &format!("http://127.0.0.1:{gate}"));
            if let Err(error) = serves_frame(&through_gate, &app_id).await {
                failed.push(format!("Public link: {error}"));
            }
        }
        None => failed.push(format!("Public link: none ({listed})")),
    }
    // 3. The co-host's own public address (as a second PC would have).
    if let Err(error) = serves_frame(&format!("{first}/laptop/web/testseite/"), &app_id).await {
        failed.push(format!("Co-host's public address: {error}"));
    }
    // 4. The Bridge-Browser of this PC.
    let (status, resolved) = app.post("/api/browser/resolve", &json!({"address": "testseite.testnetz"})).await?;
    match resolved["url"].as_str() {
        Some(url) if status == 200 => {
            if let Err(error) = serves_site(url).await {
                failed.push(format!("Bridge-Browser: {error}"));
            }
        }
        _ => failed.push(format!("Bridge-Browser: {status} {resolved}")),
    }
    let routes = std::fs::read_to_string(&routes_file).unwrap_or_default();
    let gate_log = node_log(&app, bridgecontroll::public::GATE_ID);
    app.shutdown().await;
    assert!(
        failed.is_empty(),
        "with the owner node off and the co-host running:\n{}\nroutes at the stop: {routes_at_stop}\nroutes: {routes}\n{gate_log}",
        failed.join("\n")
    );
    Ok(())
}
