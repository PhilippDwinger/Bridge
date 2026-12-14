//! The public address worked out by BridgeControll (docs/11 §19, Teil 38) - nodes and gate real processes of this
//! program, Tailscale a stand-in:
//! - the assistant's switch "Make reachable from the internet" → address shown first, then Funnel on a safe port (a
//!   port with tailnet-only entries is skipped), the owner node sealed with it, the link names it;
//! - "Join network" with Tailscale on the same PC → a second public node of the network at `/bridge4/<net>/<node>`,
//!   a reserved name gets a number, all reachable through the gate, routes apart, the first node unchanged;
//! - a member's node next to the owner node is sealed again when it goes public or private;
//! - Tailscale not signed in / not installed / Funnel not allowed / every port private → the network or node is
//!   made anyway (LAN only) with a message that says what to do; an address under "Advanced" wins.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use bridgecontroll::public::FakeTailscale;
use common::{TestApp, TestResult, start_with, wait_for};
use serde_json::{Value, json};

/// Tailscale Serve on this PC: something only for the tailnet on port 443 (Funnel must never go on there).
const PRIVATE_443: &str = r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"pc.tail1234.ts.net:443":{"Handlers":{"/privat":{"Proxy":"http://127.0.0.1:9"}}}}}"#;

async fn get(url: &str) -> (u16, String) {
    let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(10)).build() else {
        return (0, String::new());
    };
    match client.get(url).send().await {
        Ok(answer) => {
            let status = answer.status().as_u16();
            (status, answer.text().await.unwrap_or_default())
        }
        Err(_) => (0, String::new()),
    }
}

/// The ID on the card a node serves through the gate at `base` (`…/bridge4/<key>`), once it does.
async fn card_through_gate(base: &str) -> Result<String, String> {
    wait_for(60, &format!("{base}/v4/info through the gate"), || async {
        let (status, body) = get(&format!("{base}/v4/info")).await;
        let info: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        Ok((status == 200).then(|| info["card"]["id"].as_str().map(str::to_owned)).flatten())
    })
    .await
}

fn calls(fake: &FakeTailscale) -> Vec<Vec<String>> {
    fake.calls.lock().map(|calls| calls.clone()).unwrap_or_default()
}

fn funnel_ons(fake: &FakeTailscale) -> Vec<Vec<String>> {
    calls(fake).into_iter().filter(|call| call.first().is_some_and(|c| c == "funnel") && call.len() == 5).collect()
}

async fn ready(app: &TestApp, id: &str) -> Result<Value, String> {
    wait_for(60, "node ready", || async {
        let row = app.row(id).await?;
        Ok((row["run"]["state"] == "ready" && row["net"].is_object() && row["node_id"].is_string()).then_some(row))
    })
    .await
}

/// The owner dashboard's row of a node (by its card ID).
async fn dash_node(app: &TestApp, owner: &str, node_id: &str) -> Result<Value, String> {
    let (_, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    dash["nodes"]
        .as_array()
        .and_then(|nodes| nodes.iter().find(|n| n["id"] == node_id).cloned())
        .ok_or_else(|| format!("{node_id} not in the dashboard"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_assistant_and_join_make_nodes_public_by_themselves() -> TestResult {
    let _turn = common::PUBLIC_NODES.lock().await;
    let fake = Arc::new(FakeTailscale {
        host: Some("pc.tail1234.ts.net".into()),
        serve: Some(PRIVATE_443.into()),
        ..FakeTailscale::default()
    });
    let shared = Arc::clone(&fake);
    let app = start_with(move |options| {
        options.poll_interval = Duration::from_millis(500);
        options.tailscale = shared;
    })
    .await?;

    // Step 3 of the assistant shows the address first (nothing changes) - port 443 is private, so 8443.
    let (wizard, _) = app.wizard_confirmed("Testnetz", "invite").await?;
    let shown = app.ok("/api/public/preview", &json!({"wizard": wizard})).await?;
    let url = "https://pc.tail1234.ts.net:8443/bridge4/testnetz";
    assert_eq!(
        (shown["ok"].clone(), shown["url"].clone(), shown["port"].clone()),
        (json!(true), json!(url), json!(8443))
    );
    assert!(funnel_ons(&fake).is_empty(), "a preview changes nothing");

    // "Create network" with the switch on (and the LAN off): public from the start.
    let created = app.wizard_create(&wizard, json!({"tailscale": true, "lan_port": null})).await?;
    let owner = created["node"].as_str().ok_or("no node")?.to_owned();
    assert_eq!((created["public"].clone(), created["public_error"].clone()), (json!(url), Value::Null), "{created}");
    let link = bridge_core::JoinLink::parse(created["link"].as_str().ok_or("no link")?).map_err(|e| e.to_string())?;
    assert_eq!(link.gateway, url, "the invite link names the public address");
    let (_, overview) = app.get("/api/overview").await?;
    let gate = overview["public"]["gate_port"].as_u64().ok_or("no gate port")?;
    let on = vec![
        "funnel".to_owned(),
        "--bg".into(),
        "--https=8443".into(),
        "--set-path=/bridge4".into(),
        format!("http://127.0.0.1:{gate}"),
    ];
    assert_eq!(funnel_ons(&fake), vec![on.clone()]);
    assert!(calls(&fake).contains(&vec!["serve".to_owned(), "status".into(), "--json".into()]));
    assert!(!calls(&fake).iter().flatten().any(|arg| arg == "reset" || arg == "--https=443"), "{:?}", calls(&fake));
    let row = ready(&app, &owner).await?;
    assert_eq!(row["public"], json!({"key": "testnetz", "url": url, "web": true}));
    let owner_id = row["node_id"].as_str().ok_or("no node id")?.to_owned();
    wait_for(30, "the owner node sealed with its public address", || async {
        let me = dash_node(&app, &owner, &owner_id).await?;
        Ok((me["card_stale"] == false && me["urls"] == json!([url])).then_some(()))
    })
    .await?;
    let first = format!("http://127.0.0.1:{gate}/bridge4/testnetz");
    assert_eq!(card_through_gate(&first).await?, owner_id);

    // "Join network" with Tailscale on the same PC: a second public node of the network, under its own path. (The
    // link's public address goes through Funnel in real life; here the same link names the owner node's local one.)
    let mut local = link.clone();
    local.gateway = format!("http://127.0.0.1:{}", row["listen_port"]);
    let link = local;
    let checked = app.ok("/api/join/check", &json!({"link": link.to_link()})).await?;
    assert_eq!((checked["short"].clone(), checked["adult"].clone()), (json!("testnetz"), json!("forbidden")));
    let laptop_url = "https://pc.tail1234.ts.net:8443/bridge4/testnetz/laptop";
    let shown = app
        .ok(
            "/api/public/preview",
            &json!({"net": checked["net"], "short": checked["short"], "adult": checked["adult"], "name": "Laptop"}),
        )
        .await?;
    assert_eq!(shown["url"], json!(laptop_url), "{shown}");
    let joined = app.join_with(&link.to_link(), "Laptop", json!({"tailscale": true})).await?;
    assert_eq!((joined["public"].clone(), joined["public_error"].clone()), (json!(laptop_url), Value::Null));
    let laptop = joined["node"].as_str().ok_or("no node")?.to_owned();
    // A node named like a path of the gate or a node gets a number.
    let joined = app.join_with(&link.to_link(), "Web", json!({"tailscale": true, "lan_port": null})).await?;
    let web_url = "https://pc.tail1234.ts.net:8443/bridge4/testnetz/web-2";
    assert_eq!(joined["public"], json!(web_url), "{joined}");
    let web = joined["node"].as_str().ok_or("no node")?.to_owned();
    assert_eq!(funnel_ons(&fake).len(), 1, "Funnel was set once, for all of them");

    // All three through the gate, each to its own node; the first one unchanged.
    let laptop_id = ready(&app, &laptop).await?["node_id"].as_str().ok_or("no id")?.to_owned();
    let web_id = ready(&app, &web).await?["node_id"].as_str().ok_or("no id")?.to_owned();
    assert_eq!(card_through_gate(&format!("{first}/laptop")).await?, laptop_id);
    assert_eq!(card_through_gate(&format!("{first}/web-2")).await?, web_id);
    assert_eq!(card_through_gate(&first).await?, owner_id);
    let (status, page) = get(&format!("{first}/web-2/")).await;
    assert!(status == 404 && page.contains("No websites here"), "a member's node shows no websites: {status} {page}");
    let (status, _) = get(&format!("{first}/web/nichts/")).await;
    assert_eq!(status, 404, "/web/ of the first node is still its own");
    assert_eq!(app.row(&owner).await?["public"], json!({"key": "testnetz", "url": url, "web": true}));
    let routes = std::fs::read_to_string(app.dir.path().join("app").join("gate").join("routes.json"))
        .map_err(|e| e.to_string())?;
    for key in ["\"testnetz\"", "\"testnetz/laptop\"", "\"testnetz/web-2\""] {
        assert!(routes.contains(key), "{key}: {routes}");
    }
    // Not-Aus per node: the laptop's websites off, the first node's stay.
    app.ok(&format!("/api/nodes/{laptop}/public-web"), &json!({"on": false})).await?;
    wait_for(20, "laptop websites off", || async {
        Ok((get(&format!("{first}/laptop/")).await.0 == 503).then_some(()))
    })
    .await?;
    assert_eq!(get(&format!("{first}/")).await.0, 200, "the first node's start page stays");

    // A member's node next to the owner node: sealed again with every new address (no Knoten-Ausweis needed).
    app.ok(
        &format!("/api/nodes/{owner}/seal"),
        &json!({"local": laptop, "confirm": laptop_id, "level": 2, "services": ["gateway", "storage"]}),
    )
    .await?;
    let done = app.ok(&format!("/api/nodes/{laptop}/public-off"), &json!({})).await?;
    assert_eq!(done["sealed"], json!(true), "{done}");
    let done = app.ok(&format!("/api/nodes/{laptop}/public"), &json!({})).await?;
    assert_eq!((done["url"].clone(), done["sealed"].clone()), (json!(laptop_url), json!(true)), "{done}");
    wait_for(30, "the laptop's card is current", || async {
        let node = dash_node(&app, &owner, &laptop_id).await?;
        Ok((node["card_stale"] == false && node["standing"]["level"] == 2 && node["urls"] == json!([laptop_url]))
            .then_some(()))
    })
    .await?;
    assert_eq!(funnel_ons(&fake).len(), 1, "Funnel stayed on throughout");
    app.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_tailscale_the_node_is_made_anyway_in_the_lan() -> TestResult {
    let _turn = common::PUBLIC_NODES.lock().await;
    // Not signed in: the network is made, reachable in the LAN (switched on), with the step that helps.
    let logged_out = Arc::new(FakeTailscale::default());
    let shared = Arc::clone(&logged_out);
    let app = start_with(move |options| {
        options.poll_interval = Duration::from_millis(500);
        options.tailscale = shared;
    })
    .await?;
    let (wizard, _) = app.wizard_confirmed("Testnetz", "invite").await?;
    let shown = app.ok("/api/public/preview", &json!({"wizard": wizard})).await?;
    assert!(shown["ok"] == false && shown["error"].as_str().is_some_and(|e| e.contains("sign in")), "{shown}");
    let created = app.wizard_create(&wizard, json!({"tailscale": true, "lan_port": null})).await?;
    let owner = created["node"].as_str().ok_or("no node")?.to_owned();
    assert_eq!(created["public"], Value::Null, "{created}");
    let error = created["public_error"].as_str().unwrap_or_default();
    assert!(error.contains("not signed in") && error.contains("Open Tailscale"), "{error}");
    assert!(created["lan_port"].is_u64(), "LAN switched on: {created}");
    let lan_link = created["link"].as_str().ok_or("no link")?.to_owned();
    assert!(lan_link.contains("&tls="), "a link for the LAN: {created}");
    let row = ready(&app, &owner).await?;
    assert!(row["lan_port"].is_u64() && row["public"].is_null() && row["public_url"].is_null(), "{row}");
    assert!(calls(&logged_out).iter().all(|call| call.first().is_some_and(|c| c == "status")), "only asked");

    // "Advanced": an address given by hand wins over the switch - no Tailscale at all.
    let before = calls(&logged_out).len();
    let (wizard, _) = app.wizard_confirmed("Eigene Domain", "open").await?;
    let created =
        app.wizard_create(&wizard, json!({"tailscale": true, "public_url": "https://bridge.example.org/netz"})).await?;
    assert_eq!((created["public"].clone(), created["public_error"].clone()), (Value::Null, Value::Null));
    // Without a link the answer says why (a warning) and the node's own log shows what it did - both into the error,
    // so a red CI run shows them (this step is red now and then on Linux only).
    let text = created["link"].as_str().ok_or_else(|| {
        let id = created["node"].as_str().unwrap_or_default();
        let log = std::fs::read_to_string(
            app.dir.path().join("app").join(bridgecontroll::LOGS_DIR).join(format!("{id}.log")),
        )
        .unwrap_or_else(|error| format!("(no node log: {error})"));
        let tail: Vec<&str> = log.lines().rev().take(60).collect::<Vec<_>>().into_iter().rev().collect();
        format!("no invite link: {created}\nnode log (end):\n{}", tail.join("\n"))
    })?;
    let link = bridge_core::JoinLink::parse(text).map_err(|e| e.to_string())?;
    assert_eq!(link.gateway, "https://bridge.example.org/netz");
    let own = app.row(created["node"].as_str().ok_or("no node")?).await?;
    assert_eq!(
        (own["public_url"].clone(), own["public"].clone()),
        (json!("https://bridge.example.org/netz"), Value::Null)
    );
    assert_eq!(calls(&logged_out).len(), before, "Tailscale not asked");

    // Not installed: joining "Tailscale only" still makes the node, with the LAN on.
    let missing = Arc::new(FakeTailscale { missing: true, ..FakeTailscale::default() });
    let shared = Arc::clone(&missing);
    let other = start_with(move |options| options.tailscale = shared).await?;
    let joined = other.join_with(&lan_link, "laptop", json!({"tailscale": true, "lan_port": null})).await?;
    let error = joined["public_error"].as_str().unwrap_or_default();
    assert!(error.contains("not installed") && error.contains("https://tailscale.com/download"), "{error}");
    assert!(joined["lan_port"].is_u64() && joined["public"].is_null(), "{joined}");
    let row = other.row(joined["node"].as_str().ok_or("no node")?).await?;
    assert!(row["lan_port"].is_u64(), "{row}");
    other.shutdown().await;

    // Funnel not allowed / every Funnel port private: the dashboard's preview and "Make public" say so, nothing changes.
    let no_funnel = Arc::new(FakeTailscale {
        host: Some("pc.tail1234.ts.net".into()),
        no_funnel: true,
        ..FakeTailscale::default()
    });
    let private = Arc::new(FakeTailscale {
        host: Some("pc.tail1234.ts.net".into()),
        serve: Some(
            json!({"Web": {
                "pc.tail1234.ts.net:443": {"Handlers": {"/a": {"Proxy": "http://127.0.0.1:9"}}},
                "pc.tail1234.ts.net:8443": {"Handlers": {"/b": {"Proxy": "http://127.0.0.1:9"}}},
                "pc.tail1234.ts.net:10000": {"Handlers": {"/c": {"Proxy": "http://127.0.0.1:9"}}}}})
            .to_string(),
        ),
        ..FakeTailscale::default()
    });
    app.shutdown().await;
    for (fake, expected) in [(no_funnel, "Funnel is not allowed"), (private, "only for your tailnet")] {
        let shared = Arc::clone(&fake);
        let app = start_with(move |options| {
            options.poll_interval = Duration::from_millis(500);
            options.tailscale = shared;
        })
        .await?;
        let (owner, _) = app.create_net("Testnetz", "invite").await?;
        ready(&app, &owner).await?;
        let shown = app.ok("/api/public/preview", &json!({"node": owner})).await?;
        assert!(shown["ok"] == false && shown["error"].as_str().is_some_and(|e| e.contains(expected)), "{shown}");
        let (status, answer) = app.post(&format!("/api/nodes/{owner}/public"), &json!({})).await?;
        assert!(status == 400 && answer.to_string().contains(expected), "{status} {answer}");
        assert_eq!(app.row(&owner).await?["public"], Value::Null);
        assert!(funnel_ons(&fake).is_empty(), "no Funnel");
        app.shutdown().await;
    }
    Ok(())
}
