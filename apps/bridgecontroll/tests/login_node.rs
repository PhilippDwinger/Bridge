//! Ein Anmelde-Knoten je Netz (docs/11 §18.4) in BridgeControll - real node processes of this program, Tailscale a
//! stand-in: no login without a public address; a network from before §18 goes on with one click ("Weiter wie
//! bisher"); a copy on a storage node turns the light green; a second login node is refused in German (also below
//! level 3); the switch moves the role and leaves the old node a copy.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use bridgecontroll::public::FakeTailscale;
use common::{TestApp, TestResult, start_with, wait_for};
use serde_json::{Value, json};

async fn dashboard(app: &TestApp, owner: &str) -> Result<Value, String> {
    Ok(app.get(&format!("/api/nodes/{owner}/dashboard")).await?.1)
}

fn light(dash: &Value) -> String {
    dash["abilities"]
        .as_array()
        .and_then(|list| list.iter().find(|a| a["key"] == "login"))
        .and_then(|a| a["status"].as_str())
        .unwrap_or_default()
        .to_owned()
}

fn standing(dash: &Value, id: &str) -> Value {
    dash["nodes"]
        .as_array()
        .and_then(|nodes| nodes.iter().find(|n| n["id"] == id))
        .map(|n| n["standing"].clone())
        .unwrap_or(Value::Null)
}

fn has(standing: &Value, service: &str) -> bool {
    standing["services"].as_array().is_some_and(|list| list.contains(&json!(service)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_login_node_set_refused_twice_and_switched() -> TestResult {
    let _turn = common::PUBLIC_NODES.lock().await;
    let fake = Arc::new(FakeTailscale { host: Some("pc.tail1234.ts.net".into()), ..FakeTailscale::default() });
    let shared = Arc::clone(&fake);
    let app = start_with(move |options| {
        options.poll_interval = Duration::from_millis(500);
        options.tailscale = shared;
    })
    .await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    let owner_id = wait_for(60, "owner ready", || async {
        let row = app.row(&owner).await?;
        Ok((row["run"]["state"] == "ready" && row["me"]["level"] == 3).then(|| row["node_id"].clone()))
    })
    .await?
    .as_str()
    .ok_or("no node id")?
    .to_owned();
    let path = format!("/api/nodes/{owner}/login-node");

    // A second node of this PC joins first (later it gets a public address and holds a copy).
    let invite = app.ok(&format!("/api/nodes/{owner}/invite"), &json!({"uses": 5, "days": 30})).await?;
    let second = app.join(invite["link"].as_str().ok_or("no link")?, "laptop").await?;
    let second_id = wait_for(60, "second node ready", || async {
        let row = app.row(&second).await?;
        Ok((row["run"]["state"] == "ready" && row["net"].is_object()).then(|| row["node_id"].clone()))
    })
    .await?
    .as_str()
    .ok_or("no node id")?
    .to_owned();

    // Attack/mistake (Paddy, 15.11.): the seal dialog gives `login` to a node without a public address - refused with
    // a message (the network would skip it anyway).
    let (status, answer) = app
        .post(
            &format!("/api/nodes/{owner}/seal"),
            &json!({"local": second, "confirm": second_id, "level": 3, "services": ["gateway", "login"]}),
        )
        .await?;
    assert!(status == 400 && answer.to_string().contains("public https address"), "{status} {answer}");

    // Without a public address the owner node can not be the login node (the passkeys live at that address).
    let (status, answer) = app.post(&path, &json!({"node": owner_id})).await?;
    assert!(status == 400 && answer.to_string().contains("public https address"), "{status} {answer}");
    let dash = dashboard(&app, &owner).await?;
    assert_eq!((dash["login"]["node"].clone(), light(&dash)), (Value::Null, "red".to_owned()), "{}", dash["login"]);

    // Public; then a network as it was before §18: the owner node holds the accounts (storage) - but no login node.
    app.ok(&format!("/api/nodes/{owner}/public"), &json!({"funnel_port": 443})).await?;
    wait_for(30, "the public address on the card", || async {
        let dash = dashboard(&app, &owner).await?;
        let me = dash["nodes"].as_array().and_then(|nodes| nodes.iter().find(|n| n["self"] == true).cloned());
        Ok(me.filter(|me| me["card_stale"] == false && me["urls"].to_string().contains("https://")).map(|_| ()))
    })
    .await?;
    let services = standing(&dashboard(&app, &owner).await?, &owner_id)["services"].clone();
    let mut with_storage: Vec<Value> = services.as_array().cloned().unwrap_or_default();
    with_storage.push(json!("storage"));
    app.ok(
        &format!("/api/nodes/{owner}/seal"),
        &json!({"local": owner, "confirm": owner_id, "level": 3, "services": with_storage}),
    )
    .await?;
    let dash = wait_for(30, "takeover offered", || async {
        let dash = dashboard(&app, &owner).await?;
        Ok((dash["login"]["takeover"] == true).then_some(dash))
    })
    .await?;
    assert_eq!(light(&dash), "red", "copies without a login node: login is off");

    // "Weiter wie bisher": the owner node is the login node - the light yellow (no copy elsewhere yet).
    let done = app.ok(&format!("/api/nodes/{owner}/login-on"), &json!({})).await?;
    assert_eq!(done["address"], json!("https://pc.tail1234.ts.net/bridge4/testnetz"), "{done}");
    let dash = wait_for(30, "the owner node is the login node", || async {
        let dash = dashboard(&app, &owner).await?;
        Ok((dash["login"]["node"] == json!(owner_id)).then_some(dash))
    })
    .await?;
    assert_eq!(
        (dash["login"]["here"].clone(), dash["login"]["takeover"].clone(), light(&dash)),
        (json!(true), json!(false), "yellow".to_owned())
    );
    let me = standing(&dash, &owner_id);
    assert!(has(&me, "login") && has(&me, "storage") && has(&me, "gateway"), "services kept: {me}");
    let again = app.ok(&path, &json!({"node": owner_id})).await?;
    assert_eq!(again["already"], json!(true));

    // Bridge Login in the Bridge-Browser (docs/11 §23.7): the owner node (sealed) vouches to the login node that
    // BridgeControll's own page shows an app - nothing else.
    let shop = bridge_core::Identity::generate(&mut rand_core::OsRng);
    let mine = format!("http://127.0.0.1:{}", app.port);
    let login = |origin: &str| json!({"node": owner, "app": shop.id().as_str(), "origin": origin});
    let vouched = app.ok("/api/browser/login", &login(&mine)).await?;
    assert_eq!(vouched["login"], json!("https://pc.tail1234.ts.net/bridge4/testnetz"), "{vouched}");
    let via = bridge_core::SignedRequest::from_value(vouched["via"].clone()).map_err(|e| e.to_string())?;
    let owner_card = bridge_core::Id::parse(&owner_id).map_err(|e| e.to_string())?;
    assert_eq!((via.iss(), via.aud()), (&owner_card, &owner_card), "the owner node vouches to itself, the login node");
    assert_eq!((via.op(), via.body()), ("browser-login", &json!({"app": shop.id().as_str(), "origin": mine})));
    via.check(&owner_card, bridgecontroll::now_ms()).map_err(|e| e.to_string())?;
    let local = format!("http://localhost:{}", app.port);
    assert_eq!(app.ok("/api/browser/login", &login(&local)).await?["via"]["body"]["origin"], json!(local));
    // Attacks: another page (another port, the Internet, a look-alike), no app, a node that is not of this PC.
    for origin in [
        format!("http://127.0.0.1:{}", app.port.wrapping_add(1)),
        "https://evil.example".to_owned(),
        format!("http://127.0.0.1:{}/", app.port),
        format!("http://127.0.0.1:0{}", app.port),
        String::new(),
    ] {
        let (status, answer) = app.post("/api/browser/login", &login(&origin)).await?;
        assert!(status == 400 && answer.to_string().contains("own page"), "{origin}: {status} {answer}");
    }
    let (status, _) = app.post("/api/browser/login", &json!({"node": owner, "app": "kaputt", "origin": mine})).await?;
    assert_eq!(status, 400, "no app");
    let (status, _) = app
        .post("/api/browser/login", &json!({"node": "a".repeat(52), "app": shop.id().as_str(), "origin": mine}))
        .await?;
    assert_eq!(status, 400, "no node of this PC");

    // Its public address (as "Erreichbar machen" would set it on another PC).
    let row = app.row(&second).await?;
    app.ok(
        &format!("/api/nodes/{second}/settings"),
        &json!({"listen_port": row["listen_port"], "lan_port": null,
                "public_url": "https://laptop.tail1234.ts.net/bridge4/testnetz", "autostart": true}),
    )
    .await?;
    wait_for(60, "second node with its public address", || async {
        let row = app.row(&second).await?;
        Ok((row["run"]["state"] == "ready" && row["ausweis"].is_string() && row["net"].is_object()).then_some(()))
    })
    .await?;
    let seal = format!("/api/nodes/{owner}/seal");
    app.ok(&seal, &json!({"local": second, "confirm": second_id, "level": 2, "services": ["gateway", "storage"]}))
        .await?;
    wait_for(30, "a copy: green", || async {
        let dash = dashboard(&app, &owner).await?;
        Ok((dash["login"]["holders"] == 2 && light(&dash) == "green").then_some(()))
    })
    .await?;

    // Attack and mistakes: a second login node (seal dialog), login below level 3, bad and unknown nodes.
    let (status, answer) = app
        .post(&seal, &json!({"local": second, "confirm": second_id, "level": 3, "services": ["storage", "login"]}))
        .await?;
    assert!(status == 400 && answer.to_string().contains("there is only one"), "{status} {answer}");
    let (status, answer) =
        app.post(&seal, &json!({"local": owner, "confirm": owner_id, "level": 2, "services": ["login"]})).await?;
    assert!(status == 400 && answer.to_string().contains("level 3"), "{status} {answer}");
    for (bad, says) in [
        (json!({}), "node ID"),
        (json!({"node": "../x"}), "node ID"),
        (json!({"node": 7}), "node ID"),
        (json!({"node": "a".repeat(52)}), ""),
    ] {
        let (status, answer) = app.post(&path, &bad).await?;
        assert!(status == 400 && answer.to_string().contains(says), "{bad}: {status} {answer}");
    }
    let (status, answer) = app.post(&format!("/api/nodes/{second}/login-node"), &json!({"node": second_id})).await?;
    assert!(status == 400 && answer.to_string().contains("owner chooses"), "a member's node: {status} {answer}");
    assert_eq!(dashboard(&app, &owner).await?["login"]["node"], json!(owner_id), "nothing refused changed it");

    // The switch: the second node becomes the login node (level 3), the owner node keeps a copy (storage, no login).
    let done = app.ok(&path, &json!({"node": second_id})).await?;
    assert_eq!(
        (done["switched"].clone(), done["address"].clone()),
        (json!(true), json!("https://laptop.tail1234.ts.net/bridge4/testnetz")),
        "{done}"
    );
    let dash = wait_for(30, "the second node is the login node", || async {
        let dash = dashboard(&app, &owner).await?;
        Ok((dash["login"]["node"] == json!(second_id)).then_some(dash))
    })
    .await?;
    let (old, new) = (standing(&dash, &owner_id), standing(&dash, &second_id));
    assert!(has(&old, "storage") && !has(&old, "login") && has(&old, "gateway") && old["level"] == 3, "{old}");
    assert!(has(&new, "login") && new["level"] == 3, "{new}");
    assert_eq!((dash["login"]["here"].clone(), light(&dash)), (json!(false), "green".to_owned()));
    app.shutdown().await;
    Ok(())
}
