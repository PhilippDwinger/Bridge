//! Hosting only with consent (docs/07 §11.6, ADR 0038): a node takes an app it does not host yet only from the
//! member key in its own folder, with its operator's consent, or with `--host-apps anyone`. Otherwise the offer
//! becomes a request the operator accepts or declines (signed with the node key); the operator can leave at any time.
//! Attacks: decisions signed by another key, replayed or meant for another node; accepting without a request; leaving
//! an own app; more open requests of one owner than allowed.

use bridge_core::encoding::b64;
use bridge_core::{Id, Identity, SignedRequest};
use bridge_node::keyfile::{KEEPER_KEY_FILE, KEY_FILE, load_existing, write_new_secret};
use bridge_node::{HostApps, admin};
use bridge_sdk::AppDraft;
use bridge_tests::apps::{AppNet, gone, served};
use bridge_tests::net::{TestNode, eventually, test_config};
use bridge_tests::now_ms;
use rand_core::OsRng;
use serde_json::{Value, json};
use tokio::net::TcpListener;

type TestResult = Result<(), String>;

fn e(error: impl std::fmt::Display) -> String {
    error.to_string()
}

async fn post(url: &str, path: &str, body: Vec<u8>) -> Result<(u16, Value), String> {
    let response = reqwest::Client::new().post(format!("{url}{path}")).body(body).send().await.map_err(e)?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await.map_err(e)?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

fn code(answer: &Value) -> &str {
    answer.get("error").and_then(Value::as_str).unwrap_or_default()
}

/// A web host that asks its operator (`HostApps::Asked`); `keeper`: the member key put into its folder first.
async fn asking_host(apps: &AppNet, keeper: Option<&Identity>) -> Result<TestNode, String> {
    let dir = tempfile::tempdir().map_err(e)?;
    if let Some(keeper) = keeper {
        let (sign, receive) = keeper.secret_bytes();
        let secret = json!({"v": 4, "t": "secret", "sign": b64(sign.as_slice()), "box": b64(receive.as_slice())});
        write_new_secret(&dir.path().join(KEEPER_KEY_FILE), secret.to_string().as_bytes())?;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(e)?;
    let url = format!("http://{}", listener.local_addr().map_err(e)?);
    let mut config = test_config(dir.path(), Some(apps.net.membership(&[])), &url);
    config.host_apps = HostApps::Asked;
    let node = TestNode { node: bridge_node::start(config, listener).await?, dir, url };
    apps.net.synced(&node).await?;
    apps.net.seal_as(&node, "gateway,web").await?;
    apps.net.synced(&node).await?;
    Ok(node)
}

/// The node's own key (from its folder).
fn node_key(node: &TestNode) -> Result<Identity, String> {
    load_existing(&node.dir.path().join(KEY_FILE))?.ok_or_else(|| "no node key".to_owned())
}

/// Admin access to `node` signed with its own key (as BridgeControll on its PC).
fn decider(apps: &AppNet, node: &TestNode) -> Result<admin::AdminClient, String> {
    admin::AdminClient::signer(node_key(node)?, &node.url, &apps.net.net, &node.id())
}

/// Publishes a one-page app of the owner at the owner node, naming `hosts`.
async fn publish(apps: &AppNet, app: &Identity, version: u64, text: &str, hosts: Vec<Id>) -> Result<Vec<u8>, String> {
    let folder = tempfile::tempdir().map_err(e)?;
    let page = format!("<!doctype html><h1>{text}</h1>").into_bytes();
    std::fs::write(folder.path().join("index.html"), &page).map_err(e)?;
    let draft = AppDraft { name: text.into(), description: String::new(), entry: "index.html".into(), version, hosts };
    apps.owner_at(&apps.net.owner).await?.publish_folder(app, folder.path(), &draft).await.map_err(e)?;
    Ok(page)
}

/// The state `node` reports for `app`.
async fn host_state(node: &TestNode, app: &Identity) -> Result<String, String> {
    let (status, answer) =
        post(&node.url, "/v4/app/host-state", json!({"app": app.id().as_str()}).to_string().into()).await?;
    if status != 200 {
        return Err(format!("host-state {status}: {answer}"));
    }
    Ok(answer["state"].as_str().unwrap_or_default().to_owned())
}

async fn state_becomes(node: &TestNode, app: &Identity, wanted: &str) -> Result<(), String> {
    eventually(&format!("state {wanted}"), || async {
        let state = host_state(node, app).await?;
        if state == wanted { Ok(()) } else { Err(format!("state {state}")) }
    })
    .await
}

/// A new app of the owner like `template`, offered to `host` by the owner node (as its sync loop would).
async fn offer_new(
    apps: &AppNet,
    template: &bridge_core::AppManifest,
    host: &TestNode,
) -> Result<(Identity, u16, Value), String> {
    let app = Identity::generate(&mut OsRng);
    let mut manifest = template.clone();
    manifest.app = app.id().clone();
    manifest.card = app.key_card(bridge_core::Role::App, None, now_ms()).map_err(e)?;
    let statement = manifest.sign(&apps.net.net, now_ms(), now_ms() + 3_600_000, &app, &apps.owner()).map_err(e)?;
    let body = json!({"manifest": statement.hash()});
    let offer =
        SignedRequest::sign(&node_key(&apps.net.owner)?, &host.id(), "app", body, now_ms(), &mut OsRng).map_err(e)?;
    let rq: Value = serde_json::from_slice(&offer.to_bytes().map_err(e)?).map_err(e)?;
    let body = json!({"manifest": statement.to_value(), "rq": rq}).to_string().into_bytes();
    let (status, answer) = post(&host.url, "/v4/node/app", body).await?;
    Ok((app, status, answer))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_host_asks_its_operator_first() -> TestResult {
    let apps = AppNet::new(0).await?;
    let owner_node = &apps.net.owner;
    let host = asking_host(&apps, None).await?;
    let both = || vec![owner_node.id(), host.id()];
    let at_host = |app: &Identity| format!("{}/app/{}/", host.url, app.id());

    // An app of another owner (the network owner, too) becomes a request: kept, not hosted.
    let first = Identity::generate(&mut OsRng);
    publish(&apps, &first, 1, "Erste", both()).await?;
    state_becomes(&host, &first, "asked").await?;
    let requests = admin::hosting_requests(host.dir.path(), 10)?;
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!((requests[0].app.clone(), requests[0].name.as_str()), (first.id().clone(), "Erste"));
    assert_eq!(requests[0].owner, apps.owner().id().clone());
    gone(&at_host(&first)).await?;
    // The owner node sees it in the hosts' states.
    let owner_admin = decider(&apps, owner_node)?;
    let states = owner_admin.app_host_states(first.id()).await?;
    assert_eq!(
        states["hosts"],
        json!([
            {"id": owner_node.id().as_str(), "state": "serving"},
            {"id": host.id().as_str(), "state": "asked"},
        ])
    );

    // Declined: no longer asked, further offers refused without storing.
    let host_admin = decider(&apps, &host)?;
    let answer = host_admin.hosting(first.id(), "decline").await?;
    assert_eq!(answer["state"], "declined");
    assert_eq!(host_state(&host, &first).await?, "declined");
    assert!(host_admin.hosting(first.id(), "decline").await.is_err(), "no open request any more");
    assert!(host_admin.hosting(first.id(), "accept").await.is_err(), "a decline is not undone by accept");
    assert!(admin::hosting_requests(host.dir.path(), 10)?.is_empty());

    // Accepted: the host takes the version and fetches the files from the other host.
    let second = Identity::generate(&mut OsRng);
    let page = publish(&apps, &second, 1, "Zweite", both()).await?;
    state_becomes(&host, &second, "asked").await?;
    let answer = host_admin.hosting(second.id(), "accept").await?;
    assert_eq!(answer["state"], "accepted", "{answer}");
    served(&at_host(&second), &page).await?;
    state_becomes(&host, &second, "serving").await?;
    // A new version of an app hosted here comes without asking.
    let page = publish(&apps, &second, 2, "Zweite neu", both()).await?;
    served(&at_host(&second), &page).await?;

    // Leave: the host stops at once and declines further versions.
    let answer = host_admin.hosting(second.id(), "leave").await?;
    assert_eq!(answer["state"], "declined");
    gone(&at_host(&second)).await?;
    assert_eq!(host_state(&host, &second).await?, "declined");
    publish(&apps, &second, 3, "Zweite drei", both()).await?;
    let states = owner_admin.app_host_states(second.id()).await?;
    assert_eq!(states["hosts"][1]["state"], "declined", "{states}");
    gone(&at_host(&second)).await?;

    // An own node (the owner's member key in its folder) hosts without asking; leaving an own app is refused.
    let own = asking_host(&apps, Some(&apps.owner())).await?;
    let third = Identity::generate(&mut OsRng);
    let page = publish(&apps, &third, 1, "Dritte", vec![owner_node.id(), own.id()]).await?;
    served(&format!("{}/app/{}/", own.url, third.id()), &page).await?;
    let refused = decider(&apps, &own)?.hosting(third.id(), "leave").await;
    assert!(refused.as_ref().is_err_and(|error| error.contains("own app")), "{refused:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn only_the_node_key_decides_and_requests_are_bounded() -> TestResult {
    let apps = AppNet::new(0).await?;
    let owner_node = &apps.net.owner;
    let host = asking_host(&apps, None).await?;
    let first = Identity::generate(&mut OsRng);
    publish(&apps, &first, 1, "Eins", vec![owner_node.id(), host.id()]).await?;
    state_becomes(&host, &first, "asked").await?;
    let body = || json!({"app": first.id().as_str(), "do": "accept"});

    // Another key (the app's owner, the owner node) may not decide for this node.
    for stranger in [apps.owner(), node_key(owner_node)?] {
        let request = SignedRequest::sign(&stranger, &host.id(), "hosting", body(), now_ms(), &mut OsRng).map_err(e)?;
        let (status, answer) = post(&host.url, "/v4/admin/hosting", request.to_bytes().map_err(e)?).await?;
        assert_eq!(status, 403, "{answer}");
    }
    // Signed with the host's key, but for another node.
    let key = node_key(&host)?;
    let request = SignedRequest::sign(&key, &owner_node.id(), "hosting", body(), now_ms(), &mut OsRng).map_err(e)?;
    let (status, answer) = post(&host.url, "/v4/admin/hosting", request.to_bytes().map_err(e)?).await?;
    assert!(status == 400 || status == 401, "{status} {answer}");
    // The wrong operation.
    let request = SignedRequest::sign(&key, &host.id(), "reports", body(), now_ms(), &mut OsRng).map_err(e)?;
    let (status, answer) = post(&host.url, "/v4/admin/hosting", request.to_bytes().map_err(e)?).await?;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(host_state(&host, &first).await?, "asked", "nothing was decided");
    // Accepting an app nobody asked for, an unknown action.
    let nobody = Identity::generate(&mut OsRng);
    let host_admin = decider(&apps, &host)?;
    assert!(host_admin.hosting(nobody.id(), "accept").await.is_err());
    assert!(host_admin.hosting(first.id(), "host").await.is_err());
    assert!(host_admin.hosting(nobody.id(), "leave").await.is_err(), "not hosted here");
    // The real one works once; the same request again is a replay.
    let request = SignedRequest::sign(&key, &host.id(), "hosting", body(), now_ms(), &mut OsRng).map_err(e)?;
    let bytes = request.to_bytes().map_err(e)?;
    let (status, answer) = post(&host.url, "/v4/admin/hosting", bytes.clone()).await?;
    assert_eq!(status, 200, "{answer}");
    let (status, answer) = post(&host.url, "/v4/admin/hosting", bytes).await?;
    assert_eq!((status, code(&answer)), (409, "REPLAY"), "{answer}");

    // At most four open requests of one owner: the fifth offer is refused without storing. (The owner of level 0 may
    // have only four apps on the owner node; the fourth and fifth versions are made here, offered by the owner node.)
    let mut last = None;
    for number in 0..3 {
        let app = Identity::generate(&mut OsRng);
        publish(&apps, &app, 1, &format!("Mehr {number}"), vec![owner_node.id(), host.id()]).await?;
        state_becomes(&host, &app, "asked").await?;
        last = Some(app);
    }
    let last = last.ok_or("no app")?;
    let (status, answer) =
        post(&owner_node.url, "/v4/app/manifest", json!({"app": last.id().as_str()}).to_string().into()).await?;
    assert_eq!(status, 200, "{answer}");
    let template = bridge_core::AppManifest::from_body(&answer["manifest"]["body"]).map_err(e)?;
    let fourth = offer_new(&apps, &template, &host).await?;
    assert_eq!((fourth.1, code(&fourth.2)), (403, "ASKED"), "{}", fourth.2);
    let fifth = offer_new(&apps, &template, &host).await?;
    assert_eq!((fifth.1, code(&fifth.2)), (403, "ASK_FULL"), "{}", fifth.2);
    let fifth = fifth.0;
    assert_eq!(host_state(&host, &fifth).await?, "none");
    assert_eq!(admin::hosting_requests(host.dir.path(), 10)?.len(), 4);
    Ok(())
}
