//! Websites of members (docs/07 §11, ADR 0037): a member node joins an invite network, names its keeper (the member
//! key in its folder) in the log by itself; the keeper logs in at its own node - no gateway - and publishes a website
//! there; it deletes it through a gateway. Attacks: strangers at that node, the keeper's session for anything but
//! publishing, deleting another member's app, a banned node.

use bridge_core::{Id, Identity, SignedRequest};
use bridge_net::statements::DAY_MS;
use bridge_net::{JoinMode, Keeper, NetState, Retire};
use bridge_node::{admin, keyfile};
use bridge_sdk::{AppDraft, Client};
use bridge_tests::apps::{copy, gone, served};
use bridge_tests::net::{TestNet, TestNode, eventually};
use bridge_tests::now_ms;
use rand_core::OsRng;
use serde_json::{Value, json};

type TestResult = Result<(), String>;

fn e(error: impl std::fmt::Display) -> String {
    error.to_string()
}

async fn post(url: &str, path: &str, body: Vec<u8>, session: Option<&str>) -> Result<(u16, Value), String> {
    let mut request = reqwest::Client::new().post(format!("{url}{path}")).body(body);
    if let Some(token) = session {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.map_err(e)?;
    let status = response.status().as_u16();
    let bytes = response.bytes().await.map_err(e)?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}

fn code(answer: &Value) -> &str {
    answer.get("error").and_then(Value::as_str).unwrap_or_default()
}

async fn state(net: &TestNet) -> Result<NetState, String> {
    Ok(net.admin.load_state().await?.1)
}

/// An invite network whose owner node hosts websites (level 3 with `web`).
async fn network() -> Result<TestNet, String> {
    let net = TestNet::create(JoinMode::Invite).await?;
    let services = admin::parse_services("gateway,log,witness,web")?;
    net.admin.seal(&net.owner.url, &net.owner.id(), 3, services).await?;
    Ok(net)
}

/// `identity` logged in at `node` (retried while the node does not know what it needs yet).
async fn login(identity: &Identity, node: &TestNode) -> Result<Client, String> {
    eventually("login", || async {
        let mut client = Client::new(copy(identity), &node.url, Some(node.id())).map_err(e)?;
        client.connect().await.map_err(e)?;
        Ok(client)
    })
    .await
}

fn site() -> Result<(tempfile::TempDir, Vec<u8>), String> {
    let folder = tempfile::tempdir().map_err(e)?;
    let page = b"<!doctype html><h1>Meine eigene Seite</h1>".to_vec();
    std::fs::write(folder.path().join("index.html"), &page).map_err(e)?;
    Ok((folder, page))
}

fn draft(hosts: Vec<Id>) -> AppDraft {
    AppDraft { name: "Meine Seite".into(), description: String::new(), entry: "index.html".into(), version: 1, hosts }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_member_publishes_its_website_at_its_own_node_and_deletes_it() -> TestResult {
    let net = network().await?;
    let (node, keeper) = net.add_member_node().await?;
    // The node joins with the code, then names its keeper by itself (through the owner node, a gateway).
    net.kept(&node, &keeper).await?;
    let now = now_ms();
    let known = state(&net).await?;
    assert!(known.is_member(keeper.id(), now), "the keeper is a member through its node");
    assert_eq!(known.level(keeper.id(), now), Some(0));
    assert!(!node.status().gateway, "the member node is no gateway");

    // Without a web seal the node hosts nothing: the publish is refused.
    let (folder, page) = site()?;
    let app = Identity::generate(&mut OsRng);
    let client = login(&keeper, &node).await?;
    let refused = client.publish_folder(&app, folder.path(), &draft(vec![node.id()])).await;
    assert!(refused.is_err(), "no web seal yet: {refused:?}");

    // The owner (or a watcher) gives the node level 1 with web: the keeper has level 1 and publishes there.
    net.admin.seal(&node.url, &node.id(), 1, admin::parse_services("web")?).await?;
    net.synced(&node).await?;
    assert_eq!(state(&net).await?.level(keeper.id(), now_ms()), Some(1));
    let client = login(&keeper, &node).await?;
    client.publish_folder(&app, folder.path(), &draft(vec![node.id()])).await.map_err(e)?;
    served(&format!("{}/app/{}/", node.url, app.id()), &page).await?;

    // The keeper's session at its node is for publishing only: no mailbox, no names there.
    let token = client.session_token().unwrap_or_default().to_owned();
    let (status, answer) = post(&node.url, "/v4/poll", br#"{"wait_s":0}"#.to_vec(), Some(&token)).await?;
    assert_eq!(status, 403, "{answer}");
    let (status, answer) = post(&node.url, "/v4/names/submit", b"{}".to_vec(), Some(&token)).await?;
    assert_eq!(status, 403, "{answer}");

    // It deletes the website through a gateway (its own node is none): `retire` at /v4/names/submit.
    let at_gateway = login(&keeper, &net.owner).await?;
    let retire = Retire::new(&app, &keeper, now_ms()).map_err(e)?;
    let statement = retire.sign_retire(&net.net, now_ms(), &app, &keeper).map_err(e)?;
    let (status, answer) =
        post(&net.owner.url, "/v4/names/submit", statement.canonical_bytes().to_vec(), at_gateway.session_token())
            .await?;
    assert_eq!(status, 200, "{answer}");
    assert!(state(&net).await?.is_retired(app.id(), now_ms()));
    gone(&format!("{}/app/{}/", node.url, app.id())).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn strangers_foreign_deletions_and_banned_nodes_are_refused() -> TestResult {
    let net = network().await?;
    let (node, keeper) = net.add_member_node().await?;
    net.kept(&node, &keeper).await?;
    net.admin.seal(&node.url, &node.id(), 1, admin::parse_services("web")?).await?;
    net.synced(&node).await?;

    // Another member (joined at the owner node) can not log in at the member node: it is no gateway.
    let (_, link) = net.admin.invite(1, 1).await?;
    let stranger = Identity::generate(&mut OsRng);
    drop(Client::join(copy(&stranger), &link).await.map_err(e)?);
    net.synced(&node).await?;
    let mut at_node = Client::new(copy(&stranger), &node.url, Some(node.id())).map_err(e)?;
    let refused = at_node.connect().await;
    assert!(refused.is_err(), "a stranger logged in at a node that is no gateway: {refused:?}");

    // The keeper publishes; the stranger can not delete it (it is not the owner), not even signing as app key.
    let (folder, _) = site()?;
    let app = Identity::generate(&mut OsRng);
    login(&keeper, &node).await?.publish_folder(&app, folder.path(), &draft(vec![node.id()])).await.map_err(e)?;
    let stranger_client = login(&stranger, &net.owner).await?;
    let retire = Retire::new(&app, &keeper, now_ms()).map_err(e)?;
    let statement = retire.sign_retire(&net.net, now_ms(), &app, &keeper).map_err(e)?;
    let (status, answer) =
        post(&net.owner.url, "/v4/names/submit", statement.canonical_bytes().to_vec(), stranger_client.session_token())
            .await?;
    assert_eq!((status, code(&answer)), (403, "FORBIDDEN"), "{answer}");
    assert!(!state(&net).await?.is_retired(app.id(), now_ms()));

    // Nobody hands in a keeper entry for another node: the gateway takes it only from the node itself (here the
    // stranger forwards a valid entry of the node that names the stranger as its keeper).
    let node_key = keyfile::load_or_create(node.dir.path())?;
    let entry = Keeper::new(node.node.card().clone(), &stranger, now_ms()).map_err(e)?;
    let entry = entry.sign_keeper(&net.net, now_ms(), now_ms() + DAY_MS, &node_key, &stranger).map_err(e)?;
    let request = SignedRequest::sign(
        &stranger,
        &net.owner.id(),
        "keeper",
        json!({"statement": entry.to_value()}),
        now_ms(),
        &mut OsRng,
    )
    .map_err(e)?;
    let (status, answer) = post(&net.owner.url, "/v4/node/keeper", request.to_bytes().map_err(e)?, None).await?;
    assert_eq!((status, code(&answer)), (403, "FORBIDDEN"), "{answer}");
    assert_eq!(state(&net).await?.keeper_of(&node.id(), now_ms()).map(|(id, _)| id), Some(keeper.id().clone()));

    // The owner bans the node: its keeper is no member any more and can not log in anywhere.
    net.admin.ban(node.id(), 1, "test").await?;
    net.synced(&node).await.ok();
    eventually("keeper without membership", || async {
        if state(&net).await?.is_member(keeper.id(), now_ms()) { Err("still a member".to_owned()) } else { Ok(()) }
    })
    .await?;
    let mut at_owner = Client::new(copy(&keeper), &net.owner.url, Some(net.owner.id())).map_err(e)?;
    assert!(at_owner.connect().await.is_err(), "the keeper of a banned node logged in");
    Ok(())
}
