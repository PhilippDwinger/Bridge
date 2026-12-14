//! Teil 47, Ziel 2c (docs/08 §8 point 6, ADR 0018 Nachtrag 2): the server code of an app through the reader. A node
//! of the user that does not host the guest book passes its calls on to a host of the current version - the entry is
//! written there, read back at once (the same host again), reaches the other host; the Bridge Login token goes along.
//! When the host that answered is gone, the next one answers. Refusals: a reader that is off, callers that are not
//! local, routes that are no plain path (no other endpoint of the host), too large bodies, apps without server code,
//! unknown apps.

use std::net::SocketAddr;
use std::time::Duration;

use bridge_core::Identity;
use bridge_core::crypto::sha256_parts;
use bridge_node::ReaderAccess;
use bridge_sdk::AppDraft;
use bridge_tests::apps::{AppNet, served};
use bridge_tests::net::{TestNet, TestNode, eventually, test_config};
use rand_core::OsRng;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

type TestResult = Result<(), String>;

fn e(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// A further node of the network with its own reader (the user's PC) - no host of anything.
async fn reader_node(net: &TestNet) -> Result<TestNode, String> {
    let dir = tempfile::tempdir().map_err(e)?;
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(e)?;
    let url = format!("http://{}", listener.local_addr().map_err(e)?);
    let mut config = test_config(dir.path(), Some(net.membership(&[])), &url);
    config.reader.access = ReaderAccess::Local;
    let node = bridge_node::start(config, listener).await?;
    let node = TestNode { dir, node, url };
    net.synced(&node).await?;
    Ok(node)
}

/// POST to the app's server code: status, JSON answer, the content security policy.
async fn api(base: &str, path: &str, body: &Value, login: Option<&str>) -> Result<(u16, Value, String), String> {
    let mut request = reqwest::Client::new().post(format!("{base}{path}")).body(body.to_string());
    if let Some(token) = login {
        request = request.header("x-bridge-login", token);
    }
    let answer = request.send().await.map_err(e)?;
    let status = answer.status().as_u16();
    let csp =
        answer.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    let text = answer.text().await.map_err(e)?;
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null), csp))
}

/// One raw POST, exactly as given (no client normalizes the path), with these extra header lines; the status.
async fn raw_post(addr: SocketAddr, target: &str, headers: &str) -> Result<u16, String> {
    let mut stream = tokio::net::TcpStream::connect(addr).await.map_err(e)?;
    let request = format!(
        "POST {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{headers}Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    stream.write_all(request.as_bytes()).await.map_err(e)?;
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut answer))
        .await
        .map_err(|_| "timeout".to_owned())?
        .map_err(e)?;
    let text = String::from_utf8_lossy(&answer);
    Ok(text.split(' ').nth(1).and_then(|code| code.parse().ok()).unwrap_or(0))
}

/// The number of entries of the guest book `pub-buch` at `base`.
async fn total(base: &str, app: &str) -> Result<Value, String> {
    let (status, listed, _) = api(base, &format!("/app/{app}/api/list"), &json!({"c": "pub-buch"}), None).await?;
    if status == 200 { Ok(listed["total"].clone()) } else { Err(format!("{status} {listed}")) }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_reader_passes_server_calls_to_a_host() -> TestResult {
    let mut apps = AppNet::new(2).await?;
    let mine = reader_node(&apps.net).await?;
    apps.synced().await?;
    let (first, second) = (&apps.hosts[0], &apps.hosts[1]);
    let folder = tempfile::tempdir().map_err(e)?;
    std::fs::write(folder.path().join("index.html"), b"<!doctype html><h1>Buch</h1>").map_err(e)?;
    std::fs::write(folder.path().join("server.records"), b"records").map_err(e)?;
    let app = Identity::generate(&mut OsRng);
    let draft = |name: &str| AppDraft {
        name: name.into(),
        description: String::new(),
        entry: "index.html".into(),
        version: 1,
        hosts: vec![first.id(), second.id()],
    };
    let client = apps.owner_at(first).await?;
    client.publish_folder(&app, folder.path(), &draft("Buch")).await.map_err(e)?;
    for host in [first, second] {
        served(&format!("{}/app/{}/", host.url, app.id()), b"<!doctype html><h1>Buch</h1>").await?;
    }
    let id = app.id().to_string();
    let base = format!("/app/{id}/api/");

    // Through the own node: written at a host, read back at once, with the app's sandbox.
    let (status, made, csp) =
        api(&mine.url, &format!("{base}add"), &json!({"c": "pub-buch", "f": {"text": "über den Leser"}}), None).await?;
    assert_eq!(status, 200, "{made}");
    assert!(csp.starts_with("sandbox "), "the app's sandbox headers: {csp}");
    assert_eq!(total(&mine.url, &id).await?, json!(1), "the same host again: what was written is there");
    for host in [first, second] {
        eventually("the entry at both hosts", || async {
            if total(&host.url, &id).await? == json!(1) { Ok(()) } else { Err("not yet".to_owned()) }
        })
        .await?;
    }
    // The Bridge Login token goes along: a broken one is refused by the host, no token means nobody.
    let (status, _, _) =
        api(&mine.url, &format!("{base}add"), &json!({"c": "pub-buch", "f": {"text": "x"}}), Some("kaputt")).await?;
    assert_eq!(status, 401, "the host checked the token");
    assert_eq!(api(&mine.url, &format!("{base}me"), &json!({}), None).await?.1["user"], Value::Null);
    let (status, _, _) =
        api(&mine.url, &format!("{base}add"), &json!({"c": "user-liste", "f": {"x": 1}}), None).await?;
    assert_eq!(status, 401, "what needs a login needs it through the reader too");

    // Refusals before anything goes to a host.
    let addr = mine.node.local_addr();
    let big = json!({"c": "pub-buch", "f": {"text": "x".repeat(70_000)}});
    assert_eq!(api(&mine.url, &format!("{base}add"), &big, None).await?.0, 413);
    for target in [
        format!("/app/{id}/api/../../../v4/names/resolve"),
        format!("/app/{id}/api/%2e%2e/%2e%2e/%2e%2e/v4/names/resolve"),
        format!("/app/{id}/api/./list"),
        format!("/app/{id}/api/a//b"),
        format!("/app/{id}/api/a%2Fb"),
        format!("/app/{id}/api/"),
    ] {
        assert_eq!(raw_post(addr, &target, "").await?, 404, "{target}");
    }
    assert_eq!(raw_post(addr, &format!("{base}me"), "").await?, 200, "the raw request itself is fine");
    for header in ["X-Forwarded-For: 203.0.113.9\r\n", "Forwarded: for=203.0.113.9\r\n"] {
        assert_eq!(raw_post(addr, &format!("{base}me"), header).await?, 404, "not local: {header}");
    }
    let stranger = Identity::generate(&mut OsRng);
    assert_eq!(api(&mine.url, &format!("/app/{}/api/list", stranger.id()), &json!({}), None).await?.0, 404);
    // The owner node has no reader (the tests' default) and hosts nothing of the app.
    let owner_node = &apps.net.owner;
    assert_eq!(api(&owner_node.url, &format!("{base}list"), &json!({"c": "pub-buch"}), None).await?.0, 404);
    // An app without server code has nothing to pass on.
    let plain = tempfile::tempdir().map_err(e)?;
    std::fs::write(plain.path().join("index.html"), b"<!doctype html><p>nur Text</p>").map_err(e)?;
    let page = Identity::generate(&mut OsRng);
    client.publish_folder(&page, plain.path(), &draft("Seite")).await.map_err(e)?;
    served(&format!("{}/app/{}/", mine.url, page.id()), b"<!doctype html><p>nur Text</p>").await?;
    assert_eq!(api(&mine.url, &format!("/app/{}/api/list", page.id()), &json!({}), None).await?.0, 404);

    // The host that answered goes away: the next one answers (nothing reached the first, so nothing twice).
    let order = |node: &TestNode| sha256_parts(&[id.as_bytes(), node.id().as_str().as_bytes()]);
    let gone = if order(first) < order(second) { 0 } else { 1 };
    let stopped = apps.hosts.remove(gone);
    stopped.node.shutdown().await;
    let (status, made, _) =
        api(&mine.url, &format!("{base}add"), &json!({"c": "pub-buch", "f": {"text": "zweiter Host"}}), None).await?;
    assert_eq!(status, 200, "{made}");
    assert_eq!(total(&mine.url, &id).await?, json!(2));
    // No host left: unavailable, never an answer of the reader's own making.
    let last = apps.hosts.remove(0);
    last.node.shutdown().await;
    let (status, _, csp) = api(&mine.url, &format!("{base}list"), &json!({"c": "pub-buch"}), None).await?;
    assert_eq!(status, 503);
    assert!(csp.starts_with("sandbox "), "errors carry the sandbox too: {csp}");
    Ok(())
}
