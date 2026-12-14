//! Websites kept apart (docs/07 §5, §5a, docs/11 §9.4, ADR 0027 addendum): every answer under `/app/<id>/` - from
//! the page to every error - carries the sandbox without `allow-same-origin`; an app token works for its own app only
//! (also at the built-in `records` the templates use); what an app asks of the frame can only be its own.

use bridge_core::Identity;
use bridge_node::APP_CSP;
use bridge_sdk::AppDraft;
use bridge_tests::apps::{AppNet, get, header, served};
use rand_core::OsRng;
use serde_json::{Value, json};

use crate::login_common;

use login_common::{Passkey, code, e, login_node, name_app};

type TestResult = Result<(), String>;

/// `POST` of a JSON body, optionally with an app token; the status and the answer.
async fn post(url: &str, token: Option<&str>, body: &Value) -> Result<(u16, Value), String> {
    let mut request = reqwest::Client::new().post(url).body(body.to_string());
    if let Some(token) = token {
        request = request.header("x-bridge-login", token);
    }
    let answer = request.send().await.map_err(e)?;
    let status = answer.status().as_u16();
    let text = answer.text().await.map_err(e)?;
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_site_cannot_act_in_the_name_of_a_user_on_another_site() -> TestResult {
    let apps = AppNet::new(0).await?;
    let host = &apps.net.owner;
    let mut sites = Vec::new();
    for name in ["Seite A", "Seite B"] {
        let folder = tempfile::tempdir().map_err(e)?;
        let page = format!("<!doctype html><h1>{name}</h1>");
        std::fs::write(folder.path().join("index.html"), page.as_bytes()).map_err(e)?;
        std::fs::write(folder.path().join("server.records"), b"records").map_err(e)?;
        let app = Identity::generate(&mut OsRng);
        let draft = AppDraft {
            name: name.into(),
            description: String::new(),
            entry: "index.html".into(),
            version: 1,
            hosts: vec![host.id()],
        };
        apps.owner_at(host).await?.publish_folder(&app, folder.path(), &draft).await.map_err(e)?;
        served(&format!("{}/app/{}/", host.url, app.id()), page.as_bytes()).await?;
        sites.push(app);
    }
    let (a, b) = (&sites[0], &sites[1]);

    // One visitor logs in once; the frame of each site gets the token of THAT site (docs/11 §9.4).
    name_app(&apps.net, &apps.owner(), a, "seite-a", host.id()).await?;
    name_app(&apps.net, &apps.owner(), b, "seite-b", host.id()).await?;
    let (_login, entrance) = login_node(&apps.net, "a.tail1234.ts.net", false).await?;
    let guest = Passkey::new(41);
    let (status, made) = entrance.post("register", &entrance.register_body("Gast", &guest, &code(41)).await?).await?;
    assert_eq!(status, 200, "{made}");
    let session = made["session"].as_str().unwrap_or_default().to_owned();
    // The visitor allowed both sites (docs/11 §20).
    entrance.allow(&session, a.id().as_str(), "seite-a", &guest).await?;
    entrance.allow(&session, b.id().as_str(), "seite-b", &guest).await?;
    let mut tokens = Vec::new();
    for app in [a, b] {
        let (status, token) = entrance.post("app", &json!({"session": session, "app": app.id().as_str()})).await?;
        assert_eq!(status, 200, "{token}");
        tokens.push(token["token"].as_str().unwrap_or_default().to_owned());
    }
    let url = |app: &Identity, path: &str| format!("{}/app/{}/api/{path}", host.url, app.id());

    // Its own token works and names a user who is different on each site (nobody can link the two).
    let (status, me_a) = post(&url(a, "me"), Some(&tokens[0]), &json!({})).await?;
    assert_eq!(status, 200, "{me_a}");
    let (status, me_b) = post(&url(b, "me"), Some(&tokens[1]), &json!({})).await?;
    assert_eq!(status, 200, "{me_b}");
    assert!(me_a["user"].is_string() && me_b["user"].is_string(), "{me_a} {me_b}");
    assert_ne!(me_a["user"], me_b["user"], "one user ID per site");
    let entry = json!({"c": "user-liste", "f": {"text": "von A"}});
    assert_eq!(post(&url(a, "add"), Some(&tokens[0]), &entry).await?.0, 200, "its own token");

    // ATTACK: the script of site B has the token of B only. With it, nothing on A works - not the answer to `me`, not
    // an entry that needs a login, not the removal of an entry.
    let (_, listed) = post(&url(a, "list"), None, &json!({"c": "user-liste"})).await?;
    let id = listed["records"][0]["id"].as_str().unwrap_or_default().to_owned();
    assert!(!id.is_empty(), "{listed}");
    for (path, body) in [
        ("me", json!({})),
        ("add", json!({"c": "user-liste", "f": {"text": "von B im Namen von A"}})),
        ("remove", json!({"c": "user-liste", "id": id})),
    ] {
        assert_eq!(post(&url(a, path), Some(&tokens[1]), &body).await?.0, 401, "B's token on A: {path}");
    }
    assert_eq!(post(&url(b, "me"), Some(&tokens[0]), &json!({})).await?.0, 401, "A's token on B");
    let (_, listed) = post(&url(a, "list"), None, &json!({"c": "user-liste"})).await?;
    assert_eq!(listed["total"], json!(1), "nothing was written or removed on A: {listed}");
    // A session is no app token either: it must never be handed to a site, and a site cannot use it.
    assert_eq!(post(&url(a, "me"), Some(&session), &json!({})).await?.0, 401, "a session at an app");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_answer_under_app_has_the_sandbox() -> TestResult {
    let apps = AppNet::new(0).await?;
    let host = &apps.net.owner;
    let folder = tempfile::tempdir().map_err(e)?;
    std::fs::write(folder.path().join("index.html"), b"<!doctype html><h1>Seite</h1>").map_err(e)?;
    std::fs::write(folder.path().join("server.records"), b"records").map_err(e)?;
    let app = Identity::generate(&mut OsRng);
    let draft = AppDraft {
        name: "Seite".into(),
        description: String::new(),
        entry: "index.html".into(),
        version: 1,
        hosts: vec![host.id()],
    };
    apps.owner_at(host).await?.publish_folder(&app, folder.path(), &draft).await.map_err(e)?;
    served(&format!("{}/app/{}/", host.url, app.id()), b"<!doctype html><h1>Seite</h1>").await?;

    assert_eq!(APP_CSP, "sandbox allow-scripts allow-forms allow-popups allow-downloads");
    assert!(!APP_CSP.contains("allow-same-origin") && !APP_CSP.contains("allow-top-navigation"));
    let base = format!("{}/app/{}", host.url, app.id());
    let unknown = Identity::generate(&mut OsRng);
    let direct = [
        (format!("{base}/"), 200),
        (base.clone(), 308),
        (format!("{base}/gibt-es-nicht.html"), 404),
        (format!("{base}/..%2f..%2fv4%2finfo"), 404),
        (format!("{base}/%00"), 404),
        (format!("{}/app/{}/", host.url, unknown.id()), 404),
        (format!("{}/app/nix/", host.url), 404),
        (format!("{}/app/", host.url), 404),
    ];
    for (target, status) in direct {
        let (got, headers, _) = get(&target).await?;
        assert!(got == status || (status == 404 && got == 400), "{target}: {got}");
        assert_eq!(header(&headers, "content-security-policy"), APP_CSP, "{target}");
    }
    // Other methods and the server side (also what the browser's preflight meets).
    let client = reqwest::Client::new();
    for (method, target) in [
        (reqwest::Method::POST, format!("{base}/")),
        (reqwest::Method::PUT, format!("{base}/index.html")),
        (reqwest::Method::DELETE, format!("{base}/index.html")),
        (reqwest::Method::OPTIONS, format!("{base}/api/me")),
        (reqwest::Method::POST, format!("{base}/api/nix")),
        (reqwest::Method::POST, format!("{base}/api/me")),
    ] {
        let answer = client.request(method.clone(), &target).body("{}").send().await.map_err(e)?;
        let csp = answer.headers().get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or_default();
        assert_eq!(csp, APP_CSP, "{method} {target}: {}", answer.status());
    }
    Ok(())
}
