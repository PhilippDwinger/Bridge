//! docs/11 §25, ADR 0042: reporting on public pages with Bridge Login. An account reports a website at the login node
//! (its session); the login node signs the report itself, names the reporter as a pseudonym of the account
//! (`login`) and hands it on - the admins at the log operator see it with the text opened. Attacks: no or a broken
//! session, a node that is not the login node, the name of another website, a foreign or malformed origin, a bad
//! reason or text, an unknown field, an 11th report in a day; a member that sets `login` itself, a gateway that hands
//! on a report with `login` in its own name.

use crate::login_common;

use bridge_core::json::parse_strict;
use bridge_core::{Id, Identity, SignedRequest};
use bridge_node::login_reporter;
use bridge_tests::apps::AppNet;
use bridge_tests::net::{TestNode, eventually};
use bridge_tests::now_ms;
use login_common::{Entrance, Passkey, code, copy_node, e, login_node, name_app};
use rand_core::OsRng;
use serde_json::{Value, json};

type TestResult = Result<(), String>;

/// The login node's origin - a website entrance (level 3), so it shows every website.
const ENTRANCE: &str = "https://a.tail1234.ts.net";
/// The text of the test reports.
const TEXT: &str = "Sieht aus wie\neine Bank-Seite";
/// Eleven websites for the limit (names that can not be confused with each other).
const SITES: [&str; 11] =
    ["apfel", "birne", "kirsche", "dattel", "feige", "gurke", "honig", "quark", "joghurt", "zwiebel", "tomate"];

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

/// The report of the account with `session` about the website `name` of `app`.
fn report(session: &str, app: &Identity, name: &str, reason: &str, words: &str) -> Value {
    json!({"session": session, "app": app.id().as_str(), "name": name, "reason": reason, "text": words})
}

/// Reports at `at` until the login node knows the website (its name arrives through the log).
async fn reported(at: &Entrance, body: &Value) -> Result<(u16, Value), String> {
    eventually("the login node knows the website", || async {
        let (status, answer) = at.post("report", body).await?;
        if status == 400 && text(&answer["message"]).contains("not the website") {
            Err(format!("{answer}"))
        } else {
            Ok((status, answer))
        }
    })
    .await
}

/// A POST of raw bytes with an optional session.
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

/// The key of a test node (its folder holds it).
fn node_key(node: &TestNode) -> Result<Identity, String> {
    let path = node.dir.path().join(bridge_node::keyfile::KEY_FILE);
    bridge_node::keyfile::load_existing(&path)?.ok_or_else(|| "no node key".to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_account_reports_a_website_and_the_admins_see_it() -> TestResult {
    let apps = AppNet::new(1).await?;
    let (net, owner) = (&apps.net, apps.owner());
    let (shop, blog) = (Identity::generate(&mut OsRng), Identity::generate(&mut OsRng));
    name_app(net, &owner, &shop, "shop", net.owner.id()).await?;
    name_app(net, &owner, &blog, "blog", net.owner.id()).await?;
    let (login, a) = login_node(net, "a.tail1234.ts.net", false).await?;
    let (paddy, mallory) = (Passkey::new(80), Passkey::new(81));
    let (status, made) = a.post("register", &a.register_body("Paddy", &paddy, &code(80)).await?).await?;
    assert_eq!(status, 200, "{made}");
    let (account, session) = (text(&made["account"]), text(&made["session"]));

    // From the frame at the login node (no origin): taken, no consent to the website needed.
    let (status, sent) = reported(&a, &report(&session, &shop, "shop", "phishing", TEXT)).await?;
    assert_eq!(status, 200, "{sent}");
    assert_eq!((sent["ok"].clone(), sent["duplicate"].clone()), (json!(true), json!(false)));
    let id = text(&sent["id"]);
    assert_eq!(id.len(), 43, "{sent}");
    // From the window, with the opener's origin: the same account about the same website - a duplicate.
    let mut windowed = report(&session, &shop, "shop", "spam", "");
    windowed["origin"] = json!(ENTRANCE);
    let (status, again) = a.post("report", &windowed).await?;
    assert_eq!((status, again["duplicate"].clone(), text(&again["id"])), (200, json!(true), id.clone()), "{again}");

    // The admins at the log operator see it: a visitor with Bridge Login, the pseudonym, the text opened.
    let account_id = Id::parse(&account).map_err(e)?;
    let pseudonym = login_reporter(&net.net, &account_id);
    let seen = eventually("the report reached the log operator", || async {
        let reports = net.admin.reports("open", 100).await?;
        reports.into_iter().find(|row| row["id"] == json!(id)).ok_or_else(|| "not yet".to_owned())
    })
    .await?;
    assert_eq!(seen["login"], json!(true), "{seen}");
    assert_eq!(seen["reporter"], json!(pseudonym.as_str()), "{seen}");
    assert_ne!(seen["reporter"], json!(account), "not the account ID");
    assert_eq!(seen["target"], json!(shop.id().as_str()));
    assert_eq!(seen["reason"], json!("phishing"));
    assert_eq!(seen["text"], json!(TEXT), "sealed by the login node to the log operator, opened there");
    assert_eq!(seen["via"], json!(login.id().as_str()), "handed in at the login node");
    assert_eq!(seen["level"], json!(0));

    // Attacks on the request.
    for broken in ["", "kaputt", "AAAA.BBBB"] {
        let (status, _) = a.post("report", &report(broken, &shop, "shop", "spam", "")).await?;
        assert_eq!(status, 401, "session {broken:?}");
    }
    assert_eq!(a.post("report", &report(&session, &shop, "blog", "spam", "")).await?.0, 400, "another website's name");
    assert_eq!(a.post("report", &report(&session, &shop, "nix", "spam", "")).await?.0, 400, "no such name");
    for (origin, expected) in [
        ("https://evil.example", 403),
        ("https://b.tail1234.ts.net", 403),
        ("https://a.tail1234.ts.net/", 400),
        ("http://a.tail1234.ts.net", 400),
        ("null", 400),
    ] {
        let mut body = report(&session, &blog, "blog", "spam", "");
        body["origin"] = json!(origin);
        let (status, answer) = a.post("report", &body).await?;
        assert_eq!(status, expected, "{origin}: {answer}");
        if expected == 403 {
            assert_eq!(answer["error"], json!("ORIGIN_NOT_ALLOWED"), "{answer}");
        }
    }
    let mut odd = report(&session, &blog, "blog", "spam", "");
    odd["login"] = json!(pseudonym.as_str());
    assert_eq!(a.post("report", &odd).await?.0, 400, "no field of a report");
    let mut missing = report(&session, &blog, "blog", "spam", "");
    missing.as_object_mut().map(|body| body.remove("text"));
    assert_eq!(a.post("report", &missing).await?.0, 400, "text missing");
    for (reason, words) in [("boring", ""), ("spam", &"x".repeat(501)[..]), ("spam", "a\u{1b}[31mb")] {
        assert_eq!(
            a.post("report", &report(&session, &blog, "blog", reason, words)).await?.0,
            400,
            "{reason} {words:?}"
        );
    }
    // A node that is not the login node takes no reports of accounts.
    let (_b_node, b) = copy_node(net, "b.tail1234.ts.net").await?;
    assert_eq!(b.post("report", &report(&session, &shop, "shop", "spam", "")).await?.0, 403);

    // Another account: another pseudonym; at most 10 reports a day.
    let (status, other) = a.post("register", &a.register_body("Mallory", &mallory, &code(81)).await?).await?;
    assert_eq!(status, 200, "{other}");
    let other_session = text(&other["session"]);
    let mut sites = Vec::new();
    for name in SITES {
        let site = Identity::generate(&mut OsRng);
        name_app(net, &owner, &site, name, net.owner.id()).await?;
        sites.push(site);
    }
    for (name, site) in SITES.iter().zip(&sites).take(10) {
        let (status, answer) = reported(&a, &report(&other_session, site, name, "spam", "")).await?;
        assert_eq!((status, answer["duplicate"].clone()), (200, json!(false)), "report {name}: {answer}");
    }
    let (status, refused) = reported(&a, &report(&other_session, &sites[10], SITES[10], "spam", "")).await?;
    assert_eq!((status, refused["error"].clone()), (429, json!("RATE_LIMITED")), "{refused}");
    let other_account = Id::parse(&text(&other["account"])).map_err(e)?;
    assert_ne!(login_reporter(&net.net, &other_account), pseudonym, "another account, another pseudonym");
    // Paddy is not held back by Mallory's reports.
    let (status, _) = reported(&a, &report(&session, &sites[10], SITES[10], "spam", "")).await?;
    assert_eq!(status, 200);
    Ok(())
}

/// Only the login node names a visitor with Bridge Login as the reporter: not a member at its gateway, not a gateway
/// that hands a report on in its own name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_but_the_login_node_names_a_visitor_as_the_reporter() -> TestResult {
    let apps = AppNet::new(1).await?;
    let (net, gateway, owner) = (&apps.net, &apps.hosts[0], apps.owner());
    let pseudonym = login_reporter(&net.net, &Id::of_digest(&[7; 32]));
    let body = json!({"target": "shop", "reason": "spam", "sealed": null, "login": pseudonym.as_str()});

    // A member at its gateway.
    let client = apps.owner_at(gateway).await?;
    let signed = SignedRequest::sign(&owner, &gateway.id(), "report", body.clone(), now_ms(), &mut OsRng)
        .and_then(|request| request.to_bytes())
        .map_err(e)?;
    let (status, answer) = post(&gateway.url, "/v4/report", signed, client.session_token()).await?;
    assert_eq!(status, 403, "{answer}");
    assert!(text(&answer["message"]).contains("only the login node"), "refused for the field: {answer}");

    // A gateway hands on a report with `login` in its own name.
    let key = node_key(gateway)?;
    let inner = SignedRequest::sign(&key, &gateway.id(), "report", body, now_ms(), &mut OsRng).map_err(e)?;
    let card = parse_strict(&gateway.node.card().to_bytes().map_err(e)?, 4096).map_err(e)?;
    let outer = SignedRequest::sign(
        &key,
        &net.owner.id(),
        "report",
        json!({"report": inner.to_value(), "card": card}),
        now_ms(),
        &mut OsRng,
    )
    .and_then(|request| request.to_bytes())
    .map_err(e)?;
    let (status, answer) = post(&net.owner.url, "/v4/node/report", outer, None).await?;
    assert_eq!(status, 403, "{answer}");
    assert!(
        text(&answer["message"]).contains("only the login node"),
        "refused for the field, not as no gateway: {answer}"
    );
    assert!(net.admin.reports("all", 100).await?.is_empty(), "nothing stored");
    Ok(())
}
