//! Teil 39 (docs/11 §20, ADR 0033): a website gets the Bridge Login only once the account allowed it - an `allow` entry
//! signed by a passkey of the account that every holder checks itself and that holds on every device of the account;
//! `revoke` holds at once. One user ID per website.

use crate::login_common;

use bridge_core::encoding::b64;
use bridge_core::login::app_user;
use bridge_core::{Draft, Id, Identity, Statement};
use bridge_tests::apps::AppNet;
use bridge_tests::net::{TestNet, eventually};
use bridge_tests::now_ms;
use login_common::{Entrance, Passkey, code, copy_node, e, login_node, name_app};
use rand_core::OsRng;
use serde_json::{Value, json};

type TestResult = Result<(), String>;

async fn ok(entrance: &Entrance, path: &str, body: &Value) -> Result<Value, String> {
    match entrance.post(path, body).await? {
        (200, answer) => Ok(answer),
        other => Err(format!("{path}: {other:?}")),
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

fn with_session(mut body: Value, session: &str) -> Value {
    body["session"] = json!(session);
    body
}

/// What `login/app` answers for `app` with `session`.
async fn token(entrance: &Entrance, session: &str, app: &Identity) -> Result<(u16, Value), String> {
    entrance.post("app", &json!({"session": session, "app": app.id().as_str()})).await
}

/// The apps of the allowed websites in a `devices` answer (or the state of an account).
fn sites(answer: &Value) -> Vec<String> {
    answer["sites"].as_array().into_iter().flatten().map(|site| text(&site["app"])).collect()
}

/// A session signed by a node that holds no accounts.
fn forged_session(net: &TestNet, account: &str) -> Result<String, String> {
    let stranger = Identity::generate(&mut OsRng);
    let now = now_ms();
    let statement = Statement::sign(
        &Draft { kind: "session", net: &net.net, iat: now, exp: now + 3600 * 1000, body: json!({"account": account}) },
        &stranger,
    )
    .map_err(e)?;
    Ok(bridge_core::login::token_text(&statement))
}

/// Device 2 of the account of `session` (docs/11 §14): paired with its own passkey `device`, approved by `approver`.
async fn second_device(a: &Entrance, session: &str, approver: &Passkey, device: &Passkey) -> Result<(), String> {
    let link = "https://a.tail1234.ts.net/bridge4/testnetz/web/shop/";
    let started = ok(a, "pair/start", &json!({"session": session, "link": link})).await?;
    let pairing = text(&started["code"]);
    let joined = ok(a, "pair/join", &json!({"code": pairing, "label": "Phone"})).await?;
    let offer = json!({
        "ticket": joined["ticket"],
        "credential": device.credential(),
        "client_data": b64(&a.client_data("webauthn.create", &text(&joined["challenge"]))),
        "auth_data": b64(&a.auth_data(0)),
    });
    ok(a, "pair/offer", &offer).await?;
    let shown = ok(a, "pair/status", &json!({"session": session, "code": pairing})).await?;
    let mut approve = with_session(a.approval(approver, &text(&shown["challenge"]), 0), session);
    approve["code"] = json!(pairing);
    ok(a, "pair/approve", &approve).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_website_gets_the_login_only_once_the_account_allowed_it() -> TestResult {
    let apps = AppNet::new(0).await?;
    let (net, owner) = (&apps.net, apps.owner());
    let (shop, blog, other) =
        (Identity::generate(&mut OsRng), Identity::generate(&mut OsRng), Identity::generate(&mut OsRng));
    name_app(net, &owner, &shop, "shop", net.owner.id()).await?;
    name_app(net, &owner, &blog, "blog", net.owner.id()).await?;
    let (_login, a) = login_node(net, "a.tail1234.ts.net", false).await?;
    let (first, second, strangers) = (Passkey::new(60), Passkey::new(61), Passkey::new(62));
    let made = ok(&a, "register", &a.register_body("Paddy", &first, &code(60)).await?).await?;
    let (account, session) = (text(&made["account"]), text(&made["session"]));

    // Logged in, but no website may use the login yet - and a new session (a reload, "stay logged in") changes nothing.
    let (status, refused) = token(&a, &session, &shop).await?;
    assert_eq!((status, refused["error"].clone()), (403, json!("CONSENT_NEEDED")), "{refused}");
    assert!(refused.get("token").is_none() && refused.get("name").is_none(), "{refused}");
    let (status, again) = a.assert(&first, 1).await?;
    assert_eq!(status, 200, "{again}");
    let fresh = text(&again["session"]);
    assert_eq!(token(&a, &fresh, &shop).await?.0, 403, "a new session is no consent");
    assert!(sites(&ok(&a, "devices", &json!({"session": session})).await?).is_empty());

    // Attacks on "Allow": the name of another website, an unknown name, an app without this name, a stranger's session.
    let ask = |name: &str, app: &Identity| json!({"session": session, "app": app.id().as_str(), "name": name});
    let prepared = eventually("the login node knows the websites", || async {
        match a.post("allow/prepare", &ask("shop", &shop)).await? {
            (200, answer) => Ok(answer),
            other => Err(format!("{other:?}")),
        }
    })
    .await?;
    let challenge = text(&prepared["challenge"]);
    assert_eq!(a.post("allow/prepare", &ask("blog", &shop)).await?.0, 400, "the name of another website");
    assert_eq!(a.post("allow/prepare", &ask("nirgends", &shop)).await?.0, 400, "an unknown name");
    assert_eq!(a.post("allow/prepare", &ask("shop", &other)).await?.0, 400, "an app without this name");
    assert_eq!(a.post("allow/prepare", &ask("a\u{7}b", &shop)).await?.0, 400, "a control character");
    let forged = forged_session(net, &account)?;
    let (status, _) =
        a.post("allow/prepare", &json!({"session": forged, "app": shop.id().as_str(), "name": "shop"})).await?;
    assert_eq!(status, 401, "a session of no login node");
    // Finishing it: not with another account's session, not as a revoke, not signed by a stranger's passkey.
    let mallory = ok(&a, "register", &a.register_body("Mallory", &strangers, &code(62)).await?).await?;
    let mallory_session = text(&mallory["session"]);
    let signed = a.approval(&first, &challenge, 0);
    assert_eq!(a.post("allow", &with_session(signed.clone(), &mallory_session)).await?.0, 403, "another account");
    assert_eq!(a.post("revoke", &with_session(signed.clone(), &session)).await?.0, 403, "an allow is no revoke");
    let by_stranger = with_session(a.approval(&strangers, &challenge, 0), &session);
    assert_eq!(a.post("allow", &by_stranger).await?.0, 403, "only a passkey of the account signs");
    assert_eq!(token(&a, &session, &shop).await?.0, 403, "still not allowed");

    // "Allow" with the passkey of device 1: the website gets its token; a replay of the same approval is refused.
    let prepared = ok(&a, "allow/prepare", &ask("shop", &shop)).await?;
    let evil_origin = Entrance { origin: "https://evil.example".into(), ..a.clone() };
    let wrong = with_session(evil_origin.approval(&first, &text(&prepared["challenge"]), 0), &session);
    assert_eq!(a.post("allow", &wrong).await?.0, 400, "an approval made on another origin");
    let prepared = ok(&a, "allow/prepare", &ask("shop", &shop)).await?;
    let approve = with_session(a.approval(&first, &text(&prepared["challenge"]), 0), &session);
    let allowed = ok(&a, "allow", &approve).await?;
    assert_eq!(sites(&allowed), [shop.id().to_string()]);
    assert_eq!(allowed["sites"][0]["label"], json!("shop"), "{allowed}");
    assert_eq!(a.post("allow", &approve).await?.0, 403, "replayed");
    let (status, shop_token) = token(&a, &session, &shop).await?;
    assert_eq!(status, 200, "{shop_token}");
    let account_id = Id::parse(&account).map_err(e)?;
    assert_eq!(shop_token["user"], json!(app_user(&account_id, shop.id()).to_string()));
    assert_eq!(shop_token["name"], json!("Paddy"));
    assert_eq!(token(&a, &fresh, &shop).await?.0, 200, "every session of the account");
    assert_eq!(token(&a, &session, &blog).await?.0, 403, "consent is per website");
    assert_eq!(token(&a, &mallory_session, &shop).await?.0, 403, "consent is per account");
    assert_eq!(ok(&a, "allow/prepare", &ask("shop", &shop)).await?, json!({"allowed": true}), "nothing to sign twice");

    // Device 2 (its own passkey): the website is allowed there too - no new question, the same user ID.
    second_device(&a, &session, &first, &second).await?;
    let (status, on_two) = a.assert(&second, 0).await?;
    assert_eq!(status, 200, "{on_two}");
    let session_two = text(&on_two["session"]);
    let (status, two_token) = token(&a, &session_two, &shop).await?;
    assert_eq!((status, two_token["user"].clone()), (200, shop_token["user"].clone()), "{two_token}");

    // A storage node holds the consent (it checked the passkey's signature itself).
    let (b_node, _) = copy_node(net, "b.tail1234.ts.net").await?;
    let held = || async {
        bridge_node::admin::login_account_state(b_node.dir.path(), &net.net, &account)
            .map(|state| state.map(|state| sites(&state)).unwrap_or_default())
    };
    eventually("the consent reached the copy", || async {
        let apps = held().await?;
        if apps == [shop.id().to_string()] { Ok(()) } else { Err(format!("{apps:?}")) }
    })
    .await?;

    // One user ID per website: device 2 allows the blog too.
    a.allow(&session_two, blog.id().as_str(), "blog", &second).await?;
    let (status, blog_token) = token(&a, &session, &blog).await?;
    assert_eq!(status, 200, "{blog_token}");
    assert_ne!(blog_token["user"], shop_token["user"], "nobody can link the two websites");

    // Revoked on device 2: at once for every session of the account; the other website stays.
    let (status, _) = a.post("revoke/prepare", &json!({"session": forged, "app": shop.id().as_str()})).await?;
    assert_eq!(status, 401);
    let prepared = ok(&a, "revoke/prepare", &json!({"session": session_two, "app": shop.id().as_str()})).await?;
    let challenge = text(&prepared["challenge"]);
    let by_stranger = with_session(a.approval(&strangers, &challenge, 0), &session_two);
    assert_eq!(a.post("revoke", &by_stranger).await?.0, 403, "only a passkey of the account revokes");
    let prepared = ok(&a, "revoke/prepare", &json!({"session": session_two, "app": shop.id().as_str()})).await?;
    let revoke = with_session(a.approval(&second, &text(&prepared["challenge"]), 0), &session_two);
    assert_eq!(a.post("allow", &revoke).await?.0, 403, "a revoke is no allow");
    let revoked = ok(&a, "revoke", &revoke).await?;
    assert_eq!(sites(&revoked), [blog.id().to_string()]);
    assert_eq!(token(&a, &session, &shop).await?.0, 403, "device 1, at once");
    assert_eq!(token(&a, &session_two, &shop).await?.0, 403, "device 2, at once");
    assert_eq!(token(&a, &session, &blog).await?.0, 200, "the other website stays");
    let (status, _) = a.post("revoke/prepare", &json!({"session": session_two, "app": shop.id().as_str()})).await?;
    assert_eq!(status, 400, "nothing to revoke");
    eventually("the revoke reached the copy", || async {
        let apps = held().await?;
        if apps == [blog.id().to_string()] { Ok(()) } else { Err(format!("{apps:?}")) }
    })
    .await?;
    Ok(())
}
