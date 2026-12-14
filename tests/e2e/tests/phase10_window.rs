//! Teil 47, Ziel 2e (docs/11 §23, ADR 0039): the login window. A frame at another node opens the login node's window;
//! the window gets a website key for the frame's website and origin, the frame trades it for app tokens - the visitor
//! stays on the website. Attacks: a foreign origin, the origin of a node that does not show the website, no consent,
//! the name of another website, a session of no login node, a stranger's device, a key for another app, a broken or
//! ended key, consent revoked, recovery, a co-host that may no longer show its websites, a node that is not the login
//! node. Ziel 2f (docs/11 §23.7): the Bridge-Browser on a PC (`http://127.0.0.1:<port>`) gets a key only when a sealed
//! node of its PC vouches - attacks on the vouch: missing, for another node, app, origin or operation, too old, from
//! the future, used twice, from a key without a seal, a broken signature, for a page on the Internet; the voucher's
//! seal revoked or the voucher banned ends the key.

use crate::login_common;

use bridge_core::encoding::{b64, b64_fixed};
use bridge_core::login::{AppToken, app_user, token_statement};
use bridge_core::{Draft, Id, Identity, Role, SignedRequest, Statement};
use bridge_net::{Category, Name, NameKind, RevokeTarget, Seal, Services};
use bridge_node::admin::YEAR_MS;
use bridge_node::{VIA_MS, VIA_OP};
use bridge_sdk::AppDraft;
use bridge_tests::apps::{AppNet, app_folder, get, header};
use bridge_tests::net::{TestNet, TestNode, eventually};
use bridge_tests::now_ms;
use login_common::{Entrance, Passkey, code, copy_node, e, login_node, name_app, node_with_address, web_host};
use rand_core::OsRng;
use serde_json::{Value, json};

type TestResult = Result<(), String>;

const DAY_MS: i64 = 24 * 3600 * 1000;
const HOUR_MS: i64 = 3600 * 1000;
/// The login node's origin - a website entrance (level 3), so it shows every website.
const ENTRANCE: &str = "https://a.tail1234.ts.net";
/// The co-host's origin (level 2 with `web`).
const COHOST: &str = "https://pc.tail1234.ts.net";

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

fn code_of(answer: &Value) -> String {
    text(&answer["error"])
}

/// The window's request: `session` asks for a key of `app` (website `name`) for a page at `origin`.
fn window(session: &str, app: &Identity, name: &str, origin: &str, device: &Passkey, remember: bool) -> Value {
    json!({
        "session": session,
        "app": app.id().as_str(),
        "name": name,
        "origin": origin,
        "credential_id": b64(&device.id),
        "remember": remember,
    })
}

/// The Bridge-Browser's page on a PC (docs/11 §23.7).
const BROWSER: &str = "http://127.0.0.1:7390";

/// The window's request for the Bridge-Browser: like [`window`], with the vouch `via`.
fn browser(session: &str, app: &Identity, origin: &str, device: &Passkey, via: Value) -> Value {
    let mut asked = window(session, app, "shop", origin, device, false);
    asked["via"] = via;
    asked
}

/// A request signed by `key` for the node `aud`.
fn signed(key: &Identity, aud: &Id, op: &str, body: Value, iat: i64) -> Result<Value, String> {
    Ok(SignedRequest::sign(key, aud, op, body, iat, &mut OsRng).map_err(e)?.to_value())
}

/// The key of a test node (its folder holds it).
fn node_key(node: &TestNode) -> Result<Identity, String> {
    let path = node.dir.path().join(bridge_node::keyfile::KEY_FILE);
    bridge_node::keyfile::load_existing(&path)?.ok_or_else(|| "no node key".to_owned())
}

/// A vouch of `key` to the login node `aud` that the page at `origin` shows `app`.
fn vouch(key: &Identity, aud: &Id, app: &Identity, origin: &str) -> Result<Value, String> {
    signed(key, aud, VIA_OP, json!({"app": app.id().as_str(), "origin": origin}), now_ms())
}

async fn site(at: &Entrance, key: &str, app: &Identity) -> Result<(u16, Value), String> {
    at.post("site", &json!({"key": key, "app": app.id().as_str()})).await
}

/// The token holds for `app` as a host checks it: the network, the app, not expired, issued by `login`, the user ID
/// of `account` for this app.
fn check_token(net: &TestNet, answer: &Value, app: &Identity, login: &TestNode, account: &str) -> TestResult {
    let statement = token_statement(&text(&answer["token"])).map_err(e)?;
    let token = AppToken::from_statement(&statement, &net.net, app.id(), now_ms()).map_err(e)?;
    let account = Id::parse(account).map_err(e)?;
    assert_eq!(token.node, login.id(), "issued by the login node");
    assert_eq!(token.user, app_user(&account, app.id()), "the user ID for this website only");
    assert_eq!(answer["user"], json!(token.user.to_string()));
    Ok(())
}

/// A session signed by a node that is no login node.
fn forged_session(net: &TestNet, account: &str) -> Result<String, String> {
    let stranger = Identity::generate(&mut OsRng);
    let now = now_ms();
    let statement = Statement::sign(
        &Draft { kind: "session", net: &net.net, iat: now, exp: now + HOUR_MS, body: json!({"account": account}) },
        &stranger,
    )
    .map_err(e)?;
    Ok(bridge_core::login::token_text(&statement))
}

/// Publishes a website hosted only by `host` and names it `name` (its owner sealed at level 2: shown to the Internet).
async fn hosted_site(apps: &AppNet, host: &TestNode, name: &str) -> Result<Identity, String> {
    let (net, owner) = (&apps.net, apps.owner());
    let seal = Seal { subject: owner.id().clone(), level: 2, services: Services::NONE, card: None };
    net.admin.submit(&net.admin.sign(&seal, YEAR_MS)?).await?;
    let (folder, _) = app_folder(10)?;
    let app = Identity::generate(&mut OsRng);
    let draft = AppDraft {
        name: "Markt".into(),
        description: String::new(),
        entry: "index.html".into(),
        version: 1,
        hosts: vec![host.id()],
    };
    apps.owner_at(host).await?.publish_folder(&app, folder.path(), &draft).await.map_err(e)?;
    let now = now_ms();
    let named = Name {
        name: name.into(),
        kind: NameKind::App,
        target: app.id().clone(),
        owner: owner.id().clone(),
        owner_card: owner.key_card(Role::Client, None, now).map_err(e)?,
        card: Some(app.key_card(Role::App, None, now).map_err(e)?),
        description: String::new(),
        tags: Vec::new(),
        category: Category::General,
        hosts: vec![host.id()],
    };
    net.admin.submit(&named.sign_name(&net.net, now, now + 30 * DAY_MS, &owner, Some(&app)).map_err(e)?).await?;
    Ok(app)
}

/// A new manifest version with `apps.public_level` (`None`: the field away, default 2).
async fn public_level(apps: &AppNet, level: Option<u8>) -> TestResult {
    let (_, state) = apps.net.admin.load_state().await?;
    let mut manifest = state.manifest().next_version();
    manifest.apps = level.map(|level| bridge_net::AppRules { min_level: 0, public_level: Some(level) });
    apps.net.admin.submit(&apps.net.admin.sign(&manifest, YEAR_MS)?).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_login_window_hands_a_website_key_to_pages_that_show_the_website() -> TestResult {
    let apps = AppNet::new(0).await?;
    let (net, owner) = (&apps.net, apps.owner());
    let (shop, blog) = (Identity::generate(&mut OsRng), Identity::generate(&mut OsRng));
    name_app(net, &owner, &shop, "shop", net.owner.id()).await?;
    name_app(net, &owner, &blog, "blog", net.owner.id()).await?;
    let (login, a) = login_node(net, "a.tail1234.ts.net", false).await?;
    let (device, stranger) = (Passkey::new(70), Passkey::new(71));
    let (status, made) = a.post("register", &a.register_body("Paddy", &device, &code(70)).await?).await?;
    assert_eq!(status, 200, "{made}");
    let (account, session) = (text(&made["account"]), text(&made["session"]));
    a.allow(&session, shop.id().as_str(), "shop", &device).await?;

    // The window at the login node, for a page at an entrance: a key for 12 hours and a token that holds.
    let before = now_ms();
    let (status, granted) = a.post("window", &window(&session, &shop, "shop", ENTRANCE, &device, false)).await?;
    assert_eq!(status, 200, "{granted}");
    let key = text(&granted["key"]);
    assert!(key.len() == 43 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "{key}");
    let key_exp = granted["key_exp"].as_i64().unwrap_or_default();
    assert!(key_exp >= before + 12 * HOUR_MS && key_exp <= now_ms() + 12 * HOUR_MS, "12 hours: {granted}");
    assert_eq!(granted["name"], json!("Paddy"));
    assert!(granted.get("session").is_none() && granted.get("account").is_none(), "no session, no account ID");
    check_token(net, &granted, &shop, &login, &account)?;
    // The key trades for new tokens - of the same user, for the same website.
    let (status, again) = site(&a, &key, &shop).await?;
    assert_eq!(status, 200, "{again}");
    check_token(net, &again, &shop, &login, &account)?;
    assert_eq!(again["user"], granted["user"]);
    // "Stay logged in": 30 days.
    let (status, kept) = a.post("window", &window(&session, &shop, "shop", ENTRANCE, &device, true)).await?;
    assert_eq!(status, 200, "{kept}");
    assert!(kept["key_exp"].as_i64().unwrap_or_default() >= before + 30 * DAY_MS, "{kept}");
    let kept_key = text(&kept["key"]);

    // Attacks on the window: foreign origins and origins not in their form.
    for origin in ["https://evil.example", "https://b.tail1234.ts.net"] {
        let (status, refused) = a.post("window", &window(&session, &shop, "shop", origin, &device, false)).await?;
        assert_eq!((status, code_of(&refused)), (403, "ORIGIN_NOT_ALLOWED".into()), "{origin}: {refused}");
    }
    for origin in [
        "https://a.tail1234.ts.net/",
        "https://a.tail1234.ts.net:443",
        "https://A.tail1234.ts.net",
        "http://a.tail1234.ts.net",
        "https://a.tail1234.ts.net/bridge4/testnetz",
        "null",
        "",
    ] {
        let (status, _) = a.post("window", &window(&session, &shop, "shop", origin, &device, false)).await?;
        assert_eq!(status, 400, "{origin:?}");
    }
    let long = format!("https://{}.example", "a".repeat(220));
    assert_eq!(a.post("window", &window(&session, &shop, "shop", &long, &device, false)).await?.0, 400, "too long");
    // No consent for the blog; the name of another website; a session of no login node; a stranger's device.
    let (status, refused) = a.post("window", &window(&session, &blog, "blog", ENTRANCE, &device, false)).await?;
    assert_eq!((status, code_of(&refused)), (403, "CONSENT_NEEDED".into()), "{refused}");
    assert_eq!(a.post("window", &window(&session, &shop, "blog", ENTRANCE, &device, false)).await?.0, 400);
    let forged = forged_session(net, &account)?;
    assert_eq!(a.post("window", &window(&forged, &shop, "shop", ENTRANCE, &device, false)).await?.0, 401);
    let (status, _) = a.post("register", &a.register_body("Mallory", &stranger, &code(71)).await?).await?;
    assert_eq!(status, 200);
    assert_eq!(a.post("window", &window(&session, &shop, "shop", ENTRANCE, &stranger, false)).await?.0, 403);
    let mut odd = window(&session, &shop, "shop", ENTRANCE, &device, false);
    odd["remember"] = json!("yes");
    assert_eq!(a.post("window", &odd).await?.0, 400, "remember: true or false");

    // Attacks on the key: another app (the key stays for its own), broken, unknown.
    assert_eq!(site(&a, &key, &blog).await?.0, 401, "a key for another website");
    assert_eq!(site(&a, &key, &shop).await?.0, 200, "it still holds for its own");
    assert_eq!(site(&a, "kaputt", &shop).await?.0, 400);
    assert_eq!(site(&a, &b64(&[7u8; 32]), &shop).await?.0, 401, "unknown");

    // A node that is not the login node: no windows, no keys.
    let (_b_node, b) = copy_node(net, "b.tail1234.ts.net").await?;
    assert_eq!(b.post("window", &window(&session, &shop, "shop", ENTRANCE, &device, false)).await?.0, 403);
    assert_eq!(site(&b, &key, &shop).await?.0, 403);

    // Logging out at the page ends the key - and only that one; ending it twice is fine and tells nothing.
    let (status, ended) = a.post("site/end", &json!({"key": key})).await?;
    assert_eq!((status, ended), (200, json!({"ok": true})));
    assert_eq!(site(&a, &key, &shop).await?.0, 401, "ended");
    assert_eq!(a.post("site/end", &json!({"key": key})).await?, (200, json!({"ok": true})));
    assert_eq!(site(&a, &kept_key, &shop).await?.0, 200, "the other key stays");

    // Revoking the consent ends every key of the website.
    let prepared = a.post("revoke/prepare", &json!({"session": session, "app": shop.id().as_str()})).await?.1;
    let mut revoke = a.approval(&device, &text(&prepared["challenge"]), 0);
    revoke["session"] = json!(session);
    assert_eq!(a.post("revoke", &revoke).await?.0, 200);
    assert_eq!(site(&a, &kept_key, &shop).await?.0, 401, "consent revoked");
    a.allow(&session, shop.id().as_str(), "shop", &device).await?;
    assert_eq!(site(&a, &kept_key, &shop).await?.0, 401, "gone for good, not back with a new consent");

    // A recovery ends the keys of the old passkeys.
    let (status, granted) = a.post("window", &window(&session, &shop, "shop", ENTRANCE, &device, true)).await?;
    assert_eq!(status, 200, "{granted}");
    let before_recovery = text(&granted["key"]);
    let (status, _) = a.recover(&account, &code(70), &Passkey::new(72), &code(73)).await?;
    assert_eq!(status, 200);
    assert_eq!(site(&a, &before_recovery, &shop).await?.0, 401, "the device is no longer part of the account");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_co_host_gets_keys_only_for_the_websites_it_shows() -> TestResult {
    let apps = AppNet::new(0).await?;
    let (net, owner) = (&apps.net, apps.owner());
    let shop = Identity::generate(&mut OsRng);
    name_app(net, &owner, &shop, "shop", net.owner.id()).await?; // not hosted by the co-host
    let (pc, _) = web_host(net, "pc.tail1234.ts.net").await?;
    let markt = hosted_site(&apps, &pc, "markt").await?;
    let (_login, a) = login_node(net, "a.tail1234.ts.net", false).await?;
    let device = Passkey::new(80);
    let (status, made) = a.post("register", &a.register_body("Paddy", &device, &code(80)).await?).await?;
    assert_eq!(status, 200, "{made}");
    let session = text(&made["session"]);
    a.allow(&session, markt.id().as_str(), "markt", &device).await?;
    a.allow(&session, shop.id().as_str(), "shop", &device).await?;

    // The co-host's frame may call exactly the login node and keeps the window it opens (docs/11 §23.4).
    let headers = eventually("the co-host's frame names the login node", || async {
        let (status, headers, _) = get(&format!("{}/web/markt/", pc.url)).await?;
        let csp = header(&headers, "content-security-policy");
        if status == 200 && csp.contains("connect-src 'self' https://a.tail1234.ts.net;") {
            Ok(headers)
        } else {
            Err(format!("{status} {csp}"))
        }
    })
    .await?;
    assert_eq!(header(&headers, "cross-origin-opener-policy"), "same-origin-allow-popups");

    // The co-host's page gets a key for its own website (the login node checks the version through its reader) ...
    let granted = eventually("the login node sees the co-host's version", || async {
        match a.post("window", &window(&session, &markt, "markt", COHOST, &device, false)).await? {
            (200, answer) => Ok(answer),
            other => Err(format!("{other:?}")),
        }
    })
    .await?;
    let key = text(&granted["key"]);
    assert_eq!(site(&a, &key, &markt).await?.0, 200);
    // ... but not for a website it does not host - the login node's own entrance origin may.
    let (status, refused) = a.post("window", &window(&session, &shop, "shop", COHOST, &device, false)).await?;
    assert_eq!((status, code_of(&refused)), (403, "ORIGIN_NOT_ALLOWED".into()), "{refused}");
    assert_eq!(a.post("window", &window(&session, &shop, "shop", ENTRANCE, &device, false)).await?.0, 200);

    // The owner lets only level 3 show websites: the co-host's key ends, a new one is refused.
    public_level(&apps, Some(3)).await?;
    eventually("the co-host's key ends", || async {
        match site(&a, &key, &markt).await?.0 {
            401 => Ok(()),
            other => Err(format!("status {other}")),
        }
    })
    .await?;
    let (status, refused) = a.post("window", &window(&session, &markt, "markt", COHOST, &device, false)).await?;
    assert_eq!((status, code_of(&refused)), (403, "ORIGIN_NOT_ALLOWED".into()), "{refused}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_bridge_browser_gets_a_key_when_a_sealed_node_of_its_pc_vouches() -> TestResult {
    let apps = AppNet::new(0).await?;
    let (net, owner) = (&apps.net, apps.owner());
    let (shop, blog) = (Identity::generate(&mut OsRng), Identity::generate(&mut OsRng));
    name_app(net, &owner, &shop, "shop", net.owner.id()).await?;
    name_app(net, &owner, &blog, "blog", net.owner.id()).await?;
    let (login, a) = login_node(net, "a.tail1234.ts.net", false).await?;
    let device = Passkey::new(90);
    let (status, made) = a.post("register", &a.register_body("Paddy", &device, &code(90)).await?).await?;
    assert_eq!(status, 200, "{made}");
    let (account, session) = (text(&made["account"]), text(&made["session"]));
    a.allow(&session, shop.id().as_str(), "shop", &device).await?;
    let aud = login.id();

    // The PC's node, sealed at level 1, and one of the same network without a seal.
    let (pc, _) = node_with_address(net, "pc.tail1234.ts.net", false).await?;
    let (sealed, _) = net.admin.seal(&pc.url, &pc.id(), 1, Services::NONE).await?;
    let (unsealed, _) = node_with_address(net, "x.tail1234.ts.net", false).await?;
    let (pc_key, unsealed_key) = (node_key(&pc)?, node_key(&unsealed)?);

    // The page on the PC gets a key and a token that holds, once the login node sees the seal.
    let granted = eventually("the login node sees the seal", || async {
        let via = vouch(&pc_key, &aud, &shop, BROWSER)?;
        match a.post("window", &browser(&session, &shop, BROWSER, &device, via)).await? {
            (200, answer) => Ok(answer),
            other => Err(format!("{other:?}")),
        }
    })
    .await?;
    check_token(net, &granted, &shop, &login, &account)?;
    let key = text(&granted["key"]);
    assert_eq!(site(&a, &key, &shop).await?.0, 200);
    // `localhost` is this PC too.
    let local = "http://localhost:7390";
    let via = vouch(&pc_key, &aud, &shop, local)?;
    assert_eq!(a.post("window", &browser(&session, &shop, local, &device, via)).await?.0, 200);

    // Attack: without a vouch the PC's page is on no card.
    let (status, refused) = a.post("window", &window(&session, &shop, "shop", local, &device, false)).await?;
    assert_eq!((status, code_of(&refused)), (403, "ORIGIN_NOT_ALLOWED".into()), "{refused}");
    assert_eq!(a.post("window", &window(&session, &shop, "shop", BROWSER, &device, false)).await?.0, 400);
    // Attack: used twice.
    let via = vouch(&pc_key, &aud, &shop, BROWSER)?;
    assert_eq!(a.post("window", &browser(&session, &shop, BROWSER, &device, via.clone())).await?.0, 200);
    let (status, refused) = a.post("window", &browser(&session, &shop, BROWSER, &device, via)).await?;
    assert_eq!(status, 409, "once: {refused}");
    // Attacks that the login node refuses as "this page may not use the login".
    let now = now_ms();
    let body = |app: &Identity, origin: &str| json!({"app": app.id().as_str(), "origin": origin});
    let mut broken = vouch(&pc_key, &aud, &shop, BROWSER)?;
    broken["n"] = json!(b64(&[9u8; 16]));
    let refused_vouches = [
        ("for another node", signed(&pc_key, &pc.id(), VIA_OP, body(&shop, BROWSER), now)?),
        ("for another app", signed(&pc_key, &aud, VIA_OP, body(&blog, BROWSER), now)?),
        ("for another origin", signed(&pc_key, &aud, VIA_OP, body(&shop, "http://127.0.0.1:7391"), now)?),
        ("another operation", signed(&pc_key, &aud, "hosting", body(&shop, BROWSER), now)?),
        (
            "more in the body",
            signed(&pc_key, &aud, VIA_OP, json!({"app": shop.id().as_str(), "origin": BROWSER, "x": 1}), now)?,
        ),
        ("too old", signed(&pc_key, &aud, VIA_OP, body(&shop, BROWSER), now - VIA_MS - 60_000)?),
        ("from the future", signed(&pc_key, &aud, VIA_OP, body(&shop, BROWSER), now + 10 * 60_000)?),
        ("a node without a seal", vouch(&unsealed_key, &aud, &shop, BROWSER)?),
        ("a stranger's key", vouch(&Identity::generate(&mut OsRng), &aud, &shop, BROWSER)?),
        ("a broken signature", broken),
    ];
    for (what, via) in refused_vouches {
        let (status, refused) = a.post("window", &browser(&session, &shop, BROWSER, &device, via)).await?;
        assert_eq!((status, code_of(&refused)), (403, "ORIGIN_NOT_ALLOWED".into()), "{what}: {refused}");
    }
    // Attacks on the form: a vouch for a page on the Internet, or not a request at all.
    let via = vouch(&pc_key, &aud, &shop, ENTRANCE)?;
    assert_eq!(a.post("window", &browser(&session, &shop, ENTRANCE, &device, via)).await?.0, 400, "Internet");
    for via in [json!("x"), json!(null), json!({"v": 4})] {
        assert_eq!(a.post("window", &browser(&session, &shop, BROWSER, &device, via.clone())).await?.0, 400, "{via}");
    }

    // A vouch is used up only by a key: asked before the consent, it still works after "Allow".
    let via = vouch(&pc_key, &aud, &blog, BROWSER)?;
    let mut asked = browser(&session, &blog, BROWSER, &device, via);
    asked["name"] = json!("blog");
    let (status, refused) = a.post("window", &asked).await?;
    assert_eq!((status, code_of(&refused)), (403, "CONSENT_NEEDED".into()), "{refused}");
    a.allow(&session, blog.id().as_str(), "blog", &device).await?;
    assert_eq!(a.post("window", &asked).await?.0, 200, "the same vouch after the consent");

    // The voucher's seal revoked: its key ends, and it vouches no more.
    let hash = b64_fixed::<32>(&sealed.hash(), "seal").map_err(e)?;
    net.admin.revoke(RevokeTarget::Statement(hash), "Test").await?;
    eventually("the key ends with the seal", || async {
        match site(&a, &key, &shop).await?.0 {
            401 => Ok(()),
            other => Err(format!("status {other}")),
        }
    })
    .await?;
    let via = vouch(&pc_key, &aud, &shop, BROWSER)?;
    let (status, refused) = a.post("window", &browser(&session, &shop, BROWSER, &device, via)).await?;
    assert_eq!((status, code_of(&refused)), (403, "ORIGIN_NOT_ALLOWED".into()), "{refused}");

    // A banned voucher: its seal (and card) stay in the log, but it counts no more - the key ends, no new vouch.
    let (other, _) = node_with_address(net, "y.tail1234.ts.net", false).await?;
    net.admin.seal(&other.url, &other.id(), 1, Services::NONE).await?;
    let other_key = node_key(&other)?;
    let granted = eventually("the login node sees the second seal", || async {
        let via = vouch(&other_key, &aud, &shop, BROWSER)?;
        match a.post("window", &browser(&session, &shop, BROWSER, &device, via)).await? {
            (200, answer) => Ok(answer),
            other => Err(format!("{other:?}")),
        }
    })
    .await?;
    let key = text(&granted["key"]);
    net.admin.ban(other.id(), 1, "Test").await?;
    eventually("the key ends with the ban", || async {
        match site(&a, &key, &shop).await?.0 {
            401 => Ok(()),
            other => Err(format!("status {other}")),
        }
    })
    .await?;
    let via = vouch(&other_key, &aud, &shop, BROWSER)?;
    let (status, refused) = a.post("window", &browser(&session, &shop, BROWSER, &device, via)).await?;
    assert_eq!((status, code_of(&refused)), (403, "ORIGIN_NOT_ALLOWED".into()), "banned: {refused}");
    Ok(())
}
