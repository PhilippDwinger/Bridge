//! Design packages (docs/14, ADR 0035), stage 2: the built-in packages, switching with "Keep this design?", the
//! ways back to Standard (hotkey route, start menu launch), motion, the served CSS - and the attacks on them.

use crate::common;

use common::{TestResult, raw, start, status_of};
use serde_json::{Value, json};

async fn start_page(app: &common::TestApp) -> Result<String, String> {
    let answer = app
        .http
        .get(format!("{}/", app.base()))
        .header("cookie", &app.cookie)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    answer.text().await.map_err(|e| e.to_string())
}

async fn css(app: &common::TestApp, path: &str, cookie: bool) -> Result<(u16, String, String), String> {
    let mut request = app.http.get(format!("{}{path}", app.base()));
    if cookie {
        request = request.header("cookie", &app.cookie);
    }
    let answer = request.send().await.map_err(|e| e.to_string())?;
    let status = answer.status().as_u16();
    let kind = answer.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    Ok((status, kind, answer.text().await.map_err(|e| e.to_string())?))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_design_is_switched_kept_and_served() -> TestResult {
    let app = start().await?;
    let (status, look) = app.get("/api/designs").await?;
    assert_eq!(status, 200);
    assert_eq!(look["design"], "standard");
    assert_eq!(look["motion"], "auto", "the default follows Windows");
    let ids: Vec<&str> = look["designs"].as_array().ok_or("no list")?.iter().filter_map(|d| d["id"].as_str()).collect();
    assert_eq!(
        ids,
        [
            "standard",
            "signature",
            "system",
            "nacht",
            "wald",
            "abendrot",
            "violett",
            "grove-lichtung",
            "grove-morgentau",
            "grove-herbstlaub",
            "grove-jazzkeller",
            "grove-moos",
            "grove-mondfrost",
            "grove-abendrot",
            "grove-tagebuch",
            "grove-ruhe",
        ]
    );
    // A family (docs/14 §4.2): the Grove styles say so, with the family's name; the others have none.
    for design in look["designs"].as_array().ok_or("no list")? {
        let grove = design["id"].as_str().is_some_and(|id| id.starts_with("grove-"));
        assert_eq!(design["family"].as_str(), grove.then_some("grove"), "{design}");
        assert_eq!(design["family_name"].as_str(), grove.then_some("Grove"), "{design}");
    }
    assert!(start_page(&app).await?.contains("<html lang=\"en\" data-design=\"standard\" data-motion=\"auto\">"));

    // Standard: the loader brings the safeguards and Standard, no package file.
    let (status, kind, loader) = css(&app, "/designs/look.css", true).await?;
    assert_eq!((status, kind.as_str()), (200, "text/css; charset=utf-8"));
    assert!(loader.starts_with("@layer bridge-lock, standard, design;"), "{loader}");
    assert!(loader.contains("@import url(\"/ui/lock.css\") layer(bridge-lock);"));
    assert!(!loader.contains("layer(design)"));

    // Another design: the countdown starts, the page and the loader carry it.
    let state = app.ok("/api/designs/use", &json!({"design": "nacht"})).await?;
    assert_eq!(state["design"], "nacht");
    assert_eq!(state["pending"]["previous"], "standard");
    assert!(state["pending"]["left_ms"].as_i64().is_some_and(|left| left > 10_000 && left <= 15_000));
    assert!(start_page(&app).await?.contains("data-design=\"nacht\""));
    let (_, _, loader) = css(&app, "/designs/look.css", true).await?;
    let tokens = loader
        .lines()
        .find_map(|line| line.strip_prefix("@import url(\"").and_then(|rest| rest.split_once("\") layer(design);")))
        .map(|(path, _)| path.to_owned())
        .ok_or("no package tokens in the loader")?;
    assert!(tokens.starts_with("/designs/nacht/") && tokens.ends_with("/tokens.css"), "{tokens}");
    let (status, kind, body) = css(&app, &tokens, true).await?;
    assert_eq!((status, kind.as_str()), (200, "text/css; charset=utf-8"));
    assert!(body.contains("--bg"));
    // "Keep": the countdown ends, the design stays.
    let kept = app.ok("/api/designs/keep", &json!({})).await?;
    assert_eq!((kept["design"].as_str(), kept["pending"].is_null()), (Some("nacht"), true));
    let (status, _) = app.post("/api/designs/keep", &json!({})).await?;
    assert_eq!(status, 400, "nothing left to keep");

    // A second switch without "Keep": "Go back" brings the kept one back, with a notice.
    app.ok("/api/designs/use", &json!({"design": "wald"})).await?;
    let back = app.ok("/api/designs/revert", &json!({})).await?;
    assert_eq!(back["design"], "nacht");
    assert!(back["notice"]["text"].as_str().is_some_and(|text| text.contains("Night")), "{back}");

    // Motion: one of the four values.
    let state = app.ok("/api/designs/motion", &json!({"motion": "subtle"})).await?;
    assert_eq!(state["motion"], "subtle");
    assert!(start_page(&app).await?.contains("data-motion=\"subtle\""));

    // The hotkey route: Standard at once, no countdown.
    let state = app.ok("/api/designs/standard", &json!({"reason": "hotkey"})).await?;
    assert_eq!((state["design"].as_str(), state["pending"].is_null()), (Some("standard"), true));
    assert!(state["notice"]["text"].is_string());
    app.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn designs_refuse_what_is_not_theirs() -> TestResult {
    let app = start().await?;
    // Attack: only ids of the list, only known values, nothing that ends up in the page or a path.
    for bad in [
        json!({"design": "dunkel"}),
        json!({"design": "nacht\"><script>alert(1)</script>"}),
        json!({"design": "../nacht"}),
        json!({"design": 5}),
        json!({}),
    ] {
        let (status, _) = app.post("/api/designs/use", &bad).await?;
        assert_eq!(status, 400, "{bad}");
    }
    for bad in [json!({"motion": "fast"}), json!({"motion": ["off"]}), json!({})] {
        let (status, _) = app.post("/api/designs/motion", &bad).await?;
        assert_eq!(status, 400, "{bad}");
    }
    // A page may only say "hotkey" or "hidden" - the start menu way needs the launch proof.
    for bad in [json!({"reason": "menu"}), json!({"reason": "flag"}), json!({})] {
        let (status, _) = app.post("/api/designs/standard", &bad).await?;
        assert_eq!(status, 400, "{bad}");
    }
    let (status, _) = app.post("/api/designs/delete", &json!({})).await?;
    assert_eq!(status, 404);
    // The old way through the settings is gone.
    for bad in [json!({"theme": "nacht"}), json!({"theme": "nacht", "login_autostart": true})] {
        let (status, _) = app.post("/api/settings", &bad).await?;
        assert_eq!(status, 400, "{bad}");
    }
    let (_, look) = app.get("/api/designs").await?;
    assert_eq!((look["design"].as_str(), look["motion"].as_str()), (Some("standard"), Some("auto")), "nothing changed");
    // The CSS only with a session, only at its exact paths.
    let (status, _, _) = css(&app, "/designs/look.css", false).await?;
    assert_eq!(status, 401);
    for path in [
        "/designs/nacht/tokens.css",
        "/designs/nacht/00000000/tokens.css",
        "/designs/nacht/../standard/design.json",
        "/designs/nacht/x/design.json",
        "/designs/look.css.map",
    ] {
        let (status, _, _) = css(&app, path, true).await?;
        assert_eq!(status, 404, "{path}");
    }
    app.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_start_menu_way_switches_a_running_app_to_standard() -> TestResult {
    let app = start().await?;
    app.ok("/api/designs/use", &json!({"design": "violett"})).await?;
    app.ok("/api/designs/keep", &json!({})).await?;
    let instance = std::fs::read_to_string(app.dir.path().join("app").join(bridgecontroll::INSTANCE_FILE))
        .map_err(|e| e.to_string())?;
    let key = serde_json::from_str::<Value>(&instance).map_err(|e| e.to_string())?["key"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let host = format!("127.0.0.1:{}", app.port);
    let launch = |want: &str, nonce: &str, proof: &str| {
        format!(
            "POST /api/launch HTTP/1.1\r\nHost: {host}\r\nX-Launch-Want: {want}\r\nX-Launch-Nonce: {nonce}\r\n\
             X-Launch-Proof: {proof}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    };
    // Attack: a login proof is no standard proof (own domain), an unknown wish is refused - the design stays.
    let nonce = bridgecontroll::http::random_token();
    let login_proof = bridgecontroll::http::launch_proof(&key, &nonce).unwrap_or_default();
    assert_eq!(status_of(&raw(app.port, &launch("standard", &nonce, &login_proof)).await?), 401);
    let other = bridgecontroll::http::launch_proof_standard("another key", &nonce).unwrap_or_default();
    assert_eq!(status_of(&raw(app.port, &launch("standard", &nonce, &other)).await?), 401);
    let proof = bridgecontroll::http::launch_proof_standard(&key, &nonce).unwrap_or_default();
    assert_eq!(status_of(&raw(app.port, &launch("admin", &nonce, &proof)).await?), 400);
    assert_eq!(app.get("/api/designs/state").await?.1["design"], "violett");
    // The real second start with --standard: Standard, and a working login link.
    let url = bridgecontroll::running_instance(&app.dir.path().join("app"), bridgecontroll::Want::Standard)
        .await
        .ok_or("no login from the instance")?;
    let state = app.get("/api/designs/state").await?.1;
    assert_eq!(state["design"], "standard");
    assert!(state["notice"]["text"].is_string(), "the system layer says why");
    let login = app.http.get(&url).send().await.map_err(|e| e.to_string())?;
    assert_eq!(login.status().as_u16(), 200);
    app.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_system_layer_files_are_built_in() -> TestResult {
    let app = start().await?;
    let page = start_page(&app).await?;
    // The page loads the loader instead of the single stylesheets, the system layer before the screens.
    assert!(page.contains("<link rel=\"stylesheet\" id=\"bc-look\" href=\"/designs/look.css\">"));
    assert!(!page.contains("/design/tokens.css"));
    let order: Vec<usize> = ["/ui/texts.js", "/ui/danger.js", "/ui/motion.js", "/ui/system.js", "/ui/app.js"]
        .iter()
        .map(|script| page.find(script).unwrap_or(usize::MAX))
        .collect();
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]) && order[4] < usize::MAX, "{order:?}");
    for (path, start) in [
        ("/ui/danger.js", "window.BridgeDanger = Object.freeze({"),
        ("/ui/lock.css", ""),
        ("/ui/system.css", ""),
        ("/ui/system.js", ""),
        ("/ui/motion.js", ""),
    ] {
        let (status, _, body) = css(&app, path, true).await?;
        assert_eq!(status, 200, "{path}");
        assert!(body.starts_with(start), "{path}");
    }
    // The fonts of the system layer also before the login (the page head links them).
    let (status, _, _) = css(&app, "/ui/system-fonts.css", false).await?;
    assert_eq!(status, 200);
    app.shutdown().await;
    Ok(())
}
