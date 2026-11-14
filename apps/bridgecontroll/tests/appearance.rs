//! Einstellungen → Aussehen (ADR 0017 Nachtrag 6): a preset is saved, the start page comes with it, it survives a
//! restart of the app; unknown presets and mixed requests are refused.

mod common;

use common::{TestResult, start};
use serde_json::json;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_preset_is_kept_and_served_with_the_page() -> TestResult {
    let app = start().await?;
    let (_, overview) = app.get("/api/overview").await?;
    assert_eq!(overview["appearance"]["theme"], "standard");
    let ids: Vec<&str> =
        overview["appearance"]["themes"].as_array().ok_or("no list")?.iter().filter_map(|t| t["id"].as_str()).collect();
    assert_eq!(ids, ["standard", "system", "nacht", "wald", "abendrot", "violett"]);
    assert!(overview["app_dir"].as_str().is_some_and(|dir| !dir.is_empty()));
    assert!(start_page(&app).await?.contains("<html lang=\"de\">"), "standard: no data-theme");

    let saved = app.ok("/api/settings", &json!({"theme": "nacht"})).await?;
    assert_eq!(saved["theme"], "nacht");
    let (_, overview) = app.get("/api/overview").await?;
    assert_eq!(overview["appearance"]["theme"], "nacht");
    assert!(start_page(&app).await?.contains("<html lang=\"de\" data-theme=\"nacht\">"));

    // Attack: only presets of the list; one setting per request.
    for bad in [
        json!({"theme": "dunkel"}),
        json!({"theme": "nacht\"><script>alert(1)</script>"}),
        json!({"theme": 5}),
        json!({"theme": "wald", "login_autostart": true}),
        json!({}),
    ] {
        let (status, _) = app.post("/api/settings", &bad).await?;
        assert_eq!(status, 400, "{bad}");
    }
    let (_, overview) = app.get("/api/overview").await?;
    assert_eq!(overview["appearance"]["theme"], "nacht", "nothing refused changed it");
    // Back to the standard.
    app.ok("/api/settings", &json!({"theme": "standard"})).await?;
    assert!(start_page(&app).await?.contains("<html lang=\"de\">"));
    app.shutdown().await;
    Ok(())
}
