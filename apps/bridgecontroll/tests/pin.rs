//! The Bridge PIN in BridgeControll (docs/11 §27.7): without a PIN everything as before; with one, admin actions answer
//! `423` until unlocked; lock, change, remove, "Forgot PIN" with the 24 words; the owner backup waits while locked;
//! wrong PINs make it wait. (A key whose time is up is dropped - the unit tests of `pin` count that time.)

use crate::common;

use common::{TestApp, TestResult, start, wait_for};
use serde_json::{Value, json};

async fn pin_state(app: &TestApp, owner: &str) -> Result<Value, String> {
    let (status, dash) = app.get(&format!("/api/nodes/{owner}/dashboard")).await?;
    if status != 200 {
        return Err(format!("dashboard {status}: {dash}"));
    }
    Ok(dash["pin"].clone())
}

/// An admin action: a new invitation (`200`, or `423` while locked).
async fn invite(app: &TestApp, owner: &str) -> Result<(u16, Value), String> {
    app.post(&format!("/api/nodes/{owner}/invite"), &json!({"uses": 1, "days": 1})).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admin_key_is_locked_with_a_bridge_pin() -> TestResult {
    let app = start().await?;
    let (owner, _, words) = app.create_net_words("Testnetz", "invite").await?;
    wait_for(30, "owner ready", || async {
        let row = app.row(&owner).await?;
        Ok((row["run"]["state"] == "ready" && row["net"]["witnessed"] == true).then_some(()))
    })
    .await?;
    let base = format!("/api/nodes/{owner}");

    // Without a PIN: as before.
    let state = pin_state(&app, &owner).await?;
    assert_eq!(
        (state["set"].clone(), state["unlocked"].clone(), state["minutes"].clone()),
        (json!(false), json!(false), json!(15))
    );
    assert_eq!(invite(&app, &owner).await?.0, 200);
    let (status, answer) = app.post(&format!("{base}/pin-unlock"), &json!({"pin": "tulpe-77"})).await?;
    assert_eq!(status, 400, "nothing to unlock: {answer}");

    // Weak PINs are refused; a good one locks the key and leaves it open for now.
    for weak in ["12345", "123456", "aaaaaaa", "987654"] {
        let (status, answer) = app.post(&format!("{base}/pin-set"), &json!({"pin": weak})).await?;
        assert_eq!(status, 400, "{weak}: {answer}");
    }
    let set = app.ok(&format!("{base}/pin-set"), &json!({"pin": "tulpe-77"})).await?;
    assert_eq!((set["pin"]["set"].clone(), set["pin"]["unlocked"].clone()), (json!(true), json!(true)), "{set}");
    assert_eq!(invite(&app, &owner).await?.0, 200, "unlocked: admin actions work");

    // Locked: 423 with the node; the backup waits and says why.
    app.ok(&format!("{base}/pin-lock"), &json!({})).await?;
    assert_eq!(pin_state(&app, &owner).await?["unlocked"], false);
    let (status, answer) = invite(&app, &owner).await?;
    assert_eq!(status, 423, "{answer}");
    assert_eq!(answer["pin"], json!(owner));
    assert!(answer["error"].as_str().is_some_and(|text| !text.contains("[[")), "no marker in the text: {answer}");
    let (status, _) = app.post(&format!("{base}/backup"), &json!({})).await?;
    assert_eq!(status, 423);
    // Reading: the dashboard and the websites list need no key; the reports do (the screens offer "Unlock").
    let (status, _) = app.get(&format!("{base}/net-sites")).await?;
    assert_eq!(status, 200);
    let (status, answer) = app.get(&format!("{base}/reports")).await?;
    assert!(status == 423 && answer["pin"] == json!(owner), "{status} {answer}");
    let (_, dash) = app.get(&format!("{base}/dashboard")).await?;
    assert_eq!(dash["backup"]["error"], json!("Waiting for your Bridge PIN."), "{}", dash["backup"]);

    // Unlock: wrong PIN, then the right one; the action and the backup go.
    let (status, answer) = app.post(&format!("{base}/pin-unlock"), &json!({"pin": "tulpe-78"})).await?;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(answer["error"], json!("Wrong PIN."));
    let unlocked = app.ok(&format!("{base}/pin-unlock"), &json!({"pin": "tulpe-77"})).await?;
    assert!(unlocked["pin"]["unlocked"] == true && unlocked["pin"]["until"].as_u64().is_some(), "{unlocked}");
    assert_eq!(invite(&app, &owner).await?.0, 200);
    let saved = app.ok(&format!("{base}/backup"), &json!({})).await?;
    assert!(saved["at"].as_i64().is_some(), "{saved}");

    // "Lock after": only the choices; saved for the next start.
    let (status, _) = app.post("/api/pin/minutes", &json!({"minutes": 7})).await?;
    assert_eq!(status, 400);
    app.ok("/api/pin/minutes", &json!({"minutes": 60})).await?;
    assert_eq!(pin_state(&app, &owner).await?["minutes"], 60);
    let saved = std::fs::read_to_string(app.dir.path().join("app").join("pin.json")).map_err(|e| e.to_string())?;
    assert!(saved.contains("60"), "{saved}");

    // Change: needs the PIN of now.
    let (status, _) = app.post(&format!("{base}/pin-set"), &json!({"pin": "rose-2024x", "old": "falsch-99"})).await?;
    assert_eq!(status, 400);
    let (status, _) = app.post(&format!("{base}/pin-set"), &json!({"pin": "rose-2024x"})).await?;
    assert_eq!(status, 400, "no old PIN");
    app.ok(&format!("{base}/pin-set"), &json!({"pin": "rose-2024x", "old": "tulpe-77"})).await?;
    app.ok(&format!("{base}/pin-lock"), &json!({})).await?;
    let (status, _) = app.post(&format!("{base}/pin-unlock"), &json!({"pin": "tulpe-77"})).await?;
    assert_eq!(status, 400, "the old PIN no longer opens it");

    // Forgot PIN: the 24 words (wrong words refused) set a new one and unlock.
    let (status, _) =
        app.post(&format!("{base}/pin-forgot"), &json!({"words": "eins zwei drei", "pin": "neu-pin-99"})).await?;
    assert_eq!(status, 400);
    let forgot = app.ok(&format!("{base}/pin-forgot"), &json!({"words": words.join(" "), "pin": "neu-pin-99"})).await?;
    assert_eq!(forgot["pin"]["unlocked"], true, "{forgot}");
    app.ok(&format!("{base}/pin-lock"), &json!({})).await?;
    app.ok(&format!("{base}/pin-unlock"), &json!({"pin": "neu-pin-99"})).await?;

    // Remove: with the PIN; then admin actions work while "locked".
    let (status, _) = app.post(&format!("{base}/pin-remove"), &json!({"pin": "rose-2024x"})).await?;
    assert_eq!(status, 400);
    app.ok(&format!("{base}/pin-remove"), &json!({"pin": "neu-pin-99"})).await?;
    app.ok(&format!("{base}/pin-lock"), &json!({})).await?;
    assert_eq!(pin_state(&app, &owner).await?["set"], false);
    assert_eq!(invite(&app, &owner).await?.0, 200);

    // Wrong PINs: four are free, the fifth makes it wait - then even the right PIN is not checked.
    app.ok(&format!("{base}/pin-set"), &json!({"pin": "tulpe-77"})).await?;
    app.ok(&format!("{base}/pin-lock"), &json!({})).await?;
    for round in 1..=5 {
        let (status, answer) =
            app.post(&format!("{base}/pin-unlock"), &json!({"pin": format!("falsch-{round}")})).await?;
        assert_eq!(status, 400, "{answer}");
        let text = answer["error"].as_str().unwrap_or_default();
        assert_eq!(text.contains("wait"), round == 5, "try {round}: {text}");
    }
    let (status, answer) = app.post(&format!("{base}/pin-unlock"), &json!({"pin": "tulpe-77"})).await?;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["error"].as_str().is_some_and(|text| text.contains("Wait")), "{answer}");
    let wait = pin_state(&app, &owner).await?["wait"].as_u64().ok_or("no wait")?;
    assert!((20..=30).contains(&wait) && wait % 5 == 0, "seconds, in steps of 5: {wait}");
    assert_eq!(invite(&app, &owner).await?.0, 423, "still locked");

    // Not an owner node, not a node: refused.
    let (status, _) = app.post("/api/nodes/nichtda1/pin-unlock", &json!({"pin": "tulpe-77"})).await?;
    assert!(status == 400 || status == 404, "{status}");
    app.shutdown().await;
    Ok(())
}
