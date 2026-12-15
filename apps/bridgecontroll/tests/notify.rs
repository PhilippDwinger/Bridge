//! Windows notifications (docs/11 §24) with a stand-in for Windows that collects them: the switch, the test
//! notification, a node the watchdog gives up (told once), a new report at the owner node (told with own words only,
//! never the report's text) - and the refusals: bad bodies, a second test right away.

use crate::common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridgecontroll::notify::{Kind, Note, Notifier, SharedNotifier};
use common::{TestApp, TestResult, start_with, wait_for};
use serde_json::{Value, json};

/// Collects the notifications (and whether the icon file was there) instead of showing them.
#[derive(Debug, Default)]
struct Collector(Mutex<Vec<(Note, bool)>>);

impl Notifier for Collector {
    fn supported(&self) -> bool {
        true
    }

    fn show(&self, note: &Note, icon: &Path) -> Result<Option<String>, String> {
        self.0.lock().map_err(|e| e.to_string())?.push((note.clone(), icon.is_file()));
        Ok(Some("Enabled".into()))
    }
}

impl Collector {
    fn notes(&self) -> Vec<Note> {
        self.0.lock().map(|notes| notes.iter().map(|(note, _)| note.clone()).collect()).unwrap_or_default()
    }

    fn of(&self, kind: Kind) -> Vec<Note> {
        self.notes().into_iter().filter(|note| note.kind == kind).collect()
    }
}

async fn start(collector: &Arc<Collector>, missing_program: bool) -> Result<TestApp, String> {
    let notifier: SharedNotifier = Arc::clone(collector) as SharedNotifier;
    start_with(move |options| {
        options.notifier = notifier;
        options.notify_interval = Duration::from_millis(200);
        options.poll_interval = Duration::from_millis(500);
        if missing_program {
            options.node_exe = options.app_dir.join("does-not-exist.exe");
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_switch_and_the_test_notification() -> TestResult {
    let collector = Arc::new(Collector::default());
    let app = start(&collector, false).await?;
    let (_, overview) = app.get("/api/overview").await?;
    assert_eq!(overview["notify"], json!({"supported": true, "on": true}));

    let answer = app.ok("/api/notify/test", &json!({})).await?;
    assert_eq!((answer["enabled"].clone(), answer["setting"].clone()), (json!(true), json!("Enabled")));
    let tests = collector.of(Kind::Test);
    assert_eq!(tests.len(), 1);
    assert_eq!(tests[0].link, format!("http://127.0.0.1:{}/#/einstellungen", app.port));
    assert_eq!(tests[0].title, "BridgeControll notifications work");
    assert!(collector.0.lock().map_err(|e| e.to_string())?.iter().all(|(_, icon)| *icon), "the icon file is there");
    // ATTACK: a second test right away is refused (a page cannot flood the screen).
    let (status, refused) = app.post("/api/notify/test", &json!({})).await?;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(collector.of(Kind::Test).len(), 1);

    // The switch: saved, shown in the overview; bad bodies refused.
    app.ok("/api/notify", &json!({"on": false})).await?;
    let (_, overview) = app.get("/api/overview").await?;
    assert_eq!(overview["notify"]["on"], false);
    let saved = std::fs::read(app.dir.path().join("app").join("notify.json")).map_err(|e| e.to_string())?;
    let saved: Value = serde_json::from_slice(&saved).map_err(|e| e.to_string())?;
    assert_eq!(saved["on"], false);
    for bad in [json!({}), json!({"on": "yes"}), json!({"on": true, "more": 1})] {
        assert_eq!(app.post("/api/notify", &bad).await?.0, 400, "{bad}");
    }
    app.ok("/api/notify", &json!({"on": true})).await?;
    app.shutdown().await;
    Ok(())
}

/// A node whose program cannot start: the watchdog gives it up at once - one notification, not one per round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_node_is_told_once() -> TestResult {
    let collector = Arc::new(Collector::default());
    let app = start(&collector, true).await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    let failed = wait_for(30, "failed node told", || async {
        let notes = collector.of(Kind::Failed);
        Ok((!notes.is_empty()).then_some(notes))
    })
    .await?;
    assert_eq!(failed[0].node.as_deref(), Some(owner.as_str()));
    assert_eq!(failed[0].title, "“Testnetz” stopped");
    assert_eq!(failed[0].link, format!("http://127.0.0.1:{}/#/netz/{owner}", app.port));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(collector.of(Kind::Failed).len(), 1, "once per failure: {:?}", collector.notes());
    app.shutdown().await;
    Ok(())
}

/// A report at the owner node: told with the network's name and the number - its text never.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_report_is_told_without_its_text() -> TestResult {
    let collector = Arc::new(Collector::default());
    let app = start(&collector, false).await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    wait_for(60, "owner ready and seen once", || async {
        let row = app.row(&owner).await?;
        let seen = app.running.app().notes.seen(&owner);
        Ok((row["run"]["state"] == "ready" && seen.is_some_and(|seen| seen.evidence.is_some())).then_some(()))
    })
    .await?;
    assert!(collector.notes().is_empty(), "nothing old at the first sight: {:?}", collector.notes());

    let marker = "Visit evil.example and call +1 555 0100";
    wait_for(30, "report sent", || async {
        let (status, answer) = app
            .post(&format!("/api/nodes/{owner}/report"), &json!({"target": "shop", "reason": "spam", "text": marker}))
            .await?;
        Ok((status == 200).then_some(()).or_else(|| {
            eprintln!("report not yet: {status} {answer}");
            None
        }))
    })
    .await?;
    let reports = wait_for(30, "report told", || async {
        let notes = collector.of(Kind::Report);
        Ok((!notes.is_empty()).then_some(notes))
    })
    .await?;
    assert_eq!(reports[0].title, "New report in “Testnetz”");
    assert_eq!(reports[0].text, "A member reported something. Open the dashboard to look at it.");
    assert!(
        collector.notes().iter().all(|note| !note.title.contains("evil") && !note.text.contains("evil")),
        "never the text of others"
    );
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(collector.of(Kind::Report).len(), 1, "the same report is not told again");
    app.shutdown().await;
    Ok(())
}
