//! The tray icon (docs/11 §26) with a stand-in for Windows: the icon's clicks come as lines. "Open" opens a working
//! login link (at most once in 2 s), "Standard design" switches back to Standard, "Quit" ends the app and the icon
//! goes; a process that ends by itself is started again. Attack: other words, a command at the end of an endless
//! line - nothing happens.

use crate::common;

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridgecontroll::tray::{Labels, Shown, Tray};
use common::{TestResult, start_with, wait_for};
use serde_json::json;
use tokio::io::{AsyncWriteExt as _, DuplexStream};

/// Hands out a pipe per shown icon (the test writes the clicks) and collects the opened links.
#[derive(Debug, Default)]
struct StandIn {
    shown: AtomicUsize,
    clicks: tokio::sync::Mutex<Option<DuplexStream>>,
    gone: Arc<AtomicBool>,
    icon_there: AtomicBool,
    labels: Mutex<Option<Labels>>,
    links: Mutex<Vec<String>>,
}

/// Set when the app lets go of the icon.
struct Keep(Arc<AtomicBool>);

impl Drop for Keep {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Tray for StandIn {
    fn show(&self, icon: &Path, labels: &Labels) -> std::io::Result<Shown> {
        let (ours, theirs) = tokio::io::duplex(1024);
        *self.clicks.try_lock().map_err(std::io::Error::other)? = Some(ours);
        self.icon_there.store(icon.is_file(), Ordering::SeqCst);
        *self.labels.lock().map_err(|e| std::io::Error::other(e.to_string()))? = Some(labels.clone());
        self.gone.store(false, Ordering::SeqCst);
        self.shown.fetch_add(1, Ordering::SeqCst);
        Ok(Shown { clicks: Box::new(theirs), keep: Box::new(Keep(Arc::clone(&self.gone))) })
    }

    fn open(&self, _app_dir: &Path, link: &str) -> Result<(), String> {
        self.links.lock().map_err(|e| e.to_string())?.push(link.to_owned());
        Ok(())
    }
}

impl StandIn {
    async fn click(&self, text: &str) -> Result<(), String> {
        let mut clicks = self.clicks.lock().await;
        let pipe = clicks.as_mut().ok_or("no icon shown")?;
        pipe.write_all(text.as_bytes()).await.map_err(|e| e.to_string())
    }

    fn links(&self) -> Vec<String> {
        self.links.lock().map(|links| links.clone()).unwrap_or_default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_icon_opens_switches_back_and_quits() -> TestResult {
    let stand_in = Arc::new(StandIn::default());
    let tray = Arc::clone(&stand_in);
    let app = start_with(move |options| {
        options.tray = Some(tray);
        options.tray_restart = Duration::from_millis(50);
    })
    .await?;
    wait_for(10, "icon shown", || async { Ok((stand_in.shown.load(Ordering::SeqCst) == 1).then_some(())) }).await?;
    assert!(stand_in.icon_there.load(Ordering::SeqCst), "the icon file is written first");
    let labels = stand_in.labels.lock().map_err(|e| e.to_string())?.clone().ok_or("labels")?;
    assert_eq!(
        (labels.open.as_str(), labels.standard.as_str(), labels.quit.as_str()),
        ("Open BridgeControll", "Standard design", "Quit")
    );

    // Open: a fresh login link of this app that logs in; a second click right away does nothing.
    stand_in.click("open\n").await?;
    let link = wait_for(10, "link opened", || async { Ok(stand_in.links().first().cloned()) }).await?;
    assert!(link.starts_with(&format!("http://127.0.0.1:{}/login/", app.port)), "{link}");
    let login = app.http.get(&link).send().await.map_err(|e| e.to_string())?;
    assert_eq!(login.status().as_u16(), 200);
    stand_in.click("open\r\n").await?;

    // ATTACK: other words and a command at the end of an endless line - nothing happens.
    app.ok("/api/designs/use", &json!({"design": "violett"})).await?;
    app.ok("/api/designs/keep", &json!({})).await?;
    let endless = format!("{}standard\n", "x".repeat(5000));
    for noise in ["Standard\n", "standard design\n", "quit now\n", endless.as_str(), "\u{0}\u{ff}\n"] {
        stand_in.click(noise).await?;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(app.get("/api/designs/state").await?.1["design"], "violett");
    assert_eq!(stand_in.links().len(), 1, "at most once in 2 s, and noise opens nothing");

    // Standard design (after the gap): Standard, with the reason in the system layer, and the browser opens.
    tokio::time::sleep(bridgecontroll::tray::OPEN_GAP).await;
    stand_in.click("standard\n").await?;
    wait_for(10, "back to Standard", || async {
        let state = app.get("/api/designs/state").await?.1;
        Ok((state["design"] == "standard" && state["notice"]["text"].is_string()).then_some(()))
    })
    .await?;
    wait_for(10, "second link", || async { Ok((stand_in.links().len() == 2).then_some(())) }).await?;

    // The icon's process ends by itself: shown again.
    drop(stand_in.clicks.lock().await.take());
    wait_for(10, "shown again", || async { Ok((stand_in.shown.load(Ordering::SeqCst) == 2).then_some(())) }).await?;

    // Quit: the app ends, the icon goes.
    stand_in.click("quit\n").await?;
    tokio::time::timeout(Duration::from_secs(10), app.running.quit_requested()).await.map_err(|_| "no quit")?;
    assert!(stand_in.gone.load(Ordering::SeqCst), "the icon goes at once");
    app.shutdown().await;
    Ok(())
}
