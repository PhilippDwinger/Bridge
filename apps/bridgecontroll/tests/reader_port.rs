//! The loopback reader port of a public node (review 9) is BridgeControll's own choice, made once. When another
//! program takes it while the node is off, the node would never start again: BridgeControll gives it a free port when
//! it starts (`ops::free_reader_port`), saves it, and the reader answers there.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use bridgecontroll::public::FakeTailscale;
use common::{TestApp, TestResult, start_with, wait_for};
use serde_json::{Value, json};

async fn ready(app: &TestApp, id: &str) -> Result<Value, String> {
    wait_for(60, "node ready", || async {
        let row = app.row(id).await?;
        Ok((row["run"]["state"] == "ready").then_some(row))
    })
    .await
}

fn reader_port(row: &Value) -> Result<u16, String> {
    row["reader_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(|| format!("no reader port: {row}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_port_another_program_took_is_replaced_at_the_start() -> TestResult {
    let _turn = common::PUBLIC_NODES.lock().await;
    let fake = Arc::new(FakeTailscale { host: Some("pc.tail1234.ts.net".into()), ..FakeTailscale::default() });
    let shared = Arc::clone(&fake);
    let app = start_with(move |options| {
        options.poll_interval = Duration::from_millis(300);
        options.tailscale = shared;
    })
    .await?;
    let (owner, _) = app.create_net("Testnetz", "invite").await?;
    ready(&app, &owner).await?;
    app.ok(&format!("/api/nodes/{owner}/public"), &json!({"funnel_port": 443})).await?;
    let taken = reader_port(&ready(&app, &owner).await?)?;

    // The node is off, another program takes its reader port.
    app.ok(&format!("/api/nodes/{owner}/stop"), &json!({})).await?;
    wait_for(30, "node off", || async { Ok((app.row(&owner).await?["run"]["state"] == "off").then_some(())) }).await?;
    let squatter = std::net::TcpListener::bind(("127.0.0.1", taken)).map_err(|e| e.to_string())?;

    // Started again: a free port, the node runs, its reader answers there, the settings file has it.
    app.ok(&format!("/api/nodes/{owner}/start"), &json!({})).await?;
    let row = ready(&app, &owner).await?;
    let fresh = reader_port(&row)?;
    assert_ne!(fresh, taken, "{row}");
    let info = reqwest::get(format!("http://127.0.0.1:{fresh}/v4/names/info")).await.map_err(|e| e.to_string())?;
    assert_eq!(info.status().as_u16(), 200, "the reader answers at the new port");
    let settings = std::fs::read_to_string(app.dir.path().join("app").join(bridgecontroll::config::CONFIG_FILE))
        .map_err(|e| e.to_string())?;
    assert!(settings.contains(&format!("\"reader_port\": {fresh}")), "saved: {settings}");

    // A running node keeps its port, also when it is started again.
    app.ok(&format!("/api/nodes/{owner}/start"), &json!({})).await?;
    assert_eq!(reader_port(&app.row(&owner).await?)?, fresh);
    drop(squatter);
    app.shutdown().await;
    Ok(())
}
