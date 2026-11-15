//! "Speicher fürs Netz" (docs/09 §4a): how much a node of this PC gives the network for files - shards of encrypted
//! files of other members and the websites it hosts. The amount is the node's `--storage-gib` (at least 2 GiB, never
//! more than the disk has free); the data lies in the node's folder (`nodes/<id>/blobs/`). The owner node can be made
//! a storage node of its network here as well (sealed again: its services + `storage`, level stays).

use std::path::{Path, PathBuf};
use std::time::Duration;

use bridge_net::{Service, Services};
use bridge_transport::HttpClient;
use serde_json::{Map, Value, json};

use crate::config::{DEFAULT_STORAGE_GIB, MAX_STORAGE_GIB, MIN_STORAGE_GIB, NodeRole};
use crate::ops::{admin_client, entry_of, patient};
use crate::{App, now_ms};

const GIB: u64 = 1024 * 1024 * 1024;

/// The node's own numbers (`GET /v4/storage/space`), if it runs.
async fn node_space(url: &str) -> Option<Value> {
    let http = HttpClient::new(url, Duration::from_secs(3)).ok()?;
    let answer = http.get("/v4/storage/space").await.ok()?;
    if answer.status != 200 {
        return None;
    }
    bridge_core::json::parse_strict(&answer.body, 4096).ok()
}

/// Free bytes on the disk of `dir` (or its nearest existing parent).
fn disk_free(dir: &Path) -> Option<u64> {
    let mut probe: PathBuf = dir.to_path_buf();
    while !probe.exists() {
        if !probe.pop() {
            return None;
        }
    }
    fs4::available_space(&probe).ok()
}

/// The most GiB this node may give: what the disk has free (plus what the node holds already) minus the reserve the
/// node always keeps, at most [`MAX_STORAGE_GIB`].
#[must_use]
pub fn max_gib(disk_free: Option<u64>, used: u64) -> u32 {
    let Some(free) = disk_free else { return MAX_STORAGE_GIB };
    let room = free.saturating_add(used).saturating_sub(bridge_node::DISK_RESERVE_BYTES) / GIB;
    u32::try_from(room).unwrap_or(u32::MAX).min(MAX_STORAGE_GIB)
}

/// `GET /api/nodes/<id>/storage`: the limit, what is used (if the node runs), free disk, the folder, the bounds.
pub async fn view(app: &App, id: &str) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let folder = app.node_dir(&entry).join(bridge_node::BLOB_DIR);
    let space = node_space(&entry.local_url()).await;
    let used = space.as_ref().and_then(|space| space.get("used")).and_then(Value::as_u64);
    let probe = folder.clone();
    // The folder exists before the first piece (the node makes it at its start; a node that did not start since makes
    // it here) - so "Kopieren" leads somewhere in the Explorer.
    let free = tokio::task::spawn_blocking(move || {
        if !probe.exists() && probe.parent().is_some_and(Path::exists) {
            let _ = std::fs::create_dir_all(&probe);
        }
        disk_free(&probe)
    })
    .await
    .ok()
    .flatten();
    Ok(json!({
        "limit_gib": entry.storage_gib.unwrap_or(DEFAULT_STORAGE_GIB),
        "default_gib": DEFAULT_STORAGE_GIB,
        "min_gib": MIN_STORAGE_GIB,
        "max_gib": max_gib(free, used.unwrap_or(0)),
        "used": used,
        "offered_free": space.as_ref().and_then(|space| space.get("free")).and_then(Value::as_u64),
        "disk_free": free,
        "disk_reserve": bridge_node::DISK_RESERVE_BYTES,
        "folder": folder.display().to_string(),
        "running": space.is_some(),
    }))
}

/// `POST /api/nodes/<id>/storage` `{"gib"}`: how much the node gives (2 GiB up to the free disk); a running node
/// starts again with it.
pub async fn set(app: &App, id: &str, body: &Map<String, Value>) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    let gib = body
        .get("gib")
        .and_then(Value::as_u64)
        .and_then(|gib| u32::try_from(gib).ok())
        .ok_or("Speicher: eine ganze Zahl in GB")?;
    if gib < MIN_STORAGE_GIB {
        return Err(format!(
            "Speicher: mindestens {MIN_STORAGE_GIB} GB – sonst passen keine ganzen Stücke von Dateien auf den Knoten."
        ));
    }
    let used =
        node_space(&entry.local_url()).await.and_then(|space| space.get("used").and_then(Value::as_u64)).unwrap_or(0);
    let folder = app.node_dir(&entry).join(bridge_node::BLOB_DIR);
    let free = tokio::task::spawn_blocking(move || disk_free(&folder)).await.ok().flatten();
    let max = max_gib(free, used);
    if gib > max {
        return Err(format!(
            "Speicher: höchstens {max} GB – so viel ist auf dem Laufwerk frei (1 GB bleibt immer für den PC)."
        ));
    }
    let mut changed = entry.clone();
    changed.storage_gib = Some(gib);
    changed.check()?;
    let running = app.supervisor.status(id).state == crate::supervisor::RunState::Running;
    crate::ops::save(app, |config| {
        let slot = config.node_mut(id).ok_or("Diesen Knoten gibt es nicht (mehr).")?;
        slot.storage_gib = Some(gib);
        Ok(())
    })
    .await?;
    let restart = running && entry.storage_gib != Some(gib);
    if restart {
        app.supervisor.stop(id).await;
        app.start_node(&changed);
    }
    Ok(json!({"ok": true, "gib": gib, "restarted": restart}))
}

/// `POST /api/nodes/<id>/storage-seal`: the owner node becomes a storage node of its network - sealed again with its
/// services + `storage` (level stays, at least 2).
pub async fn seal(app: &App, id: &str) -> Result<Value, String> {
    let entry = entry_of(app, id).await?;
    if entry.role != NodeRole::Owner {
        return Err(
            "Siegeln kann nur der Owner – schick ihm den Knoten-Ausweis dieses Knotens (er hakt „Speicher“ an).".into(),
        );
    }
    crate::ops::wait_ready(&entry).await?;
    let admin = admin_client(app, &entry)?;
    let local = entry.local_url();
    let card = patient(|| admin.fetch_node_card(&local)).await?;
    let node = card.id().clone();
    let (_, state) = patient(|| admin.load_state()).await?;
    let now = now_ms();
    let level =
        state.level(&node, now).filter(|level| *level >= 2).ok_or("Der Knoten braucht ein Siegel ab Stufe 2.")?;
    let current = state.services(&node, now);
    if current.has(Service::Storage) {
        return Ok(json!({"ok": true, "already": true}));
    }
    let mut services: Vec<Service> = current.iter().collect();
    services.push(Service::Storage);
    let services = Services::of(&services);
    patient(|| admin.seal_card(card.clone(), &node, level, services)).await?;
    Ok(json!({"ok": true, "already": false}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_most_a_node_may_give() {
        assert_eq!(max_gib(None, 0), MAX_STORAGE_GIB, "unknown disk: the program's bound");
        assert_eq!(max_gib(Some(11 * GIB), 0), 10, "1 GiB stays free");
        assert_eq!(max_gib(Some(11 * GIB), 5 * GIB), 15, "what the node holds counts as its own");
        assert_eq!(max_gib(Some(GIB / 2), 0), 0, "a nearly full disk: nothing");
        assert_eq!(max_gib(Some(u64::MAX), 0), MAX_STORAGE_GIB);
        assert!(disk_free(Path::new("/does/not/exist/below/root")).is_some(), "asked at the nearest existing folder");
    }
}
