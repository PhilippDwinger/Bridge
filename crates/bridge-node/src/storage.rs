//! Storage at a node (docs/09 §4, §6, ADR 0019): shards are ordinary blobs (07 §1) - this module adds only the
//! **probe blob of a watcher**: `POST /v4/storage/probe`, a request signed by a watcher of the network (op
//! `storage-probe`), puts up to [`MAX_PROBE_BYTES`] here, pinned 30 days under `probe:<watcher>` - one per watcher (a
//! new one replaces the old one), outside the quotas of members. The watcher then fetches random parts of it with
//! `/v4/blob/get` like anybody and checks them against the hash list it kept: a node that does not keep what it took
//! fails its probes and loses its seal.

use bridge_core::SignedRequest;
use bridge_core::blob::{self, HashList};
use bridge_core::encoding::b64_var;
use bridge_store::{NewBlob, Pin, Pinned};
use serde_json::{Value, json};

use crate::{Node, NodeError, NodeResult};

/// Least storage a node offers (docs/09 §4a): 32 shards of the largest size - a smaller node could not keep whole
/// shards of more than a few files.
pub const MIN_STORAGE_BYTES: u64 = 2 * GIB;
/// Most storage a node may be set to offer.
pub const MAX_STORAGE_BYTES: u64 = 65_536 * GIB;
/// Space a node always leaves free on its disk: a new blob is refused if less would be left.
pub const DISK_RESERVE_BYTES: u64 = GIB;
const GIB: u64 = 1024 * 1024 * 1024;

/// Largest probe blob: it travels inside a signed request (at most 64 KiB as JSON), so 40 KB of random data.
pub const MAX_PROBE_BYTES: usize = 40_000;
/// Holder prefix of probe blobs.
pub(crate) const PROBE_HOLDER: &str = "probe:";
/// A probe blob is pinned this long (renewed by the next placement).
const PROBE_KEEP_MS: i64 = 30 * 24 * 3600 * 1000;
/// Largest request (a signed request, docs/04).
const MAX_PROBE_REQUEST: usize = bridge_core::request::MAX_REQUEST_BYTES;

/// Free bytes on the disk of `dir` for this program (`None`: not known - the disk check is skipped then).
pub(crate) fn disk_available(dir: &std::path::Path) -> Option<u64> {
    let mut probe = dir.to_path_buf();
    // The folder may not exist yet (no blob stored): ask its nearest existing parent.
    while !probe.exists() {
        if !probe.pop() {
            return None;
        }
    }
    fs4::available_space(&probe).ok()
}

impl Node {
    /// `GET /v4/storage/space` (docs/09 §4a): how much this node holds and how much a new blob may still have.
    pub(crate) async fn storage_space(&self) -> NodeResult<Vec<u8>> {
        let total = self.blob_limits().max_node_bytes;
        let dir = self.inner.data_dir.clone();
        let (used, disk) = self.blocking(move |store| Ok((store.blob_totals()?.0, disk_available(&dir)))).await?;
        let by_limit = total.saturating_sub(used);
        let free = disk.map_or(by_limit, |disk| by_limit.min(disk.saturating_sub(DISK_RESERVE_BYTES)));
        Ok(json!({
            "total": total, "used": used, "free": free, "min_free_disk": DISK_RESERVE_BYTES,
            "max_shard": bridge_core::erasure::MAX_SHARD_BYTES,
        })
        .to_string()
        .into_bytes())
    }

    /// Refuses a new blob of `size` bytes if the disk would be left with less than [`DISK_RESERVE_BYTES`].
    pub(crate) async fn disk_room(&self, size: u64) -> NodeResult<()> {
        let dir = self.inner.data_dir.clone();
        let disk = tokio::task::spawn_blocking(move || disk_available(&dir)).await.ok().flatten();
        if disk.is_some_and(|disk| disk < size.saturating_add(DISK_RESERVE_BYTES)) {
            tracing::warn!(size, ?disk, "blob refused: the disk would be (nearly) full");
            return Err(crate::blobs::quota_error(bridge_store::Pinned::NodeFull));
        }
        Ok(())
    }

    /// `POST /v4/storage/probe` (docs/09 §6).
    pub(crate) async fn storage_probe(&self, body: &[u8], now: i64) -> NodeResult<Vec<u8>> {
        if body.len() > MAX_PROBE_REQUEST {
            return Err(NodeError::new(413, "TOO_LARGE", "probe request too large"));
        }
        let me = self.inner.identity.id().clone();
        let request = SignedRequest::parse(body)?;
        request.check(&me, now)?;
        if request.op() != "storage-probe" {
            return Err(NodeError::bad_format("op: expected storage-probe"));
        }
        let watcher = request.iss().clone();
        let card = self.with_core(|core| {
            if !core.state.is_watcher(&watcher, now) {
                return Err(NodeError::forbidden("only watchers of the network place probe blobs"));
            }
            core.state.card_of(&watcher).cloned().ok_or_else(|| NodeError::forbidden("unknown watcher"))
        })??;
        request.verify(&card)?;
        self.inner.guard.remember_nonce(
            request.iss(),
            request.nonce(),
            request.iat().saturating_add(bridge_core::CLOCK_SKEW_MS),
            now,
        )?;
        let fields = request.body().as_object().ok_or_else(|| NodeError::bad_format("body: not an object"))?;
        if fields.len() != 1 {
            return Err(NodeError::bad_format("body: exactly data"));
        }
        let data = b64_var(fields.get("data").and_then(Value::as_str).unwrap_or_default(), "data", MAX_PROBE_BYTES)?;
        if data.is_empty() {
            return Err(NodeError::bad_format("data: empty"));
        }
        let list = HashList::of(&data)?;
        let id = list.id();
        let holder = format!("{PROBE_HOLDER}{watcher}");
        let (key, owner) = (id.to_text(), watcher.to_string());
        let hashes = list.hashes().to_vec();
        let size = list.size();
        let limits = self.blob_limits();
        let expires = now.saturating_add(PROBE_KEEP_MS);
        let pinned = self
            .blocking(move |store| {
                // One per watcher: the old probe blob loses its pin (the garbage collection takes it).
                store.blob_unpin(&holder)?;
                let pin = Pin { holder: &holder, owner: &owner, expires, quota: MAX_PROBE_BYTES as u64 };
                store.blob_add(&NewBlob { id: &key, size, hashes: &hashes }, &pin, &limits)
            })
            .await?;
        if pinned != Pinned::Ok {
            return Err(NodeError::new(507, "STORAGE_FULL", "no room for a probe blob"));
        }
        for index in 0..list.parts() {
            let start = usize::try_from(blob::part_offset(index)).unwrap_or(usize::MAX);
            let len = blob::part_len(size, index).unwrap_or(0);
            let part = data.get(start..start + len).ok_or_else(|| NodeError::bad_format("data"))?.to_vec();
            self.store_part(&id, size, index, part).await?;
        }
        Ok(json!({"blob": id.to_text()}).to_string().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_disk_is_asked_through_the_nearest_existing_folder() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let here = disk_available(dir.path()).ok_or("no free space known")?;
        assert!(here > 0);
        let deeper = disk_available(&dir.path().join("noch").join("nicht").join("da")).ok_or("no answer")?;
        assert!(deeper > 0, "a folder that does not exist yet: its parent's disk");
        assert!(MIN_STORAGE_BYTES >= 32 * bridge_core::erasure::MAX_SHARD_BYTES as u64, "whole shards fit");
        Ok(())
    }
}
