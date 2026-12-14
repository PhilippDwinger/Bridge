//! One member key per network and PC (docs/07 §11.1, ADR 0037): before a node starts, its folder gets the member key
//! (`owner-key.json`) of its network - the owner node's if this PC has it, else the one of the oldest node of that
//! network here, else a new one. A key that is there is never replaced. The node names it as its keeper in the log,
//! so every node of this PC in one network hosts the websites of the same person.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bridge_core::{Id, JoinLink};
use bridge_node::admin::{ADMIN_KEY_FILE, AdminClient};
use bridge_node::keyfile::{
    KEEPER_KEY_FILE, KEY_FILE, load_existing, load_or_create_at, read_required, write_new_secret,
};

use crate::config::NODES_DIR;
use crate::ops::JOIN_LINK_FILE;

/// Most node folders looked at.
const MAX_FOLDERS: usize = 256;
/// Longest join link file read.
const MAX_LINK_BYTES: u64 = 8 * 1024;

/// The network of a node folder: from its admin key (owner node), its join link (a member's node before it joined),
/// else from its database (a member's node that joined: BridgeControll drops the link then, it may hold a code).
fn net_of(dir: &Path) -> Option<Id> {
    if dir.join(ADMIN_KEY_FILE).exists() {
        return AdminClient::load(dir, None).ok().map(|admin| admin.net().clone());
    }
    let mut text = String::new();
    let linked = std::fs::File::open(dir.join(JOIN_LINK_FILE))
        .ok()
        .and_then(|file| file.take(MAX_LINK_BYTES).read_to_string(&mut text).ok())
        .and_then(|_| JoinLink::parse(text.trim()).ok())
        .map(|link| link.net);
    linked.or_else(|| bridge_node::admin::stored_net(dir).ok().flatten())
}

/// When a node folder was made: its node key file's creation (or change) time.
fn made(dir: &Path) -> SystemTime {
    std::fs::metadata(dir.join(KEY_FILE))
        .and_then(|meta| meta.created().or_else(|_| meta.modified()))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Gives the node folder `dir` the member key of its network if it has none (see the module docs). Without a
/// network (yet) nothing happens. Returns whether a key was put there.
pub fn ensure(app_dir: &Path, dir: &Path) -> Result<bool, String> {
    let target = dir.join(KEEPER_KEY_FILE);
    if target.exists() {
        return Ok(false);
    }
    let Some(net) = net_of(dir) else { return Ok(false) };
    let mut sources: Vec<(bool, SystemTime, PathBuf)> = Vec::new();
    if let Ok(folders) = std::fs::read_dir(app_dir.join(NODES_DIR)) {
        for folder in folders.flatten().take(MAX_FOLDERS) {
            let path = folder.path();
            if path == dir || !path.join(KEEPER_KEY_FILE).exists() || net_of(&path).as_ref() != Some(&net) {
                continue;
            }
            sources.push((path.join(ADMIN_KEY_FILE).exists(), made(&path), path.join(KEEPER_KEY_FILE)));
        }
    }
    // The owner node first, then the oldest node.
    sources.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    for (_, _, source) in &sources {
        // Only a key that loads is copied (a damaged file stays where it is) - its content: written anew, it is
        // protected again (ADR 0040).
        if load_existing(source).ok().flatten().is_none() {
            continue;
        }
        let secret = read_required(source).map_err(|e| e.to_string())?;
        write_new_secret(&target, secret.bytes())?;
        return Ok(true);
    }
    load_or_create_at(&target)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(app_dir: &Path, id: &str, link_net: Option<&Id>) -> Result<PathBuf, String> {
        let dir = app_dir.join(NODES_DIR).join(id);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        bridge_node::keyfile::load_or_create(&dir)?;
        if let Some(net) = link_net {
            let link = JoinLink {
                net: net.clone(),
                gateway: "http://127.0.0.1:1".into(),
                code: None,
                node: None,
                tls: None,
                head: None,
            };
            std::fs::write(dir.join(JOIN_LINK_FILE), link.to_link()).map_err(|e| e.to_string())?;
        }
        Ok(dir)
    }

    fn keeper(dir: &Path) -> Result<Option<Id>, String> {
        Ok(load_existing(&dir.join(KEEPER_KEY_FILE))?.map(|identity| identity.id().clone()))
    }

    #[test]
    fn one_key_per_network_never_replaced() -> Result<(), String> {
        let app = tempfile::tempdir().map_err(|e| e.to_string())?;
        let (net_a, net_b) = (Id::of_sign_key(&[1; 32]), Id::of_sign_key(&[2; 32]));
        // No network: nothing.
        let lonely = node(app.path(), "n0", None)?;
        assert!(!ensure(app.path(), &lonely)?);
        assert_eq!(keeper(&lonely)?, None);
        // The first node of network A gets a new key, the second one the same.
        let first = node(app.path(), "n1", Some(&net_a))?;
        assert!(ensure(app.path(), &first)?);
        let second = node(app.path(), "n2", Some(&net_a))?;
        assert!(ensure(app.path(), &second)?);
        assert!(keeper(&first)?.is_some());
        assert_eq!(keeper(&first)?, keeper(&second)?);
        // Another network: its own key.
        let other = node(app.path(), "n3", Some(&net_b))?;
        ensure(app.path(), &other)?;
        assert_ne!(keeper(&other)?, keeper(&first)?);
        // A key that is there stays, even a different one.
        let own = node(app.path(), "n4", Some(&net_a))?;
        let kept = load_or_create_at(&own.join(KEEPER_KEY_FILE))?.id().clone();
        assert!(!ensure(app.path(), &own)?);
        assert_eq!(keeper(&own)?, Some(kept));
        // A damaged key is not copied: the next node of the network takes another good one.
        std::fs::write(first.join(KEEPER_KEY_FILE), b"{}").map_err(|e| e.to_string())?;
        let third = node(app.path(), "n5", Some(&net_a))?;
        ensure(app.path(), &third)?;
        assert!(keeper(&third)?.is_some());
        Ok(())
    }
}
