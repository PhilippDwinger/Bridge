//! docs/07 §9.1: the cleanup of the blob files. A host whose blob file is deleted (by hand, a disk tool) notices it
//! is gone for good and fetches it again from the other host - it never serves wrong bytes meanwhile. Files with a
//! blob's name but no row are removed; other files in the folder (another name, upper-case hex, a folder) stay, and
//! so do the files of the blobs it holds.

use std::time::Duration;

use bridge_core::Identity;
use bridge_core::blob::{HashList, PART_BYTES};
use bridge_node::BlobCheck;
use bridge_sdk::AppDraft;
use bridge_tests::apps::{AppNet, app_folder, blob_dir, get, served};
use bridge_tests::net::wait_for;
use rand_core::OsRng;

type TestResult = Result<(), String>;

fn e(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_blob_file_is_fetched_again_and_stray_files_go() -> TestResult {
    let apps = AppNet::new(0).await?;
    let owner_node = &apps.net.owner;
    // The host cleans up fast: a step every 20 ms (all 256 sub-folders in about 5 s), gone for good after 300 ms.
    let fast = BlobCheck { every: Duration::from_millis(20), missing_grace_ms: 300, orphan_age: Duration::ZERO };
    let host = apps.net.add_node_with("127.0.0.1", |config| config.blob_check = fast).await?;
    apps.net.seal_as(&host, "gateway,web").await?;
    apps.synced().await?;

    let (folder, big) = app_folder(3 * PART_BYTES)?;
    let app = Identity::generate(&mut OsRng);
    let client = apps.owner_at(owner_node).await?;
    let draft = AppDraft {
        name: "Aufraeumen".into(),
        description: String::new(),
        entry: "index.html".into(),
        version: 1,
        hosts: vec![owner_node.id(), host.id()],
    };
    client.publish_folder(&app, folder.path(), &draft).await.map_err(e)?;
    let url = format!("{}/app/{}/assets/big.bin", host.url, app.id());
    served(&url, &big).await?;

    // The file of big.bin goes (both names). Meanwhile never wrong bytes; then fetched again from the owner node.
    let hex = HashList::of(&big).map_err(e)?.id().hex();
    let sub = blob_dir(&host).join(&hex[..2]);
    let file = sub.join(&hex);
    wait_for("big.bin complete at the host", || file.exists()).await?;
    std::fs::remove_file(&file).map_err(e)?;
    let _ = std::fs::remove_file(sub.join(format!("{hex}.part")));
    if let Ok((status, _, body)) = get(&url).await {
        assert!(status != 200 || body == big, "never wrong bytes ({status})");
    }
    served(&url, &big).await?;
    wait_for("the file is back", || file.exists() || sub.join(format!("{hex}.part")).exists()).await?;

    // Stray files: blob names without a row go; everything else stays.
    let strays = blob_dir(&host).join("ab");
    std::fs::create_dir_all(&strays).map_err(e)?;
    let (stray, stray_part) = (strays.join("ab".repeat(32)), strays.join(format!("ab{}.part", "cd".repeat(31))));
    std::fs::write(&stray, b"left over").map_err(e)?;
    std::fs::write(&stray_part, b"left over").map_err(e)?;
    // Upper-case hex of a name of its own (Windows does not tell `AB…` from `ab…`).
    let keep = [
        strays.join("notes.txt"),
        strays.join(format!("AB{}", "EE".repeat(31))),
        strays.join(format!("{}.tmp", "ab".repeat(32))),
    ];
    for path in &keep {
        std::fs::write(path, b"keep").map_err(e)?;
    }
    let kept_folder = strays.join(format!("ab{}", "ef".repeat(31)));
    std::fs::create_dir_all(&kept_folder).map_err(e)?;
    wait_for("stray blob files removed", || !stray.exists() && !stray_part.exists()).await?;
    assert!(keep.iter().all(|path| path.exists()) && kept_folder.is_dir(), "other names stay");
    // The blobs it holds keep their files (a full round over all sub-folders later).
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(file.exists(), "the file of a held blob stays");
    served(&url, &big).await?;
    Ok(())
}
