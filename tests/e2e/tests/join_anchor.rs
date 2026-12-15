//! Teil 37 – join anchor (docs/06 §7, ADR 0032): a join link carries size and root of the first entries of the real
//! log (`head`). Attacks: someone with the 24 words shows a brand-new client or node another log from entry 0 (a
//! forged network with the same ID and a valid genesis), or a gateway shows a genuine but shortened log - both are
//! refused with the anchor (Rust SDK and node with `--join-net`). The real, grown log works - also beyond the 4,096
//! entries a client reads (consistency proof). A link without anchor still works, with a warning.

use std::sync::{Mutex, Once, PoisonError};

use bridge_core::{Id, Identity, JoinLink, LogAnchor, Mnemonic};
use bridge_net::{Invite, JoinMode};
use bridge_node::admin::AdminClient;
use bridge_node::{NetConfig, NetTiming};
use bridge_sdk::{Client, JOIN_CHECK_MAX_ENTRIES, SdkError};
use bridge_store::Store;
use bridge_tests::net::{TestNet, TestNode, joined, test_config, wait_for};
use rand_core::OsRng;
use tokio::net::TcpListener;

type TestResult = Result<(), String>;

fn e(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Warnings of all tests of this file (one global subscriber: nodes log from their own tasks and threads).
static CAPTURED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        CAPTURED.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_warnings() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(|| Capture)
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

/// A warning with `message` about network `net` was logged.
fn warned(message: &str, net: &Id) -> bool {
    let text = String::from_utf8_lossy(&CAPTURED.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    text.lines().any(|line| line.contains(message) && line.contains(net.as_str()))
}

/// A brand-new node that joins with `link` (as `--join-net` does), with fast network timing.
async fn start_joining(link: &str) -> Result<TestNode, String> {
    let link = JoinLink::parse(link).map_err(e)?;
    let network = NetConfig { timing: NetTiming::fast(), ..NetConfig::from_link(&link) };
    let dir = tempfile::tempdir().map_err(e)?;
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(e)?;
    let url = format!("http://{}", listener.local_addr().map_err(e)?);
    let node = bridge_node::start(test_config(dir.path(), Some(network), &url), listener).await?;
    Ok(TestNode { dir, node, url })
}

/// Long enough for a node to have tried its bootstrap sources many times (the control nodes load within it).
async fn some_rounds() {
    tokio::time::sleep(NetTiming::fast().sync * 12).await;
}

/// The owner's newest witnessed head after everything submitted so far is witnessed.
async fn witnessed_anchor(net: &TestNet) -> Result<LogAnchor, String> {
    wait_for("owner witnessed its whole log", || {
        let status = net.owner.status();
        status.witnessed_size == Some(status.size)
    })
    .await?;
    net.admin.anchor().await.ok_or_else(|| "the owner node has no witnessed head".to_owned())
}

fn link_to(net: &Id, gateway: &str, head: Option<LogAnchor>) -> String {
    JoinLink { net: net.clone(), gateway: gateway.to_owned(), code: None, node: None, tls: None, head }.to_link()
}

fn refused_because(result: &Result<(), SdkError>, why: &str) -> bool {
    matches!(result, Err(SdkError::Untrusted(what)) if what.contains(why))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_log_from_entry_0_is_refused_with_an_anchor() -> TestResult {
    capture_warnings();
    let words = Mnemonic::generate(&mut OsRng);
    let real = TestNet::create_from(JoinMode::Open, &words, |_, _| Ok(())).await?;
    real.admin.invite(1, 1).await?;
    // `net invite` puts the owner node's newest witnessed head into the link.
    let (_, invite) = real.admin.invite(5, 1).await?;
    let anchor = JoinLink::parse(&invite).map_err(e)?.head.ok_or("the invite link has no anchor")?;
    assert!(anchor.size >= 3, "{anchor}");

    // Someone with the 24 words starts a forged network: the same network ID, a valid genesis - another log.
    let forged = TestNet::create_from(JoinMode::Open, &words, |_, _| Ok(())).await?;
    assert_eq!(forged.net, real.net);
    let lure = |head: Option<LogAnchor>| link_to(&real.net, &forged.owner.url, head);
    // The forger makes the forged log longer than the anchor: a shorter one is refused before it is fetched (the
    // next test) - here it is another log from entry 0 that is long enough. Without this the forged log reached the
    // anchor's size only by the count of joins below, and one entry less meant the refusal never came.
    for _ in 0..8 {
        if forged.owner.status().size > anchor.size {
            break;
        }
        forged.admin.invite(1, 1).await?;
    }
    wait_for("the forged log is witnessed past the anchor", || {
        forged.owner.status().witnessed_size.is_some_and(|size| size > anchor.size)
    })
    .await?;

    // A client (Rust SDK) with the anchor is not fooled ...
    let fooled = Client::join(Identity::generate(&mut OsRng), &lure(Some(anchor))).await.map(|_| ());
    assert!(refused_because(&fooled, "anchor"), "{fooled:?}");
    // ... without it, the forgery was enough (the gap of docs/06 §10) - the client joins and warns.
    joined(&lure(None)).await?;
    assert!(warned("joining without a join anchor", &real.net), "no warning of the client");

    // A node (`--join-net`) with the anchor never loads the forged log; the same node without anchor does (and warns).
    let anchored = start_joining(&lure(Some(anchor))).await?;
    let control = start_joining(&lure(None)).await?;
    wait_for("the node without anchor took the forged log", || control.status().size > 0).await?;
    some_rounds().await;
    assert_eq!(anchored.status().size, 0, "the anchored node took the forged log");
    // The node shows the new size before it writes its warning: wait for the warnings, too.
    wait_for("the warning of the refusal", || warned("refused a network log that does not start with", &real.net))
        .await
        .map_err(|error| {
            let status = forged.owner.status();
            format!("{error} (anchor {}, forged {} witnessed {:?})", anchor.size, status.size, status.witnessed_size)
        })?;
    wait_for("the warning of the node", || warned("network log loaded without a join anchor", &real.net)).await?;

    // The real log grows on: the anchored link still works for a client and a node.
    real.admin.invite(1, 1).await?;
    let mut alice = joined(&invite).await?;
    alice.connect().await.map_err(e)?;
    let node = start_joining(&invite).await?;
    wait_for("the anchored node loaded the real log", || node.status().size >= anchor.size + 2).await?;

    for test_node in [anchored, control, node] {
        test_node.node.shutdown().await;
    }
    forged.owner.node.shutdown().await;
    real.owner.node.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shortened_log_is_refused_with_an_anchor() -> TestResult {
    capture_warnings();
    let net = TestNet::create(JoinMode::Open).await?;
    let second = net.add_node(&[]).await?;
    net.seal_gateway(&second).await?;
    net.synced(&second).await?;
    let behind = second.status().size;

    // The second gateway stops; the real log grows on and a link anchors the grown log.
    let TestNode { dir, node, url } = second;
    let addr = node.local_addr();
    node.shutdown().await;
    net.admin.invite(1, 1).await?;
    net.admin.invite(1, 1).await?;
    let anchor = witnessed_anchor(&net).await?;
    assert!(anchor.size > behind, "{anchor} after {behind}");

    // The owner goes away, the second gateway comes back with its genuine, but shorter log.
    let TestNet { net: id, owner, .. } = net;
    owner.node.shutdown().await;
    let node = bridge_tests::start_node_on(test_config(dir.path(), None, &url), addr).await?;
    let second = TestNode { dir, node, url };
    assert_eq!(second.status().size, behind);

    // A client is refused: the log is shorter than the anchor.
    let short = Client::join(Identity::generate(&mut OsRng), &link_to(&id, &second.url, Some(anchor))).await;
    let short = short.map(|_| ());
    assert!(refused_because(&short, "shorter"), "{short:?}");

    // A node is refused as well; without the anchor it takes the shorter log.
    let anchored = start_joining(&link_to(&id, &second.url, Some(anchor))).await?;
    let control = start_joining(&link_to(&id, &second.url, None)).await?;
    wait_for("the node without anchor took the shorter log", || control.status().size == behind).await?;
    some_rounds().await;
    assert_eq!(anchored.status().size, 0, "the anchored node took a log shorter than its anchor");

    for test_node in [anchored, control, second] {
        test_node.node.shutdown().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_grown_log_is_checked_with_a_consistency_proof() -> TestResult {
    capture_warnings();
    // More entries than a client reads when it joins: they go straight into the owner's log before it starts.
    let extra = usize::try_from(JOIN_CHECK_MAX_ENTRIES).map_err(e)? + 100;
    let words = Mnemonic::generate(&mut OsRng);
    let net = TestNet::create_from(JoinMode::Open, &words, |dir, net| {
        let admin = AdminClient::load(dir, Some("http://127.0.0.1:9"))?;
        let entries = (0..extra)
            .map(|i| {
                let invite = Invite { code_hash: Invite::hash_code(&format!("CODE-{i:05}")), uses: 1 };
                admin.sign(&invite, 86_400_000).map(|statement| statement.canonical_bytes().to_vec())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let store = Store::open(&dir.join(bridge_node::DB_FILE)).map_err(e)?;
        if !store.net_log_append(net.as_str(), 3, &entries).map_err(e)? {
            return Err("the log did not take the entries".into());
        }
        Ok(())
    })
    .await?;
    let size = net.owner.status().size;
    assert!(size > JOIN_CHECK_MAX_ENTRIES, "{size}");
    let anchor = witnessed_anchor(&net).await?;
    assert_eq!(anchor.size, size);
    let link = link_to(&net.net, &net.owner.url, Some(anchor));

    // The client reads 4,096 entries and checks the rest with the gateway's consistency proof.
    joined(&link).await?;
    // Another root at the same size, or an anchor beyond the log: refused.
    let wrong = link_to(&net.net, &net.owner.url, Some(LogAnchor { root: [7; 32], ..anchor }));
    let wrong = Client::join(Identity::generate(&mut OsRng), &wrong).await.map(|_| ());
    assert!(refused_because(&wrong, "anchor"), "{wrong:?}");
    let beyond = link_to(&net.net, &net.owner.url, Some(LogAnchor { size: anchor.size + 50, ..anchor }));
    let beyond = Client::join(Identity::generate(&mut OsRng), &beyond).await.map(|_| ());
    assert!(refused_because(&beyond, "shorter"), "{beyond:?}");

    // A node loads the whole log and checks the anchor on it.
    let node = start_joining(&link).await?;
    wait_for("the anchored node loaded the large log", || node.status().size >= size).await?;

    node.node.shutdown().await;
    net.owner.node.shutdown().await;
    Ok(())
}

/// `net create` already puts an anchor into its link: the entries it wrote itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_link_of_net_create_is_anchored() -> TestResult {
    let dir = tempfile::tempdir().map_err(e)?;
    let words = Mnemonic::generate(&mut OsRng);
    let created = bridge_node::admin::create_network_with_options(
        dir.path(),
        "Testnetz",
        "http://127.0.0.1:9",
        JoinMode::Open,
        bridge_tests::now_ms(),
        &words,
        &TestNet::options(),
    )?;
    let link = JoinLink::parse(&created.link).map_err(e)?;
    let anchor = link.head.ok_or("the link of net create has no anchor")?;
    let store = Store::open(&dir.path().join(bridge_node::DB_FILE)).map_err(e)?;
    let entries = store.net_log_load(created.net.as_str(), 100).map_err(e)?;
    let leaves: Vec<_> = entries.iter().map(|entry| bridge_core::merkle::leaf_hash(entry)).collect();
    assert_eq!(Some(anchor), LogAnchor::of_leaves(&leaves));
    assert_eq!(anchor.size, 3);
    Ok(())
}
