//! The Bridge PIN on the command line (docs/11 §27.5): a locked admin key makes `bridge-node` ask for the PIN on its
//! standard input; the right PIN opens it for this one command, a wrong one changes nothing.

use std::io::Write as _;
use std::process::{Command, Stdio};

use bridge_net::JoinMode;
use bridge_node::admin_pin;
use bridge_tests::net::TestNet;

type TestResult = Result<(), String>;

/// Runs `bridge-node <args>` with `input` on its standard input; returns (success, standard output, standard error).
async fn run(args: &[&str], input: &str) -> Result<(bool, String, String), String> {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let input = input.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_bridge-node"))
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        child.stdin.take().ok_or("stdin")?.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_admin_key_asks_for_the_pin() -> TestResult {
    let net = TestNet::create(JoinMode::Invite).await?;
    let dir = net.owner.dir.path().to_path_buf();
    let data = dir.display().to_string();
    let invite = ["net", "invite", "--data", data.as_str(), "--node", net.owner.url.as_str(), "--uses", "1"];

    // Without a PIN nothing is asked.
    let (ok, out, err) = run(&invite, "").await?;
    assert!(ok, "{out}\n{err}");
    assert!(out.contains("Invitation created"), "{out}");

    admin_pin::lock(&dir, "tulpe-77", &net.master.receive_public()).map_err(|e| e.to_string())?;
    let (ok, out, err) = run(&invite, "falsch-1\n").await?;
    assert!(!ok && err.contains("Wrong PIN"), "a wrong PIN: {out}\n{err}");
    assert!(!out.contains("Invitation created"));

    let (ok, out, err) = run(&invite, "tulpe-77\r\n").await?;
    assert!(ok, "the right PIN: {out}\n{err}");
    assert!(out.contains("Invitation created"), "{out}");
    assert!(!out.contains("tulpe-77") && !err.contains("tulpe-77"), "the PIN is never printed");
    assert!(admin_pin::is_locked(&dir), "the file stays locked");

    // No input at all: refused, nothing done.
    let (ok, _, err) = run(&invite, "").await?;
    assert!(!ok && err.contains("Wrong PIN"), "{err}");
    Ok(())
}
