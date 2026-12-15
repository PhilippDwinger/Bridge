//! End-to-end and attack tests across compartments (docs/05 acceptance criteria).
//!
//! One test program per crate: every file in this folder is a module here, so the tests are linked once and
//! run side by side (`every_test_file_is_a_module` fails when a file is missing).

mod login_common;

mod blob_cleanup;
mod join_anchor;
mod phase10_consent;
mod phase10_member_sites;
mod phase10_public_report;
mod phase10_reader_api;
mod phase10_sites;
mod phase10_window;
mod phase2_attacks;
mod phase2_e2e;
mod phase3_attacks;
mod phase3_lan;
mod phase3_net;
mod phase3_regressions;
mod phase3_review4;
mod phase3_review5;
mod phase3_review6;
mod phase3_watch;
mod phase4_apps;
mod phase4_attacks;
mod phase4_names;
mod phase4_review7;
mod phase4_review9;
mod phase5_appserver;
mod phase5_compute;
mod phase5_plugins;
mod phase5_storage;
mod phase6_agents;
mod phase6_federation;
mod phase7_login;
mod phase7_public;
mod phase8_backup;
mod phase8_delete;
mod phase8_devices;
mod phase8_remember;
mod phase9_consent;
mod phase9_records;
mod sdk_vectors;
mod workflows;

/// A file in `tests/` that is not listed above would never be compiled or run - this test names it.
#[test]
fn every_test_file_is_a_module() -> Result<(), String> {
    let main = include_str!("main.rs");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let entries = std::fs::read_dir(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let mut missing = Vec::new();
    for entry in entries {
        let path = entry.map_err(|error| error.to_string())?.path();
        let name = if path.is_dir() {
            if !path.join("mod.rs").is_file() {
                continue;
            }
            path.file_name()
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            path.file_stem()
        } else {
            continue;
        };
        let Some(name) = name.and_then(|name| name.to_str()) else { continue };
        let wanted = format!("mod {name};");
        if name != "main" && !main.lines().any(|line| line == wanted) {
            missing.push(name.to_owned());
        }
    }
    if missing.is_empty() { Ok(()) } else { Err(format!("test files missing in tests/main.rs: {missing:?}")) }
}
