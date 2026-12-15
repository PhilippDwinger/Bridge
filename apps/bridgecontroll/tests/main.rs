//! Integration tests of BridgeControll: the app in a temporary folder, nodes as real processes.
//!
//! One test program per crate: every file in this folder is a module here, so the tests are linked once and
//! run side by side (`every_test_file_is_a_module` fails when a file is missing).

mod common;

mod backup;
mod bridge3;
mod browser;
mod control;
mod designs;
mod files;
mod hosts;
mod login_node;
mod member_sites;
mod notify;
mod pin;
mod plugins;
mod public;
mod public_auto;
mod reader_port;
mod security;
mod sites;
mod startmenu;
mod storage;
mod supervision;
mod templates;
mod tray;
mod update;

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
