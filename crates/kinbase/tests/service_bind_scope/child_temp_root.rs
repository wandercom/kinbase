use super::{SpawnAlone, scratch};
use std::path::Path;
use std::process::Command;

// #107: the two callers pass this independently of TMPDIR so clearing the
// child's temp setting cannot also erase the expected location.
pub(super) const EXPECTED_ROOT: &str = "KINBASE_TEST_EXPECTED_INIT_TEMP_ROOT";

pub(super) fn observe(path: &Path) {
    let Some(root) = std::env::var_os(EXPECTED_ROOT) else {
        return;
    };
    let actual = path.canonicalize().unwrap();
    let parent = actual.parent().expect("init fixture must have a parent");
    assert!(
        parent.starts_with(&root),
        "init fixture escaped the configured temporary root"
    );
}

#[test]
fn init_callers_keep_configured_temp_root() {
    let exe = std::env::current_exe().unwrap();
    let mut failures = Vec::new();
    for caller in [
        "init_cases_run_with_only_their_fixture_settings",
        "init_cases_ignore_and_preserve_malformed_parent_settings",
    ] {
        // A fresh private root makes a fallback observable even on hosts
        // where the default temp directory is writable.
        let root = scratch();
        let home = scratch();
        let config = scratch();
        let state = scratch();
        let output = Command::new(&exe)
            .args(["--exact", "--format=pretty", caller])
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", config.path())
            .env("XDG_STATE_HOME", state.path())
            .env("TMPDIR", root.path())
            .output_alone()
            .unwrap();

        // An exact filter matching zero tests also exits successfully.
        let passed = format!("test {caller} ... ok");
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || !stdout.lines().any(|line| line == passed) {
            failures.push((caller, "failed or did not run"));
        }
        if root.path().read_dir().unwrap().next().is_some() {
            failures.push((caller, "left temporary files"));
        }
    }
    assert!(failures.is_empty(), "init caller failures: {failures:?}");
}
