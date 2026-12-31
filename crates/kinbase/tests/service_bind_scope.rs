//! The proof binds loopback so a laptop deployment cannot be reached by anyone
//! but its operator. A managed deployment is reached through a cluster Service
//! and takes that isolation from the network policy instead, so the rule is an
//! opt-out rather than a constant.
//!
//! What has to hold is that the opt-out is opt-out: a config that does not
//! mention it keeps refusing a routable bind, because the failure mode of
//! getting this wrong is a Company store answering the open internet.

#[path = "service_bind_scope/child_temp_root.rs"]
mod child_temp_root;
mod support;

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use support::SpawnAlone;
use tempfile::TempDir;

fn service_config(directory: &Path, bind: &str, allow: Option<bool>) -> std::path::PathBuf {
    let path = directory.join("kinbased.toml");
    let mut body = format!(
        "schema_version = \"1\"\n\
         company_id = \"bind-scope\"\n\
         sqlite_path = \"{dir}/company.sqlite3\"\n\
         bind = \"{bind}\"\n\
         root_key_file = \"{dir}/company-root.key\"\n\
         facts_token_file = \"{dir}/facts.token\"\n\
         auth_failures_per_minute = 10\n\
         default_fact_freshness_seconds = 3600\n\
         candidate_lifetime_seconds = 900\n\
         clock_skew_seconds = 300\n\
         nonce_retention_seconds = 604800\n",
        dir = directory.display(),
    );
    if let Some(allow) = allow {
        body.push_str(&format!("allow_non_loopback = {allow}\n"));
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(body.as_bytes()).unwrap();
    path
}

fn init(directory: &Path, bind: &str, allow: Option<bool>) -> (bool, String) {
    let config = service_config(directory, bind, allow);
    init_with_config(directory, &config)
}

// Only relay known setting names across the two process boundaries. Neither
// the CLI's diagnostics nor the child's panic output is safe to print here.
fn failed_init_setting(stderr: &[u8]) -> Option<&'static str> {
    String::from_utf8_lossy(stderr).lines().find_map(|line| {
        let setting = line.strip_prefix("init isolation failed for ")?;
        [
            "cwd",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "KINBASE_COMPANY_URL",
            "UNRELATED_CALLER_SETTING",
            "BIND_SCOPE_OBSERVE_INIT",
        ]
        .into_iter()
        .find(|&name| name == setting)
    })
}

fn init_with_config(directory: &Path, config: &Path) -> (bool, String) {
    let config_home = directory.join("config-home");
    let state_home = directory.join("state-home");
    for path in [&config_home, &state_home] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    let kinbase = env!("CARGO_BIN_EXE_kinbase");
    let observe = std::env::var_os("BIND_SCOPE_OBSERVE_INIT").is_some();
    let mut launch = if observe {
        // Check the effective cwd and environment in the process that will
        // exec kinbase. $0 is the expected fixture root, independent of HOME.
        // Pass paths as arguments and report only a verdict to the parent.
        let mut probe = Command::new("/bin/sh");
        probe
            .arg("-c")
            .arg(
                r#"
                fail() { printf 'init isolation failed for %s\n' "$1" >&2; exit 125; }
                [ . -ef "$0" ] || fail cwd
                [ "$HOME" = "$0" ] || fail HOME
                [ "$XDG_CONFIG_HOME" = "$0/config-home" ] || fail XDG_CONFIG_HOME
                [ "$XDG_STATE_HOME" = "$0/state-home" ] || fail XDG_STATE_HOME
                [ -z "${KINBASE_COMPANY_URL+x}" ] || fail KINBASE_COMPANY_URL
                [ -z "${UNRELATED_CALLER_SETTING+x}" ] || fail UNRELATED_CALLER_SETTING
                [ -z "${BIND_SCOPE_OBSERVE_INIT+x}" ] || fail BIND_SCOPE_OBSERVE_INIT
                printf 'isolated company init\n' >&2
                exec "$@"
                "#,
            )
            .arg(directory)
            .arg(kinbase);
        probe
    } else {
        Command::new(kinbase)
    };

    // The launcher also resolves user settings before reading the service
    // config. Give it only fixture roots, with no caller Company overrides.
    let output = launch
        .current_dir(directory)
        .env_clear()
        .env("HOME", directory)
        .env("XDG_CONFIG_HOME", config_home)
        .env("XDG_STATE_HOME", state_home)
        .args(["company", "init", "--config"])
        .arg(config)
        .output_alone()
        .unwrap();
    let mut stderr = output.stderr.as_slice();
    if observe {
        if let Some(rest) = stderr.strip_prefix(b"isolated company init\n") {
            eprintln!("isolated company init");
            stderr = rest;
        } else if let Some(setting) = failed_init_setting(stderr) {
            eprintln!("init isolation failed for {setting}");
        }
    }
    let text =
        String::from_utf8_lossy(&output.stdout).to_string() + &String::from_utf8_lossy(stderr);
    (output.status.success(), text)
}

fn scratch() -> TempDir {
    let temp = TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    child_temp_root::observe(temp.path());
    temp
}

const INIT_CASES: [&str; 5] = [
    "a_config_that_does_not_mention_the_flag_still_refuses_a_routable_bind",
    "the_flag_set_false_is_the_same_as_absent",
    "a_routable_bind_is_accepted_only_when_the_flag_asks_for_it",
    "a_loopback_bind_needs_no_flag",
    "a_non_boolean_flag_is_malformed_configuration_rather_than_false",
];

// Regression for #101. Keeping just XDG_CONFIG_HOME can leave every bind
// decision intact while the caller's cwd, HOME, state and overrides leak.
#[test]
fn init_cases_run_with_only_their_fixture_settings() {
    let caller = scratch();
    let home = caller.path();
    let executable = std::env::current_exe().unwrap();
    // Separate reports tie each observation to one case. Run all five before
    // checking the evidence so a missing observation cannot hide a lost case.
    let runs = INIT_CASES.map(|case| {
        let output = Command::new(&executable)
            .current_dir(home)
            .env_clear()
            .env(
                child_temp_root::EXPECTED_ROOT,
                std::env::temp_dir().canonicalize().unwrap(),
            )
            .env("HOME", home)
            // Keep child scratch files under the configured temp root.
            .env("TMPDIR", home)
            .env("XDG_CONFIG_HOME", home.join("config-home"))
            .env("XDG_STATE_HOME", home.join("state-home"))
            .env("KINBASE_COMPANY_URL", "http://company.invalid:8421")
            .env("UNRELATED_CALLER_SETTING", "present")
            .env("BIND_SCOPE_OBSERVE_INIT", "1")
            .args([
                "--exact",
                case,
                "--nocapture",
                "--format=pretty",
                "--color=never",
            ])
            .output_alone()
            .expect("could not run the init case");
        (case, output)
    });

    for (case, output) in &runs {
        if let Some(setting) = failed_init_setting(&output.stderr) {
            panic!("{case} failed to isolate {setting}");
        }
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && report
                    .lines()
                    .any(|line| line.split_whitespace().eq(["test", *case, "...", "ok"])),
            "{case} did not run and pass under the synthetic caller ({})",
            output.status,
        );
    }
    for (case, output) in runs {
        let observations = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            observations
                .lines()
                .filter(|line| *line == "isolated company init")
                .count(),
            1,
            "{case} must verify isolation at exactly one company init launch",
        );
    }
}

#[test]
fn init_cases_ignore_and_preserve_malformed_parent_settings() {
    let parent = scratch();
    let home = parent.path();
    let config_home = home.join("config-home");
    let kinbase = config_home.join("kinbase");
    let config = kinbase.join("config.toml");
    let malformed = b"schema_version = [\n";
    fs::create_dir_all(&kinbase).unwrap();
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&config)
        .unwrap()
        .write_all(malformed)
        .unwrap();

    // Only these exact cases may run in the child, excluding this test and the
    // socket checks. Inheriting the broken config would mask the bind decisions.
    let cases = INIT_CASES;
    let output = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env(
            child_temp_root::EXPECTED_ROOT,
            std::env::temp_dir().canonicalize().unwrap(),
        )
        .env("HOME", home)
        // Keep child scratch files under the configured temp root.
        .env("TMPDIR", home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env("XDG_STATE_HOME", home.join("state-home"))
        .env("KINBASE_COMPANY_URL", "http://company.invalid:8421")
        .args([
            "--exact",
            "--test-threads=1",
            "--format=pretty",
            "--color=never",
        ])
        .args(cases)
        .output_alone()
        .expect("could not run the init test process");

    // The config is the only leaf. Reading it at its original path and checking
    // every ancestor also catches new entries, including a new state directory.
    assert!(
        fs::read(&config).unwrap().as_slice() == malformed,
        "parent config changed",
    );
    for directory in [home, &config_home, &kinbase] {
        assert_eq!(
            fs::read_dir(directory).unwrap().count(),
            1,
            "parent entries changed",
        );
    }

    let report = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        // Show the first failure from the synthetic child, hiding the parent
        // path and bounding both streams even if the harness emits a backtrace.
        let root = home.to_string_lossy();
        panic!(
            "init test process failed ({})\nstdout\n{:.2048}\nstderr\n{:.512}",
            output.status,
            report.replace(root.as_ref(), "<parent>"),
            String::from_utf8_lossy(&output.stderr).replace(root.as_ref(), "<parent>"),
        );
    }

    // libtest can exit successfully with zero matches after a rename.
    for case in cases {
        assert!(
            report
                .lines()
                .any(|line| line.split_whitespace().eq(["test", case, "...", "ok"])),
            "{case} did not run and pass under malformed parent settings ({})",
            output.status,
        );
    }
}

#[test]
fn a_config_that_does_not_mention_the_flag_still_refuses_a_routable_bind() {
    let temp = scratch();
    let (succeeded, text) = init(temp.path(), "0.0.0.0:8421", None);
    assert!(!succeeded, "a routable bind was accepted by default: {text}");
    assert!(
        text.contains("bind must be a loopback address"),
        "refused for the wrong reason: {text}",
    );
}

#[test]
fn the_flag_set_false_is_the_same_as_absent() {
    let temp = scratch();
    let (succeeded, text) = init(temp.path(), "0.0.0.0:8421", Some(false));
    assert!(
        !succeeded,
        "allow_non_loopback = false accepted a routable bind: {text}",
    );
    assert!(
        text.contains("bind must be a loopback address"),
        "allow_non_loopback = false was refused for the wrong reason: {text}",
    );
}

#[test]
fn a_routable_bind_is_accepted_only_when_the_flag_asks_for_it() {
    let temp = scratch();
    let (succeeded, text) = init(temp.path(), "0.0.0.0:8421", Some(true));
    assert!(succeeded, "allow_non_loopback = true still refused: {text}");
}

#[test]
fn a_loopback_bind_needs_no_flag() {
    let temp = scratch();
    let (succeeded, text) = init(temp.path(), "127.0.0.1:8421", None);
    assert!(succeeded, "the default deployment shape was refused: {text}");
}


// The config gate alone is not the rule a request meets. The transport parses
// the endpoint again on every call, so a client could be configured for a
// routable store and then refused at the socket -- which reads as an outage
// rather than as a rule. These cover the client end to end.

fn user_config(temp: &TempDir, url: &str, allow: Option<bool>) -> std::path::PathBuf {
    let config = temp.path().join("config-home").join("kinbase");
    let personal = temp.path().join("personal");
    for directory in [&config, &personal] {
        fs::create_dir_all(directory).unwrap();
    }
    fs::set_permissions(&personal, fs::Permissions::from_mode(0o700)).unwrap();
    let root = kinbase::crypto::PrivateKey::generate();
    let write = |path: &Path, bytes: &[u8]| {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    };
    write(
        &config.join("root-public.key"),
        format!("{}\n", root.public().to_hex()).as_bytes(),
    );
    write(&config.join("facts.token"), b"facts-token\n");
    write(&config.join("admin.token"), b"admin-token\n");
    let mut body = format!(
        "schema_version = \"1\"\n\n[personal]\ndata_root = \"{personal}\"\n\n\
         [company]\nurl = \"{url}\"\nfacts_token_file = \"{token}\"\n\
         root_public_key_file = \"{root_file}\"\ncache_root = \"{cache}\"\n\
         client_key_file = \"{client}\"\nmaintainer_key_file = \"{maintainer}\"\n\
         admin_token_file = \"{admin}\"\n",
        personal = personal.display(),
        url = url,
        token = config.join("facts.token").display(),
        root_file = config.join("root-public.key").display(),
        cache = temp.path().join("company-cache").display(),
        client = config.join("client.key").display(),
        maintainer = config.join("maintainer.key").display(),
        admin = config.join("admin.token").display(),
    );
    if let Some(allow) = allow {
        body.push_str(&format!("allow_non_loopback = {allow}\n"));
    }
    write(&config.join("config.toml"), body.as_bytes());
    temp.path().join("config-home")
}

/// `repo issue` is the shortest path that actually builds a Company client, so
/// it is the one command that witnesses both the config rule and the socket
/// rule. `status` on an uncertified repository returns before either.
fn issue_against(url: &str, allow: Option<bool>) -> String {
    let temp = scratch();
    let config_home = user_config(&temp, url, allow);
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status_alone()
            .unwrap()
            .success()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args(["repo", "issue", "--repo", ".", "--company", url])
        .env("HOME", temp.path())
        .env("XDG_CONFIG_HOME", &config_home)
        .env("XDG_STATE_HOME", temp.path().join("state-home"))
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).to_string() + &String::from_utf8_lossy(&output.stderr)
}

#[test]
fn a_routable_company_url_is_refused_by_default() {
    let text = issue_against("http://kinbase.kinbase.svc.cluster.local:8421", None);
    assert!(
        text.contains("loopback"),
        "a routable Company URL was accepted by default: {text}",
    );
}

#[test]
fn a_routable_company_url_reaches_the_socket_when_the_flag_asks_for_it() {
    // RFC 5737 TEST-NET-1, reserved for documentation and routed nowhere, so the
    // connection attempt times out. Asserting the timeout rather than the absence
    // of a refusal is the point: an endpoint rule that still rejected this, or any
    // earlier return, would not reach the socket at all, and a test that only says
    // "no loopback error" passes for both of those reasons.
    let text = issue_against("http://192.0.2.1:8421", Some(true));
    assert!(
        text.contains("COMPANY_UNREACHABLE"),
        "the request never reached the socket: {text}",
    );
    assert!(
        !text.contains("loopback"),
        "the transport still refused a permitted endpoint: {text}",
    );
}

#[test]
fn a_non_boolean_flag_is_malformed_configuration_rather_than_false() {
    let temp = scratch();
    let path = service_config(temp.path(), "127.0.0.1:8421", None);
    let text = fs::read_to_string(&path).unwrap() + "allow_non_loopback = \"true\"\n";
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
    drop(file);
    let (succeeded, text) = init_with_config(temp.path(), &path);
    assert!(!succeeded, "a quoted boolean was accepted: {text}");
    assert!(
        text.contains("must be a boolean"),
        "refused for the wrong reason: {text}",
    );
}
