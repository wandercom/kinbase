//! Issue #38, spec/amendment-003-ruling-contract.md:56-66. Two Stop hooks can
//! both see a pending candidate. A replay must name the original commitment,
//! even if only one writer's receipt ends up visible in the ledger.

mod support;

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use kinbase::{crypto::PrivateKey, hash::sha256_text, json::try_canonical_text};
use serde_json::{Value, json};
use support::SpawnAlone;

const SESSION: &str = "fe7c802b-f0b9-4089-ab3c-2acbd70c3a78";
const SETUP_SESSION: &str = "a02dd609-0afd-4320-a128-06d4915c29cb";
const CANDIDATE: &str = "2373e94e-72c0-4aea-9471-392588cca543";
const PRINCIPAL: &str = "ce066738-4879-4378-8c78-75a4898e598e";

fn prepare_identity(root: &Path, personal: &Path) {
    for dir in [
        "home",
        "config/kinbase",
        "state",
        "repo",
        "personal/local/keys",
    ] {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root.join(dir))
            .unwrap();
    }
    let config = toml::to_string(&json!({
        "schema_version": "1",
        "personal": { "data_root": personal },
        "identity": {
            "principal_id": PRINCIPAL,
            "host_instance_id": "a31ca97a-dcd7-4900-bc12-aaa08191639f"
        }
    }))
    .unwrap();
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("config/kinbase/config.toml"))
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Both dispatches must be able to sign before admission begins.
    let keys = personal.join("local/keys");
    let key = PrivateKey::generate();
    key.save_new(&keys.join("ed25519.key"), "test signing key")
        .unwrap();
    key.public()
        .save_new(&keys.join("ed25519.pub"), "test public key")
        .unwrap();
}

fn seed_candidate(personal: &Path) -> Value {
    let canonical = try_canonical_text(&json!({
        "destination": "personal",
        "atom_kind": "constraint",
        "scope": "host-session",
        "statement": "Use the amber queue for synthetic jobs."
    }))
    .unwrap();
    let candidate = json!({
        "candidate_id": CANDIDATE,
        "session_id": SESSION,
        "principal": PRINCIPAL,
        "admission_mode": "automatic",
        "destination": "personal",
        "confidence": 8000,
        "payload_digest": sha256_text(&canonical),
        "canonical": canonical
    });
    let line = try_canonical_text(&candidate).unwrap();
    let mut ledger = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(personal.join("candidates.jsonl"))
        .unwrap();
    writeln!(ledger, "{line}").unwrap();
    candidate
}

fn verify_setup(root: &Path, personal: &Path, candidate: Value, trial: usize) {
    let label = format!("trial {trial} setup checkpoint");
    let reply = read_json(&root.join("checkpoint.json"), &label);
    assert!(
        reply["admissions"].as_array().is_some_and(Vec::is_empty),
        "{label} expected an empty admissions array"
    );
    // Parsing the entire ledger as one JSON value also rejects any extra row.
    let stored = read_json(
        &personal.join("candidates.jsonl"),
        &format!("trial {trial} candidates"),
    );
    assert!(stored == candidate, "{label} changed the target candidate");
    let decisions = personal.join("proposal-decisions.jsonl");
    assert!(
        !decisions.try_exists().unwrap() || fs::metadata(decisions).unwrap().len() == 0,
        "{label} left a nonempty decision ledger"
    );
    assert!(
        event_files(personal, trial).is_empty(),
        "{label} produced a Personal event"
    );
}

fn isolated(root: &Path, program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(root.join("repo"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").expect("PATH for git"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("TMPDIR", root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

// Only a bounded symbolic code may leave the fixture. Messages can include
// private paths or record contents, including on a failed admission.
fn error_code(path: &Path) -> Option<String> {
    let reply: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    std::iter::once(&reply)
        .chain(reply["admissions"].as_array().into_iter().flatten())
        .filter_map(|item| item["error"]["code"].as_str())
        .find(|code| {
            (1..=64).contains(&code.len())
                && code
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        })
        .map(str::to_owned)
}

// Guard each child immediately, including when spawning its sibling fails.
struct Process {
    child: Child,
    label: String,
    output: Option<PathBuf>,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    fn start(command: &mut Command, label: String, output: Option<PathBuf>) -> Self {
        // Files let either child finish without blocking on a full output pipe.
        if let Some(path) = &output {
            command.stdout(File::create(path).unwrap());
        }
        let child = command
            .spawn_alone()
            .unwrap_or_else(|e| panic!("{label} failed to start: {e}"));
        Self {
            child,
            label,
            output,
        }
    }

    fn poll(&mut self) -> Option<ExitStatus> {
        let status = self
            .child
            .try_wait()
            .unwrap_or_else(|e| panic!("{} could not check exit: {e}", self.label))?;
        if !status.success() {
            let code = self.output.as_deref().and_then(error_code);
            let code = code.as_deref().unwrap_or("NO_CODE");
            panic!("{} failed with {status} ({code})", self.label);
        }
        Some(status)
    }

    fn finish(mut self, deadline: Instant) {
        loop {
            assert!(Instant::now() < deadline, "{} timed out", self.label);
            if self.poll().is_some() {
                return;
            }
            thread::yield_now();
        }
    }
}

fn dispatch_pair(root: &Path, trial: usize, deadline: Instant) {
    let input = serde_json::to_vec(&json!({
        "session_id": SESSION,
        "cwd": root.join("repo"),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    }))
    .unwrap();
    let [mut a, mut b] = ["A", "B"].map(|name| {
        Process::start(
            isolated(root, env!("CARGO_BIN_EXE_kinbase"))
                .args(["hooks", "dispatch", "claude", "Stop", "--json"])
                .stdin(Stdio::piped()),
            format!("trial {trial} Stop {name}"),
            Some(root.join(name)),
        )
    });
    for process in [&mut a, &mut b] {
        if let Some(status) = process.poll() {
            panic!("{} exited before input release: {status}", process.label);
        }
    }

    let left = a.child.stdin.take().unwrap();
    let right = b.child.stdin.take().unwrap();
    let release = Barrier::new(2);
    let send = |mut pipe: ChildStdin| {
        release.wait();
        pipe.write_all(&input)
    };
    thread::scope(|scope| {
        // Keep the deadline active even if a child never reads its input.
        let exits = scope.spawn(move || {
            a.finish(deadline);
            b.finish(deadline);
        });
        let first = scope.spawn(|| send(left));
        let second = send(right);
        first
            .join()
            .unwrap()
            .unwrap_or_else(|e| panic!("trial {trial} Stop A stdin: {e}"));
        second.unwrap_or_else(|e| panic!("trial {trial} Stop B stdin: {e}"));
        if let Err(failure) = exits.join() {
            std::panic::resume_unwind(failure);
        }
    });
}

fn committed_ids(rows: &[Value], source: &str) -> (String, String) {
    assert_eq!(rows.len(), 1, "{source} expected one admission");
    let row = &rows[0];
    assert!(row["candidate_id"] == CANDIDATE, "{source} wrong candidate");
    assert!(row["destination"] == "personal", "{source} expected Personal");
    assert!(row["state"] == "committed", "{source} expected committed");
    let id = |field: &str| {
        row[field]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("{source} missing or invalid {field}"))
            .to_owned()
    };
    (id("receipt_id"), id("event_id"))
}

fn read_json(path: &Path, source: &str) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("{source} read failed: {e}"));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{source} invalid JSON: {e}"))
}

fn collect_events(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            collect_events(&entry.path(), files)?;
        } else {
            files.push(entry.path());
        }
    }
    Ok(())
}

fn event_files(personal: &Path, trial: usize) -> Vec<PathBuf> {
    let dir = personal.join("events");
    let mut files = Vec::new();
    if dir.try_exists().unwrap() {
        collect_events(&dir, &mut files)
            .unwrap_or_else(|e| panic!("trial {trial} cannot enumerate events: {e}"));
    }
    files
}

#[test]
fn simultaneous_stops_replay_one_personal_admission() {
    for trial in 1..=32 {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let personal = root.join("personal");
        prepare_identity(&root, &personal);
        let deadline = Instant::now() + Duration::from_secs(10);
        Process::start(
            isolated(&root, "git").args(["init", "--quiet", "--template="]),
            format!("trial {trial} git init"),
            None,
        )
        .finish(deadline);
        // Initialize the populated ledger without admitting the target session.
        let candidate = seed_candidate(&personal);
        Process::start(
            isolated(&root, env!("CARGO_BIN_EXE_kinbase"))
                .args(["session", "checkpoint", SETUP_SESSION, "--json"]),
            format!("trial {trial} setup checkpoint"),
            Some(root.join("checkpoint.json")),
        )
        .finish(deadline);
        verify_setup(&root, &personal, candidate, trial);
        dispatch_pair(&root, trial, deadline);

        let [a, b] = ["A", "B"].map(|name| {
            let label = format!("trial {trial} Stop {name}");
            let reply = read_json(&root.join(name), &label);
            let rows = reply["admissions"]
                .as_array()
                .unwrap_or_else(|| panic!("{label} missing admissions array"));
            committed_ids(rows, &label)
        });
        assert!(a.0 == b.0, "trial {trial} Stop A/B receipt_id mismatch");
        assert!(a.1 == b.1, "trial {trial} Stop A/B event_id mismatch");

        let ledger = fs::read_to_string(personal.join("proposal-decisions.jsonl"))
            .unwrap_or_else(|e| panic!("trial {trial} cannot read decisions: {e}"));
        let committed: Vec<Value> = ledger
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line)
                    .unwrap_or_else(|e| panic!("trial {trial} invalid decision: {e}"))
            })
            .filter(|row| row["state"] == "committed")
            .collect();
        let stored = committed_ids(&committed, &format!("trial {trial} ledger"));
        assert!(stored.0 == a.0, "trial {trial} ledger receipt_id mismatch");
        assert!(stored.1 == a.1, "trial {trial} ledger event_id mismatch");

        // Following just the receipt's event_id would miss an orphaned write.
        let events = event_files(&personal, trial);
        assert_eq!(events.len(), 1, "trial {trial} expected one Personal event");
        let event = read_json(&events[0], &format!("trial {trial} Personal event"));
        assert!(event["event_id"] == a.1, "trial {trial} wrong durable event");
    }
}
