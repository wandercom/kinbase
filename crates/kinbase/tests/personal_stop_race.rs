//! Issue #38, spec/amendment-003-ruling-contract.md:56-66. Two Stop hooks can
//! both see a pending candidate. Even matching IDs can hide a new decision
//! time. Both hooks and a fresh process must return the entire original receipt.

mod support;

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kinbase::{crypto::PrivateKey, hash::sha256_text, json::try_canonical_text};
use serde_json::{Value, json};
use support::SpawnAlone;

const SESSION: &str = "fe7c802b-f0b9-4089-ab3c-2acbd70c3a78";
const SETUP_SESSION: &str = "a02dd609-0afd-4320-a128-06d4915c29cb";
const CANDIDATE: &str = "2373e94e-72c0-4aea-9471-392588cca543";
const EARLIER: &str = "bc9fb6aa-17bc-41d1-ba99-3f2395dd90ba";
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
        .unwrap_or_else(|_| panic!("cannot save test signing key"));
    key.public()
        .save_new(&keys.join("ed25519.pub"), "test public key")
        .unwrap_or_else(|_| panic!("cannot save test public key"));
}

fn candidate(session: &str, id: &str, statement: &str) -> Value {
    let canonical = try_canonical_text(&json!({
        "destination": "personal",
        "atom_kind": "constraint",
        "scope": "host-session",
        "statement": statement
    }))
    .unwrap();
    json!({
        "candidate_id": id,
        "session_id": session,
        "principal": PRINCIPAL,
        "admission_mode": "automatic",
        "destination": "personal",
        "confidence": 8000,
        "payload_digest": sha256_text(&canonical),
        "canonical": canonical
    })
}

fn pending_candidate() -> Value {
    let statement = "Use the amber queue for synthetic jobs.";
    candidate(SESSION, CANDIDATE, statement)
}

fn seed_candidates(personal: &Path, candidates: &[Value]) {
    let mut ledger = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(personal.join("candidates.jsonl"))
        .unwrap();
    for row in candidates {
        let line = try_canonical_text(row).unwrap();
        writeln!(ledger, "{line}").unwrap();
    }
}

fn verify_setup(reply: &Value, personal: &Path, candidate: Value, trial: usize) {
    let label = format!("trial {trial} setup checkpoint");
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

// Extend SpawnAlone's macOS descriptor protection to the pipes we create
// outside Command::spawn. Only descriptor setup and spawn are serialized.
fn with_spawn_lock<T>(f: impl FnOnce() -> T) -> T {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

fn pause_polling(deadline: Instant) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    thread::sleep(Duration::from_millis(2).min(remaining));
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
        let child = with_spawn_lock(|| command.spawn_alone())
            .unwrap_or_else(|e| panic!("{label} failed to start: {:?}", e.kind()));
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
            .unwrap_or_else(|e| panic!("{} could not check exit: {:?}", self.label, e.kind()))?;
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
            pause_polling(deadline);
        }
    }
}

fn await_input(process: &mut Process, probe: io::PipeReader, deadline: Instant) {
    loop {
        let label = &process.label;
        assert!(Instant::now() < deadline, "{label} stdin timed out");
        if let Some(status) = process.poll() {
            panic!("{} exited before input release: {status}", process.label);
        }
        let mut unread: libc::c_int = 0;
        // SAFETY: probe owns a live pipe fd and FIONREAD writes one int.
        let result = unsafe { libc::ioctl(probe.as_raw_fd(), libc::FIONREAD, &mut unread) };
        assert_eq!(result, 0, "{} cannot inspect stdin", process.label);
        if unread == 0 {
            return;
        }
        pause_polling(deadline);
    }
}

fn dispatch_pair(root: &Path, trial: usize, deadline: Instant) -> [Value; 2] {
    let input = serde_json::to_vec(&json!({
        "session_id": SESSION,
        "cwd": root.join("repo"),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    }))
    .unwrap();
    // Only a hook that has entered its stdin read can consume this prefix.
    // Neither can parse the request yet. The CLI exposes no barrier inside
    // admission, so the scheduler still determines the actual interleaving.
    let (prefix, rest) = input.split_at(1);
    let [(mut a, probe_a, left), (mut b, probe_b, right)] = ["A", "B"].map(|name| {
        let (stdin, probe, mut writer) = with_spawn_lock(|| {
            let (reader, writer) = io::pipe().unwrap();
            (reader.try_clone().unwrap(), reader, writer)
        });
        writer.write_all(prefix).unwrap();
        let process = Process::start(
            isolated(root, env!("CARGO_BIN_EXE_kinbase"))
                .args(["hooks", "dispatch", "claude", "Stop", "--json"])
                .stdin(stdin),
            format!("trial {trial} Stop {name}"),
            Some(root.join(name)),
        );
        (process, probe, writer)
    });
    await_input(&mut a, probe_a, deadline);
    await_input(&mut b, probe_b, deadline);

    let release = Barrier::new(2);
    let send = |mut pipe: io::PipeWriter| {
        release.wait();
        pipe.write_all(rest)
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
    ["A", "B"].map(|name| {
        let label = format!("trial {trial} Stop {name}");
        read_json(&root.join(name), &label)
    })
}

fn committed_receipt<'a>(rows: &'a [Value], id: &str, source: &str) -> &'a Value {
    assert_eq!(rows.len(), 1, "{source} expected one admission");
    let row = &rows[0];
    assert!(row["candidate_id"] == id, "{source} wrong candidate");
    assert!(
        row["destination"] == "personal",
        "{source} expected Personal"
    );
    assert!(row["state"] == "committed", "{source} expected committed");
    for field in ["receipt_id", "event_id", "fact_id"] {
        assert!(
            row[field].as_str().is_some_and(|s| !s.is_empty()),
            "{source} missing or invalid {field}"
        );
    }
    assert!(!row["decided_at"].is_null(), "{source} missing decided_at");
    row
}

fn read_json(path: &Path, source: &str) -> Value {
    let bytes = fs::read(path).unwrap_or_else(|_| panic!("{source} read failed"));
    serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("{source} invalid JSON"))
}

fn reply_receipt<'a>(reply: &'a Value, candidate: &str, label: &str) -> &'a Value {
    let rows = reply["admissions"]
        .as_array()
        .unwrap_or_else(|| panic!("{label} missing admissions array"));
    committed_receipt(rows, candidate, label)
}

// With one successful eligible candidate, only the deciding checkpoint
// records work. A replay returns the same admission but counts it as settled.
fn recorded_decision(reply: &Value, label: &str) -> bool {
    assert!(
        reply["admission_failures"].as_u64() == Some(0),
        "{label} expected zero admission failures"
    );
    let settled = reply["admissions_settled"].as_u64();
    let recorded = reply["checkpoint_recorded"].as_bool();
    match (settled, recorded) {
        (Some(0), Some(true)) => true,
        (Some(1), Some(false)) => false,
        _ => panic!("{label} invalid checkpoint accounting"),
    }
}

fn read_rows(path: &Path, label: &str) -> Vec<Value> {
    let ledger = fs::read_to_string(path).unwrap_or_else(|_| panic!("{label} read failed"));
    ledger
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("{label} invalid row")))
        .collect()
}

fn committed_rows(personal: &Path, trial: usize) -> Vec<Value> {
    let ledger = personal.join("proposal-decisions.jsonl");
    read_rows(&ledger, &format!("trial {trial} decisions"))
        .into_iter()
        .filter(|row| row["state"] == "committed")
        .collect()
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
            .unwrap_or_else(|_| panic!("trial {trial} cannot enumerate events"));
    }
    files
}

fn verify_events(personal: &Path, receipts: &[Value], trial: usize) {
    // Following just the receipt's event_id would miss an orphaned write.
    let label = format!("trial {trial} Personal events");
    let mut events: Vec<_> = event_files(personal, trial)
        .iter()
        .map(|path| read_json(path, &label))
        .collect();
    assert_eq!(events.len(), receipts.len(), "{label} wrong event count");
    for receipt in receipts {
        let index = events
            .iter()
            .position(|event| event["event_id"] == receipt["event_id"])
            .unwrap_or_else(|| panic!("{label} missing corresponding event"));
        events.swap_remove(index);
    }
}

fn checkpoint(root: &Path, session: &str, label: &str, deadline: Instant) -> Value {
    let output = root.join("checkpoint.json");
    Process::start(
        isolated(root, env!("CARGO_BIN_EXE_kinbase"))
            .args(["session", "checkpoint", session, "--json"]),
        label.to_owned(),
        Some(output.clone()),
    )
    .finish(deadline);
    read_json(&output, label)
}

fn prepare_trial(
    root: &Path,
    personal: &Path,
    candidates: &[Value],
    trial: usize,
) -> (Instant, Value) {
    prepare_identity(root, personal);
    let deadline = Instant::now() + Duration::from_secs(10);
    Process::start(
        isolated(root, "git").args(["init", "--quiet", "--template="]),
        format!("trial {trial} git init"),
        None,
    )
    .finish(deadline);
    // Initialize the populated ledger without admitting the target session.
    seed_candidates(personal, candidates);
    let setup = format!("trial {trial} setup checkpoint");
    let reply = checkpoint(root, SETUP_SESSION, &setup, deadline);
    (deadline, reply)
}

fn verify_stops([left, right]: &[Value; 2], stored: &Value, trial: usize) {
    let a = reply_receipt(left, CANDIDATE, &format!("trial {trial} Stop A"));
    let b = reply_receipt(right, CANDIDATE, &format!("trial {trial} Stop B"));
    for field in ["receipt_id", "event_id", "decided_at", "fact_id"] {
        assert!(
            a[field] == b[field],
            "trial {trial} Stop A/B {field} mismatch"
        );
        assert!(
            stored[field] == a[field],
            "trial {trial} ledger {field} mismatch"
        );
    }
    assert!(a == stored, "trial {trial} Stop A differs from ledger");
    assert!(b == stored, "trial {trial} Stop B differs from ledger");
}

fn verify_store(personal: &Path, expected: &[Value], trial: usize) {
    let stored = committed_rows(personal, trial);
    let label = format!("trial {trial} ledger");
    assert_eq!(stored.len(), expected.len(), "{label} wrong receipt count");
    for receipt in expected {
        assert!(stored.contains(receipt), "{label} receipt changed");
    }
    verify_events(personal, expected, trial);
}

#[test]
fn simultaneous_stops_replay_one_personal_admission() {
    for trial in 1..=32 {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let personal = root.join("personal");
        let candidate = pending_candidate();
        let candidates = std::slice::from_ref(&candidate);
        let (deadline, setup) = prepare_trial(&root, &personal, candidates, trial);
        verify_setup(&setup, &personal, candidate, trial);
        let replies = dispatch_pair(&root, trial, deadline);

        let label = format!("trial {trial} ledger");
        let committed = committed_rows(&personal, trial);
        let stored = committed_receipt(&committed, CANDIDATE, &label);
        verify_stops(&replies, stored, trial);
        verify_events(&personal, &committed, trial);

        // Snapshot before retry so a replay that rewrites history cannot pass.
        let replay = format!("trial {trial} replay checkpoint");
        let output = checkpoint(&root, SESSION, &replay, deadline);
        let receipt = reply_receipt(&output, CANDIDATE, &replay);
        assert!(receipt == stored, "{replay} changed the receipt");
        verify_store(&personal, &committed, trial);
    }
}

#[test]
fn racing_stops_keep_personal_receipts_independent_across_sessions() {
    // The same principal and destination already have a settled decision.
    // Reusing that receipt, or overwriting it while settling the pending
    // candidate, would escape a race starting with an empty decision ledger.
    for trial in 1..=16 {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let personal = root.join("personal");
        let statement = "Keep synthetic reports in the blue tray.";
        let earlier = candidate(SETUP_SESSION, EARLIER, statement);
        let candidates = [earlier, pending_candidate()];
        let (deadline, initial) = prepare_trial(&root, &personal, &candidates, trial);

        let setup = format!("trial {trial} earlier checkpoint");
        let prior = reply_receipt(&initial, EARLIER, &setup);
        assert!(
            recorded_decision(&initial, &setup),
            "{setup} did not record the first decision"
        );
        verify_store(&personal, std::slice::from_ref(prior), trial);
        let pending = read_rows(&personal.join("candidates.jsonl"), &setup);
        assert!(pending.contains(&candidates[1]), "{setup} lost the target");

        let replies = dispatch_pair(&root, trial, deadline);
        let a = recorded_decision(&replies[0], &format!("trial {trial} Stop A"));
        let b = recorded_decision(&replies[1], &format!("trial {trial} Stop B"));
        assert_ne!(a, b, "trial {trial} expected one deciding Stop");

        let committed = committed_rows(&personal, trial);
        assert_eq!(committed.len(), 2, "trial {trial} expected two decisions");
        assert!(
            committed.contains(prior),
            "trial {trial} lost or changed the earlier receipt"
        );
        let current = committed
            .iter()
            .find(|row| row["candidate_id"] == CANDIDATE)
            .unwrap_or_else(|| panic!("trial {trial} missing new decision"));
        verify_stops(&replies, current, trial);
        for field in ["receipt_id", "event_id"] {
            assert!(
                current[field] != prior[field],
                "trial {trial} reused the earlier {field}"
            );
        }
        verify_events(&personal, &committed, trial);

        let replays = [
            ("raced", SESSION, CANDIDATE, current),
            ("earlier", SETUP_SESSION, EARLIER, prior),
        ];
        for (name, session, id, original) in replays {
            let replay = format!("trial {trial} {name} session replay");
            let output = checkpoint(&root, session, &replay, deadline);
            let receipt = reply_receipt(&output, id, &replay);
            assert!(receipt == original, "{replay} changed the receipt");
            assert!(
                !recorded_decision(&output, &replay),
                "{replay} recorded an already settled decision"
            );
            verify_store(&personal, &committed, trial);
        }
    }
}
