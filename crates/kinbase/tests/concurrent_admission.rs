//! Two processes admitting one candidate to the Codebase at the same time
//! (#61).
//!
//! - An admission that finds no nonce reservation builds its own event bytes.
//!   If another admission binds and completes the reservation before this
//!   one checks it, this one commits the bytes the other bound, not its own.
//!   It used to keep its own: it skipped the event write the other had done,
//!   then re-read its own content address, which held nothing, and failed
//!   with `RUN_INTEGRITY_FAILED` ("re-read committed event: entity not
//!   found") for a capture that had landed.

mod support;

use kinbase::crypto::PrivateKey;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::SpawnAlone;
use tempfile::TempDir;

const REPOSITORY: &str = "01234567-89ab-cdef-0123-456789abcdef";

fn private_write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("open private file");
    file.write_all(bytes).expect("write private file");
}

struct Certified {
    _temp: TempDir,
    root: PathBuf,
    home: PathBuf,
    config_home: PathBuf,
    personal: PathBuf,
    repo: PathBuf,
    maintainer: PrivateKey,
}

/// A certified repository whose Codebase destination signs with
/// `maintainer`. Company is configured but unreachable.
fn certified() -> Certified {
    let temp = TempDir::new().expect("tempdir");
    let root = temp.path().to_path_buf();
    let home = root.join("home");
    let config_home = root.join("config-home");
    let config = config_home.join("kinbase");
    let personal = root.join("personal");
    let repo = root.join("repository");
    for directory in [&home, &config, &personal] {
        fs::create_dir_all(directory).expect("dir");
    }
    let root_key = PrivateKey::generate();
    let maintainer = PrivateKey::generate();
    private_write(
        &config.join("root-public.key"),
        format!("{}\n", root_key.public().to_hex()).as_bytes(),
    );
    private_write(&config.join("facts.token"), b"facts-token\n");
    private_write(
        &config.join("maintainer.key"),
        format!("{}\n", maintainer.to_seed_text()).as_bytes(),
    );
    let quoted = |path: &Path| format!("\"{}\"", path.display());
    private_write(
        &config.join("config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = {}\n\n[company]\nurl = \"http://127.0.0.1:1\"\nfacts_token_file = {}\nroot_public_key_file = {}\ncache_root = {}\nmaintainer_key_file = {}\n",
            quoted(&personal),
            quoted(&config.join("facts.token")),
            quoted(&config.join("root-public.key")),
            quoted(&root.join("company-cache")),
            quoted(&config.join("maintainer.key")),
        )
        .as_bytes(),
    );
    let git = Command::new("git")
        .args(["init", "--initial-branch=main"])
        .arg(&repo)
        .output_alone()
        .expect("git init");
    assert!(git.status.success());
    let certificate = root_key
        .sign_document(
            "repo-certificate",
            &json!({
                "schema": "kinbase-repo-certificate/1",
                "repository_uuid": REPOSITORY,
                "issued_at": "2026-09-07T12:00:00.000Z",
                "company_id": "company-test"
            }),
        )
        .expect("certificate");
    let certificate_file = root.join("certificate.json");
    private_write(
        &certificate_file,
        kinbase::json::canonical_text(&certificate).as_bytes(),
    );
    let init = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .current_dir(&repo)
        .args(["repo", "init", "--json", "--repo"])
        .arg(&repo)
        .arg("--certificate")
        .arg(&certificate_file)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("KINBASE_COMPANY_URL")
        .output_alone()
        .expect("repo init");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    Certified {
        _temp: temp,
        root,
        home,
        config_home,
        personal,
        repo,
        maintainer,
    }
}

/// One journal marker, as `FanoutJournal::write` leaves it.
fn marker(
    candidate: &str,
    destination: &str,
    transition: &str,
    state: &str,
    extra: Value,
) -> Value {
    let mut marker = json!({
        "schema": "kinbase-fanout-journal/1",
        "candidate_id": candidate,
        "destination": destination,
        "transition": transition,
        "journal_state": state,
        "updated_at": "2026-11-03T19:24:42.527Z"
    });
    if let (Value::Object(target), Value::Object(source)) = (&mut marker, extra) {
        target.extend(source);
    }
    marker
}

/// A child that is killed and reaped if the test fails while it runs, so a
/// checkpoint blocked on the FIFO never outlives the test.
struct Reaped(Option<std::process::Child>);

impl Reaped {
    fn running(&mut self) -> &mut std::process::Child {
        self.0.as_mut().expect("child")
    }
}

impl Drop for Reaped {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push(path);
        }
    }
    found.sort();
    found
}

#[test]
fn an_admission_commits_the_bytes_another_bound_while_it_built_its_own() {
    let world = certified();
    let candidate = "cand_raced";
    let destination = format!("codebase:{REPOSITORY}");
    let statement = "The retry scheduler caps backoff at 30 seconds.";
    let canonical = kinbase::json::canonical_text(&json!({
        "atom_kind": "constraint",
        "destination": destination,
        "scope": "repository",
        "statement": statement
    }));
    let payload_digest = kinbase::hash::sha256_text(&canonical);
    private_write(
        &world.personal.join("candidates.jsonl"),
        format!(
            "{}\n",
            kinbase::json::canonical_text(&json!({
                "candidate_id": candidate,
                "session_id": "sess_raced",
                "admission_mode": "automatic",
                "destination": destination,
                "principal": "principal-a",
                "canonical": canonical,
                "payload_digest": payload_digest,
                "confidence": 8000
            }))
        )
        .as_bytes(),
    );

    // The other admission's event: signed by the same destination key, a
    // moment earlier, so its bytes and content address differ from any this
    // admission builds.
    let fact_id = kinbase::model::fact_id("codebase", "repository", statement);
    let asserted_at = "2026-11-03T19:24:42.400Z";
    let document = json!({
        "schema": kinbase::model::EVENT_SCHEMA,
        "event_id": kinbase::model::event_id(
            &fact_id,
            &kinbase::model::semantic_digest(statement),
            asserted_at,
            &world.maintainer.public().to_hex(),
        ),
        "store_kind": "codebase",
        "authority_id": "repository-maintainer",
        "authority_scope": "repository",
        "repository_id": REPOSITORY,
        "fact_id": fact_id,
        "logical_key": kinbase::model::logical_key("codebase", "repository", &fact_id),
        "atom_kind": "constraint",
        "scope": "repository",
        "statement": statement,
        "evidence_refs": [candidate],
        "asserted_at": asserted_at,
        "effective_from": asserted_at,
        "disposition": "current",
        "distortion": {"trigger": "dependent decision", "loss_if_absent": 8000, "rationale": "test"},
        "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
        "company_refs": [], "authority_snapshot_cursor": "0", "confidence": 8000,
        "standing": "present", "provenance": "human"
    });
    let signed = world
        .maintainer
        .sign_document("fact-event", &document)
        .expect("sign");
    let bound = kinbase::json::record_text(&signed).expect("canonical event");
    let bound_digest = kinbase::hash::sha256_text(&bound);
    let relative = kinbase::paths::sharded_relative(&bound_digest).expect("sharded path");
    let event_path = world.repo.join(".kin/events").join(&relative);
    private_write(&event_path, bound.as_bytes());

    // The other admission has reserved the nonce for its bytes and written
    // its event; this one is about to read the reservation.
    let journal = world.repo.join(".kin/local/journal/fanout").join(candidate);
    fs::create_dir_all(&journal).expect("journal");
    private_write(
        &journal.join("event_append_rename.json"),
        kinbase::json::canonical_text(&marker(
            candidate,
            &destination,
            "event_append_rename",
            "event_appended",
            json!({
                "event_digest": bound_digest,
                "event_path": format!(".kin/events/{}", relative.display()),
                "created": true
            }),
        ))
        .as_bytes(),
    );
    let reservation = world.root.join("reservation.json");
    private_write(
        &reservation,
        kinbase::json::canonical_text(&marker(
            candidate,
            &destination,
            "nonce_reservation",
            "nonce_reserved",
            json!({
                "nonce": Value::Null,
                "payload_digest": payload_digest,
                "receipt_id": "receipt_raced",
                "principal": "principal-a",
                "event_canonical": bound,
                "event_digest": bound_digest,
            }),
        ))
        .as_bytes(),
    );
    // The reservation is a FIFO until this admission first reads it, so its
    // first read is the moment before the other admission bound its bytes.
    let marker_path = journal.join("nonce_reservation.json");
    let fifo = std::ffi::CString::new(marker_path.as_os_str().as_encoded_bytes()).expect("path");
    // SAFETY: mkfifo on a NUL-terminated path this test owns.
    assert_eq!(
        unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) },
        0,
        "mkfifo: {}",
        std::io::Error::last_os_error()
    );

    let mut child = Reaped(Some(
        Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .current_dir(&world.repo)
            .args(["session", "checkpoint", "--json", "sess_raced"])
            .env("HOME", &world.home)
            .env("XDG_CONFIG_HOME", &world.config_home)
            .env_remove("KINBASE_COMPANY_URL")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn_alone()
            .expect("spawn kinbase session checkpoint"),
    ));

    // A nonblocking open for writing succeeds only once a reader has the
    // FIFO open: the admission is reading the reservation and finds none.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let writer = loop {
        match OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&marker_path)
        {
            Ok(writer) => break writer,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {}
            Err(error) => panic!("open the reservation FIFO: {error}"),
        }
        if let Some(status) = child.running().try_wait().expect("poll checkpoint") {
            panic!("checkpoint exited ({status}) without reading the reservation");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "checkpoint never read the reservation"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
    // Meanwhile the other admission binds and completes its reservation.
    // Every later read finds it; the read in flight sees nothing.
    fs::rename(&reservation, &marker_path).expect("complete the reservation");
    drop(writer);
    while child
        .running()
        .try_wait()
        .expect("poll checkpoint")
        .is_none()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "checkpoint did not finish"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let output = child
        .0
        .take()
        .expect("child")
        .wait_with_output()
        .expect("wait for checkpoint");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "checkpoint failed\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("re-read committed event") && !stderr.contains("re-read committed event"),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    // One event, the bound one, and one receipt naming it.
    assert_eq!(
        files_under(&world.repo.join(".kin/events")),
        vec![event_path],
        "only the bound event is committed"
    );
    let receipts = files_under(&world.repo.join(".kin/local/receipts").join(REPOSITORY));
    assert_eq!(
        receipts,
        vec![
            world
                .repo
                .join(".kin/local/receipts")
                .join(REPOSITORY)
                .join(format!("{bound_digest}.json"))
        ],
        "the receipt names the bound event"
    );
    let receipt: Value =
        serde_json::from_slice(&fs::read(&receipts[0]).expect("receipt")).expect("receipt JSON");
    assert_eq!(receipt["event_digest"], bound_digest.as_str(), "{receipt}");
    let done: Value =
        serde_json::from_slice(&fs::read(journal.join("done.json")).expect("done marker"))
            .expect("done JSON");
    assert_eq!(done["journal_state"], "done");
}
