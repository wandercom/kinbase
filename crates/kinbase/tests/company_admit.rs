//! Documents signed elsewhere enter a closed backup copy without a root key.
use kinbase::company::db::CompanyDb;
use kinbase::crypto::PrivateKey;
use kinbase::hash::sha256_text;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const COMPANY: &str = "test-company";
const SCOPE: &str = "company:library";

struct Store {
    dir: tempfile::TempDir,
    path: PathBuf,
    root: PrivateKey,
    pin: String,
}

impl Store {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("copy.db");
        let root = PrivateKey::generate();
        let db = CompanyDb::open(&path).unwrap();
        db.set_meta("company_id", COMPANY).unwrap();
        db.set_meta("root_public_key", &root.public().to_hex())
            .unwrap();
        drop(db);
        let pin = sha256_text(&root.public().to_hex());
        Self { dir, path, root, pin }
    }

    fn run(&self, company: &str, pin: &str, command: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kinbase"))
            .env_clear()
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .current_dir(self.dir.path())
            .args(["--json", "company"])
            .args(command)
            .arg("--database")
            .arg(&self.path)
            .args(["--company-id", company, "--root-sha256", pin])
            .output()
            .unwrap()
    }

    fn admit_as(&self, company: &str, pin: &str, documents: &[Value]) -> Output {
        let file = self.dir.path().join("signed.jsonl");
        let lines: Vec<_> = documents.iter().map(Value::to_string).collect();
        fs::write(&file, lines.join("\n") + "\n").unwrap();
        self.run(
            company,
            pin,
            &["admit", "--documents", file.to_str().unwrap()],
        )
    }

    fn admit(&self, documents: &[Value]) -> Output {
        self.admit_as(COMPANY, &self.pin, documents)
    }

    fn accept(&self, documents: &[Value]) -> Value {
        let result = self.admit(documents);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut companion = self.path.as_os_str().to_owned();
            companion.push(suffix);
            assert!(!Path::new(&companion).exists());
        }
        serde_json::from_slice(&result.stdout).unwrap()
    }

    /// Refused for this reason. Any other failure to run is not a pass.
    fn refuse(&self, documents: &[Value], code: &str, message: &str) {
        Self::refused(&self.admit(documents), code, message);
    }

    fn refused(result: &Output, code: &str, message: &str) {
        assert!(!result.status.success());
        let error = &serde_json::from_slice::<Value>(&result.stdout).unwrap()["error"];
        assert_eq!(error["code"], code, "{error}");
        assert!(
            error["message"].as_str().unwrap().contains(message),
            "{error}"
        );
    }

    fn visible(&self) -> Value {
        let result = self.run(
            COMPANY,
            &self.pin,
            &["read-view", "--authority-scope", SCOPE],
        );
        assert!(result.status.success());
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["facts"].clone()
    }
}

fn registry(signer: &PrivateKey, author: &PrivateKey, cursor: &str) -> Value {
    let document = json!({
        "schema": kinbase::model::REGISTRY_SCHEMA, "authority_cursor": cursor,
        "entries": [{"authority_id": "librarian", "scope": SCOPE, "status": "active",
            "public_key": author.public().to_hex(), "channel": "session",
            "capabilities": ["facts:write"]}],
    });
    signer
        .sign_document("authority-registry-entry", &document)
        .unwrap()
}

fn note(author: &PrivateKey, id: &str, text: &str, disposition: &str, replaces: &[&str]) -> Value {
    let document = json!({
        "schema": kinbase::model::EVENT_SCHEMA, "event_id": format!("evt_{id}"),
        "store_kind": "company", "company_id": COMPANY, "authority_id": "librarian",
        "authority_scope": SCOPE, "scope": SCOPE, "fact_id": "fact_orchard",
        "logical_key": "library/orchard", "atom_kind": "decision", "statement": text,
        "evidence_refs": ["https://example.org/orchard"],
        "asserted_at": "2026-01-01T00:00:00.000Z", "effective_from": "2026-01-01T00:00:00.000Z",
        "disposition": disposition,
        "distortion": {"trigger": "orchard", "loss_if_absent": 6000, "rationale": "test"},
        "parents": [], "supersedes": replaces, "redundancy_with": [], "complements": [],
        "company_refs": [], "authority_snapshot_cursor": "1", "confidence": 10000,
        "standing": "ratified", "provenance": "human"
    });
    author.sign_document("fact-event", &document).unwrap()
}

#[test]
fn a_signed_note_is_added_edited_and_withdrawn_without_a_private_key() {
    let store = Store::new();
    let author = PrivateKey::generate();
    let report = store.accept(&[
        registry(&store.root, &author, "1"),
        note(&author, "a", "Lunar orchard", "accepted", &[]),
    ]);
    assert_eq!(report["schema"], "kinbase-admission/1");
    assert_eq!(report["admitted"][0]["status"], "published");
    assert_eq!(
        report["admitted"][1],
        json!({"id": "evt_a", "status": "committed", "admission": "new"})
    );
    assert_eq!(
        store.visible(),
        json!([{"id": "evt_a", "statement": "Lunar orchard"}])
    );
    // The same bytes again change nothing.
    let again = store.accept(&[note(&author, "a", "Lunar orchard", "accepted", &[])]);
    assert_eq!(again["admitted"][0]["admission"], "duplicate");
    store.accept(&[note(&author, "b", "Solar orchard", "accepted", &["evt_a"])]);
    assert_eq!(
        store.visible(),
        json!([{"id": "evt_b", "statement": "Solar orchard"}])
    );
    store.accept(&[note(
        &author,
        "c",
        "Withdrawn.",
        "retracted",
        &["evt_a", "evt_b"],
    )]);
    assert_eq!(store.visible(), json!([]));
}

#[test]
fn a_document_its_authority_did_not_sign_is_refused() {
    let author = PrivateKey::generate();
    let stranger = PrivateKey::generate();
    let store = Store::new();
    // Only the root can say who owns a scope.
    store.refuse(
        &[registry(&stranger, &author, "1")],
        "AUTHORITY_WRONG_SCOPE",
        "steward key",
    );
    store.refuse(
        &[note(&author, "a", "Lunar orchard", "accepted", &[])],
        "AUTHORITY_WRONG_SCOPE",
        "exact authority scope",
    );
    store.accept(&[registry(&store.root, &author, "1")]);
    let mut altered = note(&author, "a", "Lunar orchard", "accepted", &[]);
    altered["statement"] = json!("Solar orchard");
    let mut unsigned = note(&author, "a", "Lunar orchard", "accepted", &[]);
    unsigned.as_object_mut().unwrap().remove("signature");
    let foreign = note(&stranger, "a", "Lunar orchard", "accepted", &[]);
    let other = json!({"schema": "kinbase-revocation/1"});
    for (document, code, message) in [
        (altered, "SIGNATURE_INVALID", "signature failed"),
        (unsigned, "DIGEST_MISMATCH", "signature"),
        (foreign, "AUTHORITY_WRONG_SCOPE", "exact authority scope"),
        (other, "CONFIG_INVARIANT", "admitted offline"),
    ] {
        store.refuse(&[document], code, message);
        assert_eq!(store.visible(), json!([]));
    }
    // A replaced registry cannot return, and a new key does not inherit notes.
    let next = PrivateKey::generate();
    store.accept(&[note(&author, "a", "Lunar orchard", "accepted", &[])]);
    store.accept(&[registry(&store.root, &next, "2")]);
    assert_eq!(store.visible(), json!([]));
    store.refuse(
        &[registry(&store.root, &author, "1")],
        "APPROVAL_REPLAY",
        "superseded",
    );
}

#[test]
fn a_wrong_store_or_an_open_one_is_left_untouched() {
    let store = Store::new();
    let author = PrivateKey::generate();
    let document = [registry(&store.root, &author, "1")];
    let before = fs::read(&store.path).unwrap();
    for (company, pin, message) in [
        ("other", store.pin.as_str(), "wrong Company"),
        (COMPANY, sha256_text("other").as_str(), "root digest"),
    ] {
        let result = store.admit_as(company, pin, &document);
        Store::refused(&result, "CONFIG_INVARIANT", message);
    }
    let wal = store.dir.path().join("copy.db-wal");
    fs::write(&wal, b"unexpected").unwrap();
    store.refuse(&document, "CONFIG_INVARIANT", "sidecar");
    assert_eq!(fs::read(&wal).unwrap(), b"unexpected");
    assert!(before == fs::read(&store.path).unwrap());
}
