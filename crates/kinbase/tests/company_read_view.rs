//! The backup reader operates on a scoped projection, never the full log.
use kinbase::company::db::CompanyDb;
use kinbase::company::read_view::read;
use kinbase::crypto::PrivateKey;
use kinbase::hash::sha256_text;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

const COMPANY: &str = "test-company";
const SCOPE: &str = "company:library";

fn fixture(path: &Path) -> (CompanyDb, PrivateKey, String) {
    fixture_for(path, COMPANY)
}

fn fixture_for(path: &Path, company: &str) -> (CompanyDb, PrivateKey, String) {
    let root = PrivateKey::generate();
    let db = CompanyDb::open(path).unwrap();
    db.set_meta("company_id", company).unwrap();
    db.set_meta("root_public_key", &root.public().to_hex())
        .unwrap();
    let digest = sha256_text(&root.public().to_hex());
    (db, root, digest)
}

fn note(key: &PrivateKey, scope: &str, id: &str, text: &str, expiry: Option<&str>) -> Value {
    let mut value = json!({
        "schema": kinbase::model::EVENT_SCHEMA,
        "event_id": format!("evt_{id}"), "store_kind": "company",
        "authority_id": "test-authority", "authority_scope": scope,
        "fact_id": format!("fact_{id}"), "logical_key": format!("logical_{id}"),
        "atom_kind": "constraint", "scope": scope, "statement": text,
        "evidence_refs": ["private-reference"],
        "asserted_at": "2020-01-01T00:00:00.000Z",
        "effective_from": "2020-01-01T00:00:00.000Z",
        "disposition": "accepted",
        "distortion": {"trigger": "time", "loss_if_absent": "safety_critical", "rationale": "test"},
        "parents": [], "supersedes": [], "redundancy_with": [], "complements": [],
        "company_refs": [], "authority_snapshot_cursor": "0",
        "confidence": "high", "unresolved_uncertainty": ""
    });
    if let Some(until) = expiry {
        value["effective_until"] = json!(until);
    }
    key.sign_document("fact-event", &value).unwrap()
}

fn admit(db: &CompanyDb, note: &Value, verification: &str) {
    db.append_event(
        note["event_id"].as_str().unwrap(),
        "fact-event",
        "fact-event",
        note,
        note["signer"].as_str().unwrap(),
        verification,
        None,
    )
    .unwrap()
    .unwrap();
}

fn register(db: &CompanyDb, key: &PrivateKey, scope: &str) {
    register_as(db, key, scope, "test-authority");
}

fn register_as(db: &CompanyDb, key: &PrivateKey, scope: &str, owner: &str) {
    db.upsert_registry_entry(
        &json!({"authority_id":owner,"scope":scope,
            "public_key":key.public().to_hex(), "capabilities":["answer"], "status":"active"}),
        1,
    )
    .unwrap();
}

#[test]
fn cli_returns_only_the_current_verified_scope_without_provenance_or_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("company.db");
    let (db, key, pin) = fixture(&path);
    register(&db, &key, SCOPE);
    register(&db, &key, "company:other");
    admit(
        &db,
        &note(&key, SCOPE, "a", "Lunar orchard", None),
        "verified",
    );
    admit(
        &db,
        &note(&key, "company:other", "b", "Other note", None),
        "verified",
    );
    admit(
        &db,
        &note(&key, SCOPE, "c", "Unverified", None),
        "unverified",
    );
    admit(
        &db,
        &note(
            &key,
            SCOPE,
            "d",
            "Expired",
            Some("2020-01-02T00:00:00.000Z"),
        ),
        "verified",
    );
    let mut damaged = note(&key, SCOPE, "e", "Before", None);
    damaged["statement"] = json!("After");
    admit(&db, &damaged, "verified");
    drop(db);
    let before = fs::read(&path).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .args(["--json", "company", "read-view", "--database"])
        .arg(&path)
        .args([
            "--company-id",
            COMPANY,
            "--authority-scope",
            SCOPE,
            "--root-sha256",
            &pin,
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let view = serde_json::from_slice::<Value>(&result.stdout).unwrap();
    assert!(
        view == json!({"schema":"kinbase-read-view/1",
        "facts":[{"id":"evt_a","statement":"Lunar orchard"}]})
    );
    assert!(before == fs::read(&path).unwrap());
}

#[test]
fn one_cli_reads_two_companies_with_independent_scope_owners() {
    #[derive(serde::Deserialize)]
    struct Profile<'a> {
        company: &'a str,
        owner: &'a str,
        scope: &'a str,
        statement: &'a str,
    }

    let profiles: [Profile<'_>; 2] = serde_json::from_str(
        r#"[
            {"company":"opal-press", "owner":"editor-lark",
             "scope":"library:books", "statement":"Bind the lunar atlas"},
            {"company":"tidal-studio", "owner":"curator-elm",
             "scope":"exhibit:art", "statement":"Frame the solar map"}
        ]"#,
    )
    .unwrap();
    let home = tempfile::tempdir().unwrap();
    let owners = [PrivateKey::generate(), PrivateKey::generate()];
    let backups: [_; 2] = std::array::from_fn(|i| {
        let profile = &profiles[i];
        let path = home.path().join(format!("store-{i}.db"));
        let (db, root, pin) = fixture_for(&path, profile.company);
        register_as(&db, &owners[i], profile.scope, profile.owner);
        let trust = kinbase::company::trust::load(&db, &root.public()).unwrap();
        assert!(trust.authority_owner_by_scope()[profile.scope] == profile.owner);

        // Reuse the same event, fact and logical IDs in both stores. Even a
        // recorded verification cannot authorize the other company's signer.
        for (author, id) in [(i, "shared"), (1 - i, "foreign")] {
            let signer = &owners[author];
            let mut claim = note(signer, profile.scope, id, profiles[author].statement, None);
            claim["company_id"] = json!(profile.company);
            claim["authority_id"] = json!(profiles[author].owner);
            let signed = signer.sign_document("fact-event", &claim).unwrap();
            admit(&db, &signed, "verified");
        }
        (path, pin)
    });

    let binary = env!("CARGO_BIN_EXE_kinbase");
    for i in [0_usize, 1, 0] {
        let profile = &profiles[i];
        let other = &profiles[1 - i];
        let (path, pin) = &backups[i];
        let invoke = |company: &str, scope: &str, digest: &str| {
            Command::new(binary)
                .env_clear()
                .env("HOME", home.path())
                .env("XDG_CONFIG_HOME", home.path().join("config"))
                .env("XDG_STATE_HOME", home.path().join("state"))
                .current_dir(home.path())
                .args(["--json", "company", "read-view", "--database"])
                .arg(path)
                .args([
                    "--company-id",
                    company,
                    "--authority-scope",
                    scope,
                    "--root-sha256",
                    digest,
                ])
                .output()
                .unwrap()
        };
        for (scope, facts) in [
            (
                profile.scope,
                json!([{"id":"evt_shared","statement":profile.statement}]),
            ),
            (other.scope, json!([])),
        ] {
            let result = invoke(profile.company, scope, pin);
            assert!(result.status.success() && result.stderr.is_empty());
            let view: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert!(view == json!({"schema":"kinbase-read-view/1","facts":facts}));
        }
        for (company, digest) in [(other.company, pin), (profile.company, &backups[1 - i].1)] {
            let result = invoke(company, profile.scope, digest);
            assert_eq!(result.status.code(), Some(4));
            let error: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert!(error["error"]["code"] == "CONFIG_INVARIANT");
            for stream in [&result.stdout, &result.stderr] {
                let text = String::from_utf8_lossy(stream);
                assert!(profiles.iter().all(|p| !text.contains(p.statement)));
            }
        }
    }
}

#[test]
fn missing_store_foreign_backup_wrong_root_and_unbounded_scopes_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    assert!(read(&path, COMPANY, &sha256_text("unknown"), SCOPE).is_err());
    assert!(!path.exists());
    let (db, _, pin) = fixture(&path);
    drop(db);
    assert_eq!(
        read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"],
        json!([])
    );
    assert!(read(&path, "other", &pin, SCOPE).is_err());
    assert!(read(&path, COMPANY, &sha256_text("other"), SCOPE).is_err());
    for bad in ["", "*", "company:", "company:%", "company:?", " library"] {
        assert!(read(&path, COMPANY, &pin, bad).is_err());
    }
    let db = CompanyDb::connect(&path).unwrap();
    db.set_meta("schema_version", "999").unwrap();
    drop(db);
    assert!(read(&path, COMPANY, &pin, SCOPE).is_err());
}

#[test]
fn private_regular_backup_is_required_and_permissions_are_never_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("company.db");
    let (db, _, pin) = fixture(&path);
    drop(db);
    let link = dir.path().join("alias");
    symlink(&path, &link).unwrap();
    assert!(read(&link, COMPANY, &pin, SCOPE).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read(&path, COMPANY, &pin, SCOPE).is_err());
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o644);
}

#[test]
fn scope_revocation_removes_a_previously_visible_note() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("company.db");
    let (db, _, pin) = fixture(&path);
    let author = PrivateKey::generate();
    register(&db, &author, SCOPE);
    admit(&db, &note(&author, SCOPE, "a", "Orchard", None), "verified");
    drop(db);
    assert_eq!(
        read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let db = CompanyDb::connect(&path).unwrap();
    db.append_event(
        "revoke",
        "revocation",
        "revocation",
        &json!({"revoked_key":author.public().to_hex(), "revoked_scope":SCOPE,
            "effective_at":"2021-01-01T00:00:00.000Z"}),
        "test",
        "verified",
        None,
    )
    .unwrap();
    drop(db);
    assert_eq!(
        read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"],
        json!([])
    );
}

#[test]
fn withdrawals_by_event_or_fact_id_hide_the_current_note() {
    for target in ["evt_a", "fact_a"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("withdrawn.db");
        let (db, key, pin) = fixture(&path);
        register(&db, &key, SCOPE);
        admit(&db, &note(&key, SCOPE, "a", "Orchard", None), "verified");
        drop(db);
        assert_eq!(
            read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let db = CompanyDb::connect(&path).unwrap();
        let mut action = note(&key, SCOPE, "withdraw", "Data correction", None);
        action["disposition"] = json!("never_true");
        action["parents"] = json!([target]);
        let signed = key.sign_document("fact-event", &action).unwrap();
        admit(&db, &signed, "verified");
        drop(db);
        assert!(
            read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"] == json!([]),
            "withdrawal by {target}"
        );
    }
}

#[test]
fn a_signature_does_not_override_an_explicit_company_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scoped.db");
    let (db, key, pin) = fixture(&path);
    register(&db, &key, SCOPE);
    for (id, company) in [("a", COMPANY), ("b", "other")] {
        let mut claim = note(&key, SCOPE, id, "Lunar orchard", None);
        claim["company_id"] = json!(company);
        let signed = key.sign_document("fact-event", &claim).unwrap();
        admit(&db, &signed, "verified");
    }
    drop(db);
    assert!(
        read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"]
            == json!([{"id":"evt_a", "statement":"Lunar orchard"}])
    );
}

#[test]
fn human_output_preserves_the_same_ids_and_statements() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("human.db");
    let (db, key, pin) = fixture(&path);
    register(&db, &key, SCOPE);
    admit(
        &db,
        &note(&key, SCOPE, "a", "Lunar orchard", None),
        "verified",
    );
    drop(db);
    let result = Command::new(env!("CARGO_BIN_EXE_kinbase"))
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .args(["company", "read-view", "--database"])
        .arg(&path)
        .args([
            "--company-id",
            COMPANY,
            "--authority-scope",
            SCOPE,
            "--root-sha256",
            &pin,
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let visible = String::from_utf8(result.stdout).unwrap();
    assert!(visible.contains("evt_a") && visible.contains("Lunar orchard"));
    assert!(!visible.contains("private-reference"));
}

#[test]
fn only_a_closed_backup_is_read_and_no_journal_is_created() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("name with %23?#.db");
    let (db, _, pin) = fixture(&path);
    assert!(read(&path, COMPANY, &pin, SCOPE).is_err());
    drop(db);
    assert!(read(&path, COMPANY, &pin, SCOPE).is_ok());
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut adjacent = path.as_os_str().to_owned();
        adjacent.push(suffix);
        assert!(!Path::new(&adjacent).exists());
        fs::write(&adjacent, b"unexpected").unwrap();
        assert!(read(&path, COMPANY, &pin, SCOPE).is_err());
        assert_eq!(fs::read(&adjacent).unwrap(), b"unexpected");
        fs::remove_file(adjacent).unwrap();
    }
}

#[test]
fn one_withdrawal_cannot_borrow_authority_from_the_first_target() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mixed.db");
    let (db, steward, pin) = fixture(&path);
    let author = PrivateKey::generate();
    let other = "company:other";
    register(&db, &author, SCOPE);
    register(&db, &steward, other);
    admit(
        &db,
        &note(&author, SCOPE, "a", "Lunar orchard", None),
        "verified",
    );
    admit(
        &db,
        &note(&steward, other, "b", "Solar orchard", None),
        "verified",
    );
    let mut action = note(&author, SCOPE, "withdraw", "Data correction", None);
    action["disposition"] = json!("never_true");
    action["supersedes"] = json!(["fact_a", "evt_b"]);
    admit(
        &db,
        &author.sign_document("fact-event", &action).unwrap(),
        "verified",
    );
    let trust = kinbase::company::trust::load(&db, &steward.public()).unwrap();
    let now = kinbase::time::now_rfc3339_millis();
    let cache = kinbase::company::view_cache::ViewCache::default();
    let snapshot = cache.read(&db, &trust, &now, &now).unwrap();
    let outcomes = &snapshot.lifecycle_rows;
    assert_eq!(outcomes.len(), 2);
    for (scope, target, allowed) in [(SCOPE, "evt_a", true), (other, "evt_b", false)] {
        let entry = outcomes
            .iter()
            .find(|row| row["target_scope"] == scope)
            .unwrap();
        assert_eq!(entry["accepted"], allowed);
        assert!(entry["target_event_ids"] == json!([target]));
    }
    drop(db);
    assert!(read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"] == json!([]));
    assert!(
        read(&path, COMPANY, &pin, other).unwrap()["facts"]
            == json!([{"id":"evt_b", "statement":"Solar orchard"}])
    );
}

#[test]
fn an_event_id_takes_precedence_over_an_unrelated_fact_alias() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ambiguous.db");
    let (db, key, pin) = fixture(&path);
    register(&db, &key, SCOPE);
    admit(
        &db,
        &note(&key, SCOPE, "a", "Lunar orchard", None),
        "verified",
    );
    let mut adjacent = note(&key, SCOPE, "b", "Solar orchard", None);
    adjacent["fact_id"] = json!("evt_a");
    admit(
        &db,
        &key.sign_document("fact-event", &adjacent).unwrap(),
        "verified",
    );
    let mut action = note(&key, SCOPE, "withdraw", "Data correction", None);
    action["disposition"] = json!("never_true");
    action["parents"] = json!(["evt_a"]);
    admit(
        &db,
        &key.sign_document("fact-event", &action).unwrap(),
        "verified",
    );
    drop(db);
    assert!(
        read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"]
            == json!([{"id":"evt_b", "statement":"Solar orchard"}])
    );
}

#[test]
fn a_later_alias_cannot_redirect_an_earlier_withdrawal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("later.db");
    let (db, key, pin) = fixture(&path);
    register(&db, &key, SCOPE);
    admit(
        &db,
        &note(&key, SCOPE, "a", "Lunar orchard", None),
        "verified",
    );
    let mut action = note(&key, SCOPE, "withdraw", "Data correction", None);
    action["disposition"] = json!("never_true");
    action["parents"] = json!(["fact_a"]);
    admit(
        &db,
        &key.sign_document("fact-event", &action).unwrap(),
        "verified",
    );
    let mut later = note(&key, SCOPE, "b", "Solar orchard", None);
    later["event_id"] = json!("fact_a");
    admit(
        &db,
        &key.sign_document("fact-event", &later).unwrap(),
        "verified",
    );
    drop(db);
    assert!(
        read(&path, COMPANY, &pin, SCOPE).unwrap()["facts"]
            == json!([{"id":"fact_a", "statement":"Solar orchard"}])
    );
}
