use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

use kinbase::lifecycle::{TrustFacts, derive};
use kinbase::model::Observation;
use kinbase::private::PrivateStore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const AS_OF: &str = "2026-02-01T00:00:00.000Z";
const PERSONAL: [&str; 3] = ["codex_jsonl", "claude_jsonl", "grok_jsonl"];
const STATES: [(&str, &str); 3] = [
    ("observed", "current"),
    ("superseded", "superseded"),
    ("retracted", "withdrawn"),
];

fn sha256(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn observation(source: &str, name: &str, words: &str) -> Observation {
    let line = json!({"source": source, "id": name, "text": words}).to_string();
    let digest = sha256(&line);
    Observation {
        observation_id: format!("obs_{}", sha256(&format!("{source}\0{name}\0{digest}"))),
        source_kind: source.into(),
        source_identity: format!("fixture-{source}"),
        native_id: name.into(),
        body_ref: format!("sha256:{digest}"),
        content_digest: digest,
        extraction_version: "kinbase-extract/1".into(),
        provenance: "unknown".into(),
        observed_at: "2026-01-01T00:00:00Z".into(),
        lifecycle: "observed".into(),
        disposition: "current".into(),
        atom_kind: Some("claim".into()),
        logical_key: Some(name.into()),
        statement: Some(words.into()),
        ..Observation::default()
    }
}

// D4/C2 specify this encoding for ordinary public rows and all histories.
fn existing_id(key: &str, middle: &str, observation_id: &str) -> String {
    let hex = sha256(&format!("{key}\0{middle}\0{observation_id}"));
    format!("dfact_{}", &hex[..40])
}

fn personal_id(obs: &Observation) -> String {
    let view = derive(std::slice::from_ref(obs), &TrustFacts::default(), AS_OF);
    assert_eq!(view.facts.len(), 1);
    let fact = &view.facts[0];
    assert_eq!(fact.store_kind, "personal");
    assert_eq!(fact.state, "current");
    assert_eq!(fact.source_kind, obs.source_kind);
    assert_eq!(Some(&fact.logical_key), obs.logical_key.as_ref());
    assert_eq!(fact.evidence_refs, [obs.observation_id.as_str()]);
    assert!(!fact.fact_id.is_empty());
    fact.fact_id.clone()
}

#[test]
fn personal_identity_depends_only_on_key_and_observation() {
    // D2/D3: isolate each input. Re-ingesting edited text could also change the ledger id.
    let original = observation("codex_jsonl", "route", "Choose the copper bridge.");
    let id = personal_id(&original);
    for source in PERSONAL {
        let mut obs = original.clone();
        obs.source_kind = source.into();
        obs.statement = Some("Take the orchard road!".into());
        assert_eq!(personal_id(&obs), id, "{source} changed identity with text");
        obs.statement = None;
        assert_eq!(personal_id(&obs), id, "{source} changed identity without text");
    }

    let mut other = observation("grok_jsonl", "route", "Another record.");
    other.observation_id.clone_from(&original.observation_id);
    assert_eq!(personal_id(&other), id, "record metadata changed identity");

    let mut changed = original.clone();
    changed.logical_key = Some("arrival".into());
    assert_ne!(personal_id(&changed), id, "different keys collapsed");
    let mut sibling = original;
    sibling.observation_id = format!("obs_{}", sha256("second observation"));
    assert_ne!(personal_id(&sibling), id, "same-key observations collapsed");
}

#[test]
fn shared_rows_keep_their_words_digests_and_identifiers() {
    // D4: broad redaction or a new id recipe must not rewrite shared rows.
    let words = "Cafe\u{301} - REPORT #42!";
    let digest = sha256("caféreport42"); // NFC, lowercase, alphanumeric only.
    for (source, store) in [("kindex", "codebase"), ("authority_answer", "company")] {
        let mut obs = observation(source, "report", words);
        let mut trust = TrustFacts::default();
        if source == "kindex" {
            obs.disposition = "accepted".into();
        } else {
            obs.scope = Some("reports".into());
            obs.signer = Some("editor".into());
            obs.attributes = Some(json!({"signature_valid": true}));
            trust.active_entries.push((
                "reports".into(),
                "editor".into(),
                obs.source_identity.clone(),
                "1".into(),
            ));
        }
        for (lifecycle, state) in STATES {
            obs.lifecycle = lifecycle.into();
            let view = derive(std::slice::from_ref(&obs), &trust, AS_OF);
            assert_eq!(view.facts.len(), 1, "{source} {state}");
            let fact = &view.facts[0];
            assert_eq!(fact.store_kind, store);
            assert_eq!(fact.source_kind, source);
            assert_eq!(fact.state, state);
            assert_eq!(fact.logical_key, "report");
            assert_eq!(fact.evidence_refs, [obs.observation_id.as_str()]);
            assert_eq!(fact.statement.as_deref(), Some(words));
            assert_eq!(fact.statement_digest, digest);
            let middle = if state == "current" {
                digest.as_str()
            } else {
                "history"
            };
            let expected = existing_id("report", middle, &obs.observation_id);
            assert_eq!(fact.fact_id, expected);
        }
    }
}

fn assert_no_sentences(output: &str, rows: &[(Observation, &str)]) {
    for (obs, _) in rows {
        if let Some(words) = &obs.statement {
            // These private sentinels are ASCII, so squeezing needs no Unicode conversion.
            let squeezed: String = words
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            assert!(!output.contains(words), "private text escaped");
            assert!(!output.contains(&sha256(words)), "raw sentence digest escaped");
            assert!(!output.contains(&sha256(&squeezed)), "squeezed digest escaped");
        }
    }
}

fn isolated_status(rows: &[(Observation, &str)]) -> Value {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let repo = home.join("repo");
    let config = home.join("config");
    let state = home.join("state");
    let root = home.join("personal");
    fs::create_dir(&repo).unwrap();
    fs::create_dir(&state).unwrap();
    fs::create_dir_all(config.join("kinbase")).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();

    let command = |program: &str| {
        let mut cmd = Command::new(program);
        cmd.current_dir(&repo)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_STATE_HOME", &state)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        cmd
    };
    let git = |args: &[&str]| {
        let result = command("git")
            .args(["-c", "user.name=Fixture"])
            .args(["-c", "user.email=fixture@example.invalid"])
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "git {} failed", args[0]);
    };
    git(&["init", "--quiet", "--template="]);
    git(&["commit", "--quiet", "--allow-empty", "-m", "Seed"]);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(config.join("kinbase/config.toml"))
        .unwrap();
    let path = serde_json::to_string(&root).unwrap();
    writeln!(file, "schema_version = \"1\"\n[personal]\ndata_root = {path}").unwrap();
    let store = PrivateStore::open_personal(&root).unwrap();
    for (obs, _) in rows {
        assert!(store.insert_observation(obs).unwrap());
    }
    drop(store);

    let status = |path: &Path| {
        command(env!("CARGO_BIN_EXE_kinbase"))
            .args(["status", "--json", "--as-of", AS_OF, "--repo"])
            .arg(path)
            .output()
            .unwrap()
    };
    let result = status(&repo);
    assert!(result.status.success(), "status failed with {}", result.status);
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_no_sentences(&data.to_string(), rows);
    assert_no_sentences(&String::from_utf8_lossy(&result.stderr), rows);

    let error = status(&home.join("missing"));
    assert!(error.status.code().is_some_and(|code| code != 0));
    assert!(!error.stdout.is_empty() || !error.stderr.is_empty());
    assert_no_sentences(&String::from_utf8_lossy(&error.stdout), rows);
    assert_no_sentences(&String::from_utf8_lossy(&error.stderr), rows);
    data
}

#[test]
fn status_retains_personal_rows_and_evidence_without_sentence_fingerprints() {
    // D1/C1: change just one note between independent ledgers. Its whole-line
    // digest and observation id may change, so check bindings within each ledger.
    for edited in ["Linden lantern, 17!", "Silver thistle, 83?"] {
        let mut rows = Vec::new();
        for source in PERSONAL {
            for (lifecycle, state) in STATES {
                let name = format!("{source}-{state}");
                let words = if source == "codex_jsonl" && state == "current" {
                    edited.to_owned()
                } else {
                    format!("Hollow Fern 29! {name}.")
                };
                let mut obs = observation(source, &name, &words);
                obs.lifecycle = lifecycle.into();
                if state == "superseded" {
                    obs.logical_key = Some(format!("{source}-current"));
                }
                rows.push((obs, state));
            }
        }
        let mut fresh = observation("claude_jsonl", "fresh", "Mist Meadow, 64!");
        fresh.statement = None;
        rows.push((fresh, "current"));

        let data = isolated_status(&rows);
        let facts: Vec<_> = data["facts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["store_kind"] == "personal" && f["derived"] == true)
            .collect();
        assert_eq!(facts.len(), rows.len());
        let ledger = data["observations"].as_array().unwrap();
        let mut ids = HashSet::new();
        for (obs, state) in &rows {
            let evidence = json!([obs.observation_id]);
            let fact = facts
                .iter()
                .find(|f| f["evidence_refs"] == evidence)
                .expect("missing Personal fact or broken evidence link");
            let key = obs.logical_key.as_deref().unwrap();
            assert_eq!(fact["logical_key"], key);
            assert_eq!(fact["source_kind"], obs.source_kind);
            assert_eq!(fact["state"], *state);
            assert!(fact.get("statement") == Some(&Value::Null));
            assert!(fact["statement_digest"] == "", "expected an empty digest");
            let id = fact["fact_id"].as_str().unwrap();
            assert!(!id.is_empty() && ids.insert(id), "Personal identity lost");
            if *state != "current" {
                assert_eq!(id, existing_id(key, "history", &obs.observation_id));
            }
            let record = ledger
                .iter()
                .find(|r| r["observation_id"] == obs.observation_id)
                .expect("missing observation");
            assert_eq!(record["content_digest"], obs.content_digest);
        }
    }
}
