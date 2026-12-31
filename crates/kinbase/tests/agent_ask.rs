//! Company briefs with no git repo and no recorded proof clock.
//! `oidc_support::Gate` has no API-key gate. The store checks the facts bearer
//! (`Authorization: Bearer`, oidc.rs) plus a client-key request signature
//! (spec/architecture.md). These probes use `company init` / `company serve`.
mod support;
use kinbase::company::client::Client;
use kinbase::config::TokenRecord;
use kinbase::crypto::PrivateKey;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::Duration,
};
use support::SpawnAlone;
use tempfile::TempDir;
const TOKEN: &str = "facts-agent-ask";
const QUESTION: &str = "widgetforge";
const STANDING: &str = "present";
const PROVENANCE: &str = "human";
const RIVAL_STATEMENT: &str = "widgetforge rulings stay open";
struct Fact {
    key: &'static str,
    scope: &'static str,
    statement: &'static str,
    section: &'static str,
    heading: &'static str,
}
const FACTS: [Fact; 3] = [
    Fact {
        key: "architecture/widgetforge",
        scope: "architecture:widgetforge",
        statement: "widgetforge rulings stay binding",
        section: "rulings",
        heading: "RULINGS",
    },
    Fact {
        key: "ownership/widgetforge",
        scope: "ownership:widgetforge",
        statement: "widgetforge ownership sits with the steward",
        section: "ownership",
        heading: "OWNERSHIP",
    },
    Fact {
        key: "ticket/widgetforge",
        scope: "ticket:widgetforge",
        statement: "widgetforge ticket records the migration",
        section: "past_work",
        heading: "PAST WORK",
    },
];
// Own the child from spawn, including while waiting for the readiness banner.
struct CompanyService(Child);

impl Drop for CompanyService {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Store {
    service: CompanyService,
    _temp: TempDir,
    home: PathBuf,
    config_home: PathBuf,
    state_home: PathBuf,
    personal: PathBuf,
    scratch: PathBuf,
    cache: PathBuf,
    port: u16,
    root: PrivateKey,
    client: Client,
    as_of: String,
}

fn kinbase_at(home: &Path, config: &Path, state: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kinbase"));
    command
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", config)
        .env("XDG_STATE_HOME", state);
    // The project probes need to find Git, including on nonstandard toolchains.
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    command
}
fn isolated(git: bool) -> (TempDir, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let temp = TempDir::new().expect("temp");
    let (home, config, state, personal, work) = (
        temp.path().join("home"),
        temp.path().join("config"),
        temp.path().join("state"),
        temp.path().join("personal"),
        temp.path().join("work"),
    );
    for dir in [&home, &config.join("kinbase"), &state, &personal, &work] {
        fs::create_dir_all(dir).expect("dir");
    }
    fs::set_permissions(&personal, fs::Permissions::from_mode(0o700)).expect("mode");
    if git {
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&work)
                .status_alone()
                .unwrap()
                .success()
        );
    }
    (temp, home, config, state, personal, work)
}

impl Store {
    fn boot(matches_root: bool) -> Self {
        Self::boot_for(matches_root, 3600)
    }
    /// `freshness_seconds` is `default_fact_freshness_seconds`. The service
    /// refuses a value below 1.
    fn boot_for(matches_root: bool, freshness_seconds: i64) -> Self {
        let (temp, home, config_home, state_home, personal, scratch) = isolated(false);
        let company_root = PrivateKey::generate();
        let root_path = temp.path().join("company-root.key");
        let token_path = temp.path().join("facts.token");
        let service_config = temp.path().join("kinbased.toml");
        company_root
            .save_new(&root_path, "Company root key")
            .expect("root key");
        kinbase::crypto::write_0600(&token_path, TOKEN.as_bytes(), "facts token").expect("token");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("port")
            .port();
        let service = format!(
            "schema_version = \"1\"\ncompany_id = \"company-demo\"\nsqlite_path = \"{}\"\nbind = \"127.0.0.1:{port}\"\nroot_key_file = \"{}\"\nfacts_token_file = \"{}\"\nauth_failures_per_minute = 1000\ndefault_fact_freshness_seconds = {freshness_seconds}\ncandidate_lifetime_seconds = 900\nclock_skew_seconds = 300\nnonce_retention_seconds = 1300\n",
            temp.path().join("company.sqlite").display(),
            root_path.display(),
            token_path.display()
        );
        kinbase::crypto::write_0600(&service_config, service.as_bytes(), "service config")
            .expect("service");
        let init = kinbase_at(&home, &config_home, &state_home)
            .current_dir(&scratch)
            .args(["company", "init", "--config"])
            .arg(&service_config)
            .output_alone()
            .expect("init");
        assert!(
            init.status.success(),
            "company init: {}{}",
            out(&init.stdout),
            out(&init.stderr)
        );
        let child = kinbase_at(&home, &config_home, &state_home)
            .current_dir(&scratch)
            .args(["company", "serve", "--config"])
            .arg(&service_config)
            .arg("--json")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn_alone()
            .expect("serve");
        let mut service = CompanyService(child);
        let mut banner = String::new();
        BufReader::new(service.0.stdout.take().expect("stdout"))
            .read_line(&mut banner)
            .expect("banner");
        assert!(banner.contains("company-serving"), "{banner}");
        let client = Client::new(
            &format!("http://127.0.0.1:{port}"),
            TokenRecord {
                token: TOKEN.to_owned(),
            },
            PrivateKey::generate(),
            Some(company_root.public()),
            temp.path().join("poster-cache"),
            false,
        )
        .expect("client");
        let hex = if matches_root {
            company_root.public().to_hex()
        } else {
            PrivateKey::generate().public().to_hex()
        };
        let cache = temp.path().join("cache");
        write_user_config(
            &config_home.join("kinbase"),
            &personal,
            &cache,
            &token_path,
            &format!("http://127.0.0.1:{port}"),
            Some(&hex),
        );
        Self {
            as_of: kinbase::time::now_rfc3339_millis(),
            _temp: temp,
            home,
            config_home,
            state_home,
            personal,
            scratch,
            cache,
            service,
            port,
            root: company_root,
            client,
        }
    }
    fn plant(&self) {
        self.plant_with(false);
    }
    fn plant_with(&self, contested_architecture: bool) {
        let architect = PrivateKey::generate();
        let second = contested_architecture.then(PrivateKey::generate);
        let mut entries = vec![authority("company-steward", "company:root", &self.root)];
        for fact in &FACTS {
            entries.push(authority("chief-architect", fact.scope, &architect));
        }
        if let Some(second) = &second {
            entries.push(authority("second-architect", FACTS[0].scope, second));
        }
        let registry = self.root.sign_document("authority-registry-entry", &json!({"schema": kinbase::model::REGISTRY_SCHEMA, "authority_cursor": "1000", "entries": entries})).expect("sign registry");
        let posted = self
            .client
            .post("/authority-registry", &registry)
            .expect("post registry");
        assert_eq!(posted.status, 201, "{}", posted.body);
        for fact in &FACTS {
            let posted = self
                .client
                .post(
                    "/facts",
                    &signed_fact(&architect, fact, &self.as_of, "chief-architect"),
                )
                .expect("post fact");
            assert_eq!(posted.status, 201, "{}", posted.body);
        }
        if let Some(second) = &second {
            let rival = Fact {
                key: FACTS[0].key,
                scope: FACTS[0].scope,
                statement: RIVAL_STATEMENT,
                section: FACTS[0].section,
                heading: FACTS[0].heading,
            };
            let posted = self
                .client
                .post(
                    "/facts",
                    &signed_fact(second, &rival, &self.as_of, "second-architect"),
                )
                .expect("post rival");
            assert_eq!(posted.status, 201, "{}", posted.body);
        }
    }
    fn ask(&self, json: bool, as_of: Option<&str>) -> Output {
        let mut args = vec!["ask", QUESTION];
        if let Some(as_of) = as_of {
            args.extend(["--as-of", as_of]);
        }
        if json {
            args.push("--json");
        }
        kinbase_at(&self.home, &self.config_home, &self.state_home)
            .current_dir(&self.scratch)
            .args(&args)
            .output_alone()
            .expect("ask")
    }
    fn rotate_configured_root(&self) {
        // Replace only the public key bytes, keeping the file, URL, client
        // credentials, cache and question unchanged.
        let replacement = PrivateKey::generate().public().to_hex();
        assert_ne!(replacement, self.root.public().to_hex());
        fs::write(
            self.config_home.join("kinbase/root-public.key"),
            format!("{replacement}\n"),
        )
        .expect("rotate configured Company root");
    }
    fn stop(&mut self) {
        self.service.0.kill().expect("stop Company service");
        self.service.0.wait().expect("reap Company service");
    }
}
fn write_user_config(
    dir: &Path,
    personal: &Path,
    cache: &Path,
    token: &Path,
    url: &str,
    root_hex: Option<&str>,
) {
    let client = dir.join("client.key");
    PrivateKey::generate()
        .save_new(&client, "client key")
        .expect("client key");
    let mut body = format!(
        "schema_version = \"1\"\n\n[personal]\ndata_root = \"{}\"\n\n[company]\nurl = \"{url}\"\nfacts_token_file = \"{}\"\nclient_key_file = \"{}\"\ncache_root = \"{}\"\n",
        personal.display(),
        token.display(),
        client.display(),
        cache.display()
    );
    if let Some(hex) = root_hex {
        let root_file = dir.join("root-public.key");
        kinbase::crypto::write_0600(&root_file, format!("{hex}\n").as_bytes(), "root public")
            .expect("root public");
        body.push_str(&format!(
            "root_public_key_file = \"{}\"\n",
            root_file.display()
        ));
    }
    kinbase::crypto::write_0600(&dir.join("config.toml"), body.as_bytes(), "user config")
        .expect("config");
}
fn authority(id: &str, scope: &str, key: &PrivateKey) -> Value {
    json!({"authority_id": id, "scope": scope, "public_key": key.public().to_hex(), "channel": "company:root", "capabilities": ["answer"]})
}
fn signed_fact(key: &PrivateKey, fact: &Fact, at: &str, authority_id: &str) -> Value {
    let fact_id = kinbase::model::fact_id("company", fact.scope, fact.statement);
    key.sign_document("fact-event", &json!({
        "schema": kinbase::model::EVENT_SCHEMA,
        "event_id": kinbase::model::event_id(&fact_id, &kinbase::hash::sha256_text(fact.statement), at, authority_id),
        "store_kind": "company", "authority_id": authority_id, "authority_scope": fact.scope,
        "fact_id": fact_id, "logical_key": fact.key, "atom_kind": "decision", "scope": fact.scope,
        "statement": fact.statement, "evidence_refs": ["agent-ask"], "asserted_at": at, "effective_from": at,
        "disposition": "accepted", "authority_snapshot_cursor": "0", "confidence": 9000, "unresolved_uncertainty": null,
        "distortion": {"trigger": "a scheduling or storage change", "loss_if_absent": 7500, "rationale": "the owner decided it"},
        "parents": [], "supersedes": [], "redundancy_with": [], "complements": [], "company_refs": [],
        "standing": STANDING, "provenance": PROVENANCE
    })).expect("sign fact")
}
fn is_heading(line: &str) -> bool {
    matches!(line, "RULINGS" | "OWNERSHIP" | "PAST WORK" | "UNKNOWNS")
}
fn out(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
fn fact_line(fact: &Fact) -> String {
    format!(
        "- [{}] ({STANDING}, {PROVENANCE}) {}",
        fact.key, fact.statement
    )
}
fn section<'a>(text: &'a str, heading: &str) -> Vec<&'a str> {
    let lines: Vec<_> = text.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == heading)
        .expect(heading);
    lines[start + 1..]
        .iter()
        .copied()
        .take_while(|line| !is_heading(line))
        .filter(|line| !line.is_empty())
        .collect()
}
fn personal_quiet(personal: &Path) {
    let path = personal.join("kinbase-personal.sqlite3");
    if !path.exists() {
        return;
    }
    let connection =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("personal sqlite");
    for (sql, what) in [
        (
            "SELECT COUNT(*) FROM meta WHERE key LIKE 'proof-clock:%'",
            "proof clock",
        ),
        ("SELECT COUNT(*) FROM query_log", "query log"),
    ] {
        let rows: i64 = connection.query_row(sql, [], |row| row.get(0)).expect(what);
        assert_eq!(rows, 0, "ask recorded a {what}");
    }
}
fn brief(output: &Output) -> Value {
    let raw = out(&output.stdout);
    assert!(
        output.status.success(),
        "json ask failed: {raw}{}",
        out(&output.stderr)
    );
    let line = raw.trim();
    assert!(!line.contains('\n'), "json brief is not one line: {line}");
    serde_json::from_str(line).expect("one json object")
}
fn error_field(output: &Output, name: &str) -> String {
    let value: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    value
        .get(name)
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .get("error")
                .and_then(|e| e.get(name))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_owned()
}

#[test]
fn ask_in_a_clean_home_and_nongit_dir_groups_company_facts_and_records_nothing() {
    let store = Store::boot(true);
    store.plant();
    assert!(
        !store.scratch.join(".git").exists(),
        "cwd is a git worktree"
    );
    // `ask QUESTION` with no flag reduces at the snapshot's signed issued_at.
    let text = store.ask(false, None);
    let rendered = out(&text.stdout);
    assert!(
        text.status.success(),
        "text ask failed: {rendered}{}",
        out(&text.stderr)
    );
    assert_eq!(
        rendered
            .lines()
            .filter(|line| is_heading(line))
            .collect::<Vec<_>>(),
        ["RULINGS", "OWNERSHIP", "PAST WORK", "UNKNOWNS"]
    );
    assert_eq!(section(&rendered, "UNKNOWNS"), ["(none)"]);
    let open = brief(&store.ask(true, None));
    let pinned = brief(&store.ask(true, Some(&store.as_of)));
    assert_eq!(pinned["as_of"], store.as_of);
    assert_eq!(open["as_of_source"], "authority-snapshot:issued_at");
    assert_eq!(open["projection_state"], "projected");
    assert!(open.get("degraded_policy").is_some(), "{open}");
    assert!(
        open["unknowns"]
            .as_array()
            .is_some_and(|rows| rows.is_empty()),
        "{open}"
    );
    assert!(
        pinned["authority_refresh"]["status"]
            .as_str()
            .is_some_and(|status| !status.is_empty()),
        "{pinned}"
    );
    assert!(
        pinned.get("candidates").is_none() && pinned.get("selection_trace").is_none(),
        "{pinned}"
    );
    for fact in &FACTS {
        let expected = fact_line(fact);
        assert_eq!(section(&rendered, fact.heading), [expected.as_str()]);
        let row = &pinned[fact.section][0];
        assert_eq!(
            (
                row["logical_key"].as_str(),
                row["standing"].as_str(),
                row["provenance"].as_str(),
                row["statement"].as_str()
            ),
            (
                Some(fact.key),
                Some(STANDING),
                Some(PROVENANCE),
                Some(fact.statement)
            )
        );
    }
    personal_quiet(&store.personal);
}

#[test]
fn ask_on_one_cached_snapshot_is_identical_and_names_the_snapshot_instant() {
    let mut store = Store::boot(true);
    store.plant();
    let warm = store.ask(false, None);
    assert!(
        warm.status.success(),
        "{}{}",
        out(&warm.stdout),
        out(&warm.stderr)
    );
    store.stop();
    let first = store.ask(true, None);
    std::thread::sleep(Duration::from_secs(1));
    let second = store.ask(true, None);
    let rendered = format!(
        "{}{}{}{}",
        out(&first.stdout),
        out(&first.stderr),
        out(&second.stdout),
        out(&second.stderr)
    );
    assert!(
        first.status.success() && second.status.success(),
        "{rendered}"
    );
    assert_eq!(first.stdout, second.stdout, "{rendered}");
    let value = brief(&first);
    assert_eq!(value["as_of_source"], "authority-snapshot:issued_at");
}

#[test]
fn ask_presents_no_current_planted_fact_once_cached_fact_validity_has_passed() {
    let mut store = Store::boot_for(true, 1);
    store.plant();
    let warm = store.ask(false, None);
    let warm_text = out(&warm.stdout);
    assert!(warm.status.success(), "{warm_text}{}", out(&warm.stderr));
    for fact in &FACTS {
        assert!(warm_text.contains(&fact_line(fact)), "{warm_text}");
    }
    store.stop();
    std::thread::sleep(Duration::from_secs(2));
    let cold = store.ask(false, None);
    let rendered = format!("{}{}", out(&cold.stdout), out(&cold.stderr));
    for fact in &FACTS {
        assert!(!rendered.contains(&fact_line(fact)), "{rendered}");
    }
    if cold.status.success() {
        return;
    }
    let code = error_field(&cold, "code");
    assert!(kinbase::error::CODES.contains(&code.as_str()), "{rendered}");
    assert_eq!(
        cold.status.code(),
        Some(kinbase::error::exit_for(&code)),
        "{rendered}"
    );
}

#[test]
fn ask_prints_no_brief_when_the_company_root_does_not_verify() {
    let store = Store::boot(false);
    store.plant();
    let output = store.ask(true, Some(&store.as_of));
    let rendered = format!("{}{}", out(&output.stdout), out(&output.stderr));
    assert!(!output.status.success(), "{rendered}");
    assert!(
        !rendered.contains("RULINGS") && !rendered.contains("widgetforge rulings"),
        "{rendered}"
    );
    assert_eq!(error_field(&output, "code"), "CACHE_EXPIRED", "{rendered}");
    assert_eq!(
        output.status.code(),
        Some(kinbase::error::exit_for("CACHE_EXPIRED")),
        "{rendered}"
    );
}

fn assert_rotation_refused(refused: &Output, case: &str) {
    for (name, stream) in [("stdout", &refused.stdout), ("stderr", &refused.stderr)] {
        let text = out(stream);
        for fact in &FACTS {
            assert!(
                !text.contains(fact.statement),
                "old-root fact on {name} ({case}, exit {})",
                refused.status
            );
        }
        assert!(
            !text.contains("\"rulings\"") && !text.lines().any(is_heading),
            "brief on {name} after root rotation ({case})"
        );
    }
    // Even an empty success would grant authority to an unverified snapshot.
    assert!(!refused.status.success(), "untrusted cache accepted ({case})");
    let code = error_field(refused, "code");
    assert!(kinbase::error::CODES.contains(&code.as_str()), "{case}: {code}");
    assert_eq!(
        refused.status.code(),
        Some(kinbase::error::exit_for(&code)),
        "{case}: {code}"
    );
}

// PR 93, D1/C1: a cache authenticated before a root change cannot authorize
// a new brief, even if the Company service still signs with the old key.
#[test]
fn ask_rechecks_the_configured_root_before_reusing_a_warm_cache() {
    for offline in [true, false] {
        for explicit_time in [false, true] {
            // A refusal may discard the cache. Warm each history independently.
            let mut store = Store::boot(true);
            store.plant();
            let instant = store.as_of.clone();
            let as_of = explicit_time.then_some(instant.as_str());
            let warm = brief(&store.ask(true, as_of));
            assert_eq!(warm["rulings"][0]["statement"], FACTS[0].statement);

            if offline {
                store.stop();
                let cached = brief(&store.ask(true, as_of));
                assert_eq!(cached["rulings"][0]["statement"], FACTS[0].statement);
                if let Some(at) = as_of {
                    assert_eq!(cached["as_of"], at);
                } else {
                    let issued_at = warm["as_of"].as_str().expect("signed snapshot instant");
                    assert_eq!(cached["as_of_source"], "authority-snapshot:issued_at");
                    assert_eq!(cached["as_of"], issued_at);
                }
            }

            store.rotate_configured_root();
            let case = format!("offline={offline}, explicit_time={explicit_time}");
            assert_rotation_refused(&store.ask(true, as_of), &case);
            personal_quiet(&store.personal);
        }
    }
}

// C1: a signed unchanged-content renewal must preserve offline use without
// granting the previous root authority after the operator rotates the key.
#[test]
fn ask_rechecks_the_configured_root_after_an_unchanged_renewal() {
    const FRESHNESS_SECONDS: i64 = 60;
    let mut store = Store::boot_for(true, FRESHNESS_SECONDS);
    store.plant();
    let initial = brief(&store.ask(true, None));
    assert_eq!(initial["rulings"][0]["statement"], FACTS[0].statement);
    let issued_at = initial["as_of"].as_str().expect("signed snapshot instant");

    // Request a time just beyond the signed snapshot's validity. The future
    // query itself need not have a brief. Doctor must confirm the renewal.
    let issued = chrono::DateTime::parse_from_rfc3339(issued_at).expect("snapshot time");
    let after_expiry = (issued + chrono::Duration::seconds(FRESHNESS_SECONDS + 1))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let _ = store.ask(true, Some(&after_expiry));
    store.stop();
    let doctor = kinbase_at(&store.home, &store.config_home, &store.state_home)
        .current_dir(&store.scratch)
        .args(["doctor", "--json"])
        .output_alone()
        .expect("inspect renewed cache");
    let report: Value = serde_json::from_slice(&doctor.stdout).expect("doctor JSON");
    let record = &report["cache_freshness_record"];
    assert_eq!(record["source"], "unchanged-receipt");
    assert_eq!(record["verified"], true);

    let cached = brief(&store.ask(true, Some(issued_at)));
    assert_eq!(cached["as_of"], issued_at);
    assert_eq!(cached["rulings"][0]["statement"], FACTS[0].statement);
    store.rotate_configured_root();
    assert_rotation_refused(&store.ask(true, Some(issued_at)), "offline after renewal");
    personal_quiet(&store.personal);
}

#[test]
fn ask_withholds_a_fact_whose_architecture_scope_has_two_authorities() {
    let store = Store::boot(true);
    store.plant_with(true);
    let text = store.ask(false, None);
    let rendered = out(&text.stdout);
    assert!(text.status.success(), "{rendered}{}", out(&text.stderr));
    let key = FACTS[0].key;
    let rulings = section(&rendered, "RULINGS");
    assert!(
        !rulings
            .iter()
            .any(|line| { line.contains(FACTS[0].statement) || line.contains(RIVAL_STATEMENT) }),
        "{rendered}"
    );
    assert!(
        section(&rendered, "UNKNOWNS")
            .iter()
            .any(|line| line.starts_with(&format!("- [{key}]"))),
        "{rendered}"
    );
    let value = brief(&store.ask(true, None));
    assert_eq!(value["projection_state"], "withheld", "{value}");
    assert_eq!(
        value["degraded_policy"], "block_dependent_decision",
        "{value}"
    );
    assert!(
        value["unknowns"].as_array().is_some_and(|rows| {
            rows.iter()
                .any(|row| row["logical_key"].as_str() == Some(key))
        }),
        "{value}"
    );
}

#[test]
fn ask_does_not_serve_a_repository_scoped_cache() {
    // spec/cli.md: tracked `.kin/config` names repository_uuid_hint. A fresh
    // home has no proof clock, so project takes an explicit --as-of and can
    // leave the repository-scoped snapshot in the shared cache.
    let store = Store::boot(true);
    store.plant();
    let repo = store.home.join("repo");
    fs::create_dir_all(repo.join(".kin")).expect("repo");
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status_alone()
            .unwrap()
            .success()
    );
    fs::write(
        repo.join(".kin/config"),
        "schema_version = \"kinbase-repo/1\"\nrepository_uuid_hint = \"018f0000-0000-7000-8000-000000000001\"\nsafe_name = \"widgetforge\"\ndomains = []\n",
    )
    .expect("kin config");
    let repo_arg = repo.display().to_string();
    let project = kinbase_at(&store.home, &store.config_home, &store.state_home)
        .current_dir(&repo)
        .args([
            "project",
            "--repo",
            &repo_arg,
            "--task",
            QUESTION,
            "--decision",
            "read",
            "--as-of",
            &store.as_of,
            "--json",
        ])
        .output_alone()
        .expect("project");
    let projected = format!("{}{}", out(&project.stdout), out(&project.stderr));
    assert!(project.status.success(), "{projected}");
    let scope: String = rusqlite::Connection::open_with_flags(
        store.cache.join("facts-cache.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("cache")
    .query_row(
        "SELECT value FROM meta WHERE key = 'facts_scope'",
        [],
        |row| row.get(0),
    )
    .expect("facts_scope");
    assert!(
        scope.starts_with("repository:"),
        "project did not leave a repository-scoped snapshot: {scope}"
    );
    let asked = brief(&store.ask(true, None));
    let source = asked["authority_refresh"]["source"].as_str().unwrap_or("");
    assert!(!source.is_empty() && source != "cache", "{asked}");
}

#[test]
fn project_as_of_on_an_uncertified_git_worktree_needs_no_recorded_proof_clock() {
    // spec/cli.md: `project --repo PATH --task --decision`, exit 2 outside a
    // Git worktree. A certificate is not in that synopsis, so this worktree
    // is uncertified. The failure under test is the missing proof clock.
    let (_temp, home, config_home, state_home, personal, repo) = isolated(true);
    kinbase::crypto::write_0600(
        &config_home.join("kinbase/config.toml"),
        format!(
            "schema_version = \"1\"\n\n[personal]\ndata_root = \"{}\"\n",
            personal.display()
        )
        .as_bytes(),
        "config",
    )
    .expect("config");
    let repo_arg = repo.display().to_string();
    let output = kinbase_at(&home, &config_home, &state_home)
        .current_dir(&repo)
        .args([
            "project",
            "--repo",
            &repo_arg,
            "--task",
            QUESTION,
            "--decision",
            "read",
            "--as-of",
            "2026-11-09T12:00:00.000Z",
            "--json",
        ])
        .output_alone()
        .expect("project");
    let rendered = format!("{}{}", out(&output.stdout), out(&output.stderr));
    assert!(!rendered.contains("no recorded proof clock"), "{rendered}");
    assert!(output.status.success(), "{rendered}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).expect("json")["as_of"],
        "2026-11-09T12:00:00.000Z"
    );
}

#[test]
fn company_config_without_root_public_key_file_is_config_invariant() {
    let (temp, home, config_home, state_home, personal, repo) = isolated(true);
    let dir = config_home.join("kinbase");
    kinbase::crypto::write_0600(&dir.join("facts.token"), TOKEN.as_bytes(), "token")
        .expect("token");
    write_user_config(
        &dir,
        &personal,
        &temp.path().join("cache"),
        &dir.join("facts.token"),
        "http://127.0.0.1:1",
        None,
    );
    let output = kinbase_at(&home, &config_home, &state_home)
        .current_dir(&repo)
        .args(["doctor", "--json"])
        .output_alone()
        .expect("doctor");
    let rendered = format!("{}{}", out(&output.stdout), out(&output.stderr));
    assert_eq!(
        output.status.code(),
        Some(kinbase::error::exit_for("CONFIG_INVARIANT")),
        "{rendered}"
    );
    assert_eq!(
        error_field(&output, "code"),
        "CONFIG_INVARIANT",
        "{rendered}"
    );
    assert!(
        error_field(&output, "message").contains("root_public_key_file"),
        "{rendered}"
    );
}

#[test]
fn a_facts_bearer_without_a_request_signature_is_refused() {
    // unauthenticated_pressure.rs refuses a peer with no credential. This
    // presents the facts bearer and no signature. An unbound signature is not
    // minted here: no test helper exposes the request's canonical bytes.
    let store = Store::boot(true);
    let address = format!("127.0.0.1:{}", store.port);
    let mut stream = TcpStream::connect(&address).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    write!(stream, "GET /facts HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n").expect("write");
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.contains(" 401 "),
        "unsigned bearer was not refused: {response}"
    );
}


fn gateway_request(
    socket: std::net::TcpStream,
    tls: std::sync::Arc<rustls::ServerConfig>,
    upstream: std::net::SocketAddr,
    authorization: &str,
    refuse: bool,
) -> std::io::Result<(bool, bool)> {
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(10);
    const MAX_RESPONSE: u64 = 4 * 1024 * 1024;

    // On macOS the accepted socket can inherit the listener's nonblocking mode.
    // The TLS stream needs blocking I/O with the deadlines below.
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let connection = rustls::ServerConnection::new(tls).map_err(io::Error::other)?;
    let mut client = BufReader::new(rustls::StreamOwned::new(connection, socket));

    let mut head = String::new();
    let mut headers = (&mut client).take(32 * 1024);
    while headers.read_line(&mut head)? != 0 {
        if head.ends_with("\r\n\r\n") {
            break;
        }
    }
    let invalid_request = || io::Error::new(io::ErrorKind::InvalidData, "invalid gateway request");
    let head = head
        .strip_suffix("\r\n\r\n")
        .ok_or_else(invalid_request)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(invalid_request)?;
    let target = request_line
        .strip_prefix("GET ")
        .and_then(|line| line.strip_suffix(" HTTP/1.1"))
        .ok_or_else(invalid_request)?;
    if target.split('?').next() != Some("/snapshot") {
        return Err(invalid_request());
    }

    let mut forwarded = format!("{request_line}\r\nHost: {upstream}\r\nConnection: close\r\n");
    let mut saw_api_key = false;
    let mut saw_facts_token = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(invalid_request)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("authorization") {
            saw_api_key = value == authorization;
            continue;
        }
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
            continue;
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value != "0")
        {
            return Err(invalid_request());
        }
        if name.eq_ignore_ascii_case("x-kinbase-token") {
            saw_facts_token = value == TOKEN;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("\r\n");
    let client = client.get_mut();

    if refuse || !saw_api_key || !saw_facts_token {
        client.write_all(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
    } else {
        // Preserve the facts token and signature headers for upstream verification.
        let mut service = TcpStream::connect_timeout(&upstream, TIMEOUT)?;
        service.set_read_timeout(Some(TIMEOUT))?;
        service.set_write_timeout(Some(TIMEOUT))?;
        service.write_all(forwarded.as_bytes())?;
        if io::copy(&mut service.take(MAX_RESPONSE + 1), client)? > MAX_RESPONSE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gateway response too large",
            ));
        }
    }

    client.conn.send_close_notify();
    client.flush()?;
    Ok((saw_api_key, saw_facts_token))
}

fn gateway_ask(store: &Store, refuse: bool) -> (std::process::Output, bool, bool) {
    use std::fs;
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::Duration;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    const API_KEY: &str = "fixture-gateway-key";
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind gateway");
    listener
        .set_nonblocking(true)
        .expect("configure gateway listener");
    let gateway_port = listener.local_addr().expect("gateway address").port();
    let upstream = SocketAddr::from((Ipv4Addr::LOCALHOST, store.port));
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("gateway TLS versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(
            include_bytes!("fixtures/oidc/gateway.crt.der").to_vec(),
        )],
        PrivateKeyDer::try_from(include_bytes!("fixtures/oidc/gateway.key.der").as_slice())
            .expect("decode fixture gateway key"),
    )
    .expect("configure fixture gateway certificate");
    let tls = Arc::new(tls);

    let config_dir = store.config_home.join("kinbase");
    let config_path = config_dir.join("config.toml");
    let key_path = config_dir.join("gateway-key");
    let ca_path = config_dir.join("gateway-ca.pem");
    kinbase::crypto::write_0600(&key_path, API_KEY.as_bytes(), "fixture gateway key")
        .expect("write fixture gateway key");
    fs::write(&ca_path, include_bytes!("fixtures/oidc/ca.pem")).expect("write fixture gateway CA");
    let direct_url = format!("url = \"http://{upstream}\"");
    let config = fs::read_to_string(&config_path).expect("read fixture config");
    assert!(
        config.lines().any(|line| line.trim() == direct_url),
        "fixture service URL missing"
    );
    let config = config.replacen(
        &direct_url,
        &format!("url = \"https://127.0.0.1:{gateway_port}\""),
        1,
    );
    let key_path = serde_json::to_string(key_path.to_str().expect("UTF-8 fixture key path"))
        .expect("quote fixture key path");
    fs::write(
        &config_path,
        format!("{config}\ngateway_api_key_file = {key_path}\n"),
    )
    .expect("configure fixture gateway");

    thread::scope(|scope| {
        let (stop, stopped) = mpsc::channel::<()>();
        let worker = scope.spawn(move || {
            let authorization = format!("ApiKey {API_KEY}");
            loop {
                match listener.accept() {
                    Ok((socket, _)) => {
                        return gateway_request(socket, tls, upstream, &authorization, refuse)
                            .expect("serve fixture gateway request");
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        if stopped.recv_timeout(Duration::from_millis(10))
                            != Err(mpsc::RecvTimeoutError::Timeout)
                        {
                            return (false, false);
                        }
                    }
                    Err(error) => panic!("accept fixture gateway request: {}", error.kind()),
                }
            }
        });
        let output = kinbase_at(&store.home, &store.config_home, &store.state_home)
            .current_dir(&store.scratch)
            .env("SSL_CERT_FILE", &ca_path)
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .args(["ask", QUESTION, "--json"])
            .output_alone()
            .expect("ask");
        drop(stop);
        let (saw_api_key, saw_facts_token) = worker.join().expect("join fixture gateway");
        (output, saw_api_key, saw_facts_token)
    })
}

// PR #63: a direct upstream request could return the ruling while bypassing gateway auth.
#[test]
fn company_ask_through_https_gateway_returns_planted_ruling() {
    let store = Store::boot(true);
    store.plant();
    let (out, api_key, facts_token) = gateway_ask(&store, false);
    assert!(api_key, "gateway did not receive the expected ApiKey");
    assert!(facts_token, "gateway did not receive the raw facts token");
    assert!(out.status.success());
    let brief: serde_json::Value = serde_json::from_slice(&out.stdout).expect("expected JSON brief");
    assert!(brief["rulings"][0]["statement"].as_str() == Some(FACTS[0].statement));
    personal_quiet(&store.personal);
}

// PR #63: a refused cold refresh must not fall back to a brief, even on stderr.
#[test]
fn company_ask_refused_by_gateway_without_snapshot_reports_cache_expired() {
    let store = Store::boot(true);
    store.plant();
    std::fs::create_dir_all(&store.cache).unwrap();
    assert!(std::fs::read_dir(&store.cache).unwrap().next().is_none());

    let (out, api_key, facts_token) = gateway_ask(&store, true);
    assert!(api_key, "refusal did not reach gateway with expected ApiKey");
    assert!(facts_token, "refusal did not carry the raw facts token");
    assert_eq!(out.status.code(), Some(kinbase::error::exit_for("CACHE_EXPIRED")));
    assert!(error_field(&out, "code") == "CACHE_EXPIRED");
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(!text.contains("\"rulings\""));
        assert!(!text.contains(FACTS[0].statement));
        assert!(!text.contains("RULINGS"));
    }
    personal_quiet(&store.personal);
}
