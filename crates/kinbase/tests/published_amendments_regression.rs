//! PR #110 regressions. Valid sites must pass the full offline checker.
//! For a violation, only the affected public libtest checks can prove rejection.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::thread;

use Verdict::{Accept, Reject};

const OVERVIEW: &str = "docs/overview.md";
const REGISTER: &str = "docs/amendments.md";
const INDEX: &str = "docs/index.html";
const SETTING: &str = "docs/repository-url.txt";
const MANIFEST: &str = "crates/kinbase";
const END_LINKS: &str = "<!-- END repository links -->";
const HOST: &str = "Grok Build";
const PEER: &str = "no hidden truth";

// Select the public checks by behavior. In particular, refresh failures must
// never count as evidence that the overview rejected a mislabeled inline link.
const OVERVIEW_CHECK: &[&str] =
    &["overview_links_each_proposal_separately_from_ratified_admission"];
const REGISTER_CHECK: &[&str] =
    &["each_register_entry_leads_to_its_own_amendment_with_its_own_status"];
const REPOSITORY_CHECK: &str = "repository_setting_controls_all_published_links_offline";
const INDEX_CHECKS: &[&str] = &[
    REPOSITORY_CHECK,
    "mirror_refresh_and_check_cover_each_published_index_link",
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap()
}

#[derive(Debug)]
enum Verdict {
    Accept,
    Reject(&'static [&'static str]),
}

struct Case {
    name: String,
    expected: Verdict,
    edits: Vec<(String, String)>,
}

impl Case {
    fn new(name: impl Into<String>, expected: Verdict) -> Self {
        Self {
            name: name.into(),
            expected,
            edits: Vec::new(),
        }
    }

    fn with(mut self, path: &str, text: impl Into<String>) -> Self {
        self.edits.push((path.to_owned(), text.into()));
        self
    }

    fn mismatch(self, site: &Site) -> Option<String> {
        site.restore(&self.edits);
        let mut command = site.command(site.0.join("check-amendments"));
        if let Reject(checks) = self.expected {
            command.arg("--exact").args(checks);
        }
        let output = command.output().expect("run checker");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let matched = match self.expected {
            Accept => output.status.success(),
            // A signal or aborted test runner cannot prove rejection.
            Reject(_) => {
                output.status.code().is_some_and(|code| code > 0)
                    && stdout.contains("test result: FAILED")
            }
        };
        (!matched).then(|| {
            format!(
                "{}: expected {:?}, got {}\n{stdout}\n{stderr}",
                self.name, self.expected, output.status
            )
        })
    }
}

fn check(cases: impl IntoIterator<Item = Case>) {
    let site = Site::new();
    let failures: Vec<_> = cases
        .into_iter()
        .filter_map(|case| case.mismatch(&site))
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// Each test owns one checker binary. Rebuild its entire input tree between
// processes, including HOME, XDG roots and any synthetic amendment files.
struct Site(PathBuf);

impl Site {
    fn new() -> Self {
        let name = format!("amendments-{}-{:?}", process::id(), thread::current().id());
        let path = std::path::absolute(env::temp_dir()).unwrap().join(name);
        fs::create_dir(&path).unwrap();
        let site = Self(path);
        site.restore(&[]);
        site.compile();
        site
    }

    fn compile(&self) {
        let binary = self.0.join("check-amendments");
        let mut compiler = self.command("rustc");
        // A rustup proxy still needs to locate the installed toolchain with
        // a disposable HOME. Keep these inputs out of the checker process.
        if let Some(dir) = env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| env::home_dir().map(|home| home.join(".rustup")))
        {
            compiler.env("RUSTUP_HOME", dir);
        }
        if let Some(toolchain) = env::var_os("RUSTUP_TOOLCHAIN") {
            compiler.env("RUSTUP_TOOLCHAIN", toolchain);
        }
        let built = compiler
            .args(["--edition=2024", "--test"])
            .arg(root().join("crates/kinbase/tests/published_amendments.rs"))
            .arg("-o")
            .arg(&binary)
            .status()
            .expect("start rustc for published_amendments");
        assert!(built.success(), "checker compilation failed: {built}");
    }

    fn restore(&self, edits: &[(String, String)]) {
        let inputs = self.0.join("site");
        if inputs.exists() {
            fs::remove_dir_all(&inputs).unwrap();
        }
        for dir in [MANIFEST, "docs", "tools", "spec"] {
            fs::create_dir_all(inputs.join(dir)).unwrap();
        }
        // Copy bytes, leaving the fixture writable even on read-only Nix inputs.
        let copy = |path: &Path| {
            fs::write(inputs.join(path), fs::read(root().join(path)).unwrap()).unwrap();
        };
        for path in [OVERVIEW, REGISTER, INDEX, SETTING] {
            copy(Path::new(path));
        }
        let cli = "tools/doc_links.py";
        fs::copy(root().join(cli), inputs.join(cli)).unwrap();
        for entry in fs::read_dir(root().join("spec")).unwrap() {
            let entry = entry.unwrap();
            let file = entry.file_name();
            let name = file.to_string_lossy();
            if name.starts_with("amendment-") && name.ends_with(".md") {
                copy(&Path::new("spec").join(file));
            }
        }
        for (path, text) in edits {
            fs::write(inputs.join(path), text).unwrap();
        }
    }

    fn command(&self, program: impl AsRef<Path>) -> Command {
        let inputs = self.0.join("site");
        let mut command = Command::new(program.as_ref());
        command
            .current_dir(&inputs)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("CARGO_MANIFEST_DIR", inputs.join(MANIFEST))
            .env("PYTHONUTF8", "1")
            .env("PYTHONNOUSERSITE", "1");
        for key in [
            "HOME",
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_DIRS",
            "XDG_DATA_DIRS",
        ] {
            let path = inputs.join(key);
            fs::create_dir_all(&path).unwrap();
            command.env(key, path);
        }
        command
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn edit_once(text: &str, original: &str, replacement: &str) -> String {
    let (before, after) = text.split_once(original).expect("fixture edit target");
    format!("{before}{replacement}{after}")
}

// Select the reported examples by visible subject, independent of the
// Markdown reference IDs and the punctuation around the links.
fn reference<'a>(overview: &'a str, subject: &str) -> (&'a str, &'a str, &'a str) {
    let (label, key) = overview
        .match_indices("[Amendment ")
        .find_map(|(start, _)| {
            let (label, rest) = overview[start + 1..].split_once(']')?;
            let (key, _) = rest.strip_prefix('[')?.split_once(']')?;
            label.contains(subject).then_some((label, key))
        })
        .expect("amendment reference in the overview");
    let prefix = format!("[{key}]:");
    let target = overview
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap()
        .trim()
        .trim_matches(['<', '>']);
    (label, key, target)
}

fn after_proposal(overview: &str, extra: &str) -> String {
    let (_, key, _) = reference(overview, HOST);
    let link = overview.find(&format!("][{key}]")).unwrap();
    let end = link + overview[link..].find("\n\n").unwrap();
    let mut changed = overview.to_owned();
    changed.insert_str(end, extra);
    changed
}

#[test]
fn unmodified_site_is_accepted() {
    check([Case::new("unmodified site", Accept)]);
}

// D1. A correct proposal sentence cannot excuse another link's label. The
// second proposal shares its number, so digits alone do not identify it.
fn extra_links(overview: &str) -> Vec<Case> {
    let (proposal, key, target) = reference(overview, HOST);
    let (peer, _, _) = reference(overview, PEER);
    let ruling = "Amendment 003"; // The wrong label in the reported regression.
    let mut cases = Vec::new();
    for (extra, verdict) in [
        (format!(" See [{proposal}][{key}]."), Accept),
        (format!(" See [{ruling}][{key}]."), Reject(OVERVIEW_CHECK)),
        (format!(" See [{peer}][{key}]."), Reject(OVERVIEW_CHECK)),
        (format!(" <!-- See [{ruling}][{key}]. -->"), Accept),
    ] {
        let changed = after_proposal(overview, &extra);
        cases.push(Case::new(extra, verdict).with(OVERVIEW, changed));
    }
    for (label, verdict) in [(proposal, Accept), (ruling, Reject(OVERVIEW_CHECK))] {
        let changed = format!("{overview}\nSee [{label}]({target}).\n");
        cases.push(Case::new(format!("inline {label}"), verdict).with(OVERVIEW, changed));
    }
    // An earlier standalone reference must not hide or replace the real proposal.
    let link = format!("[{proposal}][{key}]");
    let earlier = format!("{END_LINKS}\n\nSee {link}.");
    let both = edit_once(overview, END_LINKS, &earlier);
    cases.push(Case::new("reference before proposal", Accept).with(OVERVIEW, both));
    let unlinked = edit_once(overview, &link, proposal);
    let only = edit_once(&unlinked, END_LINKS, &earlier);
    cases.push(Case::new("unlinked proposal", Reject(OVERVIEW_CHECK)).with(OVERVIEW, only));
    cases
}

#[test]
fn extra_links_identify_their_own_targets() {
    check(extra_links(&read(OVERVIEW)));
}

// D2. The blank line does not end an item with an indented continuation.
// Hidden comments, siblings and separate blocks cannot ratify the proposal.
fn proposal_paragraphs(overview: &str) -> Vec<Case> {
    [
        ("  This amendment is ratified.", Reject(OVERVIEW_CHECK)),
        ("  <!-- This amendment is ratified. -->", Accept),
        ("- A separate decision is ratified.", Accept),
        ("A separate decision is ratified.", Accept),
    ]
    .into_iter()
    .map(|(paragraph, verdict)| {
        let changed = after_proposal(overview, &format!("\n\n{paragraph}"));
        Case::new(paragraph, verdict).with(OVERVIEW, changed)
    })
    .collect()
}

#[test]
fn ratification_is_scoped_to_the_visible_proposal_item() {
    check(proposal_paragraphs(&read(OVERVIEW)));
}

// D3. An earlier duplicate URL must neither redirect the refresh nor mask a
// broken managed anchor. Vary one anchor at a time.
fn shared_destinations(page: &str, label: &str, url: &str) -> Vec<Case> {
    let earlier = format!("<body>\n<p><a href=\"{url}\">Archive</a></p>");
    let page = edit_once(page, "<body>", &earlier);
    let managed = format!("<a href=\"{url}\">{label}</a>");
    let stale = format!("<a href=\"https://example.invalid/old\">{label}</a>");
    let missing = format!("<a>{label}</a>");
    [
        ("current", &managed, Accept),
        ("stale", &stale, Reject(INDEX_CHECKS)),
        ("missing href", &missing, Reject(INDEX_CHECKS)),
    ]
    .into_iter()
    .map(|(case, anchor, verdict)| {
        let changed = edit_once(&page, &managed, anchor);
        Case::new(format!("{label}: {case}"), verdict).with(INDEX, changed)
    })
    .collect()
}

#[test]
fn managed_anchors_can_share_destinations_with_unrelated_links() {
    let repository = read(SETTING);
    let page = read(INDEX);
    let specification = format!("{}/tree/main/spec", repository.trim());
    let mut cases = shared_destinations(&page, "Source ↗", repository.trim());
    cases.extend(shared_destinations(&page, "Specification", &specification));
    check(cases);
}

// D4. A frozen roster rejects the next candidate (010 on #110). Simply
// ignoring new files accepts missing, duplicate, misnumbered or ratified rows.
fn candidate_rows(register: &str, repository: &str) -> Vec<Case> {
    let number = register
        .lines()
        .filter_map(|line| line.strip_prefix("| ["))
        .filter_map(|link| link.split([' ', ']']).next()?.parse::<u32>().ok())
        .max()
        .unwrap()
        + 1;
    let path = format!("spec/amendment-{number:03}-sample-bookmarks.md");
    let header =
        format!("# Candidate Amendment {number:03} — Sample bookmarks\n\nStatus: **candidate**\n");
    let row = format!(
        "| [{number:03}]({repository}/blob/main/{path}) | Sample bookmarks. \
         | candidate | see the amendment |"
    );
    let last = register.rfind("\n| [").unwrap() + 1;
    let end = last + register[last..].find('\n').unwrap();
    let misnumbered = row.replace(&format!("[{number:03}]"), &format!("[{:03}]", number + 1));
    let ratified = row.replace("| candidate |", "| ratified |");
    [
        ("matching row", format!("\n{row}"), Accept),
        ("missing row", String::new(), Reject(REGISTER_CHECK)),
        ("duplicate row", format!("\n{row}\n{row}"), Reject(REGISTER_CHECK)),
        ("misnumbered row", format!("\n{misnumbered}"), Reject(REGISTER_CHECK)),
        ("wrong status", format!("\n{ratified}"), Reject(REGISTER_CHECK)),
    ]
    .into_iter()
    .map(|(name, rows, verdict)| {
        let mut changed = register.to_owned();
        changed.insert_str(end, &rows);
        Case::new(name, verdict)
            .with(&path, &header)
            .with(REGISTER, changed)
    })
    .collect()
}

#[test]
fn new_candidates_need_a_matching_row_but_no_announcement() {
    check(candidate_rows(&read(REGISTER), read(SETTING).trim()));
}

// D4. Swapping the two same-number targets preserves every number and file.
fn swapped_proposals(register: &str, overview: &str) -> Case {
    let (_, _, first) = reference(overview, HOST);
    let (_, _, second) = reference(overview, PEER);
    let swapped = edit_once(register, first, "TEMPORARY_TARGET");
    let swapped = edit_once(&swapped, second, first);
    let swapped = edit_once(&swapped, "TEMPORARY_TARGET", second);
    Case::new("swapped proposal targets", Reject(REGISTER_CHECK)).with(REGISTER, swapped)
}

#[test]
fn same_number_proposals_cannot_swap_destinations() {
    check([swapped_proposals(&read(REGISTER), &read(OVERVIEW))]);
}

// D4. Moving only the boundary leaves the review link resolvable but prevents
// the refresh tool from switching it to a mirror.
fn unmanaged_reviews(register: &str) -> Case {
    let (managed, _) = register.split_once(END_LINKS).unwrap();
    let definition = managed
        .lines()
        .find(|line| line.starts_with('[') && line.contains("/tree/main/evidence/reviews/"))
        .expect("managed review directory reference");
    let removed = edit_once(register, &format!("\n{definition}\n"), "");
    let changed = edit_once(&removed, END_LINKS, &format!("{END_LINKS}\n\n{definition}"));
    Case::new("unmanaged review directory", Reject(&[REPOSITORY_CHECK])).with(REGISTER, changed)
}

#[test]
fn review_directory_must_participate_in_mirror_refresh() {
    check([unmanaged_reviews(&read(REGISTER))]);
}
