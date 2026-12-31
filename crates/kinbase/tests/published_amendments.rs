//! Reader-facing regressions for #100. These pages are the published output.
//! Check associations within a row, bullet or sentence, never just page-wide hits.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

const REGISTER: &str = "docs/amendments.md";
const OVERVIEW: &str = "docs/overview.md";
const SPEC: &str = "/blob/main/spec/";
const REVIEWS: &str = "/tree/main/evidence/reviews";
const RELEASE: &str = "/releases/tag/";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn words(text: &str) -> String {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn mentions(text: &str, phrase: &str) -> bool {
    format!(" {text} ").contains(&format!(" {phrase} "))
}

struct Link<'a> {
    label: &'a str,
    url: &'a str,
    sentence: usize,
}

const END: [char; 3] = ['.', '!', '?'];

fn definition(line: &str) -> Option<(&str, &str)> {
    let (id, raw) = line.trim().strip_prefix('[')?.split_once("]:")?;
    let raw = raw.trim();
    // Markdown's matched destination delimiters belong to neither the host nor the filename.
    let url = raw
        .strip_prefix('<')
        .and_then(|inner| inner.strip_suffix('>'))
        .unwrap_or(raw);
    Some((id, url))
}

// Only the two link forms used by the published pages. Keep the label in the
// sentence, but resolve the target separately: neither an ID nor a URL is visible.
fn read<'a>(page: &'a str, mut fragment: &'a str) -> (String, Vec<Link<'a>>) {
    let mut visible = String::new();
    let mut links = Vec::new();
    while let Some((before, rest)) = fragment.split_once('[') {
        visible.push_str(before);
        let sentence = visible.matches(END).count();
        let (label, tail) = rest.split_once(']').expect("unclosed link label");
        visible.push_str(label);
        let (url, after) = if let Some(inline) = tail.strip_prefix('(') {
            inline.split_once(')').expect("unclosed inline link")
        } else if let Some(reference) = tail.strip_prefix('[') {
            let (id, after) = reference.split_once(']').expect("unclosed reference");
            let url = page
                .lines()
                .filter_map(definition)
                .find(|(key, _)| key.eq_ignore_ascii_case(id))
                .unwrap_or_else(|| panic!("undefined reference [{id}] for {label}"))
                .1;
            (url, after)
        } else {
            fragment = tail;
            continue;
        };
        links.push(Link {
            label,
            url,
            sentence,
        });
        fragment = after;
    }
    visible.push_str(fragment);
    (visible, links)
}

fn direct_admission(text: &str) -> bool {
    mentions(text, "signed")
        && (mentions(text, "direct") || mentions(text, "directly"))
        && (mentions(text, "admission") || mentions(text, "admitted"))
}

const GROK: &str = "amendment-009-grok-build-host.md";
const TRUTH: &str = "amendment-009-no-hidden-truth.md";
const RULING: &str = "amendment-003-ruling-contract.md";

#[test]
fn each_register_entry_leads_to_its_own_amendment_with_its_own_status() {
    let page = fs::read_to_string(root().join(REGISTER)).unwrap();
    let mut seen = BTreeSet::new();
    for row in page.lines().filter(|line| line.trim().starts_with('|')) {
        let mut cells = row.trim().trim_matches('|').split('|');
        let first = cells.next().unwrap().trim();
        let (_, links) = read(&page, first);
        if links.is_empty() {
            continue;
        }
        let [link] = links.as_slice() else {
            panic!("ambiguous amendment link in {row}");
        };
        let url = link.url;
        // Existing register consumers read this cell without looking up definitions.
        assert!(
            url.starts_with("https://") && first == format!("[{}]({url})", link.label),
            "the register's first column needs an inline HTTPS link: {first}"
        );
        let label = words(link.label);
        let id = label.strip_prefix("amendment ").unwrap_or(&label);
        assert!(seen.insert(id.to_owned()), "duplicate register entry {id}");
        let (_, file) = url
            .split_once(SPEC)
            .unwrap_or_else(|| panic!("{id} does not link to the main spec: {url}"));
        let number = id.split_whitespace().next().unwrap();
        assert!(
            file.starts_with(&format!("amendment-{number}-"))
                && !file.contains('/')
                && root().join("spec").join(file).is_file(),
            "{id} does not open its local amendment: {url}"
        );

        // Distinguishing topics from the public register, independent of phrasing,
        // punctuation and row order. The two 009s cannot be told apart by number.
        let subject = words(&read(&page, cells.next().expect("subject")).0);
        let has = |term| mentions(&subject, term);
        let matches = match id {
            "001" => has("rust"),
            "002" => has("emission ledger"),
            "003" => {
                file == RULING
                    && direct_admission(&subject)
                    && (has("ruling") || has("rulings"))
                    && !has("not rulings")
                    && (!has("approvals") || has("not approvals") || has("rather than approvals"))
            }
            "004" => has("descriptors") && (has("hook") || has("hooks")),
            "005" => has("managed") && (has("binding") || has("bind")),
            "006" => has("config") || has("configuration"),
            "008" => has("fanout") || has("fan outs") || has("fan out"),
            "009 grok build" => file == GROK && has("grok build"),
            "009 no hidden truth" => {
                file == TRUTH && (has("no hidden truth") || (has("reader") && has("authority")))
            }
            _ => panic!("unexpected amendment identity {id}"),
        };
        assert!(matches, "{id}: wrong subject or target: {subject} -> {file}");
        let status = words(&read(&page, cells.next().expect("status")).0);
        assert_eq!(
            (mentions(&status, "candidate"), mentions(&status, "ratified")),
            (id != "003", id == "003"),
            "{id}: incorrect authority in {status}"
        );
    }
    assert_eq!(seen.len(), 9, "incomplete amendment register: {seen:?}");
}

// #104 D1-D3: comments can hide a name, a claim or even a whole link.
// Remove them before finding bullets, sentences and reference definitions.
fn overview() -> String {
    let page = fs::read_to_string(root().join(OVERVIEW)).unwrap();
    let mut rest = page.as_str();
    let mut content = String::new();
    while let Some((before, comment)) = rest.split_once("<!--") {
        content.push_str(before);
        rest = comment
            .split_once("-->")
            .expect("unclosed overview comment")
            .1;
    }
    content.push_str(rest);
    content
}

fn bullets(page: &str) -> impl Iterator<Item = &str> {
    page.split("\n\n")
        .filter_map(|block| block.strip_prefix("- "))
        .flat_map(|list| list.split("\n- "))
}

fn proposed(sentence: &str) -> bool {
    mentions(sentence, "proposed")
        || mentions(sentence, "proposal")
        || mentions(sentence, "candidate")
}

#[test]
fn lifecycle_names_all_three_hosts_in_one_visible_sentence() {
    let page = overview();
    // The proposed addition in the next sentence cannot complete the host list.
    let complete = bullets(&page).any(|bullet| {
        let (visible, _) = read(&page, bullet);
        visible.split(END).map(words).any(|sentence| {
            !proposed(&sentence)
                && ["lifecycle", "codex", "claude", "grok build"]
                    .iter()
                    .all(|name| mentions(&sentence, name))
        })
    });
    assert!(
        complete,
        "Codex, Claude and Grok Build must be visible in one lifecycle sentence"
    );
}

#[test]
fn overview_links_each_proposal_separately_from_ratified_admission() {
    let page = overview();
    let mut found = BTreeSet::new();
    for bullet in bullets(&page) {
        let (visible, links) = read(&page, bullet);
        let sentences: Vec<_> = visible.split(END).map(words).collect();
        // A later sentence in this item can contradict either proposal.
        let ratified = mentions(&words(&visible), "ratified");
        let mut claims = BTreeSet::new();
        for link in links {
            let Some((_, file)) = link.url.split_once(SPEC) else {
                continue;
            };
            let sentence = &sentences[link.sentence];
            let label = words(link.label);
            match file {
                RULING => assert!(
                    mentions(sentence, "003") && direct_admission(sentence) && !proposed(sentence),
                    "003 should explain signed direct admission: {visible}"
                ),
                TRUTH => {
                    // A link tacked onto some other bullet isn't a proposal of its own.
                    let lead = &sentences[0];
                    assert!(
                        (mentions(lead, "no hidden truth") || mentions(lead, "holds back"))
                            && mentions(sentence, "no hidden truth")
                            && !mentions(&label, "grok build")
                            && proposed(sentence)
                            && !ratified,
                        "no hidden truth needs its own proposal, never a ratification: {visible}"
                    );
                }
                GROK if proposed(sentence) || mentions(sentence, "009") => assert!(
                    mentions(sentence, "grok build")
                        && !mentions(&label, "no hidden truth")
                        && proposed(sentence)
                        && !ratified,
                    "Grok Build must separately be proposed for the specification: {visible}"
                ),
                _ => continue,
            }
            // A correct URL or a neighboring number cannot repair a mislabeled link.
            let number = if file == RULING { "003" } else { "009" };
            let numbers = label
                .split_whitespace()
                .filter(|word| word.bytes().all(|b| b.is_ascii_digit()));
            assert!(
                numbers.eq([number]),
                "{file} must display amendment {number} on its link: {}",
                link.label
            );
            claims.insert(file);
        }
        assert!(
            !claims.contains(TRUTH) || claims.len() == 1,
            "no hidden truth needs its own proposal bullet: {visible}"
        );
        found.extend(claims);
    }
    for file in [TRUTH, GROK, RULING] {
        assert!(found.contains(file), "missing overview claim for {file}");
    }
}

const PAGES: [&str; 2] = [REGISTER, OVERVIEW];
const INDEX: &str = "docs/index.html";
const SETTING: &str = "docs/repository-url.txt";
const TOOL: &str = "tools/doc_links.py";

fn pages(dir: &Path) -> [String; 2] {
    PAGES.map(|page| fs::read_to_string(dir.join(page)).unwrap())
}

// A refresh may spell the same reference destination with or without < >.
// Keep other lines intact. Read-only checks below compare the original bytes.
fn published_content(page: &str) -> Vec<(&str, Option<&str>)> {
    page.split_inclusive('\n')
        .map(|line| match definition(line) {
            Some((id, url)) => (id, Some(url)),
            None => (line, None),
        })
        .collect()
}

fn check_destinations([register, overview]: &[String; 2], repo: &str) {
    let (_, entries) = read(register, register);
    let (_, summary) = read(overview, overview);
    // On #100 the links exist but no setting governs them. Report the actual
    // unmanaged destination before trying to run any refresh command.
    for link in entries.iter().chain(&summary) {
        for route in [SPEC, REVIEWS, RELEASE] {
            if let Some((base, _)) = link.url.split_once(route) {
                assert!(
                    repo.starts_with("https://") && base == repo,
                    "unmanaged repository destination {} (expected {SETTING} = {repo:?})",
                    link.url
                );
            }
        }
    }
    assert!(
        entries
            .iter()
            .any(|link| link.url.trim_end_matches('/').ends_with(REVIEWS)),
        "missing review directory in the register"
    );
    assert!(
        summary
            .iter()
            .any(|link| link.url.ends_with("/blob/main/spec/README.md")),
        "missing main specification link in the overview"
    );
    assert!(
        summary.iter().any(|link| {
            link.url.split_once(RELEASE).is_some_and(|(_, tag)| {
                link.label
                    .split_whitespace()
                    .any(|word| word.trim_matches(['*', '_', '`']) == tag)
            })
        }),
        "overview release must lead to the displayed tag"
    );
}

// The real CLI can write the pages. Give it a private root, including a copy
// of the entry point so script-relative paths also stay inside the fixture.
struct Site(PathBuf);

impl Site {
    fn new() -> Self {
        let mut serial = 0;
        let site = loop {
            let dir = env::temp_dir().join(format!("published-docs-{}-{serial}", process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => break Self(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => serial += 1,
                Err(e) => panic!("cannot create {dir:?}: {e}"),
            }
        };
        for name in ["docs", "tools", "home", "cache", "config", "data", "state"] {
            fs::create_dir(site.0.join(name)).unwrap();
        }
        for name in [REGISTER, OVERVIEW, TOOL] {
            fs::copy(root().join(name), site.0.join(name)).unwrap();
        }
        site
    }

    fn snapshot(&self) -> [Option<String>; 4] {
        [REGISTER, OVERVIEW, INDEX, SETTING].map(|name| {
            let path = self.0.join(name);
            path.try_exists()
                .unwrap()
                .then(|| fs::read_to_string(path).unwrap())
        })
    }

    #[track_caller]
    fn run(&self, args: &[&str], success: bool) {
        let before = self.snapshot();
        let result = Command::new("python3")
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", self.0.join("home"))
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .arg(TOOL)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            success,
            "{TOOL} {args:?}: {result:?}"
        );
        if !success {
            assert!(
                !result.stdout.is_empty() || !result.stderr.is_empty(),
                "{TOOL} {args:?} failed without a diagnostic"
            );
        }
        if !success || args.contains(&"--check") {
            assert_eq!(self.snapshot(), before, "{TOOL} {args:?} changed site inputs");
        }
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn mirror(repo: &str) -> &'static str {
    const MIRROR: &str = "https://mirror.invalid/studio/handbook";
    match repo {
        MIRROR => "https://archive.invalid/team/manual",
        _ => MIRROR,
    }
}

fn refresh_markdown(site: &Site, repo: &str, alternate: &str) -> [String; 2] {
    let published = pages(&site.0);
    fs::write(site.0.join(SETTING), alternate).unwrap();
    site.run(&["--check"], false);
    site.run(&[], true);

    // #104 D4 permits only managed destinations to move. In particular, neither
    // release/proof prose nor unrelated absolute and relative links may change.
    let mut count = 0;
    let expected = published.map(|mut page| {
        for route in [SPEC, REVIEWS, RELEASE] {
            let original = format!("{repo}{route}");
            count += page.matches(&original).count();
            page = page.replace(&original, &format!("{alternate}{route}"));
        }
        page
    });
    assert_eq!(count, 15, "expected all managed Markdown links");
    let refreshed = pages(&site.0);
    for (actual, wanted) in refreshed.iter().zip(&expected) {
        assert_eq!(published_content(actual), published_content(wanted));
    }
    site.run(&["--check"], true);
    refreshed
}

#[test]
fn repository_setting_controls_all_published_links_offline() {
    let published = pages(&root());
    let setting = fs::read_to_string(root().join(SETTING)).unwrap_or_default();
    let repo = setting.trim().trim_end_matches('/');
    check_destinations(&published, repo);

    // A two-page site must still work without an HTML index.
    let site = Site::new();
    let config = site.0.join(SETTING);
    let alternate = mirror(repo);
    let refreshed = refresh_markdown(&site, repo, alternate);

    // Checking only the first spec link misses an independently stale review
    // directory or release. Hold every other destination current.
    for (index, route) in [(0, REVIEWS), (1, RELEASE)] {
        let path = site.0.join(PAGES[index]);
        let stale = refreshed[index].replacen(
            &format!("{alternate}{route}"),
            &format!("{repo}{route}"),
            1,
        );
        fs::write(&path, stale).unwrap();
        site.run(&["--check"], false);
        fs::write(&path, &refreshed[index]).unwrap();
    }

    fs::remove_file(&config).unwrap();
    site.run(&[], false);
    for invalid in [
        "http://mirror.invalid/team/book",
        "https://mirror.invalid/team",
        "https://mirror.invalid/team/book\nhttps://archive.invalid/other/manual",
    ] {
        fs::write(&config, invalid).unwrap();
        site.run(&[], false);
    }
}

#[test]
fn mirror_refresh_and_check_cover_each_published_index_link() {
    let setting = fs::read_to_string(root().join(SETTING)).unwrap();
    let repo = setting.trim().trim_end_matches('/');
    let alternate = mirror(repo);
    let site = Site::new();
    let index = site.0.join(INDEX);
    let published = fs::read_to_string(root().join(INDEX)).unwrap();
    fs::write(&index, &published).unwrap();

    // #104 D4: identify the two public anchors independently of the CLI.
    // Preserve the rest of the HTML byte for byte, including other hrefs.
    let changes = [("Source", ""), ("Specification", "/tree/main/spec")].map(|(name, route)| {
        let old = format!("href=\"{repo}{route}\"");
        assert!(
            published
                .split("<a ")
                .skip(1)
                .filter_map(|anchor| anchor.split_once('>'))
                .any(|(attrs, text)| attrs.contains(&old) && text.trim_start().starts_with(name)),
            "{name} should point to {repo}{route}"
        );
        (old, format!("href=\"{alternate}{route}\""))
    });
    let mut expected = published;
    for (old, new) in &changes {
        expected = expected.replacen(old, new, 1);
    }
    refresh_markdown(&site, repo, alternate);
    assert_eq!(
        fs::read_to_string(&index).unwrap(),
        expected,
        "only Source and Specification hrefs should move to {alternate}"
    );
    let refreshed = site.snapshot();
    site.run(&[], true);
    assert_eq!(site.snapshot(), refreshed, "second refresh changed the site");

    // #104 D5: each stale href alone must fail a read-only check.
    for (old, new) in &changes {
        let stale = expected.replacen(new, old, 1);
        assert_ne!(stale, expected, "missing mirror destination {new}");
        fs::write(&index, stale).unwrap();
        site.run(&["--check"], false);
    }

    // A missing Specification href must block even the Markdown writes.
    let config = site.0.join(SETTING);
    let (_, spec_href) = &changes[1];
    fs::write(&index, expected.replacen(spec_href, "", 1)).unwrap();
    site.run(&["--check"], false);
    fs::write(&config, repo).unwrap();
    site.run(&[], false);

    fs::write(&index, expected).unwrap();
    fs::write(&config, "http://mirror.invalid/team/manual").unwrap();
    site.run(&["--check"], false);
    site.run(&[], false);
}
