use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn page(name: &str) -> String {
    let path = workspace().join("docs").join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn cells(row: &str) -> impl Iterator<Item = &str> {
    row.trim().trim_start_matches('|').split('|').map(str::trim)
}

fn destination(cell: &str) -> Option<(&str, &str)> {
    let (label, url) = cell
        .trim_matches(['*', '_'])
        .strip_prefix('[')?
        .split_once("](")?;
    let url = url.strip_suffix(')')?.trim().strip_prefix("https://")?;
    let (repository, file) = url.split_once("/blob/main/spec/")?;
    let mut parts = repository.split('/');
    let valid = !label.trim().is_empty()
        && !url.contains(['?', '#', '\\'])
        && !url.contains(char::is_whitespace)
        && parts.clone().count() == 3
        && parts.all(|part| !matches!(part, "" | "." | ".."));
    valid.then_some((repository, file))
}

fn registered_statuses(register: &str) -> BTreeMap<&str, &str> {
    let mut lines = register.lines();
    lines
        .find(|line| {
            cells(line)
                .take(3)
                .map(|name| name.trim_matches(['*', '_']).to_ascii_lowercase())
                .eq(["amendment", "subject", "status"])
        })
        .expect("docs/amendments.md: missing Amendment table");

    let mut rows = BTreeMap::new();
    let mut subjects = BTreeSet::new();
    let mut repository = None;
    for row in lines.skip(1).take_while(|line| line.contains('|')) {
        let mut columns = cells(row);
        let link = columns.next().unwrap();
        let (repo, file) = destination(link)
            .unwrap_or_else(|| panic!("expected full HTTPS repository link to main/spec: {link}"));
        assert_eq!(
            *repository.get_or_insert(repo),
            repo,
            "{file}: wrong repository"
        );
        let subject = columns.next().unwrap_or_default().to_lowercase();
        assert!(
            !subject.is_empty() && subjects.insert(subject),
            "{file}: missing or duplicate amendment subject"
        );
        let status = columns.next().unwrap_or_default();
        assert!(
            rows.insert(file, status).is_none(),
            "duplicate link to {file}"
        );
    }
    rows
}

// D1, D3, C1–C2: a second link to the same 009 cannot stand in for its sibling.
// Check authority on the row that actually takes a reader to each document.
#[test]
fn register_links_each_amendment_once_with_its_own_status() {
    let register = page("amendments.md");
    let rows = registered_statuses(&register);
    let mut local = BTreeSet::new();
    for entry in fs::read_dir(workspace().join("spec")).expect("read workspace spec directory") {
        let path = entry.expect("read spec entry").path();
        let name = path.file_name().unwrap().to_string_lossy();
        if name.starts_with("amendment-") && name.ends_with(".md") && path.is_file() {
            local.insert(name.into_owned());
        }
    }
    assert_eq!(
        rows.keys().copied().collect::<BTreeSet<_>>(),
        local.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        "docs/amendments.md destinations must match spec/amendment-*.md"
    );

    for number in ["003", "004", "005", "006", "008", "009"] {
        let prefix = format!("amendment-{number}-");
        let expected = if number == "003" {
            "ratified"
        } else {
            "candidate"
        };
        let mut count = 0;
        for (file, status) in rows.iter().filter(|(file, _)| file.starts_with(&prefix)) {
            let category = status
                .split(|c: char| !c.is_alphanumeric())
                .find(|s| !s.is_empty());
            assert!(
                category.is_some_and(|word| word.eq_ignore_ascii_case(expected)),
                "{file}: expected {expected}, got {status:?}"
            );
            count += 1;
        }
        let minimum = if number == "009" { 2 } else { 1 };
        assert!(
            count >= minimum,
            "expected at least {minimum} amendment {number} row(s)"
        );
    }
}

fn starts_bullet(line: &str) -> bool {
    line.strip_prefix(['-', '*', '+'])
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

// A proposal URL can contain a host's name even when its link text omits it.
fn visible_text(mut item: &str) -> String {
    let mut text = String::new();
    while let Some((label, target)) = item.split_once("](") {
        let Some((_, rest)) = target.split_once(')') else {
            break;
        };
        text.push_str(label);
        text.push(' ');
        item = rest;
    }
    text.push_str(item);
    text.to_ascii_lowercase()
}

// D2–D3: even within the same bullet, a separate sentence about a proposal
// cannot supply a missing lifecycle host.
#[test]
fn overview_lists_all_three_hosts_in_one_lifecycle_item() {
    let overview = page("overview.md");
    let mut lines = overview.lines().map(str::trim).peekable();
    let mut lifecycle_sentences = Vec::new();
    while let Some(line) = lines.next() {
        if !starts_bullet(line) {
            continue;
        }
        let mut item = line.to_owned();
        while let Some(next) = lines.next_if(|next| {
            !next.is_empty() && !starts_bullet(next) && !next.starts_with('#')
        }) {
            item.push(' ');
            item.push_str(next);
        }

        for sentence in visible_text(&item).split(['.', '!', '?']) {
            let words: Vec<_> = sentence
                .split(|c: char| !c.is_alphanumeric())
                .filter(|word| !word.is_empty())
                .collect();
            if !words.contains(&"lifecycle") {
                continue;
            }
            if words.contains(&"codex")
                && words.contains(&"claude")
                && words.windows(2).any(|pair| pair == ["grok", "build"])
            {
                return;
            }
            lifecycle_sentences.push(sentence.trim().to_owned());
        }
    }
    panic!(
        "docs/overview.md: expected Codex, Claude and Grok Build in one lifecycle bullet's host list, found {lifecycle_sentences:?}"
    );
}
