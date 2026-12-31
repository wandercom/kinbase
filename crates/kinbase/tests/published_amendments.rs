//! Reader-facing regressions for #100. These pages are the published output.
//! Check associations within a row, bullet or sentence, never just page-wide hits.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

const REGISTER: &str = "docs/amendments.md";
const OVERVIEW: &str = "docs/overview.md";
const SPEC: &str = "/blob/main/spec/";
const REVIEWS: &str = "/tree/main/evidence/reviews";
const RELEASE: &str = "/releases/tag/";
const ROUTES: [&str; 3] = [SPEC, REVIEWS, RELEASE];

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
    label_start: usize,
}

const END: [char; 3] = ['.', '!', '?'];

fn definition(line: &str) -> Option<(&str, &str)> {
    let (id, after) = line.trim_start().strip_prefix('[')?.split_once(']')?;
    Some((id, after.strip_prefix(':')?.trim_start()))
}

fn destination(raw: &str) -> &str {
    let raw = raw.trim();
    if let Some((url, _)) = raw.strip_prefix('<').and_then(|rest| rest.split_once('>')) {
        url
    } else {
        raw.split_whitespace().next().unwrap_or("")
    }
}

fn reference_url<'a>(page: &'a str, id: &str) -> Option<&'a str> {
    page.lines()
        .filter_map(definition)
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(id.trim()))
        .map(|(_, raw)| destination(raw))
}

// Keep each inline or reference link's label in its sentence and resolve its
// destination separately. Reference keys and URLs supply no visible words.
fn read<'a>(page: &'a str, mut fragment: &'a str) -> (String, Vec<Link<'a>>) {
    let original = fragment;
    let mut visible = String::new();
    let mut links = Vec::new();
    while let Some((before, rest)) = fragment.split_once('[') {
        visible.push_str(before);
        let (label, tail) = rest.split_once(']').expect("unclosed link label");
        let start = original.len() - rest.len() - 1;
        if tail.starts_with(':')
            && original[..start].rsplit('\n').next().unwrap().trim().is_empty()
        {
            // A reference definition is not a shortcut link to itself.
            fragment = tail.find('\n').map_or("", |end| &tail[end..]);
            continue;
        }
        let sentence = visible.matches(END).count();
        let label_start = visible.len();
        visible.push_str(label);
        let (url, after) = if let Some(inline) = tail.strip_prefix('(') {
            let (raw, after) = inline.split_once(')').expect("unclosed inline link");
            (destination(raw), after)
        } else if let Some(reference) = tail.strip_prefix('[') {
            let (id, after) = reference.split_once(']').expect("unclosed reference");
            let id = if id.is_empty() { label } else { id };
            let url = reference_url(page, id)
                .unwrap_or_else(|| panic!("undefined reference [{id}] for {label}"));
            (url, after)
        } else if let Some(url) = reference_url(page, label) {
            (url, tail)
        } else {
            fragment = tail;
            continue;
        };
        links.push(Link {
            label,
            url,
            sentence,
            label_start,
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

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum OverviewTopic {
    Rulings,
    GrokBuild,
    NoHiddenTruth,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Candidate,
    Ratified,
    Proven,
}

impl Status {
    fn from_word(word: &str) -> Option<Self> {
        match word {
            "candidate" => Some(Self::Candidate),
            "ratified" => Some(Self::Ratified),
            "proven" => Some(Self::Proven),
            _ => None,
        }
    }
}

struct Amendment {
    number: String,
    title: String,
    status: Status,
}

type Amendments = BTreeMap<String, Amendment>;

impl Amendment {
    fn overview_topic(&self) -> Option<OverviewTopic> {
        let has = |phrase| mentions(&self.title, phrase);
        match self.number.as_str() {
            "003" if has("rulings") || has("ruling") => Some(OverviewTopic::Rulings),
            "009" if has("grok build") => Some(OverviewTopic::GrokBuild),
            "009" if has("no hidden truth") || has("holds back") => {
                Some(OverviewTopic::NoHiddenTruth)
            }
            _ => None,
        }
    }

    fn label_topic(&self) -> &str {
        match self.overview_topic() {
            Some(OverviewTopic::GrokBuild) => "grok build",
            Some(OverviewTopic::NoHiddenTruth) => "no hidden truth",
            _ => &self.title,
        }
    }

    fn matches_subject(&self, subject: &str) -> bool {
        let has = |term| mentions(subject, term);
        let title = |term| mentions(&self.title, term);
        match self.overview_topic() {
            Some(OverviewTopic::Rulings) => {
                direct_admission(subject)
                    && (has("rulings") || has("ruling"))
                    && !has("not rulings")
                    && (!has("approvals") || has("not approvals") || has("rather than approvals"))
            }
            Some(OverviewTopic::GrokBuild) => has("grok build"),
            Some(OverviewTopic::NoHiddenTruth) => {
                has("no hidden truth") || (has("reader") && has("authority"))
            }
            None if title("rust") => has("rust"),
            None if title("emission ledger") => has("emission ledger"),
            None if title("descriptors") && (title("hook") || title("hooks")) => {
                has("descriptors") && (has("hook") || has("hooks"))
            }
            None if title("managed") && (title("bind") || title("binding")) => {
                has("managed") && (has("binding") || has("bind"))
            }
            None if title("config") || title("configuration") => {
                has("config") || has("configuration")
            }
            None if title("fanout") || title("fan out") => {
                has("fanout") || has("fan outs") || has("fan out")
            }
            None => !subject.is_empty(),
        }
    }
}

fn amendment_name(file: &str) -> Option<(&str, &str)> {
    let (number, topic) = file
        .strip_prefix("amendment-")?
        .strip_suffix(".md")?
        .split_once('-')?;
    (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()) && !topic.is_empty())
        .then_some((number, topic))
}

fn amendment_header(file: &str, contents: &str) -> Amendment {
    let (number, slug) = amendment_name(file).unwrap();
    let header = contents.split_once("\n## ").map_or(contents, |(header, _)| header);
    let header = uncomment(header);
    let heading = header.lines().find_map(|line| line.trim_start().strip_prefix("# "));
    let heading = words(heading.unwrap_or(""));
    let mut title = words(slug);
    if let Some((_, identity)) = heading.split_once("amendment ") {
        let (heading_number, topic) = identity.split_once(' ').unwrap_or((identity, ""));
        if heading_number.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            assert_eq!(
                heading_number, number,
                "{file}: amendment number in spec header"
            );
            if !topic.is_empty() {
                title = topic.to_owned();
            }
        }
    }
    let status = header
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(field, _)| field.trim().eq_ignore_ascii_case("status"))
        .map(|(_, value)| {
            words(value)
                .split_whitespace()
                .next()
                .and_then(Status::from_word)
                .unwrap_or_else(|| {
                    panic!("{file}: unknown status in spec header: {}", value.trim())
                })
        })
        .or_else(|| {
            heading
                .split_once(" amendment ")
                .and_then(|(status, _)| Status::from_word(status))
        })
        .unwrap_or(Status::Candidate);
    Amendment {
        number: number.to_owned(),
        title,
        status,
    }
}

fn amendment_specs() -> Amendments {
    let spec = root().join("spec");
    let entries = fs::read_dir(&spec).unwrap_or_else(|error| panic!("{}: {error}", spec.display()));
    let mut files = BTreeMap::new();
    for entry in entries {
        let path = entry.unwrap().path();
        let Some(file) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if file.starts_with("amendment-") && file.ends_with(".md") {
            assert!(
                amendment_name(file).is_some() && path.is_file(),
                "invalid spec entry {file}"
            );
            let contents =
                fs::read_to_string(&path).unwrap_or_else(|error| panic!("{file}: {error}"));
            files.insert(file.to_owned(), amendment_header(file, &contents));
        }
    }
    assert!(
        !files.is_empty(),
        "no local amendment specs in {}",
        spec.display()
    );
    files
}

fn check_amendment_links(page: &str, files: &Amendments) {
    for link in read(page, page).1 {
        let path = link.url.split(['#', '?']).next().unwrap();
        let file = path.rsplit('/').next().unwrap();
        let label = words(link.label);
        let names_amendment = label
            .strip_prefix("amendment ")
            .and_then(|id| id.split_whitespace().next())
            .is_some_and(|number| number.bytes().all(|byte| byte.is_ascii_digit()));
        if !names_amendment && !(file.starts_with("amendment-") && file.ends_with(".md")) {
            continue;
        }
        let amendment = files.get(file).unwrap_or_else(|| {
            panic!(
                "{} does not link to a local amendment: {}",
                link.label, link.url
            )
        });
        let number = amendment.number.as_str();
        let numbers = label
            .split_whitespace()
            .filter(|word| word.bytes().all(|byte| byte.is_ascii_digit()));
        assert!(
            numbers.eq([number]),
            "{file} must display amendment {number} on its link: {}",
            link.label
        );

        // A number shared by multiple amendments needs a topic as well.
        for (_, other) in files
            .iter()
            .filter(|(name, other)| *name != file && other.number == number)
        {
            let (topic, conflicting) = (amendment.label_topic(), other.label_topic());
            assert!(
                mentions(&label, topic) && !mentions(&label, conflicting),
                "{file}: expected the topic {topic:?} without {conflicting:?} in link {}",
                link.label
            );
        }
    }
}

#[test]
fn each_register_entry_leads_to_its_own_amendment_with_its_own_status() {
    let page = uncomment(&fs::read_to_string(root().join(REGISTER)).unwrap());
    let files = amendment_specs();
    check_amendment_links(&page, &files);
    register_urls(&page, &files);
}

fn register_urls<'a>(page: &'a str, files: &Amendments) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();
    for row in page.lines().filter(|line| line.trim().starts_with('|')) {
        let mut cells = row.trim().trim_matches('|').split('|');
        let first = cells.next().unwrap().trim();
        let (_, links) = read(page, first);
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
        let id = link.label;
        let (_, file) = url
            .split_once(SPEC)
            .unwrap_or_else(|| panic!("{id} does not link to the main spec: {url}"));
        let amendment = files
            .get(file)
            .unwrap_or_else(|| panic!("{id} does not open its local amendment: {url}"));
        assert!(seen.insert(file), "duplicate register entry for {file}");

        // Distinguishing topics from the public register, independent of phrasing,
        // punctuation and row order.
        let subject = words(&read(page, cells.next().expect("subject")).0);
        assert!(
            amendment.matches_subject(&subject),
            "{id}: wrong subject or target: {subject} -> {file}"
        );
        let status = words(&read(page, cells.next().expect("status")).0);
        let mut declarations = status.split_whitespace();
        assert!(
            declarations.next().and_then(Status::from_word) == Some(amendment.status)
                && declarations.filter_map(Status::from_word).all(|status| status == amendment.status),
            "{id}: incorrect authority in {status} (spec {file} declares {:?})",
            amendment.status
        );
        urls.push(url);
    }
    let missing: Vec<_> = files
        .keys()
        .filter(|file| !seen.contains(file.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "incomplete amendment register: missing {missing:?}"
    );
    urls
}

// #104 D1-D3: comments can hide a name, a claim or even a whole link.
// Remove them before finding bullets, sentences and reference definitions.
fn uncomment(mut rest: &str) -> String {
    let mut content = String::new();
    while let Some((before, comment)) = rest.split_once("<!--") {
        content.push_str(before);
        rest = comment
            .split_once("-->")
            .expect("unclosed Markdown comment")
            .1;
    }
    content.push_str(rest);
    content
}

fn overview() -> String {
    uncomment(&fs::read_to_string(root().join(OVERVIEW)).unwrap())
}

fn bullets(page: &str) -> impl Iterator<Item = &str> {
    let mut items = Vec::new();
    let mut item = None;
    let mut offset = 0;
    let mut after_blank = false;
    for line in page.split_inclusive('\n') {
        let blank = line.trim().is_empty();
        let text = line.trim_start_matches(' ');
        let spaces = line.len() - text.len();
        let indent = if text.starts_with('\t') {
            (spaces / 4 + 1) * 4
        } else {
            spaces
        };
        let marker = spaces <= 3
            && ["- ", "* ", "+ "]
                .into_iter()
                .any(|marker| text.starts_with(marker));
        // A blank line can introduce another paragraph within the same item.
        if let Some((start, content_indent)) = item
            && indent < content_indent
            && (marker || (after_blank && !blank))
        {
            items.push(&page[start..offset]);
            item = None;
        }
        if marker && item.is_none() {
            let content_indent = spaces + 2;
            item = Some((offset + content_indent, content_indent));
        }
        after_blank = blank;
        offset += line.len();
    }
    if let Some((start, _)) = item {
        items.push(&page[start..]);
    }
    items.into_iter()
}

fn proposed(sentence: &str) -> bool {
    mentions(sentence, "proposed")
        || mentions(sentence, "proposal")
        || mentions(sentence, "candidate")
}

fn claim_context(visible: &str, link: &Link<'_>) -> (String, String) {
    let before = visible[..link.label_start].rsplit(END).next().unwrap();
    let after = visible[link.label_start + link.label.len()..]
        .split(END)
        .next()
        .unwrap();
    (words(before), words(&format!("{before} {after}")))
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
    let files = amendment_specs();
    check_amendment_links(&page, &files);
    overview_claim_urls(&page, &files);
}

fn overview_claim_urls<'a>(
    page: &'a str,
    files: &Amendments,
) -> BTreeMap<OverviewTopic, Vec<&'a str>> {
    let mut found: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for bullet in bullets(page) {
        let (visible, links) = read(page, bullet);
        let lead = words(visible.split(END).next().unwrap());
        let truth_item = mentions(&lead, "no hidden truth") || mentions(&lead, "holds back");
        // A later sentence in this item can contradict either proposal.
        let ratified = mentions(&words(&visible), "ratified");
        let mut claims = BTreeSet::new();
        for link in links {
            let Some((_, path)) = link.url.split_once(SPEC) else {
                continue;
            };
            let file = path.split(['#', '?']).next().unwrap();
            let Some(amendment) = files.get(file) else {
                continue;
            };
            let (before, prose) = claim_context(&visible, &link);
            // A reference to a candidate can claim ratification without making a proposal.
            assert!(
                amendment.status != Status::Candidate || !mentions(&prose, "ratified"),
                "{file}: overview sentence claims ratification for a candidate: {prose}"
            );
            let proposal = proposed(&prose);
            let topic = amendment.overview_topic();
            let owns_claim = match topic {
                Some(OverviewTopic::Rulings) => direct_admission(&prose) && !proposal,
                Some(OverviewTopic::NoHiddenTruth) => {
                    truth_item
                        && (mentions(&prose, "no hidden truth")
                            || mentions(&prose, "holds back")
                            || before.is_empty()
                            || (link.sentence > 0 && proposed(&before)))
                }
                _ => before.is_empty() || mentions(&prose, amendment.label_topic()),
            };
            if !owns_claim {
                continue;
            }
            if proposal {
                assert!(
                    !ratified,
                    "{file} proposal item claims ratification: {visible}"
                );
            } else if topic != Some(OverviewTopic::Rulings) {
                continue;
            }
            if let Some(topic) = topic {
                claims.insert(topic);
                found.entry(topic).or_default().push(link.url);
            }
        }
        assert!(
            !claims.contains(&OverviewTopic::NoHiddenTruth) || claims.len() == 1,
            "no hidden truth needs its own proposal bullet: {visible}"
        );
    }
    for topic in [
        OverviewTopic::NoHiddenTruth,
        OverviewTopic::GrokBuild,
        OverviewTopic::Rulings,
    ] {
        assert!(
            found.contains_key(&topic),
            "missing overview claim for {topic:?}"
        );
    }
    found
}

const PAGES: [&str; 2] = [REGISTER, OVERVIEW];
const INDEX: &str = "docs/index.html";
const SETTING: &str = "docs/repository-url.txt";
const TOOL: &str = "tools/doc_links.py";
const BEGIN_LINKS: &str = "<!-- BEGIN repository links -->";
const END_LINKS: &str = "<!-- END repository links -->";

fn pages(dir: &Path) -> [String; 2] {
    PAGES.map(|page| fs::read_to_string(dir.join(page)).unwrap())
}

#[track_caller]
fn expect_refresh(actual: &str, expected: &str, page: &str) {
    if actual != expected {
        let byte = actual
            .bytes()
            .zip(expected.bytes())
            .position(|(actual, expected)| actual != expected)
            .unwrap_or(actual.len().min(expected.len()));
        panic!("{page}: refresh differs from the expected destinations at byte {byte}");
    }
}

fn managed_markdown_links(page: &str, name: &str) -> Vec<(&'static str, Range<usize>)> {
    let (before, rest) = page
        .split_once(BEGIN_LINKS)
        .unwrap_or_else(|| panic!("missing managed repository link block in {name}"));
    let (block, _) = rest
        .split_once(END_LINKS)
        .unwrap_or_else(|| panic!("unclosed managed repository link block in {name}"));
    let mut offset = before.len() + BEGIN_LINKS.len();
    let mut links = Vec::new();
    for line in block.split_inclusive('\n') {
        let destination = if let Some(row) = line.strip_prefix('|') {
            row.trim_start()
                .strip_prefix('[')
                .and_then(|cell| cell.split_once(']'))
                .and_then(|(_, after)| after.strip_prefix('('))
                .map(|start| (start, ')'))
        } else {
            definition(line)
                .and_then(|(_, raw)| raw.strip_prefix('<'))
                .map(|start| (start, '>'))
        };
        if let Some((start, close)) = destination
            && let Some((url, _)) = start.split_once(close)
            && let Some((route, base)) = ROUTES
                .into_iter()
                .find_map(|route| url.split_once(route).map(|(base, _)| (route, base)))
        {
            let begin = offset + line.len() - start.len();
            links.push((route, begin..begin + base.len()));
        }
        offset += line.len();
    }
    assert!(
        !links.is_empty(),
        "no managed repository destinations in {name}"
    );
    links
}

fn check_published_bases(published: &[String; 2], repo: &str) {
    // On #100 the links exist but no setting governs them. Report the actual
    // unmanaged destination before trying to run any refresh command.
    for page in published {
        let page = uncomment(page);
        for link in read(&page, &page).1 {
            for route in ROUTES {
                if let Some((base, _)) = link.url.split_once(route) {
                    assert!(
                        repo.starts_with("https://") && base == repo,
                        "unmanaged repository destination {} (expected {SETTING} = {repo:?})",
                        link.url
                    );
                }
            }
        }
    }
}

fn check_required_destinations([register, overview]: &[String; 2], repo: &str) {
    let register = uncomment(register);
    let overview = uncomment(overview);
    let files = amendment_specs();
    let spec = format!("{repo}{SPEC}");
    // Verify destinations reached by the rendered register and actual claims.
    // An extra inline link can stay unchanged without satisfying this coverage.
    for url in register_urls(&register, &files) {
        assert!(
            url.starts_with(&spec),
            "{REGISTER}: register row did not refresh to {repo}: {url}"
        );
    }
    for (topic, urls) in overview_claim_urls(&overview, &files) {
        assert!(
            urls.iter().any(|url| url.starts_with(&spec)),
            "{OVERVIEW}: {topic:?} claim did not refresh to {repo}"
        );
    }
    let (_, entries) = read(&register, &register);
    let (_, summary) = read(&overview, &overview);
    let reviews = format!("{repo}{REVIEWS}");
    assert!(
        entries
            .iter()
            .any(|link| link.url.trim_end_matches('/') == reviews),
        "{REGISTER}: missing review directory at {reviews}"
    );
    let main_spec = format!("{spec}README.md");
    assert!(
        summary.iter().any(|link| link.url == main_spec),
        "{OVERVIEW}: missing main specification link at {main_spec}"
    );
    let release = format!("{repo}{RELEASE}");
    assert!(
        summary.iter().any(|link| {
            link.url.strip_prefix(&release).is_some_and(|tag| {
                link.label
                    .split_whitespace()
                    .any(|word| word.trim_matches(['*', '_', '`']) == tag)
            })
        }),
        "{OVERVIEW}: release must lead to the displayed tag at {release}"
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
            let bytes = fs::read(root().join(name)).unwrap();
            fs::write(site.0.join(name), bytes).unwrap();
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

    fn python(&self) -> Command {
        let mut command = Command::new("python3");
        command
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", self.0.join("home"))
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_STATE_HOME", self.0.join("state"));
        command
    }

    #[track_caller]
    fn run(&self, args: &[&str], success: bool) {
        let before = self.snapshot();
        let result = self
            .python()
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
            assert!(
                self.snapshot() == before,
                "{TOOL} {args:?} changed site inputs"
            );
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
    let refreshed = pages(&site.0);
    for ((name, mut expected), actual) in PAGES.into_iter().zip(published).zip(&refreshed) {
        for (_, span) in managed_markdown_links(&expected, name).into_iter().rev() {
            assert_eq!(
                &expected[span.clone()],
                repo,
                "unmanaged repository destination in {name} (expected {SETTING} = {repo:?})"
            );
            expected.replace_range(span, alternate);
        }
        expect_refresh(actual, &expected, name);
    }
    check_required_destinations(&refreshed, alternate);
    site.run(&["--check"], true);
    refreshed
}

#[test]
fn repository_setting_controls_all_published_links_offline() {
    let published = pages(&root());
    let setting = fs::read_to_string(root().join(SETTING)).unwrap_or_default();
    let repo = setting.trim().trim_end_matches('/');
    check_published_bases(&published, repo);

    // A two-page site must still work without an HTML index.
    let site = Site::new();
    let config = site.0.join(SETTING);
    let alternate = mirror(repo);
    let refreshed = refresh_markdown(&site, repo, alternate);

    // Checking only the first spec link misses an independently stale review
    // directory or release. Hold every other destination current.
    for (index, route) in [(0, REVIEWS), (1, RELEASE)] {
        let name = PAGES[index];
        let path = site.0.join(name);
        let mut stale = refreshed[index].clone();
        let (_, span) = managed_markdown_links(&stale, name)
            .into_iter()
            .find(|(current, _)| *current == route)
            .unwrap_or_else(|| panic!("missing managed {route} destination in {name}"));
        stale.replace_range(span, repo);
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

const INDEX_ANCHORS: [(&str, &str); 2] = [("Source ↗", ""), ("Specification", "/tree/main/spec")];

// Use the standard HTML parser to locate quoted hrefs by their rendered labels.
// The offsets refer to the original UTF-8 bytes, including the attribute for removal.
const HREF_SPANS: &str = r#"
from html.parser import HTMLParser
from pathlib import Path
import re
import sys

path, repo, *pairs = sys.argv[1:]
original = Path(path).read_bytes().decode('utf-8')
lines = original.split('\n')
anchors = dict(zip(pairs[::2], pairs[1::2]))
matches = {label: [] for label in anchors}

class Anchors(HTMLParser):
    current = None

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.current = (self.getpos(), self.get_starttag_text(), attrs, [])

    def handle_data(self, text):
        if self.current is not None:
            self.current[3].append(text)

    def handle_endtag(self, tag):
        if tag == 'a' and self.current is not None:
            position, opening, attrs, parts = self.current
            label = ' '.join(''.join(parts).split())
            if label in matches:
                matches[label].append((position, opening, attrs))
            self.current = None

parser = Anchors()
parser.feed(original)
parser.close()
attribute = re.compile(r'''\s+([^\s/=<>"']+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|[^\s<>"']+))?''')
for label, suffix in anchors.items():
    assert len(matches[label]) == 1, f'{path}: expected one {label} anchor, found {len(matches[label])}'
    (line, column), opening, attrs = matches[label][0]
    expected = repo + suffix
    current = [value for name, value in attrs if name == 'href']
    assert current == [expected], f'{path}: {label} should point to {expected}'
    href, = (match for match in attribute.finditer(opening) if match[1].lower() == 'href')
    value = 2 if href[2] is not None else 3
    assert href[value] is not None, f'{path}: {label} needs a quoted href'
    offset = sum(len(text) + 1 for text in lines[:line - 1]) + column
    start = len(original[:offset].encode('utf-8'))
    offsets = (*href.span(), *href.span(value))
    print(*(start + len(opening[:index].encode('utf-8')) for index in offsets))
"#;

struct Href {
    attribute: Range<usize>,
    value: Range<usize>,
}

fn index_hrefs(site: &Site, repo: &str) -> [Href; 2] {
    let mut parser = site.python();
    parser.args(["-B", "-c", HREF_SPANS, INDEX, repo]);
    for (label, suffix) in INDEX_ANCHORS {
        parser.args([label, suffix]);
    }
    let result = parser.output().unwrap();
    assert!(
        result.status.success(),
        "{INDEX}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let mut offsets = line.split_whitespace().map(|part| part.parse().unwrap());
            let mut offset = || offsets.next().expect("incomplete href span");
            Href {
                attribute: offset()..offset(),
                value: offset()..offset(),
            }
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap_or_else(|_| panic!("{INDEX}: missing managed href spans"))
}

fn with_index_hrefs(published: &str, hrefs: &[Href; 2], values: [Option<&str>; 2]) -> String {
    let mut changes = [0, 1].map(|index| match values[index] {
        Some(value) => (hrefs[index].value.clone(), value),
        None => (hrefs[index].attribute.clone(), ""),
    });
    changes.sort_unstable_by_key(|(span, _)| Reverse(span.start));
    let mut page = published.to_owned();
    for (span, value) in changes {
        page.replace_range(span, value);
    }
    page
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
    let hrefs = index_hrefs(&site, repo);
    let mirrored = INDEX_ANCHORS.map(|(_, route)| format!("{alternate}{route}"));
    let destinations = mirrored.each_ref().map(|href| Some(href.as_str()));
    let expected = with_index_hrefs(&published, &hrefs, destinations);
    refresh_markdown(&site, repo, alternate);
    expect_refresh(&fs::read_to_string(&index).unwrap(), &expected, INDEX);
    let refreshed = site.snapshot();
    site.run(&[], true);
    assert!(
        site.snapshot() == refreshed,
        "second refresh changed the site"
    );

    // #104 D5: each stale href alone must fail a read-only check.
    for (position, href) in hrefs.iter().enumerate() {
        let mut values = destinations;
        values[position] = Some(&published[href.value.clone()]);
        let stale = with_index_hrefs(&published, &hrefs, values);
        assert!(
            stale != expected,
            "missing mirror destination {}",
            mirrored[position]
        );
        fs::write(&index, stale).unwrap();
        site.run(&["--check"], false);
    }

    // Either missing href must block even the Markdown writes.
    let config = site.0.join(SETTING);
    for position in 0..hrefs.len() {
        let mut values = destinations;
        values[position] = None;
        fs::write(&index, with_index_hrefs(&published, &hrefs, values)).unwrap();
        fs::write(&config, alternate).unwrap();
        site.run(&["--check"], false);
        fs::write(&config, repo).unwrap();
        site.run(&[], false);
    }

    fs::write(&index, expected).unwrap();
    fs::write(&config, "http://mirror.invalid/team/manual").unwrap();
    site.run(&["--check"], false);
    site.run(&[], false);
}
