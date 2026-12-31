"""Refresh the repository links in the static documentation pages."""

import argparse
import re
import sys
from html import escape, unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


CONFIG = Path("docs/repository-url.txt")
PAGES = (Path("docs/amendments.md"), Path("docs/overview.md"))
INDEX = Path("docs/index.html")
INDEX_LINKS = {"Source ↗": "", "Specification": "/tree/main/spec"}
BEGIN = "<!-- BEGIN repository links -->"
END = "<!-- END repository links -->"
URL_BASE = r"(?P<base>[^:/<>\s]+://[^/<>\s]+/[^/<>\s]+/[^/<>\s]+)"
REFERENCE_LINK = re.compile(
    r"\[[^\]\r\n]+\]:[ \t]+<" + URL_BASE
    + r"/(?:blob/main/spec/|tree/main/evidence/reviews/|releases/tag/)[^<>\s]*>[ \t]*\r?\n?\Z"
)
TABLE_LINK = re.compile(
    r"\|[ \t]*\[[^\]\r\n]+\]\(" + URL_BASE + r"/blob/main/spec/[^<>()\s]+\)[ \t]*\|"
)
HTML_ATTRIBUTE = re.compile(
    r"""\s+(?P<name>[^\s/=<>"']+)"""
    r"""(?:\s*=\s*(?:(?P<quoted>"[^"]*"|'[^']*')|[^\s<>"']+))?"""
)


class IndexAnchors(HTMLParser):
    """Locate managed anchors without reserializing any of the page."""

    def __init__(self, original):
        super().__init__()
        self.line_offsets = [0, *(line.end() for line in re.finditer("\n", original))]
        self.anchors = {label: [] for label in INDEX_LINKS}
        self.open_anchor = None
        self.label_parts = []
        self.feed(original)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            line, column = self.getpos()
            self.open_anchor = (self.line_offsets[line - 1] + column, self.get_starttag_text())
            self.label_parts = []

    def handle_data(self, data):
        if self.open_anchor is not None:
            self.label_parts.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.open_anchor is not None:
            label = " ".join("".join(self.label_parts).split())
            if label in self.anchors:
                self.anchors[label].append(self.open_anchor)
            self.open_anchor = None


def read_repository_url():
    value = CONFIG.read_text(encoding="utf-8").strip()
    invalid = ValueError(f"Expected one HTTPS URL like https://host/owner/repository in {CONFIG}")
    # The register's inline links use bare destinations delimited by parentheses.
    if re.search(r'''[\s\x00-\x1f\x7f<>()"\\{}|^`?#]|%(?![0-9A-Fa-f]{2})''', value):
        raise invalid

    try:
        url = urlsplit(value)
        # urlsplit checks the port when it is accessed.
        _ = url.port
    except ValueError:
        raise invalid from None

    path = url.path.removesuffix("/")
    parts = path.split("/")
    if (
        url.scheme != "https"
        or not url.hostname
        or "@" in url.netloc
        or len(parts) != 3
        or any(unquote(part) in ("", ".", "..") for part in parts[1:])
    ):
        raise invalid
    return f"https://{url.netloc}{path}"


def refresh_links(page, original, repository):
    before, begin, remainder = original.partition(BEGIN)
    links, end, after = remainder.partition(END)
    if not begin or not end:
        raise ValueError(f"Missing managed repository link block in {page}")

    refreshed = []
    found_link = False
    for line in links.splitlines(keepends=True):
        table_row = line.startswith("|")
        if not line.strip() or (table_row and not line[1:].lstrip(" \t").startswith("[")):
            refreshed.append(line)
            continue

        pattern = TABLE_LINK if table_row else REFERENCE_LINK
        match = pattern.match(line)
        if not match:
            raise ValueError(f"Malformed managed repository link in {page} ({line.strip()})")
        start, stop = match.span("base")
        refreshed.append(line[:start] + repository + line[stop:])
        found_link = True

    if not found_link:
        raise ValueError(f"Managed repository link block in {page} contains no links")
    return before + begin + "".join(refreshed) + end + after


def refresh_index_links(page, original, repository):
    anchors = IndexAnchors(original).anchors
    replacements = []
    for label, suffix in INDEX_LINKS.items():
        matches = anchors[label]
        if len(matches) != 1:
            raise ValueError(f"Expected one managed {label} anchor in {page}, found {len(matches)}")

        offset, opening_tag = matches[0]
        hrefs = [
            attr for attr in HTML_ATTRIBUTE.finditer(opening_tag) if attr["name"].lower() == "href"
        ]
        quoted = hrefs[0]["quoted"] if len(hrefs) == 1 else None
        current = unescape(quoted[1:-1]) if quoted else ""
        if not current.strip():
            raise ValueError(
                f"Malformed managed {label} anchor in {page}: expected a nonempty quoted href"
            )

        destination = repository + suffix
        if current == destination:
            continue

        start, stop = hrefs[0].span("quoted")
        replacements.append((offset + start + 1, offset + stop - 1, escape(destination)))

    # Keep the remaining offsets valid as each destination changes length.
    for start, stop, destination in sorted(replacements, reverse=True):
        original = original[:start] + destination + original[stop:]
    return original


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report stale links without writing")
    args = parser.parse_args()

    repository = read_repository_url()
    changes = {}
    for page in (*PAGES, INDEX):
        try:
            original = page.read_bytes().decode("utf-8")
        except FileNotFoundError:
            if page == INDEX and not page.is_symlink():
                continue
            raise
        except UnicodeDecodeError as error:
            raise ValueError(f"Invalid UTF-8 in {page}: {error}") from None

        refresh = refresh_index_links if page == INDEX else refresh_links
        refreshed = refresh(page, original, repository)
        if refreshed != original:
            changes[page] = refreshed

    if args.check:
        if changes:
            pages = ", ".join(map(str, changes))
            sys.exit(f"Stale repository links in {pages}. Run python3 tools/doc_links.py.")
        return

    for page, refreshed in changes.items():
        page.write_bytes(refreshed.encode("utf-8"))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
