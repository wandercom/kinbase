"""Refresh the repository links in the static Markdown pages."""

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


CONFIG = Path("docs/repository-url.txt")
PAGES = (Path("docs/amendments.md"), Path("docs/overview.md"))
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report stale links without writing")
    args = parser.parse_args()

    repository = read_repository_url()
    changes = {}
    for page in PAGES:
        original = page.read_bytes().decode("utf-8")
        refreshed = refresh_links(page, original, repository)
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
