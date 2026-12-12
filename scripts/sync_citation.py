#!/usr/bin/env python3
"""CITATION.cff names the version in Cargo.toml and the day it is released.

GitHub's "Cite this repository" reads the file, and the tagged tree is what
people cite. Run this in the release commit, after the version in Cargo.toml
changes. crates/def0-cli/tests/citation.rs fails while the two versions differ.

    python3 scripts/sync_citation.py             a new version is dated today (UTC)
    python3 scripts/sync_citation.py YYYY-MM-DD  set the day, if the tag slips
"""

import datetime
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def only(name, pattern):
    """What the one line of a file that matches says; none, or two, is an error."""
    found = re.findall(pattern, (ROOT / name).read_text(encoding="utf-8"), re.MULTILINE)
    if len(found) != 1:
        raise SystemExit(f"{name}: {len(found)} lines match {pattern}, expected 1")
    return found[0]


def main(arguments):
    if len(arguments) > 1:
        raise SystemExit("usage: sync_citation.py [YYYY-MM-DD]")
    version = only("Cargo.toml", r'^version = "(.*)"$')
    cited = only("CITATION.cff", r'^version: "(.*)"$')
    day = only("CITATION.cff", r'^date-released: "(.*)"$')
    if arguments:
        try:
            day = datetime.datetime.strptime(arguments[0], "%Y-%m-%d").date().isoformat()
        except ValueError as error:
            raise SystemExit(f"not a day: {error}")
    elif cited != version:
        day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    path = ROOT / "CITATION.cff"
    text = path.read_text(encoding="utf-8")
    for field, value in (("version", version), ("date-released", day)):
        text = re.sub(rf'(?m)^{field}: ".*"$', f'{field}: "{value}"', text)
    path.write_text(text, encoding="utf-8")
    print(f"CITATION.cff names {version}, released {day}")


if __name__ == "__main__":
    main(sys.argv[1:])
