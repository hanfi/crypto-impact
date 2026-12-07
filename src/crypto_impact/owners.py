"""Owners from CODEOWNERS files (GitHub and GitLab syntax, common subset).

Rules follow GitHub semantics: patterns use the gitignore syntax without negation, and the
**last** matching rule wins. A rule with no owner clears ownership for the paths it matches.
GitLab section headers (``[Section]``, ``^[Section]``) are skipped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

CODEOWNERS_LOCATIONS = (
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
    ".gitlab/CODEOWNERS",
)
_MAX_SIZE = 3 * 1024 * 1024  # GitHub ignores CODEOWNERS files over 3 MB


@dataclass(frozen=True)
class OwnerRule:
    pattern: str
    owners: tuple[str, ...]
    regex: re.Pattern[str] = field(compare=False, repr=False)

    def matches(self, path: str) -> bool:
        return self.regex.fullmatch(normalize_path(path)) is not None


def normalize_path(path: str) -> str:
    """Repository-relative POSIX path: ``./src\\a.py`` -> ``src/a.py``."""
    text = path.replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def compile_pattern(pattern: str) -> re.Pattern[str]:
    body = pattern.strip()
    anchored = body.startswith("/") or "/" in body.strip("/")
    dir_only = body.endswith("/")
    body = body.strip("/")
    last_segment = body.rsplit("/", 1)[-1]
    out: list[str] = []
    i = 0
    while i < len(body):
        if body.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif body.startswith("**", i):
            out.append(".*")
            i += 2
        elif body[i] == "*":
            out.append("[^/]*")
            i += 1
        elif body[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(body[i]))
            i += 1
    prefix = "" if anchored else "(?:.*/)?"
    if dir_only:
        suffix = "/.*"
    elif "*" in last_segment and "**" not in last_segment:
        suffix = ""  # "docs/*" owns files directly in docs/, not nested ones
    else:
        suffix = "(?:/.*)?"
    return re.compile(prefix + "".join(out) + suffix)


def parse_codeowners(text: str) -> list[OwnerRule]:
    rules = []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#") or line.startswith(("[", "^[")):
            continue
        pattern, *owners = line.split()
        if pattern.startswith("!"):
            continue  # negation is not supported by CODEOWNERS
        rules.append(OwnerRule(pattern, tuple(owners), compile_pattern(pattern)))
    return rules


def load_codeowners(root: Path) -> tuple[str | None, list[OwnerRule]]:
    """Find and parse the first CODEOWNERS file of a checkout (GitHub lookup order)."""
    for relative in CODEOWNERS_LOCATIONS:
        path = root / relative
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= _MAX_SIZE:
            text = path.read_text(encoding="utf-8", errors="replace")
            return relative, parse_codeowners(text)
    return None, []


def owners_for(path: str, rules: list[OwnerRule]) -> tuple[str, ...]:
    for rule in reversed(rules):
        if rule.matches(path):
            return rule.owners
    return ()


def rules_from_records(records: list[tuple[str, list[str]]]) -> list[OwnerRule]:
    return [OwnerRule(p, tuple(o), compile_pattern(p)) for p, o in records]
