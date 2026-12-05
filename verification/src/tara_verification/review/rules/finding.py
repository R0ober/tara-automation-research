"""Build, order and write findings in the contract format."""

from __future__ import annotations

import json
from pathlib import Path

from ...contract import Evidence, Finding, Location, check_finding, to_dict


def finding(category: str, scenario_id: str, object_id: str, field: str, claim: str,
            evidence: list[Evidence]) -> Finding:
    """A finding at (scenario_id, object_id, field). See ADR 0001 for locations."""
    return Finding(category, Location(scenario_id, object_id, field), claim, tuple(evidence))


def quote(document: str, object_id: str | None, field: str | None, text: object) -> Evidence:
    """Evidence that `text` occurs in the given field. Non-strings are JSON-encoded."""
    if not isinstance(text, str):
        text = json.dumps(text, ensure_ascii=False)
    return Evidence(document, object_id, field, text, "quote")


def absent(document: str, missing_id: str) -> Evidence:
    """Evidence that `document` does not define `missing_id`."""
    return Evidence(document, None, None, missing_id, "absent")


def sort_key(f: Finding) -> tuple:
    """Order by location, then category and claim. The full JSON breaks ties, so
    the order never depends on set iteration order."""
    loc = f.location
    return (loc.scenario_id, loc.object_id, loc.field, f.category, f.claim,
            json.dumps(to_dict(f), ensure_ascii=False, sort_keys=True))


def problems(f: Finding) -> list[str]:
    """Contract problems of a finding, plus empty location parts."""
    out = check_finding(f)
    loc = f.location
    for name in ("scenario_id", "object_id", "field"):
        value = getattr(loc, name)
        if not isinstance(value, str):
            out.append(f"location {name} is not a string: {value!r}")
        elif not value:
            out.append(f"empty location {name}")
    if not f.claim:
        out.append("empty claim")
    return out


def to_jsonl(findings: list[Finding]) -> str:
    """One JSON object per line, in a fixed order. Empty input gives ''."""
    return "".join(json.dumps(to_dict(f), ensure_ascii=False) + "\n" for f in findings)


def write_jsonl(path: Path, findings: list[Finding]) -> None:
    path.write_text(to_jsonl(findings), "utf-8")
