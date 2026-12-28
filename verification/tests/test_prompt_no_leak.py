"""The reviewer prompt must not reveal the injection design or the labels."""

import json
import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src/tara_verification"
PROMPT_DIRS = (SRC / "review/llm/prompts", SRC / "crosscheck/prompts")
PROMPTS = sorted((p for d in PROMPT_DIRS for p in d.glob("*.txt")), key=lambda p: p.name)

# Operator codes (C1a, C3, U4 ...), known-issue codes (B1 ...) and rule names (R-REF ...).
CODE_RE = re.compile(r"\b(?:[CMSLUIB]\d+[a-z]?|R-[A-Z]+)\b")
LABEL_WORDS = ("defect_id", "accepted_locations", "operator", "tier", "origin", "policy",
               "edits", "effect", "band_changed", "risk_changed", "case_type", "label",
               "labels", "seed", "inject", "injected", "injection", "synthetic", "mutant",
               "ground truth", "manifest")
COUNT_HINTS = (r"\bone defect", r"\bsingle defect", r"\bonly one\b", r"\bat most one\b",
               r"\bexactly one defect", r"\beach case\b", r"\bevery case\b",
               r"\b(?:one|two|three|\d+) (?:defects|findings)\b", r"\bat least one defect")
# Scenario and system names outside the dev split must not appear as examples.
TEST_ONLY = ("TS-BRK-02", "TS-BRK-03", "TS-OTA-01", "TS-OTA-03")


def test_prompt_files_exist():
    assert [p.name for p in PROMPTS] == ["annotator.system.txt", "reviewer_a.system.txt",
                                         "reviewer_a.v2.system.txt", "reviewer_b.system.txt",
                                         "reviewer_b.v2.system.txt",
                                         "reviewer_b.v3.system.txt",
                                         "reviewer_d.claim.v1.system.txt",
                                         "reviewer_d.claim.v2.system.txt",
                                         "reviewer_d.control.v1.system.txt",
                                         "reviewer_d.control.v2.system.txt",
                                         "reviewer_d.control.v3.system.txt",
                                         "reviewer_d.feasibility.v1.system.txt",
                                         "reviewer_d.feasibility.v2.system.txt",
                                         "reviewer_d.feasibility.v3.system.txt",
                                         "reviewer_d.rationale.v1.system.txt"]


@pytest.mark.parametrize("path", PROMPTS, ids=lambda p: p.name)
def test_prompt_no_leak(path):
    text = path.read_text("utf-8")
    assert CODE_RE.findall(text) == []
    lower = text.lower()
    for word in LABEL_WORDS:
        assert not re.search(rf"\b{re.escape(word)}\b", lower), word
    for pattern in COUNT_HINTS:
        assert not re.search(pattern, lower), pattern
    for sid in TEST_ONLY:
        assert sid not in text


def test_leak_check_catches_examples():
    bad = "Each case has one defect injected by operator C1a; rule R-REF applies."
    assert CODE_RE.findall(bad) == ["C1a", "R-REF"]
    assert re.search(r"\bone defect", bad.lower())


# ---------------------------------------------------------------- dataset-specific leaks

def _token_re(value: str) -> re.Pattern:
    # Whole token: not part of a longer word, number or dotted path.
    return re.compile(rf"(?<![\w./<-]){re.escape(value)}(?![\w/>-]|\.\w)")


def _scalars(x):
    if isinstance(x, dict):
        for v in x.values():
            yield from _scalars(v)
    elif isinstance(x, list):
        for v in x:
            yield from _scalars(v)
    elif x is not None:
        yield x


@pytest.fixture(scope="module")
def v0_labels(tmp_path_factory, repo):
    """Labels of a freshly generated v0; used only by this test."""
    from tara_verification.injection.__main__ import run
    out = tmp_path_factory.mktemp("v0")
    run(repo=repo, system="bbw", scenarios=["TS-BRK-01"], operators=["C1a", "C1b", "C3", "C4"],
        seed=295, out=out)
    return [json.loads(p.read_text("utf-8")) for p in sorted((out / "labels").glob("*.json"))]


def ts_brk_01_values(tara: dict) -> set[str]:
    """Numeric values of baseline TS-BRK-01 and its summary row, and strings that
    contain a digit (for example "4 / 5" or "<=1w")."""
    scenario = next(s for s in tara["threat_scenarios_and_attack_trees"]
                    if s["threat_scenario_id"] == "TS-BRK-01")
    row = next(r for r in tara["traceability_and_risk_summary"]
               if r["threat_scenario_id"] == "TS-BRK-01")
    values = set()
    for v in [*_scalars(scenario), *_scalars(row)]:
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            values.add(str(v))
        elif isinstance(v, str) and re.search(r"\d", v) and len(v) <= 40 \
                and not re.fullmatch(r"[A-Z]+(?:-[A-Z0-9]+)+(?:\.\d+)?", v):
            values.add(v)  # IDs are excluded; they are checked as location paths
    return values


def label_paths(labels: list[dict]) -> set[str]:
    paths = set()
    for label in labels:
        for d in label["defects"]:
            for loc in (d["location"], *d["accepted_locations"]):
                paths.add(loc["field"])
            for e in d["evidence"]:
                if e["field"]:
                    paths.add(e["field"])
    return paths


@pytest.mark.parametrize("path", PROMPTS, ids=lambda p: p.name)
def test_prompt_has_no_v0_values_or_paths(path, bbw, v0_labels):
    text = path.read_text("utf-8")
    values = ts_brk_01_values(bbw.tara)
    assert {"15", "4", "4 / 5", "<=1w"} <= values  # the check covers the real values
    leaked = sorted(v for v in values if _token_re(v).search(text))
    assert leaked == []
    paths = label_paths(v0_labels)
    assert "attack_potential.feasibility_rating" in paths
    leaked = sorted(p for p in paths if _token_re(p).search(text))
    assert leaked == []


def test_value_check_catches_examples(bbw, v0_labels):
    bad = 'quote "15" from `methodology.risk_matrix.Severe.Low`; see `target_interface`.'
    assert _token_re("15").search(bad)
    assert _token_re("methodology.risk_matrix.Severe.Low").search(bad)
    assert _token_re("target_interface").search(bad)
    assert not _token_re("1").search("numbered `.2` without a `.1`")
    assert not _token_re("4").search("ISO/SAE 21434")
