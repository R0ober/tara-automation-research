"""The reviewer prompt must not reveal the injection design or the labels."""

import re
from pathlib import Path

import pytest

PROMPT_DIR = (Path(__file__).resolve().parents[1]
              / "src/tara_verification/review/llm/prompts")
PROMPTS = sorted(PROMPT_DIR.glob("*.txt"))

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
    assert [p.name for p in PROMPTS] == ["reviewer_a.system.txt"]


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
