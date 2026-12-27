"""Evidence paths with list indices (review/evidence_v2.py)."""

import hashlib
import json
from pathlib import Path

import pytest

from tara_verification.contract import Evidence
from tara_verification.review import evidence as v1
from tara_verification.review.evidence_v2 import (canonical_evidence, canonical_finding,
                                                  has_index, parse_path)

ITEM = {"components": [{
    "component_id": "COMP-A",
    "services": [{"id": "0x31", "locked": False, "note": "Runs without any unlock."},
                 {"id": "0x2F", "locked": True, "note": "Needs an unlock before use."}],
    "software": [{"name": "app", "config": [{"mode": "fast"}, {"mode": "slow"}]}],
    "table": {"0": "zero", "1": "one"},
    "name": "Alpha"}]}
TARA = {"threat_scenarios_and_attack_trees": [
            {"threat_scenario_id": "TS-1", "attack_tree": {
                "node_id": "R", "children": [{"node_id": "B1", "title": "First"},
                                             {"node_id": "B2", "title": "Second"}]}}],
        "traceability_and_risk_summary": [
            {"threat_scenario_id": "TS-0", "inherent_risk": "3 / 5"},
            {"threat_scenario_id": "TS-1", "inherent_risk": "4 / 5"}]}
DOCS = v1.Documents.from_texts(json.dumps(TARA), json.dumps(ITEM), "The unit is locked.")


def ev(field, quote, document="item_definition", object_id="COMP-A", relation="quote"):
    return {"document": document, "object_id": object_id, "field": field, "quote": quote,
            "relation": relation}


def test_the_frozen_lookup_is_unchanged():
    pinned = (Path(__file__).resolve().parents[1] / "docs/experiments/test-configs.md"
              ).read_text("utf-8")
    assert hashlib.sha256(Path(v1.__file__).read_bytes()).hexdigest() in pinned


@pytest.mark.parametrize("field, path", [
    ("a[0].b", ["a", 0, "b"]), ("a.0.b", ["a", "0", "b"]), ("a[1][2]", ["a", 1, 2]),
    ("a.[3].b", ["a", 3, "b"]), ("a.b", ["a", "b"]),
    ("a[x].b", None), ("a[0", None), ("a..b", None), ("a[-1]", None), ("a[]", None)])
def test_parse_path(field, path):
    assert parse_path(field) == path


def test_has_index():
    assert has_index("a[0]") and has_index("a.0")
    assert not has_index("a.b") and not has_index(None) and not has_index("a[x]")


@pytest.mark.parametrize("field, quote, canonical", [
    ("services[0].locked", "false", "services.locked"),
    ("services.1.locked", "true", "services.locked"),
    ("services[1].note", "Needs an unlock before", "services.note"),
    ("services[0]", "0x31", "services"),                         # the element itself
    ("software[0].config[1].mode", "slow", "software.config.mode"),
    ("software.config[1].mode", "slow", "software.config.mode"),  # one list searched
])
def test_an_exact_index_is_removed(field, quote, canonical):
    item = ev(field, quote)
    assert not v1.resolve_evidence(Evidence.from_dict(item), DOCS)["resolved"]
    new, record = canonical_evidence(item, DOCS)
    assert new == {**item, "field": canonical}
    assert record == {"field": field, "canonical_field": canonical, "resolved_v1": False,
                      "resolved_v2": True}
    assert v1.resolve_evidence(Evidence.from_dict(new), DOCS)["resolved"]


@pytest.mark.parametrize("field, quote", [
    ("services[1].locked", "false"),          # wrong element
    ("services[7].locked", "false"),          # out of range
    ("name[0]", "Alpha"),                     # not a list
    ("table[0]", "zero"),                     # a dictionary, not a list
    ("services[0].locked", "true"),           # wrong quote for this element
    ("services[0].missing", "false"),
    ("services[x].locked", "false"),
])
def test_anything_else_stays_unresolved_and_unchanged(field, quote):
    item = ev(field, quote)
    new, record = canonical_evidence(item, DOCS)
    assert new == item and not record["resolved_v2"]


def test_a_digit_key_wins_over_an_index():
    item = ev("table.1", "one")
    new, record = canonical_evidence(item, DOCS)
    assert new == item and record["resolved_v1"] and record["resolved_v2"]


@pytest.mark.parametrize("item", [
    ev("services.locked", "true"), ev("name", "Beta"), ev("name", "Alpha"),
    ev(None, "The unit is locked.", "functional_specification", None),
    ev(None, "COMP-Z", object_id=None, relation="absent"),
])
def test_without_an_index_the_result_is_that_of_version_1(item):
    new, record = canonical_evidence(item, DOCS)
    resolved = v1.resolve_evidence(Evidence.from_dict(item), DOCS)["resolved"]
    assert new == item
    assert record["resolved_v1"] == record["resolved_v2"] == resolved


def test_tara_paths_and_summary_rows():
    new, _ = canonical_evidence(ev("children[1].title", "Second", "tara", "R"), DOCS)
    assert new["field"] == "children.title"
    good = ev("traceability_and_risk_summary[1].inherent_risk", "4 / 5", "tara", "TS-1")
    assert canonical_evidence(good, DOCS)[0]["field"] == \
        "traceability_and_risk_summary.inherent_risk"
    wrong_row = ev("traceability_and_risk_summary[0].inherent_risk", "3 / 5", "tara", "TS-1")
    assert not canonical_evidence(wrong_row, DOCS)[1]["resolved_v2"]


def test_finding_keeps_everything_but_the_paths():
    f = {"category": "infeasible", "claim": "x",
         "location": {"scenario_id": "TS-1", "object_id": "B1", "field": "title"},
         "evidence": [ev("services[0].locked", "false"), ev("name", "Alpha")]}
    new, records = canonical_finding(f, DOCS)
    assert {k: new[k] for k in new if k != "evidence"} == \
        {k: f[k] for k in f if k != "evidence"}
    assert [e["field"] for e in new["evidence"]] == ["services.locked", "name"]
    assert len(records) == 2 and f["evidence"][0]["field"] == "services[0].locked"
