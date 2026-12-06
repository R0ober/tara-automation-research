import json

import pytest

from review_fixtures import ITEM, SPEC, tara
from tara_verification.contract import Evidence, Finding, Location
from tara_verification.review.evidence import Documents, id_occurs, resolve_evidence, resolve_finding

DOCS = Documents.from_texts(json.dumps(tara()), json.dumps(ITEM), SPEC)


def ev(document, object_id, field, quote, relation="quote"):
    return resolve_evidence(Evidence(document, object_id, field, quote, relation), DOCS)


@pytest.mark.parametrize("args", [
    ("tara", "AT-1-B1", "target_component", "COMP-A"),
    ("tara", "AT-1-B1", "attack_potential.total_score", "15"),          # number
    ("tara", "tara_metadata", "methodology.feasibility_mapping.14-19", "Low"),
    ("tara", "tara_metadata", "methodology.risk_matrix.Severe.Low", "4"),
    ("tara", "TS-1", "targeted_asset.associated_connections", "CONN-1"),  # list
    ("tara", "TS-1", "risk_determination.inherent_risk_value", "4"),
    ("tara", "TS-1", "traceability_and_risk_summary.inherent_risk", "4 / 5"),
    ("tara", "CSR-1.2", "target_component", "COMP-A"),
    ("item_definition", "COMP-A", "name", "Alpha unit"),                 # whitespace
    ("item_definition", "INT-X", "name", "Debug header"),                # whole value
    ("item_definition", "item_definition", "item_id", "ITEM-1"),
    ("functional_specification", None, None, "It is disabled\nin production."),
])
def test_quote_resolved(args):
    r = ev(*args)
    assert r["resolved"], r["reason"]


@pytest.mark.parametrize("args, reason", [
    (("tara", "AT-1-B1", "target_component", "COMP-B"), "not found in the field"),
    (("tara", "AT-9", "target_component", "COMP-A"), "object 'AT-9' not found"),
    (("tara", "AT-1-B1", "no_such_field", "COMP-A"), "field 'no_such_field' not found"),
    (("tara", "TS-1", "traceability_and_risk_summary.inherent_risk", "5 / 5"), "not found"),
    (("tara", None, None, "COMP-A"), "needs object_id and field"),
    (("tara", "AT-1-B1", "target_component", ""), "empty quote"),
    (("item_definition", "COMP-A", "name", "Beta"), "not found"),
    (("functional_specification", None, None, "enabled in production"), "not found"),
])
def test_quote_unresolved(args, reason):
    r = ev(*args)
    assert not r["resolved"] and reason in r["reason"]


@pytest.mark.parametrize("args", [
    ("tara", "AT-1-B1", "attack_potential.total_score", "1"),     # part of the number 15
    ("tara", "AT-1-B1", "attack_potential.total_score", "5"),
    ("item_definition", "INT-X", "name", "Debug"),                # part of a short value
    ("tara", "AT-1-B1", "attack_potential", "1"),                 # coarser path, same rule
])
def test_partial_quote_of_a_number_or_short_value_is_unresolved(args):
    r = ev(*args)
    assert not r["resolved"] and "quote the whole value" in r["reason"]


def test_partial_quote_of_a_band_label_is_unresolved():
    docs = Documents.from_texts(json.dumps({"tara_metadata": {"band": "Very Low"}}), "{}", "")
    r = resolve_evidence(Evidence("tara", "tara_metadata", "band", "Low", "quote"), docs)
    assert not r["resolved"]
    r = resolve_evidence(Evidence("tara", "tara_metadata", "band", "Very Low", "quote"), docs)
    assert r["resolved"]


def test_partial_quote_of_prose_resolves_on_token_boundaries():
    text = "The gateway forwards CAN frames to the brake ECU without filtering."
    docs = Documents.from_texts(json.dumps({"tara_metadata": {"note": text}}), "{}", text)
    for quote, ok in (("brake ECU without filtering", True), ("CAN frames", True),
                      ("rake ECU", False), ("filter", False)):
        r = resolve_evidence(Evidence("tara", "tara_metadata", "note", quote, "quote"), docs)
        assert r["resolved"] is ok, quote
        r = resolve_evidence(Evidence("functional_specification", None, None, quote, "quote"),
                             docs)
        assert r["resolved"] is ok, quote


def test_quote_in_wrong_field_is_unresolved():
    # COMP-A occurs in the TARA, but not in the cited field.
    assert not ev("tara", "TS-1", "targeted_asset.asset_id", "COMP-A")["resolved"]


def test_absent_relation():
    assert ev("item_definition", None, None, "COMP-Z", "absent")["resolved"]
    r = ev("item_definition", None, None, "COMP-A", "absent")
    assert not r["resolved"] and "occurs" in r["reason"]
    assert ev("item_definition", None, None, "COMP", "absent")["resolved"]  # only a prefix


def test_id_occurs_is_token_based():
    assert id_occurs("COMP-A", "see COMP-A.")
    assert not id_occurs("COMP-A", "see COMP-AB")
    assert not id_occurs("COMP-A", "see COMP-A-FL")
    assert not id_occurs("CSR-1", "CSR-1.2")


def test_resolve_finding_summary_flags():
    f = Finding("contradiction", Location("TS-1", "AT-1-B1", "target_component"), "x", (
        Evidence("tara", "AT-1-B1", "target_component", "COMP-A", "quote"),
        Evidence("tara", "AT-1-B1", "target_component", "COMP-Q", "quote")))
    r = resolve_finding(f, DOCS)
    assert (r["all_resolved"], r["none_resolved"]) == (False, False)
    assert [e["resolved"] for e in r["evidence"]] == [True, False]


def test_label_evidence_resolves_in_generated_dataset(tmp_path, repo):
    """The injector's own evidence must resolve under the same conventions."""
    from tara_verification.contract import Label
    from tara_verification.injection.__main__ import run
    out = tmp_path / "v0"
    run(repo=repo, system="bbw", scenarios=["TS-BRK-01"], operators=["C1a", "C1b", "C3", "C4"],
        seed=295, out=out)
    ctx = out / "dev" / "context"
    item = (ctx / "item-definition.json").read_text("utf-8")
    spec = (ctx / "functional-specification.txt").read_text("utf-8")
    checked = 0
    for path in sorted((out / "labels").glob("*.json")):
        label = Label.from_dict(json.loads(path.read_text("utf-8")))
        docs = Documents.from_texts(
            (out / "dev/cases" / label.case_id / "tara.json").read_text("utf-8"), item, spec)
        for d in label.defects:
            for e in d.evidence:
                r = resolve_evidence(e, docs)
                assert r["resolved"], (label.case_id, r)
                checked += 1
    assert checked > 23


# ------------------------------------------------------------ coarser paths

@pytest.mark.parametrize("args", [
    # The quote is a key of the cited object (the smoke-test case: a label
    # quoted against the methodology table that maps labels to scores).
    ("tara", "tara_metadata", "methodology.feasibility_mapping", "14-19"),
    ("tara", "tara_metadata", "methodology.risk_matrix", "Low"),              # nested key
    ("tara", "tara_metadata", "methodology.risk_matrix", "4"),                # nested leaf
    ("tara", "AT-1-B1", "attack_potential", "total_score"),                   # key
    ("tara", "AT-1-B1", "attack_potential", "15"),                            # leaf
    ("tara", "TS-1", "targeted_asset.associated_connections", "CONN-1"),      # list leaf
    ("tara", "TS-1", "proposed_risk_treatment.cybersecurity_requirements", "CSR-1.2"),
])
def test_quote_under_container_field_is_resolved_on_coarser_path(args):
    r = ev(*args)
    assert r["resolved"], r["reason"]
    assert r["coarser_path"] is True
    assert "coarser path" in r["reason"]


@pytest.mark.parametrize("args", [
    ("tara", "AT-1-B1", "target_component", "COMP-A"),
    ("tara", "AT-1-B1", "attack_potential.total_score", "15"),
    ("tara", "tara_metadata", "methodology.feasibility_mapping.14-19", "Low"),
    ("functional_specification", None, None, "It is disabled\nin production."),
    ("item_definition", None, None, "COMP-Z", "absent"),
])
def test_exact_field_match_is_not_coarser(args):
    r = ev(*args)
    assert r["resolved"] and r["coarser_path"] is False


@pytest.mark.parametrize("args", [
    ("tara", "tara_metadata", "methodology.feasibility_mapping", "20-25"),
    ("tara", "AT-1-B1", "attack_potential", "node_id"),       # a key outside the field
    ("tara", "AT-1-B1", "target_component", "target"),        # a key name is not a leaf value
])
def test_coarser_search_stays_inside_the_field(args):
    r = ev(*args)
    assert not r["resolved"] and r["coarser_path"] is False


def test_unresolved_has_coarser_path_false():
    r = ev("tara", "AT-1-B1", "target_component", "COMP-B")
    assert r["coarser_path"] is False
