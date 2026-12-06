"""Step 2 of the rule-based reviewer: reference checks.

Each test copies the baseline, edits one field by hand, and checks the
findings. No test calls an injector operator.
"""

import copy

import pytest

from tara_verification.review.rules import review as review_merged
from tara_verification.review.rules.case import Case


def review(case, checks=None):
    """Findings per symptom, before the engine merges them per object."""
    return review_merged(case, checks, merge=False)

B1 = ("contradiction", "TS-BRK-02", "AT-BRK-02-B2", "target_interface")


def _case(inputs, edit=None):
    tara = copy.deepcopy(inputs.tara)
    if edit:
        edit(tara)
    return Case("test", tara, inputs.item, inputs.spec_text)


def _keys(findings):
    return {(f.category, f.location.scenario_id, f.location.object_id, f.location.field)
            for f in findings}


def _new(inputs, edit):
    """Findings on the edited TARA that the baseline does not have."""
    return _keys(review(_case(inputs, edit))) - _keys(review(_case(inputs)))


def _scenario(tara, ts):
    return next(s for s in tara["threat_scenarios_and_attack_trees"]
                if s["threat_scenario_id"] == ts)


def _node(tara, node_id):
    def walk(n):
        if n["node_id"] == node_id:
            return n
        for c in n.get("children", []):
            found = walk(c)
            if found:
                return found
    for s in tara["threat_scenarios_and_attack_trees"]:
        found = walk(s["attack_tree"])
        if found:
            return found
    raise KeyError(node_id)


def _summary(tara, ts):
    return next(r for r in tara["traceability_and_risk_summary"]
                if r["threat_scenario_id"] == ts)


# Baseline


def test_bbw_5ed3ae1_has_only_b1(bbw_5ed3ae1):
    findings = review(_case(bbw_5ed3ae1))
    assert _keys(findings) == {B1}
    assert "CONN-BRK-01 is a connection" in findings[0].claim


def test_bbw_baseline_has_no_findings(bbw):
    """B1 is fixed at the development baseline."""
    assert review(_case(bbw)) == []


def test_ota_baseline_has_no_findings(baseline):
    """Includes the intentional null interface of AT-OTA-03-B1 (B7)."""
    assert review(_case(baseline["ota-adas"])) == []


# Item-definition references (C1a, C1b, wrong kind)


@pytest.mark.parametrize("value", ["COMP-BPSX", "COMP-BPSU2"])
def test_undefined_id(bbw, value):
    def edit(t):
        _node(t, "AT-BRK-01-B3")["target_component"] = value
    found = [f for f in review(_case(bbw, edit))
             if f.location.object_id == "AT-BRK-01-B3"]
    assert len(found) == 1 and found[0].category == "contradiction"
    assert found[0].evidence[-1].relation == "absent"
    assert found[0].evidence[-1].quote == value


@pytest.mark.parametrize("value", ["COMP-RIC / COMP-VDCM", "INT-SWD-HEADER (COMP-BPSU)",
                                   "COMP-BPSU,COMP-VDCM", ["COMP-BPSU"]])
def test_malformed_reference(bbw, value):
    def edit(t):
        _scenario(t, "TS-BRK-01")["targeted_asset"]["parent_component"] = value
    assert _new(bbw, edit) == {
        ("contradiction", "TS-BRK-01", "TS-BRK-01", "targeted_asset.parent_component")}


def test_wrong_kind(bbw):
    def edit(t):
        _node(t, "AT-BRK-01-B3")["target_component"] = "INT-SWD-HEADER"
    found = [f for f in review(_case(bbw, edit))
             if f.location.object_id == "AT-BRK-01-B3"]
    assert [f.location.field for f in found] == ["target_component"]
    assert "INT-SWD-HEADER is an interface" in found[0].claim


@pytest.mark.parametrize("field", ["asset_id", "damage_id"])
def test_summary_reference(bbw, field):
    def edit(t):
        _summary(t, "TS-BRK-01")[field] = "ASSET-BRK-99" if field == "asset_id" else "DS-BRK-99"
    assert _new(bbw, edit) == {
        ("contradiction", "TS-BRK-01", "TS-BRK-01", f"traceability_and_risk_summary.{field}")}


def test_requirement_reference(bbw):
    def edit(t):
        reqs = _scenario(t, "TS-BRK-01")["proposed_risk_treatment"]["cybersecurity_requirements"]
        reqs[0]["target_component"] = "COMP-XYZ"
    assert _new(bbw, edit) == {("contradiction", "TS-BRK-01", "CSR-BRK-01.2", "target_component")}


def test_null_reference_is_not_reported(bbw):
    def edit(t):
        _node(t, "AT-BRK-01-B3")["target_interface"] = None
    assert _new(bbw, edit) == set()


# TARA-internal references (C2)


def test_critical_path_from_another_scenario(baseline):
    ota = baseline["ota-adas"]

    def edit(t):
        _node(t, "AT-OTA-03-ROOT")["critical_attack_path"] = ["AT-OTA-03-ROOT", "AT-OTA-02-B1"]
    assert _new(ota, edit) == {
        ("contradiction", "TS-OTA-03", "AT-OTA-03-ROOT", "critical_attack_path")}


def test_treatment_decision_from_another_scenario(bbw):
    def edit(t):
        row = _summary(t, "TS-BRK-01")
        row["treatment_decision"] = row["treatment_decision"].replace("CG-BRK-01", "CG-BRK-02")
    field = "traceability_and_risk_summary.treatment_decision"
    assert _new(bbw, edit) == {("contradiction", "TS-BRK-01", "TS-BRK-01", field)}


@pytest.mark.parametrize("decision, quoted", [
    ("Accept (CG-OTA-03)", "Accept (CG-OTA-03)"),  # short: quoted whole
    ("Reduce: apply CG-OTA-03 and its requirements", "CG-OTA-03"),  # prose: the ID
])
def test_treatment_decision_evidence_resolves(baseline, decision, quoted):
    """ADR 0001: part of a short value does not resolve, so a short decision
    is quoted whole."""
    from tara_verification.injection.load import canonical
    from tara_verification.review.evidence import Documents, resolve_evidence
    ota = baseline["ota-adas"]

    def edit(t):
        _summary(t, "TS-OTA-02")["treatment_decision"] = decision
    case = _case(ota, edit)
    (f,) = [f for f in review(case)
            if "not a goal or requirement" in f.claim]
    (e,) = f.evidence
    assert e.quote == quoted
    docs = Documents.from_texts(canonical(case.tara), canonical(ota.item), ota.spec_text)
    assert resolve_evidence(e, docs)["resolved"]


# Structure (I1)


def test_interface_of_another_component(bbw):
    """INT-BLE-DIAG is an interface of COMP-VDCM, not of COMP-BPSU."""
    def edit(t):
        _node(t, "AT-BRK-01-B3")["target_interface"] = "INT-BLE-DIAG"
    found = [f for f in review(_case(bbw, edit)) if f.location.object_id == "AT-BRK-01-B3"]
    assert [(f.category, f.location.field) for f in found] == [("infeasible", "target_interface")]


# Asset and damage scenario


def test_damage_of_another_asset(bbw):
    def edit(t):
        _scenario(t, "TS-BRK-01")["associated_damage_scenario"]["damage_id"] = "DS-BRK-02"
    assert ("contradiction", "TS-BRK-01", "TS-BRK-01", "associated_damage_scenario.damage_id") \
        in _new(bbw, edit)


def test_parent_component_of_another_asset(bbw):
    def edit(t):
        _scenario(t, "TS-BRK-01")["targeted_asset"]["parent_component"] = "COMP-VDCM"
    assert _new(bbw, edit) == {
        ("contradiction", "TS-BRK-01", "TS-BRK-01", "targeted_asset.parent_component")}


# Fields added after review


def test_target_components_list(bbw):
    def edit(t):
        reqs = _scenario(t, "TS-BRK-02")["proposed_risk_treatment"]["cybersecurity_requirements"]
        reqs[0]["target_components"] = ["COMP-RIC", "COMP-NOPE"]
    assert _new(bbw, edit) == {("contradiction", "TS-BRK-02", "CSR-BRK-02.1", "target_components")}


def test_connection_of_another_asset(bbw):
    """CONN-BRK-03 exists, but ASSET-BRK-01 is associated only with CONN-BRK-02."""
    def edit(t):
        _scenario(t, "TS-BRK-01")["targeted_asset"]["associated_connections"] = ["CONN-BRK-03"]
    assert _new(bbw, edit) == {
        ("contradiction", "TS-BRK-01", "TS-BRK-01", "targeted_asset.associated_connections")}


@pytest.mark.parametrize("field, value", [
    ("associated_connections", "CONN-BRK-02"),
    ("critical_attack_path", "AT-BRK-01-ROOT"),
])
def test_string_instead_of_list_gives_one_finding(bbw, field, value):
    def edit(t):
        s = _scenario(t, "TS-BRK-01")
        (s["targeted_asset"] if field == "associated_connections" else s["attack_tree"])[field] = \
            value
    assert len(_new(bbw, edit)) == 1


def test_evidence_quotes_single_ids(bbw):
    def edit(t):
        _node(t, "AT-BRK-01-B3")["target_interface"] = "INT-BLE-DIAG"
    f = next(f for f in review(_case(bbw, edit)) if f.category == "infeasible")
    assert [e.quote for e in f.evidence] == ["INT-BLE-DIAG", "COMP-VDCM"]


# Missing IDs and unusual shapes


def test_node_without_id_is_located_at_its_scenario(bbw):
    def edit(t):
        node = _node(t, "AT-BRK-01-B3")
        del node["node_id"]
        node["target_component"] = "COMP-NOPE"
    assert ("contradiction", "TS-BRK-01", "TS-BRK-01",
            "attack_tree.children.target_component") in _new(bbw, edit)


def test_requirement_without_id_is_located_at_its_scenario(bbw):
    def edit(t):
        req = _scenario(t, "TS-BRK-01")["proposed_risk_treatment"]["cybersecurity_requirements"][0]
        del req["requirement_id"]
        req["target_component"] = "COMP-NOPE"
    assert ("contradiction", "TS-BRK-01", "TS-BRK-01",
            "proposed_risk_treatment.cybersecurity_requirements.target_component") \
        in _new(bbw, edit)


def _set(path, value):
    def edit(t):
        obj = t
        for key in path[:-1]:
            obj = obj[key]
        obj[path[-1]] = value
    return edit


S0 = ("threat_scenarios_and_attack_trees", 0)


@pytest.mark.parametrize("edit", [
    _set((*S0, "targeted_asset"), "ASSET-BRK-01"),
    _set(("traceability_and_risk_summary", 0), "TS-BRK-01"),
    _set((*S0, "proposed_risk_treatment", "cybersecurity_goals"), ["CG-BRK-01"]),
    _set((*S0, "proposed_risk_treatment", "cybersecurity_requirements"), ["CSR-BRK-01.2"]),
    _set((*S0, "attack_tree", "critical_attack_path"), [["AT-BRK-01-ROOT"]]),
    _set((*S0, "attack_tree", "node_id"), ["AT-BRK-01-ROOT"]),
    _set((*S0, "threat_scenario_id"), ["TS-BRK-01"]),
    _set((*S0, "threat_scenario_id"), 7),
    _set((*S0, "threat_scenario_id"), None),
    _set((*S0, "attack_tree", "children"), "AT-BRK-01-B3"),
    _set((*S0, "associated_damage_scenario"), "DS-BRK-01"),
    _set((*S0, "risk_determination"), ["x"]),
    _set(("tara_metadata", "methodology"), "none"),
    _set(("threat_scenarios_and_attack_trees",), {"TS-BRK-01": {}}),
])
def test_unusual_shapes_do_not_crash(bbw, edit):
    """review() raises on any finding that breaks the contract, so this also
    checks that every location is a non-empty string."""
    review(_case(bbw, edit))


def test_unusual_item_definition_does_not_crash(bbw):
    item = copy.deepcopy(bbw.item)
    item["assets"].append("ASSET-X")
    item["interfaces"][0]["endpoints"] = "COMP-VDCM"
    review(Case("test", copy.deepcopy(bbw.tara), item, ""))
