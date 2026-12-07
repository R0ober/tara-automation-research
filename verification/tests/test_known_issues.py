from tara_verification.injection.index import iter_nodes
from tara_verification.injection.known_issues import (
    INTENTIONAL_NULLS, KNOWN_ISSUES, KNOWN_VIOLATIONS, REV_KNOWN_ISSUES, known_issues,
)
from tara_verification.injection.load import BASELINE_REV, PINNED_SHA256, REV_5ED3AE1


def resolve(tara, object_id, field):
    """Minimal test-only resolver for the entries in known_issues."""
    for s in tara["threat_scenarios_and_attack_trees"]:
        if s["threat_scenario_id"] == object_id:
            prefix = "traceability_and_risk_summary."
            if field.startswith(prefix):
                row = next(r for r in tara["traceability_and_risk_summary"]
                           if r["threat_scenario_id"] == object_id)
                return row[field[len(prefix):]]
            obj = s
            for part in field.split("."):
                obj = obj[part]
            return obj
        for n in iter_nodes(s["attack_tree"]):
            if n["node_id"] == object_id:
                return n[field]
    raise KeyError(object_id)


def test_issue_codes_unique():
    for rev, systems in PINNED_SHA256.items():
        for system in systems:
            codes = known_issues(system, rev)
            assert len(codes) == len(set(codes)), (system, rev)


def test_every_pinned_baseline_has_an_entry():
    keys = {(s, rev) for rev, systems in PINNED_SHA256.items() for s in systems}
    assert set(KNOWN_VIOLATIONS) == keys
    assert set(REV_KNOWN_ISSUES) <= keys


def test_fixed_issues_are_gone_at_the_development_baseline():
    old = known_issues("bbw", REV_5ED3AE1)
    new = known_issues("bbw", BASELINE_REV)
    assert {"B1", "B3"} <= set(old)
    assert not {"B1", "B3"} & set(new)
    assert "B9" in new  # the TARA still cites item definition version 1.1.0


def test_b1_present_at_5ed3ae1(bbw_5ed3ae1):
    (rule, obj, field), = KNOWN_VIOLATIONS[("bbw", REV_5ED3AE1)]
    assert rule == "R-REF"
    assert resolve(bbw_5ed3ae1.tara, obj, field) == "CONN-BRK-01"


def test_b9_at_the_development_baseline(bbw):
    cited = bbw.tara["tara_metadata"]["item_definition_version"]
    assert cited != bbw.item["item_definition"]["version"]


def test_intentional_nulls_are_null(pinned):
    for (system, rev), inputs in pinned.items():
        for obj, field in INTENTIONAL_NULLS[system]:
            assert resolve(inputs.tara, obj, field) is None, (system, rev, obj, field)
