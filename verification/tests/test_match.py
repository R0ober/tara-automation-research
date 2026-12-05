from tara_verification.contract import Label
from tara_verification.evaluation.issues import BaselineIssues
from tara_verification.evaluation.match import match_case

from review_fixtures import finding

ISSUES = BaselineIssues("sha", "demo", "csha",
                        known_defects={"AT-OLD": [("B1", None)],
                                       "tara_metadata": [("B9", "version")]},
                        non_defects={("TS-1", "risk_determination.inherent_risk_value"):
                                     "null-risk"})


def label(*defects, case_type="single"):
    return Label.from_dict({
        "case_id": "c-aaaaaa", "split": "dev", "case_type": case_type, "seed": 1,
        "base": {"system": "demo", "tag": "t", "tara_sha256": "0" * 64, "item_sha256": "0" * 64},
        "defects": list(defects)})


def defect(defect_id="d1", object_id="AT-1-B1", field="target_component",
           category="contradiction", accepted=()):
    return {"defect_id": defect_id, "category": category, "operator": "C1a", "tier": "M",
            "origin": "synthetic", "policy": "local",
            "location": {"scenario_id": "TS-1", "object_id": object_id, "field": field},
            "accepted_locations": [{"scenario_id": "TS-1", "object_id": o, "field": f}
                                   for o, f in accepted],
            "evidence": [], "effect": {"band_changed": False, "risk_changed": False},
            "edits": [{"path": "/x", "before": 1, "after": 2}]}


def outcomes(m):
    return [f.outcome for f in m.findings]


def test_match_rules():
    lab = label(defect(accepted=[("AT-1-ROOT", "aggregated_attack_potential_score")]))
    m = match_case(lab, [
        finding("AT-1-B1", "other_field"),                       # tp: field ignored
        finding("AT-1-ROOT", "x"),                               # duplicate via accepted
        finding("AT-1-B1", category="unsupported"),              # wrong category: fp
        finding("AT-OLD", "anything"),                           # known issue
        finding("TS-1", "risk_determination.inherent_risk_value"),  # fp tagged non-defect
        finding("TS-1", "risk_determination.inherent_risk_level"),  # plain fp
        finding("AT-1-B1", scenario_id="TS-2"),                  # other scenario: fp
    ], ISSUES)
    assert outcomes(m) == ["tp", "duplicate", "fp", "known_issue", "fp", "fp", "fp"]
    assert (m.tp, m.fp, m.fn, m.count("duplicate"), m.count("known_issue")) == (1, 4, 0, 1, 1)
    assert m.findings[3].known_issue == "B1"
    assert [f.non_defect for f in m.findings] == [None, None, None, None, "null-risk", None, None]
    assert m.findings[0].defect_id == "d1" and m.findings[1].defect_id == "d1"


def test_accepted_location_alone_is_tp():
    lab = label(defect(accepted=[("TS-1", "risk_determination.x")]))
    m = match_case(lab, [finding("TS-1", "risk_determination.y")], ISSUES)
    assert outcomes(m) == ["tp"]


def test_injected_defect_wins_over_known_issue():
    lab = label(defect(object_id="AT-OLD"))
    assert outcomes(match_case(lab, [finding("AT-OLD", "x")], ISSUES)) == ["tp"]


def test_location_only():
    lab = label(defect())
    m = match_case(lab, [finding(category="infeasible"), finding("AT-9")], ISSUES)
    assert (m.tp, m.fn, m.fp) == (0, 1, 2)
    assert m.location_only == {"tp": 1, "fn": 0, "fp": 1}


def test_no_findings_and_no_issues_table():
    m = match_case(label(defect()), [], None)
    assert (m.tp, m.fp, m.fn) == (0, 0, 1)
    m = match_case(label(case_type="clean"), [finding("AT-OLD")], None)
    assert outcomes(m) == ["fp"]


def test_tara_metadata_known_issue_needs_field():
    lab = label(defect())
    m = match_case(lab, [finding("tara_metadata", "version", scenario_id="tara_metadata"),
                         finding("tara_metadata", "methodology.risk_matrix.Severe.Low",
                                 scenario_id="tara_metadata")], ISSUES)
    assert outcomes(m) == ["known_issue", "fp"]
    assert m.findings[0].known_issue == "B9"


def test_tara_metadata_methodology_is_fp_with_real_table():
    from tara_verification.evaluation.issues import issues_for, load_table
    from tara_verification.injection.load import BASELINE_SHA256
    issues = issues_for(BASELINE_SHA256["bbw"]["tara"], load_table())
    assert issues.known_defect("tara_metadata", "version") == "B9"
    assert issues.known_defect("tara_metadata", "methodology.feasibility_mapping.14-19") is None
    assert issues.known_defect("AT-BRK-02-B2", "anything") == "B1"
    m = match_case(label(defect()), [finding("tara_metadata", "methodology.risk_matrix",
                                             scenario_id="tara_metadata")], issues)
    assert outcomes(m) == ["fp"]
