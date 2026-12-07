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
    from tara_verification.injection.load import BASELINE_SHA256, PINNED_SHA256, REV_5ED3AE1
    new = issues_for(BASELINE_SHA256["bbw"]["tara"], load_table())
    assert new.known_defect("tara_metadata", "item_definition_version") == "B9"
    assert new.known_defect("tara_metadata", "version") is None  # fixed
    assert new.known_defect("AT-BRK-02-B2", "anything") is None  # B1 fixed
    issues = issues_for(PINNED_SHA256[REV_5ED3AE1]["bbw"]["tara"], load_table())
    assert issues.known_defect("tara_metadata", "version") == "B9"
    assert issues.known_defect("tara_metadata", "methodology.feasibility_mapping.14-19") is None
    assert issues.known_defect("AT-BRK-02-B2", "anything") == "B1"
    m = match_case(label(defect()), [finding("tara_metadata", "methodology.risk_matrix",
                                             scenario_id="tara_metadata")], issues)
    assert outcomes(m) == ["fp"]


# ------------------------------------------------------------ alternative views

from tara_verification.evaluation.match import factor_field, finding_key  # noqa: E402


def test_factor_field():
    assert factor_field("attack_potential.elapsed_time.label") == "attack_potential.elapsed_time"
    assert factor_field("attack_potential.elapsed_time.score") == "attack_potential.elapsed_time"
    assert factor_field("attack_potential.total_score") == "attack_potential.total_score"
    assert factor_field("target_component") == "target_component"
    assert factor_field("score") == "score"  # nothing to strip to


def test_field_level_view_requires_the_field():
    lab = label(defect(field="attack_potential.elapsed_time.score",
                       accepted=[("AT-1-B1", "attack_potential.total_score")]))
    findings = [finding("AT-1-B1", "target_component"),                   # other field
                finding("AT-1-B1", "attack_potential.elapsed_time.label"),  # same factor
                finding("AT-1-B1", "attack_potential.total_score")]       # accepted field
    assert outcomes(match_case(lab, findings, ISSUES)) == ["tp", "duplicate", "duplicate"]
    m = match_case(lab, findings, ISSUES, field_level=True)
    assert outcomes(m) == ["fp", "tp", "duplicate"]
    assert (m.tp, m.fp, m.fn) == (1, 1, 0)


def test_field_level_view_misses_a_defect_found_only_at_another_field():
    lab = label(defect(field="target_component"))
    m = match_case(lab, [finding("AT-1-B1", "attack_potential.elapsed_time.label")], ISSUES,
                   field_level=True)
    assert outcomes(m) == ["fp"] and m.fn == 1


def test_field_level_view_keeps_known_issues():
    m = match_case(label(defect()), [finding("AT-OLD", "anything")], ISSUES, field_level=True)
    assert outcomes(m) == ["known_issue"]


def test_differential_view_marks_baseline_persistent_findings():
    lab = label(defect())
    template = finding("AT-1-B1", "attack_potential.elapsed_time.label")
    specific = finding("AT-1-B1", "target_component")
    persistent = {finding_key(template)}
    m = match_case(lab, [template], ISSUES, persistent=persistent)
    assert outcomes(m) == ["baseline_persistent"]
    assert (m.tp, m.fp, m.fn) == (0, 0, 1)  # neither tp nor fp; the defect is missed
    # A finding that is not in the clean run still matches as in the main view.
    m = match_case(lab, [template, specific], ISSUES, persistent=persistent)
    assert outcomes(m) == ["baseline_persistent", "tp"] and m.fn == 0


def test_differential_identity_uses_all_four_parts():
    lab = label(defect())
    f = finding("AT-1-B1", "attack_potential.elapsed_time.label")
    for other in (finding("AT-1-B1", "attack_potential.elapsed_time.label",
                          category="unsupported"),
                  finding("AT-1-B1", "attack_potential.elapsed_time.score"),
                  finding("AT-1-B1", "attack_potential.elapsed_time.label",
                          scenario_id="TS-9")):
        m = match_case(lab, [f], ISSUES, persistent={finding_key(other)})
        assert outcomes(m) == ["tp"]


def test_views_do_not_change_the_main_rule():
    lab = label(defect())
    findings = [finding("AT-1-B1", "attack_potential.elapsed_time.label")]
    assert outcomes(match_case(lab, findings, ISSUES)) == ["tp"]
    assert outcomes(match_case(lab, findings, ISSUES, persistent=set())) == ["tp"]


def test_matching_is_maximum_not_greedy():
    # The first finding matches d1 and d2; the second matches only d1. Greedy
    # pairing gives the first finding d1 and loses d2; a maximum matching
    # pairs both.
    lab = label(defect("d1", "AT-1-B1"), defect("d2", "AT-1-B2", accepted=[("AT-1-B1", "x")]),
                case_type="triple")
    m = match_case(lab, [finding("AT-1-B1"), finding("AT-1-B1")], ISSUES)
    assert outcomes(m) == ["tp", "tp"]
    assert (m.tp, m.fn) == (2, 0)
    assert {f.defect_id for f in m.findings} == {"d1", "d2"}


def test_matching_keeps_greedy_choice_when_a_defect_is_free():
    lab = label(defect("d1", "AT-1-B1"), defect("d2", "AT-1-B2", accepted=[("AT-1-B1", "x")]),
                case_type="triple")
    m = match_case(lab, [finding("AT-1-B1"), finding("AT-1-B2"), finding("AT-1-B1")], ISSUES)
    assert outcomes(m) == ["tp", "tp", "duplicate"]
    assert [f.defect_id for f in m.findings] == ["d1", "d2", "d1"]


def test_detected_defects_do_not_depend_on_finding_order():
    # Finding A matches d0, d1 and d2; finding B matches d0 and d2. Either order
    # detects the first maximum set in label order: d0 and d1.
    lab = label(defect("d0", "AT-1-B0", accepted=[("AT-1-A", "x"), ("AT-1-B", "x")]),
                defect("d1", "AT-1-B1", accepted=[("AT-1-A", "x")]),
                defect("d2", "AT-1-B2", accepted=[("AT-1-A", "x"), ("AT-1-B", "x")]),
                case_type="triple")
    a, b = finding("AT-1-A"), finding("AT-1-B")
    for order in ([a, b], [b, a]):
        m = match_case(lab, order, ISSUES)
        assert {k for k, v in m.detected.items() if v is not None} == {"d0", "d1"}
