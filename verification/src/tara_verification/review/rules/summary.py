"""Step 4: summary table and critical path checks (C5).

Each row of traceability_and_risk_summary must repeat the detailed section of
its scenario: asset, damage scenario, impact, feasibility, risk, residual
values and treatment option. Every scenario has exactly one row. The critical
attack path runs from the root to the lowest-scored child at each OR node.

A comparison is made only when both values are present. A null on either side
means "not assessed" and is not reported. Paths through AND gates are not
checked, as in step 3. Flat trees have no scores, so their path is not checked.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from ...contract import Finding
from .case import Case
from .finding import finding, quote
from .shapes import as_dict, as_id, as_list, is_flat_tree, is_int, nodes, scenarios

SUMMARY = "traceability_and_risk_summary"
RD = "risk_determination"
TREATMENT = "proposed_risk_treatment"

# "Low (Min Attack Potential = 15)" or "Low".
_FEASIBILITY = re.compile(
    r"^\s*(?P<band>[A-Za-z][A-Za-z ]*?)\s*"
    r"(?:\(\s*Min Attack Potential\s*=\s*(?P<score>\d+)\s*\))?\s*$")

# (summary field, detail path in the scenario, what the detail is)
COPIES = (
    ("asset_id", ("targeted_asset", "asset_id"), "the targeted asset"),
    ("damage_id", ("associated_damage_scenario", "damage_id"), "the damage scenario"),
    ("inherent_impact", (RD, "overall_impact_rating"), "the overall impact"),
    ("inherent_risk", (RD, "inherent_risk_level"), "the inherent risk level"),
    ("residual_feasibility", (TREATMENT, "target_residual_feasibility"),
     "the target residual feasibility"),
    ("residual_risk", (TREATMENT, "target_residual_risk_level"), "the target residual risk"),
)


def check_summary_rows(case: Case) -> Iterator[Finding]:
    """Every scenario has one row, and every row belongs to a scenario."""
    detail = dict(_first_scenarios(case.tara))
    counts: dict[str, int] = {}
    for row in map(as_dict, as_list(case.tara.get(SUMMARY))):
        ts = as_id(row.get("threat_scenario_id"))
        if ts:
            counts[ts] = counts.get(ts, 0) + 1
    for ts in sorted(set(detail) | set(counts)):
        n = counts.get(ts, 0)
        if n == 1 and ts in detail:
            continue
        if ts not in detail:
            claim = f"The summary table has a row for {ts}, but the TARA has no such scenario."
        elif n == 0:
            claim = f"The summary table has no row for {ts}."
        else:
            claim = f"The summary table has {n} rows for {ts}."
        where = "threat_scenario_id" if n == 0 else f"{SUMMARY}.threat_scenario_id"
        yield finding("contradiction", ts, ts, SUMMARY, claim, [quote("tara", ts, where, ts)])


def check_summary_values(case: Case) -> Iterator[Finding]:
    """Each row repeats the detailed section of its scenario."""
    detail = dict(_first_scenarios(case.tara))
    seen: set[str] = set()
    for row in map(as_dict, as_list(case.tara.get(SUMMARY))):
        ts = as_id(row.get("threat_scenario_id"))
        if ts not in detail or ts in seen:
            continue  # check_summary_rows reports these
        seen.add(ts)
        s = detail[ts]
        for key, (part, name), what in COPIES:
            summary_value, detail_value = row.get(key), as_dict(s.get(part)).get(name)
            if summary_value is None or detail_value is None:
                continue
            if _norm(summary_value) != _norm(detail_value):
                yield _mismatch(ts, key, summary_value, f"{part}.{name}", detail_value, what)
        yield from _check_feasibility(ts, row, as_dict(s.get(RD)))
        yield from _check_treatment(ts, row, as_dict(s.get(TREATMENT)))


def check_critical_path(case: Case) -> Iterator[Finding]:
    """The critical path follows the lowest-scored child at each OR node."""
    for ts, s in scenarios(case.tara):
        root = as_dict(s.get("attack_tree"))
        if is_flat_tree(root):
            continue
        path = root.get("critical_attack_path")
        root_id = as_id(root.get("node_id"))
        if not isinstance(path, list) or not root_id or not as_list(root.get("children")):
            continue  # a non-list path (reported by the reference checks) or a root-only tree
        own = {as_id(n.get("node_id")) for n in nodes(root)}
        if any(not isinstance(x, str) or x not in own for x in path):
            continue  # the reference checks report items that are not nodes of the tree
        expected = _lowest_paths(root)
        if expected is None:
            continue  # undecidable: see _lowest_paths
        if expected == []:
            if path:  # no attack step is scored, so no path is critical
                yield finding(
                    "contradiction", ts, root_id, "critical_attack_path",
                    f"No attack step of {ts} is scored, so the critical attack path should "
                    f"be empty, but it is {json.dumps(path)}.",
                    [quote("tara", root_id, "critical_attack_path", x)
                     for x in dict.fromkeys(path)])
            continue
        if path not in expected:
            shown = " or ".join(json.dumps(p) for p in expected)
            yield finding(
                "contradiction", ts, root_id, "critical_attack_path",
                f"The lowest-scored path of the attack tree is {shown}, but the critical "
                f"attack path is {json.dumps(path)}.",
                [quote("tara", root_id, "critical_attack_path", x)
                 for x in dict.fromkeys(path)]
                or [quote("tara", root_id, "critical_attack_path", path)])


CHECKS = [check_summary_rows, check_summary_values, check_critical_path]


# Helpers


def _check_feasibility(ts: str, row: dict, rd: dict) -> Iterator[Finding]:
    text = row.get("inherent_feasibility")
    if text is None:
        return
    field = f"{SUMMARY}.inherent_feasibility"
    m = _FEASIBILITY.match(text) if isinstance(text, str) else None
    if m is None:
        yield finding(
            "contradiction", ts, ts, field,
            f"The summary feasibility {json.dumps(text)} is neither a band nor "
            "'band (Min Attack Potential = score)'.",
            [quote("tara", ts, field, text)])
        return
    band, score = m["band"], m["score"]
    detail_band = rd.get("aggregated_attack_feasibility")
    if detail_band is not None and band != detail_band:
        yield _mismatch(ts, "inherent_feasibility", text,
                        f"{RD}.aggregated_attack_feasibility", detail_band,
                        "the aggregated feasibility")
    detail_score = rd.get("minimum_attack_potential_score")
    if score is not None and is_int(detail_score) and int(score) != detail_score:
        yield _mismatch(ts, "inherent_feasibility", text,
                        f"{RD}.minimum_attack_potential_score", detail_score,
                        "the minimum attack potential score")


def _check_treatment(ts: str, row: dict, treatment: dict) -> Iterator[Finding]:
    """The treatment decision starts with the risk treatment option."""
    text, option = row.get("treatment_decision"), treatment.get("risk_treatment_option")
    if not isinstance(text, str) or not isinstance(option, str):
        return
    first = text.split("(")[0].strip()
    if first and first != option:
        yield _mismatch(ts, "treatment_decision", text,
                        f"{TREATMENT}.risk_treatment_option", option,
                        "the risk treatment option")


def _mismatch(ts: str, key: str, summary_value: object, detail_field: str,
              detail_value: object, what: str) -> Finding:
    field = f"{SUMMARY}.{key}"
    return finding(
        "contradiction", ts, ts, field,
        f"The summary row of {ts} gives {key} {json.dumps(summary_value)}, but "
        f"{what} ({detail_field}) is {json.dumps(detail_value)}.",
        [quote("tara", ts, field, summary_value), quote("tara", ts, detail_field, detail_value)])


def _lowest_paths(node: dict) -> list[list[str]] | None:
    """Every root-to-leaf path that takes a lowest-scored child at each OR node.

    Returns [] when no child is scored, and None when the path cannot be
    decided: an AND gate, a node without an ID, children that are not a list of
    objects, a score that is not an integer, or an unscored inner node (its
    children may hold the lowest score).
    """
    nid = as_id(node.get("node_id"))
    if not nid:
        return None
    raw = node.get("children")
    if raw is not None and not isinstance(raw, list):
        return None
    children = raw or []
    if any(not isinstance(c, dict) for c in children):
        return None
    if not children:
        return [[nid]]
    if node.get("gate") != "OR":
        return None
    scored = []
    for c in children:
        sc = _score(c)
        if sc is None:
            if as_list(c.get("children")):
                return None  # an unscored inner node
            continue  # an unscored attack step is not on the critical path
        if not is_int(sc):
            return None
        scored.append((c, sc))
    if not scored:
        return []
    low = min(sc for _, sc in scored)
    paths = []
    for child, sc in scored:
        if sc != low:
            continue
        below = _lowest_paths(child)
        if not below:
            return None  # undecidable, or a scored aggregate over unscored children
        paths += [[nid, *p] for p in below]
    return paths


def _score(node: dict) -> object:
    ap = node.get("attack_potential")
    if isinstance(ap, dict):
        return ap.get("total_score")
    return node.get("aggregated_attack_potential_score")


def _first_scenarios(tara: dict) -> Iterator[tuple[str, dict]]:
    seen: set[str] = set()
    for ts, s in scenarios(tara):
        if ts not in seen:
            seen.add(ts)
            yield ts, s


def _norm(value: object) -> object:
    """Strings compare without extra spaces, so "4 / 5" equals "4/5"."""
    return "".join(value.split()) if isinstance(value, str) else value
