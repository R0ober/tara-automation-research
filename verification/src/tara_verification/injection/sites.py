"""Enumerate the injectable sites of a TARA.

A site has human coordinates (scenario_id, object_id, field), which go into
the label location, and an internal pointer, which may contain list indices
and is used only to apply the edit.
"""

from __future__ import annotations

from dataclasses import dataclass

from .stated import stated_phrase
from .validate import is_missing_rationale

SUMMARY = "traceability_and_risk_summary"
C1_OPERATORS = ("C1a", "C1b")
# C1b matches the malformed references of the old TARA: component and
# interface fields only (requirement target_component is a component field).
C1B_KINDS = ("component", "interface")
OPERATORS = ("C1a", "C1b", "C2", "C3", "C4", "C5", "C6", "C7", "U1", "U6", "I1")
TREATMENT = "proposed_risk_treatment"
PATH = "critical_attack_path"
IMPACTS = "associated_damage_scenario.impact_ratings"
OVERALL = "overall_impact_rating"


@dataclass(frozen=True)
class Site:
    operator: str      # "C3"
    scenario_id: str   # "TS-BRK-01"
    object_id: str     # "AT-BRK-01-B3"
    field: str         # "attack_potential.equipment.score"
    pointer: tuple     # internal only, may contain list indices
    kind: str | None = None  # C1 only: the ID kind the field must hold


def enumerate_sites(tara: dict, scenario_ids: list[str], operators: list[str]) -> list[Site]:
    """Sites in file order: by scenario, then by operator, then by position."""
    unknown = [op for op in operators if op not in OPERATORS]
    if unknown:
        raise ValueError(f"unknown operators: {unknown}")
    scenarios = tara["threat_scenarios_and_attack_trees"]
    by_id = {s["threat_scenario_id"]: i for i, s in enumerate(scenarios)}
    missing = [ts for ts in scenario_ids if ts not in by_id]
    if missing:
        raise ValueError(f"unknown scenarios: {missing}")
    rows = {r["threat_scenario_id"]: i for i, r in enumerate(tara.get(SUMMARY, []))}
    factors = list(tara["tara_metadata"]["methodology"]["attack_potential_parameters"])

    out: list[Site] = []
    for ts in scenario_ids:
        si = by_id[ts]
        for op in operators:
            if op in C1_OPERATORS:
                found = _reference_sites(tara, si, rows.get(ts))
                if op == "C1b":
                    found = [f for f in found if f[3] in C1B_KINDS]
            elif op == "C2":
                found = _scope_sites(tara, si, rows.get(ts))
            elif op == "C3":
                found = _score_sites(tara, si, factors)
            elif op == "C4":
                found = _band_and_risk_sites(tara, si)
            elif op == "C5":
                found = _summary_and_path_sites(tara, si, rows.get(ts))
            elif op == "C6":
                found = _impact_sites(tara, si)
            elif op == "C7":
                found = _stated_label_sites(tara, si, factors)
            elif op == "U1":
                found = _rationale_sites(tara, si)
            elif op == "U6":
                found = _residual_sites(tara, si, rows.get(ts))
            else:
                found = _endpoint_sites(tara, si)
            out += [Site(op, ts, obj, field, ptr, kind) for obj, field, ptr, kind in found]
    return out


def _reference_sites(tara: dict, si: int, row: int | None):
    """Fields that hold an item-definition ID. Null values are skipped (B7)."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    ts = s["threat_scenario_id"]
    sp = ("threat_scenarios_and_attack_trees", si)
    found = [
        (ts, "targeted_asset.asset_id", (*sp, "targeted_asset", "asset_id"), "asset"),
        (ts, "targeted_asset.parent_component",
         (*sp, "targeted_asset", "parent_component"), "component"),
    ]
    for i, _ in enumerate(s["targeted_asset"].get("associated_connections") or []):
        found.append((ts, "targeted_asset.associated_connections",
                      (*sp, "targeted_asset", "associated_connections", i), "connection"))
    found.append((ts, "associated_damage_scenario.damage_id",
                  (*sp, "associated_damage_scenario", "damage_id"), "damage"))
    for ptr, node in _node_pointers(s["attack_tree"], (*sp, "attack_tree")):
        if "target_component" in node:
            found.append((node["node_id"], "target_component", (*ptr, "target_component"),
                          "component"))
        if "target_interface" in node:
            found.append((node["node_id"], "target_interface", (*ptr, "target_interface"),
                          "interface"))
    reqs = (s.get("proposed_risk_treatment") or {}).get("cybersecurity_requirements") or []
    for i, r in enumerate(reqs):
        found.append((r["requirement_id"], "target_component",
                      (*sp, "proposed_risk_treatment", "cybersecurity_requirements", i,
                       "target_component"), "component"))
    if row is not None:
        for field, kind in (("asset_id", "asset"), ("damage_id", "damage")):
            found.append((ts, f"{SUMMARY}.{field}", (SUMMARY, row, field), kind))
    return [f for f in found if _get(tara, f[2]) is not None]


def _score_sites(tara: dict, si: int, factors: list[str]):
    """The five factor scores and the total of every scored node."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    found = []
    for ptr, node in _node_pointers(s["attack_tree"],
                                    ("threat_scenarios_and_attack_trees", si, "attack_tree")):
        if not isinstance(node.get("attack_potential"), dict):
            continue
        ap = (*ptr, "attack_potential")
        for f in factors:
            found.append((node["node_id"], f"attack_potential.{f}.score", (*ap, f, "score"), None))
        found.append((node["node_id"], "attack_potential.total_score", (*ap, "total_score"), None))
    return found


def _stated_label_sites(tara: dict, si: int, factors: list[str]):
    """C7: the factor labels of scored steps whose scoring_basis states them
    in its own words (stated.py)."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    found = []
    for ptr, node in _node_pointers(s["attack_tree"],
                                    ("threat_scenarios_and_attack_trees", si, "attack_tree")):
        if not isinstance(node.get("attack_potential"), dict):
            continue
        for f in factors:
            if stated_phrase(node, f) is not None:
                found.append((node["node_id"], f"attack_potential.{f}.label",
                              (*ptr, "attack_potential", f, "label"), None))
    return found


def _band_and_risk_sites(tara: dict, si: int):
    """Stated bands of scored nodes and of the aggregate, and the risk value."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    ts = s["threat_scenario_id"]
    sp = ("threat_scenarios_and_attack_trees", si)
    found = []
    for ptr, node in _node_pointers(s["attack_tree"], (*sp, "attack_tree")):
        ap = node.get("attack_potential")
        if isinstance(ap, dict) and ap.get("feasibility_rating") is not None:
            found.append((node["node_id"], "attack_potential.feasibility_rating",
                          (*ptr, "attack_potential", "feasibility_rating"), None))
        if node.get("children") and node.get("aggregated_attack_feasibility") is not None:
            found.append((node["node_id"], "aggregated_attack_feasibility",
                          (*ptr, "aggregated_attack_feasibility"), None))
    rd = s.get("risk_determination") or {}
    if rd.get("aggregated_attack_feasibility") is not None:
        found.append((ts, "risk_determination.aggregated_attack_feasibility",
                      (*sp, "risk_determination", "aggregated_attack_feasibility"), None))
    if rd.get("inherent_risk_value") is not None:  # a null risk stays open (B6)
        found.append((ts, "risk_determination.inherent_risk_value",
                      (*sp, "risk_determination", "inherent_risk_value"), None))
    return found


def _scope_sites(tara: dict, si: int, row: int | None):
    """C2: every critical-path entry below the root, and the summary
    treatment decision. Which IDs a decision names is left to the operator."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    tree = s["attack_tree"]
    tp = ("threat_scenarios_and_attack_trees", si, "attack_tree")
    found = [(tree["node_id"], PATH, (*tp, PATH, i), None)
             for i in range(1, len(tree.get(PATH) or []))]
    if row is not None and isinstance(tara[SUMMARY][row].get("treatment_decision"), str):
        found.append((s["threat_scenario_id"], f"{SUMMARY}.treatment_decision",
                      (SUMMARY, row, "treatment_decision"), None))
    return found


SUMMARY_VALUES = ("inherent_impact", "inherent_feasibility", "inherent_risk")


def _summary_and_path_sites(tara: dict, si: int, row: int | None):
    """C5: the inherent values of the summary row that are not null, and the
    critical attack path of a tree with children."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    ts = s["threat_scenario_id"]
    found = []
    if row is not None:
        found += [(ts, f"{SUMMARY}.{f}", (SUMMARY, row, f), None) for f in SUMMARY_VALUES
                  if tara[SUMMARY][row].get(f) is not None]
    tree = s["attack_tree"]
    if isinstance(tree.get(PATH), list) and tree.get("children"):
        found.append((tree["node_id"], PATH,
                      ("threat_scenarios_and_attack_trees", si, "attack_tree", PATH), None))
    return found


def _impact_sites(tara: dict, si: int):
    """C6: the four impact ratings that are not null (not the overall one)."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    ratings = s["associated_damage_scenario"].get("impact_ratings") or {}
    ip = ("threat_scenarios_and_attack_trees", si, "associated_damage_scenario", "impact_ratings")
    return [(s["threat_scenario_id"], f"{IMPACTS}.{dim}.rating", (*ip, dim, "rating"), None)
            for dim, entry in ratings.items()
            if dim != OVERALL and isinstance(entry, dict) and entry.get("rating") is not None]


def _rationale_sites(tara: dict, si: int):
    """U1: the justification of every rated impact, and the scoring_basis of
    every scored attack step, when it is written."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    ts = s["threat_scenario_id"]
    sp = ("threat_scenarios_and_attack_trees", si)
    found = []
    ratings = s["associated_damage_scenario"].get("impact_ratings") or {}
    for dim, entry in ratings.items():
        if dim != OVERALL and isinstance(entry, dict) and entry.get("rating") is not None \
                and _written(entry.get("justification")):
            found.append((ts, f"{IMPACTS}.{dim}.justification",
                          (*sp, "associated_damage_scenario", "impact_ratings", dim,
                           "justification"), None))
    for ptr, node in _node_pointers(s["attack_tree"], (*sp, "attack_tree")):
        ap = node.get("attack_potential")
        if isinstance(ap, dict) and ap.get("total_score") is not None \
                and _written(node.get("scoring_basis")):
            found.append((node["node_id"], "scoring_basis", (*ptr, "scoring_basis"), None))
    return found


def _residual_sites(tara: dict, si: int, row: int | None):
    """U6: one site for the residual feasibility and one for the residual
    risk of a scenario whose residual values are all null (the operator
    fills the treatment and the summary row together)."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    treatment = s.get(TREATMENT) or {}
    keys = ("target_residual_feasibility", "target_residual_risk_value",
            "target_residual_risk_level")
    if row is None or any(treatment.get(k) is not None for k in keys) or any(
            tara[SUMMARY][row].get(k) is not None for k in ("residual_feasibility",
                                                            "residual_risk")):
        return []
    tp = ("threat_scenarios_and_attack_trees", si, TREATMENT)
    ts = s["threat_scenario_id"]
    return [(ts, f"{TREATMENT}.{k}", (*tp, k), None)
            for k in ("target_residual_feasibility", "target_residual_risk_value")
            if k in treatment]


def _endpoint_sites(tara: dict, si: int):
    """I1: attack steps that name a target component and a target interface."""
    s = tara["threat_scenarios_and_attack_trees"][si]
    return [(node["node_id"], "target_interface", (*ptr, "target_interface"), None)
            for ptr, node in _node_pointers(
                s["attack_tree"], ("threat_scenarios_and_attack_trees", si, "attack_tree"))
            if node.get("target_component") is not None
            and node.get("target_interface") is not None]


def _written(x) -> bool:
    """A real rationale, so that U1 has something to remove."""
    return not is_missing_rationale(x)


def _node_pointers(root: dict, root_ptr: tuple):
    """Yield (pointer, node) for every attack-tree node, depth first."""
    yield root_ptr, root
    for i, child in enumerate(root.get("children", [])):
        yield from _node_pointers(child, (*root_ptr, "children", i))


def _get(doc, ptr):
    for step in ptr:
        doc = doc[step]
    return doc

