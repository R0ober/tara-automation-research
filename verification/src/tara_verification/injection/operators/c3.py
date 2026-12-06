"""C3: a factor score disagrees with its label, or a total disagrees with its factors."""

from __future__ import annotations

import copy
import random

from ...contract import Effect, Evidence, Location
from ..index import iter_nodes
from ..pointer import get_at
from ..sites import Site
from ..validate import Violation
from .base import (
    Candidate, Context, Skip, band_of, defect, implied_score, lowest_paths, lookup_risk, mutate,
    path_follows, scenario_of, stated_score,
)

TOTAL = "attack_potential.total_score"
PATH = "critical_attack_path"
AGG = "aggregated_attack_potential_score"
INVALID = object()  # an aggregate that no stated value can match
OFFSETS = (-3, -2, -1, 1, 2, 3)


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    if site.field == TOTAL:
        return _total(ctx, site, rng)
    return _factor(ctx, site, rng)


def _factor(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    factor = site.field.split(".")[1]
    ap = get_at(ctx.tara, site.pointer[:-2])
    label, current = ap[factor]["label"], ap[factor]["score"]
    if not _is_int(ap.get("total_score")) or not _is_int(current):
        return Skip(site, "the total or the factor score is not an integer")
    table = ctx.methodology["attack_potential_parameters"][factor]
    others = sorted({v for v in table.values() if v != current})
    if not others:
        return Skip(site, f"the {factor} table has no other score")
    new = rng.choice(others)
    mutant, edits = mutate(ctx.tara, [(site.pointer, new)])

    s = scenario_of(ctx, site)
    mapping = ctx.methodology["feasibility_mapping"]
    new_total = ap["total_score"] - current + new
    root_score = implied_score(s["attack_tree"], site.object_id, new_total)
    if not _is_int(root_score):
        return Skip(site, "the root score is not an integer")
    rd = s["risk_determination"]
    new_risk = lookup_risk(ctx.methodology["risk_matrix"], rd["overall_impact_rating"],
                           band_of(root_score, mapping))
    effect = Effect(
        band_changed=band_of(new_total, mapping) != ap["feasibility_rating"],
        risk_changed=rd.get("inherent_risk_value") is not None
        and new_risk != rd["inherent_risk_value"],
    )
    d = defect(site, operator="C3", origin="synthetic", edits=edits, effect=effect,
               accepted=[Location(site.scenario_id, site.object_id, TOTAL)],
               evidence=[
                   Evidence("tara", site.object_id, f"attack_potential.{factor}.label", label),
                   Evidence("tara", "tara_metadata",
                            f"methodology.attack_potential_parameters.{factor}.{label}",
                            str(table[label])),
               ])
    expected = frozenset({Violation("R-SCORE", site.object_id, site.field),
                          Violation("R-SUM", site.object_id, TOTAL)})
    return Candidate(site, mutant, d, expected)


def _total(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    ap = get_at(ctx.tara, site.pointer[:-1])
    current = ap["total_score"]
    if not _is_int(current):
        return Skip(site, f"total_score {current!r} is not an integer")
    # pointer = (..., node, "attack_potential", "total_score"); a node below
    # the root sits at (..., parent, "children", i).
    node = get_at(ctx.tara, site.pointer[:-2])
    parent = get_at(ctx.tara, site.pointer[:-4]) if site.pointer[-4] == "children" else None
    mapping = ctx.methodology["feasibility_mapping"]
    band = band_of(current, mapping)
    tree = scenario_of(ctx, site)["attack_tree"]
    valid = [current + d for d in OFFSETS
             if current + d >= 0 and band_of(current + d, mapping) == band
             and not _repairs(node, parent, current, current + d)
             and _path_after(tree, site.object_id, current + d) is not True]
    if not valid:
        return Skip(site, f"no offset of {current} keeps the {band} band")
    new = rng.choice(valid)
    mutant, edits = mutate(ctx.tara, [(site.pointer, new)])

    expected = {Violation("R-SUM", site.object_id, TOTAL)}
    accepted = []
    # An AND node with its own attack potential states that total as its aggregate.
    if _and_self(node) and node.get(AGG) == current:
        expected.add(Violation("R-AGG", site.object_id, AGG))
        accepted.append(Location(site.scenario_id, site.object_id, AGG))
    if parent is not None and _or_parent_lowest(parent, node, current) == parent.get(AGG) \
            != _or_parent_lowest(parent, node, new):
        expected.add(Violation("R-AGG", parent["node_id"], AGG))
        accepted.append(Location(site.scenario_id, parent["node_id"], AGG))
    if _path_after(tree, site.object_id, new) is False:
        expected.add(Violation("R-PATH", tree["node_id"], PATH))
        accepted.append(Location(site.scenario_id, tree["node_id"], PATH))
    factors = ctx.methodology["attack_potential_parameters"]
    d = defect(site, operator="C3", origin="synthetic", edits=edits,
               effect=Effect(band_changed=False, risk_changed=False), accepted=accepted,
               evidence=[Evidence("tara", site.object_id, f"attack_potential.{f}.score",
                                  str(ap[f]["score"])) for f in factors])
    return Candidate(site, mutant, d, frozenset(expected))


def _path_after(tree: dict, node_id: str, new: int) -> bool | None:
    """How the critical path fares if node node_id stated total new: False if
    it agrees with the lowest paths before and not after (a new R-PATH), True
    if it disagrees before and agrees after (a repair, never chosen), else
    None."""
    path = tree.get(PATH)
    if not isinstance(path, list) or not tree.get("children"):
        return None
    edited = copy.deepcopy(tree)
    (node,) = [n for n in iter_nodes(edited) if n.get("node_id") == node_id]
    node["attack_potential"]["total_score"] = new
    before, after = lowest_paths(tree), lowest_paths(edited)
    if before is None or after is None:
        return None
    ok_before, ok_after = path_follows(path, before), path_follows(path, after)
    if ok_before != ok_after:
        return ok_after
    return None


def _and_self(node: dict) -> bool:
    """An AND node with children whose aggregate is its own total
    (validate._check_aggregation)."""
    return bool(node.get("children")) and node.get("gate") == "AND"


def _or_parent_lowest(parent: dict, node: dict, total: int) -> object:
    """The aggregate an OR parent should state if node had this total; None
    for any other gate (an AND parent does not aggregate its children's
    totals) or when no child is scored."""
    if parent.get("gate") != "OR":
        return None
    scores = [total if c is node else stated_score(c) for c in parent["children"]]
    scores = [x for x in scores if x is not None]
    if not all(_is_int(x) for x in scores):
        return INVALID  # validate.py treats the aggregate as wrong either way
    return min(scores) if scores else None


def _repairs(node: dict, parent: dict | None, current: int, new: int) -> bool:
    """True if the edit would make an aggregate that is wrong in the baseline
    right. Such a case removes a baseline violation, which validation rejects,
    so these values are never chosen."""
    if _and_self(node) and node.get(AGG) != current and node.get(AGG) == new:
        return True
    if parent is None or parent.get("gate") != "OR":
        return False
    agg = parent.get(AGG)
    return (_or_parent_lowest(parent, node, current) != agg
            and _or_parent_lowest(parent, node, new) == agg)


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)
