"""C5: the summary row disagrees with the detailed section, or the critical
attack path does not take the lowest-scored child at every OR node.

A summary edit changes one inherent value of the row (impact, feasibility
band, risk). A path edit replaces the critical attack path with another
root-to-leaf path that is not a lowest one: a higher-scored or unscored
branch, or any path of a tree with no scored step (whose critical path is
empty).
"""

from __future__ import annotations

import random
import re

from ...contract import Effect, Evidence
from ..pointer import get_at
from ..sites import PATH, Site
from ..validate import Violation
from .base import (
    SUMMARY, Candidate, Context, Skip, all_paths, bands, defect, lowest_paths, mutate,
    path_follows, scenario_of,
)

RD = "risk_determination"
_FEASIBILITY_RE = re.compile(r"^(?P<band>[^()]+?)(?P<rest> \(Min Attack Potential = -?\d+\))?$")
_RISK_RE = re.compile(r"^(?P<value>\d+) / (?P<top>\d+)$")


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    if site.field == PATH:
        return _path(ctx, site, rng)
    return _summary(ctx, site, rng)


def _summary(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    current = get_at(ctx.tara, site.pointer)
    key = site.field[len(SUMMARY) + 1:]
    rd = scenario_of(ctx, site)[RD]
    ts = site.scenario_id
    band_changed = False
    m = None
    if key == "inherent_impact":
        detail = (f"{RD}.overall_impact_rating", rd["overall_impact_rating"])
        choices = [x for x in ctx.methodology["impact_levels"] if x != current]
        new = rng.choice(choices) if choices else None
    elif key == "inherent_feasibility":
        m = _FEASIBILITY_RE.match(current) if isinstance(current, str) else None
        if m is None:
            return Skip(site, f"cannot parse the summary feasibility {current!r}")
        detail = (f"{RD}.aggregated_attack_feasibility", rd["aggregated_attack_feasibility"])
        choices = [b for b in bands(ctx.methodology["feasibility_mapping"]) if b != m["band"]]
        new = rng.choice(choices) + (m["rest"] or "") if choices else None
        band_changed = True
    elif key == "inherent_risk":
        m = _RISK_RE.match(current) if isinstance(current, str) else None
        if m is None:
            return Skip(site, f"cannot parse the summary risk {current!r}")
        detail = (f"{RD}.inherent_risk_level", rd["inherent_risk_level"])
        top = int(m["top"])
        choices = [v for v in range(1, top + 1) if v != int(m["value"])]
        new = f"{rng.choice(choices)} / {top}" if choices else None
    else:
        return Skip(site, f"no C5 rule for field {site.field!r}")
    if new is None:
        return Skip(site, "no other value to choose")
    shown = m["band"] if key == "inherent_feasibility" else current
    if shown != detail[1]:
        return Skip(site, "the summary value does not match the detailed section")
    mutant, edits = mutate(ctx.tara, [(site.pointer, new)])
    d = defect(site, operator="C5", origin="synthetic", edits=edits,
               effect=Effect(band_changed=band_changed, risk_changed=False),
               evidence=[Evidence("tara", ts, site.field, new),
                         Evidence("tara", ts, detail[0], str(detail[1]))])
    return Candidate(site, mutant, d,
                     frozenset({Violation("R-SUMMARY", ts, site.field)}))


def _path(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    tree = scenario_of(ctx, site)["attack_tree"]
    current = tree[PATH]
    lowest = lowest_paths(tree)
    if lowest is None:
        return Skip(site, "the lowest path cannot be decided (AND gate or unscored inner node)")
    if not path_follows(current, lowest):
        return Skip(site, "the baseline critical path is not a lowest path")
    choices = [p for p in all_paths(tree) if p not in lowest and p != current]
    if not choices:
        return Skip(site, "every root-to-leaf path is a lowest path")
    new = rng.choice(choices)
    if len(new) == len(current):  # declare only the entries that change
        changes = [((*site.pointer, i), x) for i, (x, y) in enumerate(zip(new, current))
                   if x != y]
    else:
        changes = [(site.pointer, new)]
    mutant, edits = mutate(ctx.tara, changes)
    leaf = new[-1]
    evidence = [Evidence("tara", site.object_id, PATH, leaf)]
    if lowest:
        low = lowest[0][-1]
        evidence.append(Evidence("tara", low, "attack_potential.total_score",
                                 str(_node(tree, low)["attack_potential"]["total_score"])))
    else:
        # No step is scored: the root aggregate is null (ADR 0001 quotes null as "null").
        evidence.append(Evidence("tara", site.object_id, "aggregated_attack_potential_score",
                                 "null"))
    d = defect(site, operator="C5", origin="synthetic", edits=edits, evidence=evidence,
               effect=Effect(band_changed=False, risk_changed=False))
    return Candidate(site, mutant, d,
                     frozenset({Violation("R-PATH", site.object_id, PATH)}))


def _node(tree: dict, node_id: str) -> dict:
    if tree["node_id"] == node_id:
        return tree
    for c in tree.get("children") or []:
        try:
            return _node(c, node_id)
        except KeyError:
            pass
    raise KeyError(node_id)
