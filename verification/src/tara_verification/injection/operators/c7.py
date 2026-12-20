"""C7: a factor label changes with full propagation; the scoring_basis that
states the old estimate in words is left as it was.

Tier L, policy propagated: every score, band, aggregate, risk and summary
value follows the new label (propagate.py), so no M rule fires. Only the
words contradict the numbers, which a structural check cannot see. The site
list comes from stated.py: a factor whose scoring_basis states its label.

The risk rationale states the tree score and the risk in prose. When the
edit changes them, the rationale is rewritten from a template (stated.py),
so the scoring_basis stays the only contradiction; a scenario without a
template is skipped then.

Location: the edited label. Accepted location: the scoring_basis.
"""

from __future__ import annotations

import random

from ...contract import Effect, Evidence, Location
from .. import propagate as prop
from ..pointer import get_at
from ..sites import Site
from ..stated import rationale_after, stated_phrase
from .base import (
    Candidate, Context, Skip, defect, lookup_risk, mutate, risk_max, scenario_of,
)


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    factor = site.field.split(".")[1]
    node = get_at(ctx.tara, site.pointer[:-3])
    phrase = stated_phrase(node, factor)
    if phrase is None:
        return Skip(site, f"the scoring_basis does not state {factor} in words")
    current = node["attack_potential"][factor]["label"]
    labels = [lb for lb in ctx.methodology["attack_potential_parameters"][factor]
              if lb != current]
    rng.shuffle(labels)
    for new in labels:
        try:
            changes = prop.propagate(ctx.tara, [(site.pointer, new)])
        except prop.PropagationError:
            continue
        break
    else:
        return Skip(site, "no other label can be propagated")
    mutant = _apply(ctx.tara, changes)
    s_old, s_new = scenario_of(ctx, site), _scenario(mutant, site.scenario_id)
    rd_old, rd_new = s_old["risk_determination"], s_new["risk_determination"]
    if rd_old.get("minimum_attack_potential_score") != rd_new.get("minimum_attack_potential_score"):
        text = rd_old.get("risk_determination_rationale")
        new_text = rationale_after(text, site.scenario_id, _values(ctx, rd_old),
                                   _values(ctx, rd_new))
        if new_text is None:
            return Skip(site, "the tree score changes, and the risk rationale that "
                              "states it has no template")
        si = [s["threat_scenario_id"] for s in ctx.tara["threat_scenarios_and_attack_trees"]
              ].index(site.scenario_id)
        changes = [*changes, (("threat_scenarios_and_attack_trees", si, "risk_determination",
                               "risk_determination_rationale"), new_text)]
    mutant, edits = mutate(ctx.tara, changes)

    ap = (*site.pointer[:-3], "attack_potential")
    band_changed = get_at(mutant, (*ap, "feasibility_rating")) != \
        get_at(ctx.tara, (*ap, "feasibility_rating"))
    risk_changed = rd_old.get("inherent_risk_value") != rd_new.get("inherent_risk_value")
    accepted = [Location(site.scenario_id, site.object_id, "scoring_basis")]
    evidence = [Evidence("tara", site.object_id, "scoring_basis", phrase),
                Evidence("tara", site.object_id, site.field, new)]
    d = defect(site, operator="C7", origin="synthetic", edits=edits, evidence=evidence,
               effect=Effect(band_changed=band_changed, risk_changed=risk_changed),
               accepted=accepted, category="contradiction", tier="L", policy="propagated")
    return Candidate(site, mutant, d, frozenset())


def _scenario(tara: dict, ts: str) -> dict:
    (s,) = [s for s in tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == ts]
    return s


def _apply(tara: dict, changes) -> dict:
    mutant, _ = mutate(tara, changes)
    return mutant


def _values(ctx: Context, rd: dict) -> dict:
    """The values a risk rationale template states, from one risk_determination."""
    matrix = ctx.methodology["risk_matrix"]
    band, impact = rd.get("aggregated_attack_feasibility"), rd.get("overall_impact_rating")
    return {"score": rd.get("minimum_attack_potential_score"), "band": band,
            "impact": impact, "risk": lookup_risk(matrix, impact, band),
            "top": risk_max(matrix)}
