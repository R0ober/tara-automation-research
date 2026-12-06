"""C6: an impact rating differs from the expected_sfop_impact that the item
definition gives for its damage scenario.

The new rating keeps the highest of the four ratings, so the overall impact
and the risk stay correct and only this disagreement is new. Dataset v1 uses
C6 in the test split only (ADR 0002).
"""

from __future__ import annotations

import random

from ...contract import Effect, Evidence
from ..pointer import get_at
from ..sites import IMPACTS, OVERALL, Site
from ..validate import Violation
from .base import Candidate, Context, Skip, defect, mutate, scenario_of


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    dim = site.field[len(IMPACTS) + 1:-len(".rating")]
    damage = scenario_of(ctx, site)["associated_damage_scenario"]
    expected = _expected(ctx.item, damage.get("damage_id"))
    want = (expected or {}).get(dim)
    if want is None:
        return Skip(site, f"the item definition gives no expected {dim} impact")
    current = get_at(ctx.tara, site.pointer)
    if current != want:
        return Skip(site, "the baseline rating already differs from the expected impact")
    levels = list(ctx.methodology["impact_levels"])
    ratings = damage["impact_ratings"]
    others = [v["rating"] for k, v in ratings.items()
              if k not in (OVERALL, dim) and isinstance(v, dict)]
    if not all(r in levels for r in [*others, current]) or ratings.get(OVERALL) not in levels:
        return Skip(site, "an impact rating is not a methodology level")
    overall = ratings[OVERALL]
    choices = [x for x in levels if x != current
               and max([*others, x], key=levels.index) == overall]
    if not choices:
        return Skip(site, "every other rating would change the overall impact")
    new = rng.choice(choices)
    mutant, edits = mutate(ctx.tara, [(site.pointer, new)])
    d = defect(site, operator="C6", origin="synthetic", edits=edits,
               effect=Effect(band_changed=False, risk_changed=False),
               evidence=[Evidence("tara", site.scenario_id, site.field, new),
                         Evidence("item_definition", damage["damage_id"],
                                  f"expected_sfop_impact.{dim}", want)])
    return Candidate(site, mutant, d,
                     frozenset({Violation("R-SFOP", site.scenario_id, site.field)}))


def _expected(item: dict, damage_id: str | None) -> dict | None:
    for a in item.get("assets") or []:
        for d in a.get("damage_scenarios") or []:
            if d.get("damage_id") == damage_id:
                return d.get("expected_sfop_impact")
    return None
