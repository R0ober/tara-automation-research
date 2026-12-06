"""I1: the target interface of an attack step exists but is not an
interface of its target component (item definition endpoints), so the step
cannot use it."""

from __future__ import annotations

import random

from ...contract import Effect, Evidence
from ..index import interface_components
from ..pointer import get_at
from ..sites import Site
from ..validate import Violation
from .base import Candidate, Context, Skip, defect, mutate


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    node = get_at(ctx.tara, site.pointer[:-1])
    comp, current = node["target_component"], node["target_interface"]
    if comp not in ctx.item_ids["component"]:
        return Skip(site, f"{comp!r} is not a component of the item definition")
    if current not in ctx.item_ids["interface"]:
        return Skip(site, f"{current!r} is not an interface of the item definition")
    owners = interface_components(ctx.item)
    if comp not in owners.get(current, []):
        return Skip(site, "the baseline interface already belongs to another component")
    choices = sorted(i for i, ends in owners.items() if comp not in ends)
    if not choices:
        return Skip(site, f"every interface belongs to {comp}")
    new = rng.choice(choices)
    mutant, edits = mutate(ctx.tara, [(site.pointer, new)])
    ends = owners[new]
    d = defect(site, operator="I1", origin="synthetic", edits=edits, category="infeasible",
               effect=Effect(band_changed=False, risk_changed=False),
               evidence=[Evidence("tara", site.object_id, "target_interface", new),
                         Evidence("tara", site.object_id, "target_component", comp),
                         Evidence("item_definition", new, "endpoints",
                                  ends[0] if ends else None)])
    return Candidate(site, mutant, d,
                     frozenset({Violation("R-ENDPOINT", site.object_id, "target_interface")}))
