"""U1: a rated impact loses its justification, or a scored attack step loses
its scoring_basis. The text becomes empty or a placeholder such as "TBD",
chosen by the site's seed. ADR 0001 counts both as a missing rationale."""

from __future__ import annotations

import random

from ...contract import Effect, Evidence
from ..pointer import get_at
from ..sites import Site
from ..validate import Violation
from .base import Candidate, Context, Skip, defect, mutate

# What U1 writes. Each is a missing rationale under ADR 0001; the case
# varies as it does in real documents.
REPLACEMENTS = ("", "TBD", "tbd", "N/A", "n/a", "-", "None")


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    if site.field == "scoring_basis":
        node = get_at(ctx.tara, site.pointer[:-1])
        total = node["attack_potential"]["total_score"]
        evidence = [Evidence("tara", site.object_id, "attack_potential.total_score", str(total))]
    elif site.field.endswith(".justification"):
        rating_field = site.field[:-len("justification")] + "rating"
        rating = get_at(ctx.tara, (*site.pointer[:-1], "rating"))
        evidence = [Evidence("tara", site.scenario_id, rating_field, rating)]
    else:
        return Skip(site, f"no U1 rule for field {site.field!r}")
    new = rng.choice(REPLACEMENTS)
    mutant, edits = mutate(ctx.tara, [(site.pointer, new)])
    d = defect(site, operator="U1", origin="synthetic", edits=edits, evidence=evidence,
               effect=Effect(band_changed=False, risk_changed=False), category="unsupported")
    return Candidate(site, mutant, d,
                     frozenset({Violation("R-RATIONALE", site.object_id, site.field)}))
