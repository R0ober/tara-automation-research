"""One module per injection operator.

Each operator deep-copies the baseline, edits one site, and returns a
Candidate with a hand-written expected violation set, or a Skip with a
reason. Operators never call validate.violations().
"""

from __future__ import annotations

from ..sites import Site
from . import c1, c2, c3, c4, c5, c6, c7, i1, u1, u6
from .base import Candidate, Context, Skip, make_context, site_rng

APPLY = {
    "C1a": c1.apply_c1a,
    "C1b": c1.apply_c1b,
    "C2": c2.apply,
    "C3": c3.apply,
    "C4": c4.apply,
    "C5": c5.apply,
    "C6": c6.apply,
    "C7": c7.apply,
    "U1": u1.apply,
    "U6": u6.apply,
    "I1": i1.apply,
}


def apply(ctx: Context, site: Site, seed: int) -> Candidate | Skip:
    return APPLY[site.operator](ctx, site, site_rng(seed, site))


__all__ = ["APPLY", "Candidate", "Context", "Skip", "apply", "make_context", "site_rng"]
