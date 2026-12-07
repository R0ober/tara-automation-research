"""U6: a residual feasibility or residual risk is stated although no
measure is verified (residual_risk_status still says the residual risk is
not assessed).

The treatment and the summary row are filled together, as an author who
states a residual value would, so the summary still agrees with the
treatment and only the unsupported residual values are new:

    feasibility  target_residual_feasibility and summary residual_feasibility
    risk         target_residual_risk_value, target_residual_risk_level and
                 summary residual_risk

The new feasibility is a band below the inherent one if there is one, and
the new risk a value below the inherent one, as a measure would claim.
"""

from __future__ import annotations

import random

from ...contract import Effect, Evidence, Location
from ..sites import TREATMENT, Site
from ..validate import Violation
from .base import SUMMARY, Candidate, Context, Skip, bands, defect, mutate, risk_max, scenario_of

FEASIBILITY = f"{TREATMENT}.target_residual_feasibility"
RISK = f"{TREATMENT}.target_residual_risk_value"


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    s = scenario_of(ctx, site)
    rd = s["risk_determination"]
    ts = site.scenario_id
    rows = [i for i, r in enumerate(ctx.tara[SUMMARY]) if r["threat_scenario_id"] == ts]
    if len(rows) != 1:
        return Skip(site, "the scenario has no single summary row")
    tp, rp = site.pointer[:-1], (SUMMARY, rows[0])
    if site.field == FEASIBILITY:
        order = bands(ctx.methodology["feasibility_mapping"])
        inherent = rd.get("aggregated_attack_feasibility")
        lower = order[order.index(inherent) + 1:] if inherent in order else []
        choices = lower or [b for b in order if b != inherent]
        if not choices:
            return Skip(site, "the feasibility mapping has no other band")
        new = rng.choice(choices)
        changes = [(site.pointer, new), ((*rp, "residual_feasibility"), new)]
        fields = [FEASIBILITY, f"{SUMMARY}.residual_feasibility"]
    elif site.field == RISK:
        top = risk_max(ctx.methodology["risk_matrix"])
        inherent = rd.get("inherent_risk_value")
        lower = list(range(1, inherent)) if isinstance(inherent, int) else []
        choices = lower or [v for v in range(1, top + 1) if v != inherent]
        new = rng.choice(choices)
        level = f"{new} / {top}"
        changes = [(site.pointer, new), ((*tp, "target_residual_risk_level"), level),
                   ((*rp, "residual_risk"), level)]
        fields = [RISK, f"{TREATMENT}.target_residual_risk_level", f"{SUMMARY}.residual_risk"]
    else:
        return Skip(site, f"no U6 rule for field {site.field!r}")
    mutant, edits = mutate(ctx.tara, changes)
    evidence = [Evidence("tara", ts, site.field, str(new))]
    status = (s.get(TREATMENT) or {}).get("residual_risk_status")
    if isinstance(status, str) and status:
        evidence.append(Evidence("tara", ts, f"{TREATMENT}.residual_risk_status", status))
    d = defect(site, operator="U6", origin="synthetic", edits=edits, evidence=evidence,
               effect=Effect(band_changed=False, risk_changed=False), category="unsupported",
               accepted=[Location(ts, ts, f) for f in fields[1:]])
    return Candidate(site, mutant, d,
                     frozenset(Violation("R-RESIDUAL", ts, f) for f in fields))
