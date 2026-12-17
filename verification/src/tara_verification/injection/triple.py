"""Triple cases: three validated single defects of one system in one TARA.

A triple takes the edits of three accepted single cases, applies all of them
to the baseline, and is validated like any case: the new violations must be
exactly the union of the three expected sets, and every edit, location and
piece of evidence must still hold. Its defects are numbered d1, d2, d3.

The three defects sit on three different objects, never share an edited
path, a location or an expected violation, and at most one of them per
scenario is a score-chain defect (C3, C4, or a C5 critical path), so the
effect and the expected violations each one records alone still hold
together. They come from as many different scenarios as the split has, up
to three: the ADR 0002 splits hold at most two scenarios of a system, so a
triple there spreads over both. Only M-tier single cases are used, each in
at most one triple. Without a quota the singles stay in the dataset as
well; a split with a quota (sample.py) builds its triples from the singles
the sample left out, so no defect is both a single case and part of a
triple.
"""

from __future__ import annotations

import copy
import itertools
import random
from dataclasses import dataclass, replace

from .load import Inputs, canonical
from .pointer import from_rfc6901, set_at
from .sites import PATH
from .validate import check_case
from .write import Case, Rejected, case_id_of

TRIPLE_SIZE = 3
ATTEMPTS = 200  # random draws per requested triple before giving up


@dataclass(frozen=True)
class TripleResult:
    cases: list[Case]
    rejected: list[Rejected]  # combinations that failed validation
    counts: dict[str, int]  # requested, generated, rejected, accepted


def triple_rng(seed: int, split: str, system: str) -> random.Random:
    return random.Random(f"triple:{seed}:{split}:{system}")


SCORE_CHAIN = ("C3", "C4")  # operators whose effect depends on the other scores


def _score_chain(case: Case) -> bool:
    """A C3 or C4 defect, or a C5 critical-path defect: whether its R-PATH
    holds depends on the scores of its tree."""
    site = case.candidate.site
    return site.operator in SCORE_CHAIN or (site.operator == "C5" and site.field == PATH)


def _compatible(group: list[Case]) -> bool:
    """Three defects that cannot interfere: different objects, no shared
    edited path, no location of one defect among the locations of another,
    no violation expected by two of them, and at most one score-chain defect
    (C3, C4, a C5 critical path) per scenario, so each defect's effect (band_changed,
    risk_changed), computed alone, still holds in the triple."""
    defects = [c.candidate.defect for c in group]
    objects = {d.location.object_id for d in defects}
    paths = [e.path for d in defects for e in d.edits]
    if len(objects) != len(group) or len(set(paths)) != len(paths):
        return False
    for i, a in enumerate(group):
        for b in group[i + 1:]:
            if a.candidate.expected & b.candidate.expected:
                return False
            la = {a.candidate.defect.location, *a.candidate.defect.accepted_locations}
            lb = {b.candidate.defect.location, *b.candidate.defect.accepted_locations}
            if la & lb:
                return False
    chain = [c.candidate.site.scenario_id for c in group if _score_chain(c)]
    return len(chain) == len(set(chain))


def _plans(by_scenario: dict[str, list[Case]], width: int) -> list[list[str]]:
    """Every feasible assignment of the three picks to `width` different
    scenarios, in a fixed order: each chosen scenario gets one pick, the
    remaining picks go to chosen scenarios with cases left."""
    scenarios = sorted(by_scenario)
    plans = []
    for chosen in itertools.combinations(scenarios, width):
        extra = TRIPLE_SIZE - width
        for repeats in itertools.combinations_with_replacement(chosen, extra):
            plan = sorted([*chosen, *repeats])
            if all(len(by_scenario[ts]) >= plan.count(ts) for ts in chosen):
                plans.append(plan)
    return plans


def _draw(rng: random.Random, pool: list[Case], width: int) -> list[Case] | None:
    """Three cases from `width` different scenarios, or None if no plan is
    feasible with the cases left (then no later draw can succeed either)."""
    by_scenario: dict[str, list[Case]] = {}
    for c in pool:
        by_scenario.setdefault(c.candidate.site.scenario_id, []).append(c)
    plans = _plans(by_scenario, width)
    if not plans:
        return None
    group: list[Case] = []
    for ts in rng.choice(plans):
        group.append(rng.choice([c for c in by_scenario[ts] if c not in group]))
    return group


def compose(inputs: Inputs, group: list[Case]):
    """Mutant, renumbered defects and expected violations of a triple."""
    mutant = copy.deepcopy(inputs.tara)
    defects = []
    expected = set()
    for i, case in enumerate(group, 1):
        d = case.candidate.defect
        for e in d.edits:
            set_at(mutant, from_rfc6901(e.path, inputs.tara), copy.deepcopy(e.after))
        defects.append(replace(d, defect_id=f"d{i}"))
        expected |= set(case.candidate.expected)
    return mutant, tuple(defects), expected


def make_triples(inputs: Inputs, singles: list[Case], n: int, seed: int,
                 split: str) -> TripleResult:
    """Up to n validated triples from the accepted single cases."""

    counts = {"requested": n, "generated": 0, "rejected": 0, "accepted": 0}
    if n <= 0:
        return TripleResult([], [], counts)
    rng = triple_rng(seed, split, inputs.system)
    # Only M-tier defects: an S or L defect may change the scores the others
    # depend on, and v1 triples test M defects only.
    pool = sorted((c for c in singles if c.candidate.defect.tier == "M"),
                  key=lambda c: c.case_id)
    width = min(TRIPLE_SIZE, len({c.candidate.site.scenario_id for c in pool}))
    cases: list[Case] = []
    rejected: list[Rejected] = []
    tried: set[tuple[str, ...]] = set()
    for _ in range(n):
        for _ in range(ATTEMPTS):
            group = _draw(rng, pool, width) if width else None
            if group is None:
                break
            key = tuple(sorted(c.case_id for c in group))
            if key in tried or not _compatible(group):
                continue
            tried.add(key)
            counts["generated"] += 1
            mutant, defects, expected = compose(inputs, group)
            problems = check_case(inputs.tara, mutant, inputs.item, list(defects), expected,
                                  inputs.spec_text)
            if problems:
                counts["rejected"] += 1
                rejected.append(_rejected(group, problems))
                continue
            text = canonical(mutant)
            cases.append(Case(case_id_of(text), text, None, defects))
            counts["accepted"] += 1
            pool = [c for c in pool if c not in group]
            break
        else:
            continue
        if group is None:
            break
    return TripleResult(cases, rejected, counts)


def _rejected(group: list[Case], problems: list[str]) -> Rejected:
    sites = [c.candidate.site for c in group]
    return Rejected("triple", ",".join(s.scenario_id for s in sites),
                    ",".join(s.object_id for s in sites), ",".join(s.field for s in sites),
                    "validate", (f"singles {', '.join(c.case_id for c in group)}", *problems))

