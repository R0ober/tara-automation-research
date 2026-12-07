"""Quota sampling of single cases per split (ADR 0002).

A split with a quota keeps at most that many single cases of each defect
category (C contradiction, U unsupported, I infeasible), over all its
systems. Within a category the sample takes the operators in turn, in config
order, so a plentiful operator such as C1a does not crowd out the others;
within an operator it takes the (system, scenario) strata in turn.

A near-duplicate is a second case of the same operator on the same field of
the same scenario, at another step or row (for example C1a on two steps'
target_interface in one tree). For C7 it is a second case on the same
attack step, whatever the factor. Near-duplicates never fill the quota: before
sampling, one case per near-duplicate key is kept, chosen by the seeded
shuffle. With too few cases left the category gets fewer than its quota,
and the record says so.

The clean-or-benign quota is filled outside this module: each split holds
one clean case per system, and run_config adds benign cases (benign.py) up
to the rest of the quota.

The same pool, quota, operators, seed and split give the same sample.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from .write import Case

CATEGORY = {"contradiction": "C", "unsupported": "U", "infeasible": "I"}
QUOTA_KEYS = ("C", "U", "I", "clean_or_benign")


@dataclass(frozen=True)
class Sample:
    selected: list[tuple[str, Case]]  # (system, case), in pool order
    record: dict  # for the manifest


def sample_rng(seed: int, split: str) -> random.Random:
    return random.Random(f"sample:{seed}:{split}")


def category(case: Case) -> str:
    return CATEGORY[case.candidate.defect.category]


def near_key(system: str, case: Case) -> tuple[str, str, str, str]:
    """C7 counts per step, not per factor: its sites on one step change
    labels that the same sentence of one scoring_basis states."""
    site = case.candidate.site
    if site.operator == "C7":
        return (system, site.scenario_id, site.operator, site.object_id)
    return (system, site.scenario_id, site.operator, site.field)


def _round_robin(queues: list[list]) -> list:
    """Items of the queues, one from each queue in turn."""
    out = []
    queues = [list(q) for q in queues]
    while any(queues):
        for q in queues:
            if q:
                out.append(q.pop(0))
    return out


def sample(pool: list[tuple[str, Case]], quota: dict[str, int], operators: list[str],
           seed: int, split: str, clean: int,
           hand: list[tuple[str, Case]] = ()) -> Sample:
    """Pick the single cases of one split. `pool` holds (system, case) pairs
    of generated single cases; `clean` is the number of clean cases in the
    split. `hand` holds the cases of hand-written patches (patches.py); their
    operators must be in `operators`. They are shuffled apart from the pool
    and come after it, so adding a patch never changes which generated cases
    the shuffle keeps; a patch takes a quota place only by its operator's
    turn in the round robin."""
    rng = sample_rng(seed, split)
    order = sorted(pool, key=lambda p: (p[0], p[1].case_id))
    rng.shuffle(order)
    extra = sorted(hand, key=lambda p: (p[0], p[1].case_id))
    random.Random(f"sample-hand:{seed}:{split}").shuffle(extra)
    order += extra
    pool = [*pool, *hand]

    kept, seen, near = [], set(), 0
    hand_ids = {c.case_id for _, c in hand}
    for system, case in order:
        key = near_key(system, case)
        if case.case_id in hand_ids:
            # A patch names its own step: two patches on one field of two steps
            # are different defects.
            key = (*key, case.candidate.site.object_id)
        if key in seen:
            near += 1
            continue
        seen.add(key)
        kept.append((system, case))

    chosen: list[tuple[str, Case]] = []
    available, selected = {}, {}
    for cat in ("C", "U", "I"):
        mine = [p for p in kept if category(p[1]) == cat]
        available[cat] = len(mine)
        queues = []
        for op in operators:
            strata: dict[tuple[str, str], list] = {}
            for system, case in mine:
                if case.candidate.site.operator == op:
                    strata.setdefault((system, case.candidate.site.scenario_id), []).append(
                        (system, case))
            queues.append(_round_robin([strata[k] for k in sorted(strata)]))
        picked = _round_robin(queues)[:quota[cat]]
        selected[cat] = len(picked)
        chosen += picked

    available["clean_or_benign"] = selected["clean_or_benign"] = clean
    ids = {c.case_id for _, c in chosen}
    selected_pairs = [p for p in sorted(pool, key=lambda p: (p[0], p[1].case_id))
                      if p[1].case_id in ids]
    by_operator = {op: sum(1 for _, c in selected_pairs if c.candidate.site.operator == op)
                   for op in operators}
    record = {
        "quota": {k: quota[k] for k in QUOTA_KEYS},
        "pool": len(pool),
        "near_duplicates": near,
        "available": {k: available[k] for k in QUOTA_KEYS},
        "selected": {k: selected[k] for k in QUOTA_KEYS},
        "by_operator": by_operator,
    }
    return Sample(selected_pairs, record)


def shortfalls(record: dict) -> list[str]:
    """Kinds whose selected count is below the quota, as messages."""
    return [f"{k}: {record['selected'][k]} of {record['quota'][k]}"
            for k in QUOTA_KEYS if record["selected"][k] < record["quota"][k]]
