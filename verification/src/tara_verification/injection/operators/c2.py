"""C2: a TARA-internal reference names an object of another scenario.

Two kinds of site: an entry of the critical attack path below the root is
replaced by a node of another attack tree, or a goal or requirement ID in the
summary treatment decision is replaced by one of another scenario.
"""

from __future__ import annotations

import random
import re

from ...contract import Effect, Evidence
from ..index import iter_nodes
from ..pointer import get_at
from ..sites import PATH, Site
from ..validate import Violation
from .base import SUMMARY, Candidate, Context, Skip, defect, mutate, scenario_of

NO_EFFECT = Effect(band_changed=False, risk_changed=False)
DECISION = f"{SUMMARY}.treatment_decision"
# Goal and requirement IDs in a treatment decision (independent of validate.py).
_ID_RE = re.compile(r"\b(?:CG|CSR)-[A-Z0-9]+(?:[-.][A-Z0-9]+)*")


def expected_violations(site: Site) -> frozenset[Violation]:
    """Hand-written; see the expected-violation table in ADR 0001."""
    return frozenset({Violation("R-SCOPE", site.object_id, site.field)})


def apply(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    if site.field == PATH:
        return _path(ctx, site, rng)
    if site.field == DECISION:
        return _decision(ctx, site, rng)
    return Skip(site, f"no C2 rule for field {site.field!r}")


def _suffix(id_: str) -> str:
    """The part after the scenario number: AT-BRK-01-B3 -> B3, CSR-BRK-03.1 -> .1."""
    m = re.match(r"^.*?-\d+(?P<rest>.*)$", id_)
    return m["rest"] if m else ""


def _pick(rng: random.Random, value: str, others: list[str]) -> str | None:
    """Another scenario's ID with the same suffix if there is one, else any."""
    same = [o for o in others if _suffix(o) == _suffix(value)]
    pool = same or others
    return rng.choice(pool) if pool else None


def _path(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    s = scenario_of(ctx, site)
    path = s["attack_tree"][PATH]
    value = get_at(ctx.tara, site.pointer)
    foreign = sorted(n["node_id"]
                     for o in ctx.tara["threat_scenarios_and_attack_trees"] if o is not s
                     for n in iter_nodes(o["attack_tree"]) if n["node_id"] not in path)
    new = _pick(rng, value, foreign)
    if new is None:
        return Skip(site, "no node of another attack tree")
    mutant, edits = mutate(ctx.tara, [(site.pointer, new)])
    d = defect(site, operator="C2", origin="synthetic", edits=edits, effect=NO_EFFECT,
               evidence=[Evidence("tara", site.object_id, PATH, new),
                         Evidence("tara", new, "node_id", new)])
    return Candidate(site, mutant, d, expected_violations(site))


def _decision(ctx: Context, site: Site, rng: random.Random) -> Candidate | Skip:
    s = scenario_of(ctx, site)
    text = get_at(ctx.tara, site.pointer)
    treatment = s.get("proposed_risk_treatment") or {}
    own = {"goal": [g["goal_id"] for g in treatment.get("cybersecurity_goals") or []],
           "requirement": [r["requirement_id"]
                           for r in treatment.get("cybersecurity_requirements") or []]}
    matches = [(m, kind) for m in _ID_RE.finditer(text)
               for kind, ids in own.items() if m.group(0) in ids]
    if not matches:
        return Skip(site, "the treatment decision names no goal or requirement of its scenario")
    m, kind = rng.choice(matches)
    key = {"goal": ("cybersecurity_goals", "goal_id"),
           "requirement": ("cybersecurity_requirements", "requirement_id")}[kind]
    others = sorted(x[key[1]]
                    for o in ctx.tara["threat_scenarios_and_attack_trees"] if o is not s
                    for x in (o.get("proposed_risk_treatment") or {}).get(key[0]) or []
                    if x[key[1]] not in text)
    new = _pick(rng, m.group(0), others)
    if new is None:
        return Skip(site, f"no {kind} of another scenario")
    decision = text[:m.start()] + new + text[m.end():]
    mutant, edits = mutate(ctx.tara, [(site.pointer, decision)])
    # The whole decision: ADR 0001 lets a quote be part of a string only in prose.
    d = defect(site, operator="C2", origin="synthetic", edits=edits, effect=NO_EFFECT,
               evidence=[Evidence("tara", site.scenario_id, DECISION, decision),
                         Evidence("tara", new, key[1], new)])
    return Candidate(site, mutant, d, expected_violations(site))
