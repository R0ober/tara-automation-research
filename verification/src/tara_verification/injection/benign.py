"""Benign cases (B3): a consistent re-estimation of an attack step, no defect.

A benign case changes a TARA without making it wrong, so a reviewer that
reports every change as a defect loses precision on it. Its label has
case_type "benign" and no defects; its edits are recorded in the manifest.

The score-benign kind changes factor labels of one scored step and rewrites
the words of its scoring_basis that state those factors, from the phrase
table below, so the rationale still matches. propagate.py recomputes the
scores. Only changes whose propagation stays inside the step's own
attack_potential are kept: two labels whose score changes cancel out, or one
label on a step that is not the lowest of its tree. Otherwise the root score,
risk and the risk rationale, which states the numbers in prose, would change
too and the rationale would no longer fit.

The phrase table lists, per scored step, only factors whose estimate the
scoring_basis states in its own words. Labels the text or the item definition rules out are not listed either:
a layman or public knowledge for a step that needs calibration or internal
report access, and bespoke equipment where the item names an unlocked debug
header (an off-the-shelf debugger). Factors left out entirely:
- window_of_opportunity: its estimate rests on access facts of the item
  definition and the technical detail ("requires physical access"), so a new
  window could contradict them.
- the factors of AT-BRK-02-B2 that AT-BRK-03-B2 reuses ("the workshop access,
  service knowledge and equipment assumptions from TS-BRK-02").
- AT-BRK-03-B1 and AT-BRK-03-B2, whose bases refer to other estimates
  instead of stating their own.

Wording-only benign cases (a paraphrase with the same meaning) are written
by hand as patches (patches.py) and join the same pool.
"""

from __future__ import annotations

import itertools
import random
from dataclasses import dataclass

from ..contract import Edit
from .load import Inputs, canonical
from .operators.base import mutate
from .pointer import Pointer
from .propagate import SCENARIOS, PropagationError, propagate
from .validate import check_case
from .write import Case, Rejected, case_id_of

OPERATOR = "benign"
FIELD = "attack_potential"

# node_id -> factor -> label -> the words that state that label in its
# scoring_basis. Only labels the step's own text and the item definition make
# plausible are listed (see the module docstring).
PHRASES: dict[str, dict[str, dict[str, str]]] = {
    "AT-BRK-01-B3": {
        "elapsed_time": {"<=1d": "up to one day", "<=1w": "up to one week",
                         "<=1m": "up to one month"},
        "specialist_expertise": {"Proficient": "proficient personnel",
                                 "Expert": "expert personnel"},
        "knowledge_of_item": {"Restricted": "restricted calibration knowledge",
                              "Confidential": "confidential calibration knowledge"},
        "equipment": {"Standard": "standard equipment",
                      "Specialized": "specialized equipment"},
    },
    "AT-BRK-02-B2": {
        "elapsed_time": {"<=1d": "up to one day", "<=1w": "up to one week"},
        "specialist_expertise": {"Proficient": "a proficient diagnostic user",
                                 "Expert": "an expert diagnostic user"},
    },
    "AT-OTA-03-B1": {
        "elapsed_time": {"<=1d": "at most a day", "<=1w": "at most a week"},
        "knowledge_of_item": {"Restricted": "report knowledge is restricted",
                              "Confidential": "report knowledge is confidential"},
    },
}


@dataclass(frozen=True)
class Benign:
    system: str
    scenario_id: str
    object_id: str  # the attack step (a patch: the object of its first edit)
    labels: tuple[tuple[str, str], ...]  # (factor, new label); () for a patch
    edits: tuple[Edit, ...]
    case: Case
    patch_id: str | None = None  # a wording-only benign patch (patches.py)

    def record(self, split: str) -> dict:
        out = {"case_id": self.case.case_id, "system": self.system, "split": split,
               "scenario_id": self.scenario_id, "object_id": self.object_id,
               "labels": dict(self.labels),
               "edits": [{"path": e.path, "before": e.before, "after": e.after}
                         for e in self.edits]}
        if self.patch_id is not None:
            out["patch_id"] = self.patch_id
        return out


@dataclass(frozen=True)
class BenignResult:
    cases: list[Benign]  # validated, one per content
    rejected: list[Rejected]
    counts: dict[str, int]  # generated, rejected, duplicates, accepted


def _steps(tara: dict, scenarios: list[str]):
    """(scenario_id, pointer, node) of the scored steps in the phrase table."""
    for i, s in enumerate(tara[SCENARIOS]):
        if s["threat_scenario_id"] not in scenarios:
            continue

        def walk(ptr: Pointer, node: dict):
            yield ptr, node
            for j, c in enumerate(node.get("children") or []):
                yield from walk((*ptr, "children", j), c)

        for ptr, node in walk((SCENARIOS, i, "attack_tree"), s["attack_tree"]):
            if node.get("node_id") in PHRASES and isinstance(node.get("attack_potential"), dict):
                yield s["threat_scenario_id"], ptr, node


def _label_sets(node: dict, factors: dict) -> list[tuple[tuple[str, str], ...]]:
    """Single label changes, and pairs on two factors whose score changes cancel."""
    ap = node["attack_potential"]
    usable = {f: phrases for f, phrases in PHRASES[node["node_id"]].items()
              if ap[f]["label"] in phrases}
    singles = [((f, label),) for f in sorted(usable) for label in factors[f]
               if label != ap[f]["label"] and label in usable[f]]
    pairs = []
    for f1, f2 in itertools.combinations(sorted(usable), 2):
        for l1, l2 in itertools.product(factors[f1], factors[f2]):
            if l1 == ap[f1]["label"] or l2 == ap[f2]["label"] \
                    or l1 not in usable[f1] or l2 not in usable[f2]:
                continue
            if factors[f1][l1] - factors[f1][ap[f1]["label"]] \
                    + factors[f2][l2] - factors[f2][ap[f2]["label"]] == 0:
                pairs.append(((f1, l1), (f2, l2)))
    return singles + pairs


def _basis(node: dict, labels) -> str | None:
    """The scoring_basis with the stated factors reworded, or None if a
    phrase does not occur exactly once."""
    text = node["scoring_basis"]
    for f, label in labels:
        old = PHRASES[node["node_id"]][f][node["attack_potential"][f]["label"]]
        if text.count(old) != 1:
            return None
        text = text.replace(old, PHRASES[node["node_id"]][f][label])
    return text


def benign_cases(inputs: Inputs, scenarios: list[str]) -> BenignResult:
    """Every validated score-benign case of the given scenarios."""
    tara = inputs.tara
    factors = tara["tara_metadata"]["methodology"]["attack_potential_parameters"]
    counts = dict.fromkeys(("generated", "rejected", "duplicates", "accepted"), 0)
    out: dict[str, Benign] = {}
    rejected: list[Rejected] = []
    for ts, ptr, node in _steps(tara, scenarios):
        for labels in _label_sets(node, factors):
            basis = _basis(node, labels)
            if basis is None:
                continue
            ap = (*ptr, "attack_potential")
            sources = [((*ap, f, "label"), label) for f, label in labels]
            try:
                changes = propagate(tara, sources)
            except PropagationError:
                continue
            if any(p[:len(ap)] != ap for p, _ in changes):
                continue  # the change reaches beyond the step
            counts["generated"] += 1
            mutant, edits = mutate(tara, [*changes, ((*ptr, "scoring_basis"), basis)])
            problems = check_case(tara, mutant, inputs.item, [], set(), inputs.spec_text,
                                  benign_edits=edits)
            if problems:
                counts["rejected"] += 1
                rejected.append(Rejected(OPERATOR, ts, node["node_id"], FIELD, "validate",
                                         tuple(problems)))
                continue
            text = canonical(mutant)
            cid = case_id_of(text)
            if cid in out:
                counts["duplicates"] += 1
                continue
            counts["accepted"] += 1
            out[cid] = Benign(inputs.system, ts, node["node_id"], labels, edits,
                              Case(cid, text, None, benign=edits))
    return BenignResult(sorted(out.values(), key=lambda b: b.case.case_id), rejected, counts)


def pick(pool: list[Benign], n: int, seed: int, split: str,
         hand: list[Benign] = ()) -> tuple[list[Benign], int]:
    """Up to n benign cases, one per (system, scenario) as for near-duplicates
    (ADR 0002), the scenarios taken in a seeded order. Also returns the number
    of near-duplicates dropped. Benign patches (`hand`) are shuffled apart and
    come after the generated cases, so adding one never changes which
    generated cases are picked."""
    rng = random.Random(f"benign:{seed}:{split}")
    order = sorted(pool, key=lambda b: (b.system, b.case.case_id))
    rng.shuffle(order)
    extra = sorted(hand, key=lambda b: (b.system, b.case.case_id))
    random.Random(f"benign-hand:{seed}:{split}").shuffle(extra)
    order += extra
    pool = [*pool, *hand]
    kept, seen = [], set()
    for b in order:
        key = (b.system, b.scenario_id)
        if key not in seen:
            seen.add(key)
            kept.append(b)
    return kept[:max(n, 0)], len(pool) - len(kept)

