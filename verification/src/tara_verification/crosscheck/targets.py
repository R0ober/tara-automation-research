"""Which cases of a dataset the cross-check covers, and what each must match.

In scope:
- a case with a defect of tier S or L whose operator is not C7: the cases
  of hand-written patches and of the I2/I3 entries of templates.py. The
  label of a C7 case follows from code and the phrase table in stated.py,
  so it needs no annotator.
- a benign case made from a hand-written patch (its manifest record has a
  patch_id). Score-only benign cases follow the phrase table in benign.py.

M-tier defects are out of scope: the validator guarantees their labels.

Each in-scope case may hold one defect only (triples are M only). A case
with an S or L defect next to any other defect is an error, so that the
rule "every defect must match" never has to be decided silently.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..contract import Defect, Label, check_label
from ..review.layout import TARA_FILE, case_dir

TIERS = ("S", "L")
EXCLUDED_OPERATORS = ("C7",)
# The nearest object with its own ID: the same convention as finding locations.
# A scenario ID counts only on an element of the two top-level scenario lists,
# so a reference such as {"threat_scenario_id": ...} inside a node is ignored.
ID_KEYS = ("node_id", "requirement_id", "goal_id")
SCENARIO_LISTS = ("threat_scenarios_and_attack_trees", "traceability_and_risk_summary")


class CrosscheckError(ValueError):
    """The cross-check cannot run on this input."""


@dataclass(frozen=True)
class Target:
    case_id: str
    split: str
    system: str
    case_type: str
    defect: Defect | None  # None for a benign case
    edited_objects: tuple[str, ...] = ()  # benign: object IDs its edits touch
    source: dict = field(default_factory=dict)  # patch_id, or operator and location

    @property
    def kind(self) -> str:
        return "benign" if self.defect is None else "defect"


def read_json(path: Path):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CrosscheckError(f"cannot read {path}: {exc}") from exc


def unescape(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def object_of(tara: dict, pointer: str) -> str:
    """ID of the nearest object with its own ID on a JSON pointer path, or
    "tara_metadata"; rows of the summary table give their scenario ID."""
    if not pointer.startswith("/"):
        raise CrosscheckError(f"not a JSON pointer: {pointer!r}")
    node, found = tara, None
    tokens = [unescape(raw) for raw in pointer[1:].split("/")]
    for depth, token in enumerate(tokens):
        try:
            node = node[int(token)] if isinstance(node, list) else node[token]
        except (KeyError, IndexError, ValueError, TypeError):
            raise CrosscheckError(f"pointer {pointer} does not resolve") from None
        if depth == 0 and token == "tara_metadata":
            found = "tara_metadata"
        if not isinstance(node, dict):
            continue
        if depth == 1 and tokens[0] in SCENARIO_LISTS:
            found = node.get("threat_scenario_id", found)
        elif found != "tara_metadata":
            found = next((node[k] for k in ID_KEYS if isinstance(node.get(k), str)), found)
    if found is None:
        raise CrosscheckError(f"pointer {pointer} is not inside an object with an ID")
    return found


def select(dataset: Path) -> list[Target]:
    """The in-scope cases of a dataset, sorted by case ID."""
    dataset = Path(dataset)
    manifest = read_json(dataset / "manifest.json")
    # Hand-written patches and I2/I3 template entries name their source.
    patch_of = {r["case_id"]: r["patch_id"]
                for r in [*(manifest.get("patches") or {}).get("files", []),
                          *(manifest.get("templates") or {}).get("entries", [])]
                if r.get("case_id") and r.get("selected")}
    benign = {r["case_id"]: r for r in manifest.get("benign_cases", [])}
    labels_dir = dataset / "labels"
    if not labels_dir.is_dir():
        raise CrosscheckError(f"{dataset} has no labels/ directory")
    out = []
    for path in sorted(labels_dir.glob("*.json")):
        label = Label.from_dict(read_json(path))
        problems = check_label(label)
        if problems:
            raise CrosscheckError(f"label {label.case_id}: {problems}")
        scoped = [d for d in label.defects
                  if d.tier in TIERS and d.operator not in EXCLUDED_OPERATORS]
        system = label.base.system
        if scoped:
            if len(label.defects) != 1:
                raise CrosscheckError(
                    f"{label.case_id}: the cross-check needs one S or L defect per case, "
                    f"found {len(label.defects)} defects")
            (d,) = scoped
            source = ({"patch_id": patch_of[label.case_id]} if label.case_id in patch_of
                      else {"operator": d.operator, "object_id": d.location.object_id,
                            "field": d.location.field})
            out.append(Target(label.case_id, label.split, system, label.case_type, d,
                              source=source))
        elif label.case_type == "benign" and benign.get(label.case_id, {}).get("patch_id"):
            record = benign[label.case_id]
            tara = read_json(case_dir(dataset / label.split, label.case_id) / TARA_FILE)
            edited = tuple(sorted({object_of(tara, e["path"]) for e in record["edits"]}))
            out.append(Target(label.case_id, label.split, system, label.case_type, None,
                              edited, {"patch_id": record["patch_id"]}))
    return out
