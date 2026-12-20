"""Hand-written patches (H operators and wording-only benign cases).

A patch is a JSON file that the author writes without code. The script
applies it to the baseline TARA and validates the case like any other:

    {
      "patch_id": "U3-BRK-04-seed-retry",
      "system": "bbw",
      "operator": "U3",
      "tier": "L",
      "origin": "historical",
      "policy": "local",
      "scenario_id": "TS-BRK-04",
      "location": {"object_id": "AT-BRK-04-B1", "field": "technical_detail"},
      "accepted_locations": [],
      "effect": {"band_changed": false, "risk_changed": false},
      "edits": [
        {"object_id": "AT-BRK-04-B1", "field": "technical_detail",
         "replace": [{"old": "The key algorithm and retry policy are unspecified.",
                      "new": "The EBCM sets no retry limit."}]}
      ],
      "evidence": [
        {"document": "item_definition", "object_id": "COMP-EBCM",
         "field": "diagnostic_programming.security_access_retry_policy",
         "quote": "Not specified"}
      ]
    }

The file name is "<patch_id>.json". Keys starting with "_" are comments.
The defect category follows from the operator (C contradiction, U
unsupported, I infeasible). Hand patches are L tier: they add no M violation,
and check_case() rejects one that does.

An edit names an object of the patch's scenario (the scenario, an attack
tree node, a goal or a requirement) and a dotted field. A field starting
with "traceability_and_risk_summary" is the scenario's summary row. An edit
with an optional "scenario_id" of another scenario edits an object of that
scenario instead: other scenarios may state in prose that the injected path
does not exist, and such a sentence would turn the case into a
contradiction, so the patch deletes or rewrites it. One field outside every
scenario may be edited: object_id "tara_metadata", field
"assessment_status", and only when its baseline text names the patch's
scenario (a U2 patch that closes an open scenario must also stop the status
from calling it open). Fields outside the patch's scenario cannot be a label
location. Each edit takes exactly one form:

- "before" and "after": the whole value. "before" must equal the baseline.
- "replace": a list of {"old", "new"} on a string. Each "old" must occur
  exactly once in the text at that point; "new": "" deletes it.
- "insert": {"at": index, "value": ...} on a list, for a new attack step.

A wording-only benign patch has "operator": "benign" and only patch_id,
system, scenario_id and edits: a paraphrase with the same meaning.

A patch that fails to apply or to validate stops the run with every
problem listed: a hand patch is never dropped silently. `python -m
tara_verification.injection.patches --dir DIR` checks the patches of a
directory against the development baseline while the author writes them.

This module never reads the labels of other cases and never calls a model.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..contract import Defect, Edit, Effect, Evidence, Location
from .benign import Benign
from .load import BASELINE_REV, InputError, Inputs, canonical, load_inputs, pinned_hashes
from .operators.base import Candidate
from .pointer import Pointer, get_at, to_rfc6901
from .sites import Site
from .validate import check_case
from .write import Case, case_id_of

SCENARIOS = "threat_scenarios_and_attack_trees"
SUMMARY = "traceability_and_risk_summary"
METADATA = "tara_metadata"
METADATA_FIELDS = ("assessment_status",)
TREATMENT = "proposed_risk_treatment"
# The H operators of the defect-injection plan (section 4). I2 and I3 come
# from the entries of templates.py instead, which apply_patch also takes.
CATEGORY = {"C8": "contradiction", "U2": "unsupported", "U3": "unsupported",
            "U4": "unsupported", "U5": "unsupported", "I4": "infeasible",
            "I5": "infeasible"}
TEMPLATE_CATEGORY = {"I2": "infeasible", "I3": "infeasible"}
OPERATORS = (*CATEGORY, "benign")
# L only: no S-tier rule exists (the I4 structural rule was dropped).
TIERS = ("L",)
DEFECT_KEYS = {"patch_id", "system", "operator", "tier", "origin", "policy", "scenario_id",
               "location", "accepted_locations", "effect", "edits", "evidence"}
BENIGN_KEYS = {"patch_id", "system", "operator", "scenario_id", "edits"}
EDIT_FORMS = ("after", "replace", "insert")


class PatchError(ValueError):
    """A patch cannot be read, applied or validated."""


@dataclass(frozen=True)
class Patch:
    patch_id: str
    file: str  # file name
    sha256: str  # of the file bytes
    data: dict

    @property
    def system(self) -> str:
        return self.data["system"]

    @property
    def scenario_id(self) -> str:
        return self.data["scenario_id"]

    @property
    def operator(self) -> str:
        return self.data["operator"]

    def record(self) -> dict:
        return {"patch_id": self.patch_id, "file": self.file, "sha256": self.sha256,
                "system": self.system, "scenario_id": self.scenario_id,
                "operator": self.operator}


@dataclass(frozen=True)
class Applied:
    """A validated patch case: a single case, or a benign one."""
    patch: Patch
    case: Case
    benign: Benign | None  # set for a benign patch


def _keys(d: dict) -> set[str]:
    return {k for k in d if not k.startswith("_")}


def load_patches(directory: Path) -> list[Patch]:
    """Read every *.json file of a directory, sorted by file name, and check
    its shape. All problems of all files are raised together."""
    directory = Path(directory)
    if not directory.is_dir():
        raise PatchError(f"patch directory {directory} does not exist")
    out, problems = [], []
    for path in sorted(directory.iterdir()):
        if path.name.startswith(".") or path.name == "README.md":
            continue
        if not path.is_file() or path.suffix != ".json":
            problems.append(f"{path.name}: not a patch file (*.json directly in the directory)")
            continue
        raw = path.read_bytes()
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            problems.append(f"{path.name}: cannot read: {exc}")
            continue
        found = _shape(data, path.stem)
        if found:
            problems += [f"{path.name}: {p}" for p in found]
            continue
        out.append(Patch(data["patch_id"], path.name, hashlib.sha256(raw).hexdigest(), data))
    if problems:
        raise PatchError("invalid patches:\n  " + "\n  ".join(problems))
    return out


def _shape(data: Any, stem: str, operators: tuple[str, ...] = OPERATORS) -> list[str]:
    """Problems with the keys and value types of one patch. templates.py
    checks its entries with its own operators."""
    if not isinstance(data, dict):
        return ["the top level must be an object"]
    if data.get("patch_id") != stem:
        return [f"patch_id {data.get('patch_id')!r} must equal the file name {stem!r}"]
    op = data.get("operator")
    if op not in operators:
        return [f"operator {op!r} is not one of {list(operators)}"]
    want = BENIGN_KEYS if op == "benign" else DEFECT_KEYS
    problems = []
    if _keys(data) != want:
        problems.append(f"keys must be {sorted(want)}: missing {sorted(want - _keys(data))}, "
                        f"unknown {sorted(_keys(data) - want)}")
        return problems
    for k in ("system", "scenario_id"):
        if not isinstance(data[k], str) or not data[k]:
            problems.append(f"{k} must be a non-empty string")
    if op != "benign":
        if data["tier"] not in TIERS:
            problems.append(f"tier must be one of {list(TIERS)}; an M defect needs "
                            "hand-written expected violations and is not a patch")
        if data["origin"] not in ("historical", "synthetic"):
            problems.append("origin must be historical or synthetic")
        if data["policy"] not in ("local", "propagated"):
            problems.append("policy must be local or propagated")
        if not _location_ok(data["location"]):
            problems.append("location must be {\"object_id\", \"field\"}")
        acc = data["accepted_locations"]
        if not isinstance(acc, list) or not all(_location_ok(x, scenario=True) for x in acc):
            problems.append("accepted_locations must be a list of "
                            "{\"object_id\", \"field\"[, \"scenario_id\"]}")
        eff = data["effect"]
        if (not isinstance(eff, dict) or _keys(eff) != {"band_changed", "risk_changed"}
                or not all(isinstance(eff[k], bool) for k in _keys(eff))):
            problems.append("effect must be {\"band_changed\": bool, \"risk_changed\": bool}")
        ev = data["evidence"]
        if not isinstance(ev, list) or not ev or not all(isinstance(e, dict) for e in ev):
            problems.append("evidence must be a non-empty list of objects")
    edits = data["edits"]
    if not isinstance(edits, list) or not edits:
        problems.append("edits must be a non-empty list")
    else:
        for i, e in enumerate(edits):
            problems += [f"edits[{i}]: {p}" for p in _edit_shape(e)]
    return problems


def _location_ok(x: Any, scenario: bool = False) -> bool:
    allowed = {"object_id", "field"} | ({"scenario_id"} if scenario else set())
    return (isinstance(x, dict) and {"object_id", "field"} <= _keys(x) <= allowed
            and all(isinstance(x[k], str) and x[k] for k in _keys(x)))


def _edit_shape(e: Any) -> list[str]:
    if not isinstance(e, dict):
        return ["must be an object"]
    forms = [f for f in EDIT_FORMS if f in e]
    if len(forms) != 1:
        return [f"needs exactly one of {list(EDIT_FORMS)}"]
    form = forms[0]
    want = {"object_id", "field", form} | ({"before"} if form == "after" else set())
    if _keys(e) - {"scenario_id"} != want:
        return [f"keys must be {sorted(want)}, and optionally scenario_id"]
    if not all(isinstance(e[k], str) and e[k] for k in ("object_id", "field")):
        return ["object_id and field must be non-empty strings"]
    if "scenario_id" in e and not (isinstance(e["scenario_id"], str) and e["scenario_id"]):
        return ["scenario_id must be a non-empty string"]
    if form == "replace":
        r = e["replace"]
        if (not isinstance(r, list) or not r
                or not all(isinstance(x, dict) and _keys(x) == {"old", "new"}
                           and isinstance(x["old"], str) and x["old"]
                           and isinstance(x["new"], str) for x in r)):
            return ["replace must be a non-empty list of {\"old\": text, \"new\": text}"]
    if form == "insert":
        ins = e["insert"]
        if (not isinstance(ins, dict) or _keys(ins) != {"at", "value"}
                or not isinstance(ins["at"], int) or isinstance(ins["at"], bool)):
            return ["insert must be {\"at\": index, \"value\": ...}"]
    return []


# --- resolve human coordinates to pointers (independent of validate.py) -------

def _scenario_objects(tara: dict, scenario_id: str) -> dict[str, Pointer] | None:
    """Object ID -> pointer, for the scenario and the objects inside it."""
    for i, s in enumerate(tara[SCENARIOS]):
        if s["threat_scenario_id"] != scenario_id:
            continue
        out: dict[str, Pointer] = {scenario_id: (SCENARIOS, i)}

        def walk(ptr: Pointer, node: dict):
            out[node["node_id"]] = ptr
            for j, c in enumerate(node.get("children") or []):
                walk((*ptr, "children", j), c)

        walk((SCENARIOS, i, "attack_tree"), s["attack_tree"])
        treatment = s.get(TREATMENT) or {}
        for key, id_key in (("cybersecurity_goals", "goal_id"),
                            ("cybersecurity_requirements", "requirement_id")):
            for j, x in enumerate(treatment.get(key) or []):
                out[x[id_key]] = (SCENARIOS, i, TREATMENT, key, j)
        return out
    return None


def _pointer(tara: dict, objects: dict[str, Pointer], scenario_id: str, object_id: str,
             field: str) -> Pointer:
    if object_id not in objects:
        raise PatchError(f"object {object_id!r} is not in scenario {scenario_id}")
    ptr, parts = objects[object_id], field.split(".")
    if parts[0] == SUMMARY:
        if object_id != scenario_id:
            raise PatchError(f"a {SUMMARY} field needs the scenario ID as object_id")
        rows = [j for j, r in enumerate(tara.get(SUMMARY) or [])
                if r.get("threat_scenario_id") == scenario_id]
        if len(rows) != 1:
            raise PatchError(f"scenario {scenario_id} has {len(rows)} summary rows")
        ptr, parts = (SUMMARY, rows[0]), parts[1:]
    doc = get_at(tara, ptr)
    for part in parts:
        if not isinstance(doc, dict) or part not in doc:
            raise PatchError(f"{object_id}:{field} does not exist")
        ptr, doc = (*ptr, part), doc[part]
    return ptr


def _metadata_pointer(tara: dict, scenario_id: str, field: str) -> Pointer:
    """The one metadata field a patch may edit, if it names the scenario."""
    if field not in METADATA_FIELDS:
        raise PatchError(f"{METADATA}: only {list(METADATA_FIELDS)} may be edited, not {field!r}")
    value = (tara.get(METADATA) or {}).get(field)
    if not isinstance(value, str):
        raise PatchError(f"{METADATA}:{field} does not exist")
    if scenario_id not in value:
        raise PatchError(f"{METADATA}:{field} does not name {scenario_id}")
    return (METADATA, field)


def _new_value(current: Any, e: dict, where: str) -> Any:
    if "after" in e:
        if e["before"] != current:
            raise PatchError(f"{where}: 'before' does not match the baseline")
        return copy.deepcopy(e["after"])
    if "replace" in e:
        if not isinstance(current, str):
            raise PatchError(f"{where}: replace needs a string field")
        text = current
        for r in e["replace"]:
            n = text.count(r["old"])
            if n != 1:
                raise PatchError(f"{where}: {r['old']!r} occurs {n} times, not once")
            text = text.replace(r["old"], r["new"])
        if text.count("  ") > current.count("  ") or (
                text != text.strip() and current == current.strip()):
            raise PatchError(f"{where}: the replacement leaves a double or edge space; "
                             "include the space next to a deleted sentence in 'old'")
        return text
    if not isinstance(current, list):
        raise PatchError(f"{where}: insert needs a list field")
    at = e["insert"]["at"]
    if not 0 <= at <= len(current):
        raise PatchError(f"{where}: insert index {at} is outside 0..{len(current)}")
    return [*current[:at], copy.deepcopy(e["insert"]["value"]), *current[at:]]


def apply_patch(patch: Patch, inputs: Inputs) -> Applied:
    """Apply and validate one patch on the baseline of its system."""
    if patch.system != inputs.system:
        raise PatchError(f"{patch.file}: system {patch.system!r}, inputs {inputs.system!r}")
    tara, data = inputs.tara, patch.data
    objects = _scenario_objects(tara, patch.scenario_id)
    if objects is None:
        raise PatchError(f"{patch.file}: unknown scenario {patch.scenario_id}")
    mutant = copy.deepcopy(tara)
    edits: list[Edit] = []
    ptrs: list[Pointer] = []
    outside: list[Pointer] = []  # edits of other scenarios: never a location
    try:
        for i, e in enumerate(data["edits"]):
            where = f"edits[{i}] {e['object_id']}:{e['field']}"
            other = e.get("scenario_id", patch.scenario_id)
            if "scenario_id" in e and (other == patch.scenario_id or e["object_id"] == METADATA
                                       or patch.operator == "benign"):
                raise PatchError(f"{where}: scenario_id names another scenario of a defect "
                                 "patch, and only for a scenario object")
            if e["object_id"] == METADATA:
                ptr = _metadata_pointer(tara, patch.scenario_id, e["field"])
            elif other == patch.scenario_id:
                ptr = _pointer(tara, objects, patch.scenario_id, e["object_id"], e["field"])
            else:
                other_objects = _scenario_objects(tara, other)
                if other_objects is None:
                    raise PatchError(f"{where}: unknown scenario {other}")
                ptr = _pointer(tara, other_objects, other, e["object_id"], e["field"])
            for p in ptrs:
                if ptr[:len(p)] == p or p[:len(ptr)] == ptr:
                    raise PatchError(f"{where}: overlaps another edit")
            ptrs.append(ptr)
            if other != patch.scenario_id:
                outside.append(ptr)
            before = get_at(tara, ptr)
            after = _new_value(before, e, where)
            if after == before:
                raise PatchError(f"{where}: the edit changes nothing")
            get_at(mutant, ptr[:-1])[ptr[-1]] = after
            edits.append(Edit(to_rfc6901(ptr), copy.deepcopy(before), copy.deepcopy(after)))
    except PatchError as exc:
        raise PatchError(f"{patch.file}: {exc}") from None

    text = canonical(mutant)
    cid = case_id_of(text)
    first = data["edits"][0]
    if patch.operator == "benign":
        problems = check_case(tara, mutant, inputs.item, [], set(), inputs.spec_text,
                              benign_edits=tuple(edits))
        _raise(patch, problems)
        case = Case(cid, text, None, benign=tuple(edits))
        return Applied(patch, case, Benign(inputs.system, patch.scenario_id, first["object_id"],
                                           (), tuple(edits), case, patch.patch_id))

    loc = data["location"]
    if any(part.startswith("unscored_") for part in loc["field"].split(".")):
        raise PatchError(f"{patch.file}: location {loc['field']}: reviewers are told to skip "
                         "unscored_ fields, so one cannot be a label location")
    try:
        site_ptr = _location_pointer(mutant, patch.scenario_id, loc, ptrs, edited=True)
        for x in data["accepted_locations"]:
            ptr = _location_pointer(mutant, x.get("scenario_id", patch.scenario_id), x, ptrs,
                                    edited=False)
            if any(ptr[:len(p)] == p or p[:len(ptr)] == ptr for p in outside):
                raise PatchError(f"accepted location {x['object_id']}:{x['field']} is a field "
                                 "that an edit of another scenario changes")
    except PatchError as exc:
        raise PatchError(f"{patch.file}: {exc}") from None
    site = Site(patch.operator, patch.scenario_id, loc["object_id"], loc["field"], site_ptr)
    d = Defect(
        defect_id="d1", category={**CATEGORY, **TEMPLATE_CATEGORY}[patch.operator],
        operator=patch.operator,
        tier=data["tier"], origin=data["origin"], policy=data["policy"],
        location=Location(patch.scenario_id, loc["object_id"], loc["field"]),
        accepted_locations=tuple(Location(x.get("scenario_id", patch.scenario_id),
                                          x["object_id"], x["field"])
                                 for x in data["accepted_locations"]),
        evidence=tuple(Evidence.from_dict(x) for x in data["evidence"]),
        effect=Effect(data["effect"]["band_changed"], data["effect"]["risk_changed"]),
        edits=tuple(edits),
    )
    problems = check_case(tara, mutant, inputs.item, [d], set(), inputs.spec_text)
    _raise(patch, problems)
    return Applied(patch, Case(cid, text, Candidate(site, mutant, d, frozenset())), None)


def _location_pointer(mutant: dict, scenario_id: str, loc: dict, edits: list[Pointer],
                      edited: bool) -> Pointer:
    """The pointer of a label location in the case. The location must be in
    its scenario; the main location (edited=True) must also be an edited
    field, a part of one, or contain one."""
    where = f"location {scenario_id}:{loc['object_id']}:{loc['field']}"
    objects = _scenario_objects(mutant, scenario_id)
    if objects is None:
        raise PatchError(f"{where}: unknown scenario")
    try:
        ptr = _pointer(mutant, objects, scenario_id, loc["object_id"], loc["field"])
    except PatchError as exc:
        raise PatchError(f"{where}: {exc}") from None
    if edited and not any(ptr[:len(e)] == e or e[:len(ptr)] == ptr for e in edits):
        raise PatchError(f"{where}: no edit changes this field")
    return ptr


def _raise(patch: Patch, problems: list[str]) -> None:
    if problems:
        raise PatchError(f"{patch.file}: the case fails validation:\n    "
                         + "\n    ".join(problems))


def apply_all(patches: list[Patch], inputs: Inputs) -> list[Applied]:
    """Apply the patches of one system. All failures are raised together; two
    patches with the same content are an error too."""
    out, problems, seen = [], [], {}
    for p in patches:
        try:
            a = apply_patch(p, inputs)
        except PatchError as exc:
            problems.append(str(exc))
            continue
        if a.case.case_id in seen:
            problems.append(f"{p.file}: same case as {seen[a.case.case_id]}")
            continue
        seen[a.case.case_id] = p.file
        out.append(a)
    if problems:
        raise PatchError("patches do not apply:\n  " + "\n  ".join(problems))
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.injection.patches",
        description="Apply and validate every hand-written patch of a directory "
                    "on the baseline. Writes nothing. With --config, the patch "
                    "directory and each system's revision come from the dataset "
                    "configuration, as in a dataset run.")
    p.add_argument("--repo", type=Path, default=Path("."), help="repository root (default: .)")
    p.add_argument("--config", type=Path, help="dataset configuration")
    p.add_argument("--dir", type=Path, help="patch directory (default: the config's)")
    p.add_argument("--rev", help=f"git revision of the inputs, without --config "
                                 f"(default: {BASELINE_REV})")
    args = p.parse_args(argv)
    revs: dict[str, str] = {}
    directory = args.dir
    if args.config is not None:
        from .config import ConfigError, load_config
        if args.rev is not None:
            p.error("--config sets the revisions; drop --rev")
        try:
            config = load_config(args.config)
        except ConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        revs = dict(config.revs)
        if directory is None and config.patches:
            directory = args.repo / config.patches
    if directory is None:
        p.error("--dir is required unless the --config names a patch directory")
    problems, n = [], 0
    try:
        patches = load_patches(directory)
        for system in sorted({x.system for x in patches}):
            if revs and system not in revs:
                problems.append(f"system {system!r} is not in the configuration")
                continue
            rev = revs.get(system) or args.rev or BASELINE_REV
            inputs = load_inputs(args.repo, system, rev=rev, expected=pinned_hashes(rev, system))
            try:
                for a in apply_all([x for x in patches if x.system == system], inputs):
                    print(f"ok {a.patch.file} -> {a.case.case_id}", file=sys.stderr)
                    n += 1
            except PatchError as exc:
                problems.append(str(exc))
    except (PatchError, InputError) as exc:
        problems.append(str(exc))
    if problems:
        print("error: " + "\n".join(problems), file=sys.stderr)
        return 2
    print(f"{n} patches apply and validate", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
