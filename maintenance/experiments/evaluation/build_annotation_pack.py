"""Build a self-contained, blind annotation pack from the evaluation set.

The pack uses opaque case identifiers and omits the stratum, the change's
provenance notes, and every tool output. The identifier mapping stays in the
dataset directory so that labels can be joined back after they are sealed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "experiments" / "datasets" / "evaluation"
SHARED = ROOT.parent / "shared"

REASON_CLASSES = [
    "new_cve",
    "existing_reference",
    "version_excluded",
    "not_in_item",
    "unknown_applicability",
    "insufficient_information",
    "component_security_change",
    "component_version_change",
    "component_unchanged",
    "component_unknown",
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def strip_nested_key(value: Any, key: str) -> None:
    if isinstance(value, dict):
        value.pop(key, None)
        for child in value.values():
            strip_nested_key(child, key)
    elif isinstance(value, list):
        for child in value:
            strip_nested_key(child, key)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the blind annotation pack.")
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--annotation-mode", choices=("dual", "single"), default="dual")
    parser.add_argument(
        "--tara", type=Path, default=SHARED / "reference-tara" / "bbw" / "reference-tara.json"
    )
    parser.add_argument(
        "--architecture",
        type=Path,
        default=SHARED / "architecture" / "bbw" / "item-definition.json",
    )
    args = parser.parse_args(argv)

    dataset = args.dataset
    cases = json.loads((dataset / "cases.json").read_text(encoding="utf-8"))["cases"]
    changes = {
        change["change_id"]: change
        for change in json.loads((dataset / "changes.json").read_text(encoding="utf-8"))["changes"]
    }

    order = list(cases)
    random.Random(args.seed).shuffle(order)

    pack = dataset / "annotation-pack"
    generated = {
        Path("annotation-sheet.json"),
        Path("manifest.json"),
        Path("README.md"),
        Path("context/reference-tara.json"),
        Path("context/item-definition.json"),
    }
    if pack.exists():
        unexpected = sorted(
            str(path.relative_to(pack))
            for path in pack.rglob("*")
            if path.is_file() and path.relative_to(pack) not in generated
        )
        if unexpected:
            raise SystemExit(
                "Refusing to rebuild a pack containing non-generated files: "
                + ", ".join(unexpected)
            )
    (pack / "context").mkdir(parents=True, exist_ok=True)
    architecture = json.loads(args.architecture.read_text(encoding="utf-8"))
    known_components = {
        component.get("component_id") for component in architecture.get("components", [])
    }

    sheet: list[dict[str, Any]] = []
    mapping: list[dict[str, Any]] = []
    for index, case in enumerate(order, start=1):
        public_id = f"EV-{index:03d}"
        change = dict(changes[case["change_id"]])
        # Keep the technical input but remove provenance and scenario hints.
        for key in (
            "source", "source_snapshot", "source_url", "cve_id", "cisa", "note",
            "derived_transform", "published", "last_modified",
        ):
            change.pop(key, None)
        strip_nested_key(change, "match_criteria_id")
        change["change_id"] = public_id
        if "component_id" in change and change.get("component_id") not in known_components:
            change["component_id"] = f"COMP-CASE-{index:03d}"
        sheet.append({
            "case_id": public_id,
            "change": change,
            "label": {
                "decision": None,
                "affected_tara_elements": [],
                "reason_class": None,
                "confidence": None,
                "note": None,
            },
        })
        mapping.append({
            "case_id": public_id,
            "evaluation_case_id": case["case_id"],
            "stratum": case["stratum"],
            "change_id": case["change_id"],
            "cve_id": case["cve_id"],
        })

    (pack / "annotation-sheet.json").write_text(
        json.dumps({"pack_version": "2.0", "cases": sheet}, indent=2) + "\n",
        encoding="utf-8",
    )
    (dataset / "annotation-mapping.json").write_text(
        json.dumps({"seed": args.seed, "mapping": mapping}, indent=2) + "\n",
        encoding="utf-8",
    )

    shutil.copy(args.tara, pack / "context" / "reference-tara.json")
    shutil.copy(args.architecture, pack / "context" / "item-definition.json")

    output_name = "labels-model-new-a.json" if args.annotation_mode == "dual" else "labels-model-new.json"
    repeat_instruction = (
        "Repeat with a separate output name for the second independent annotation run."
        if args.annotation_mode == "dual"
        else "This pack uses one annotation run; do not create a second annotation file."
    )

    (pack / "README.md").write_text(
        rf"""# Annotation pack

You are acting as an automotive cybersecurity analyst. For each case, decide
whether the supplied TARA needs review because of the supplied change.

## Inputs

- `context/reference-tara.json` — the TARA under review.
- `context/item-definition.json` — the item definition, including component
  software identifiers and versions.
- `annotation-sheet.json` — one entry per case, with the change record and an
  empty `label` object.

## Decision values

- `review_required` — the change makes some part of the TARA outdated or
  unjustified: a threat scenario, an attack path assumption, a feasibility or
  risk rating, a treatment decision, or the coverage of an attack.
- `no_review` — the change does not require any TARA revision.
- `undecidable` — the supplied information is insufficient to decide; do not
  guess. Use this when applicability cannot be established from the artifacts.

## Fields to fill

- `decision` — one of the three values above.
- `affected_tara_elements` — for `review_required`, list the TARA element
  identifiers (threat scenario ids such as `TS-*` and attack-tree node ids
  such as `AT-*`) that would change. Use `[]` otherwise.
- `reason_class` — one of the closed set below.
- `confidence` — `high`, `medium` or `low`.
- `note` — one sentence explaining the decision.

## Closed reason classes

%s

## Rules

1. Judge only from the supplied artifacts. Do not consult the maintenance
   implementation, its tests, or any report it produced.
2. Do not infer a decision from the stratum or from case ordering; the pack
   exposes neither.
3. A version-range match is not exploit evidence. A CVE that applies to the
   installed version still needs a TARA element that the change would affect.
4. For component changes, decide from the change itself and the item definition.
5. Keep the case order and the existing keys; fill values in place.

Return the completed sheet as `../labels/annotation-sheet.labelled.json`.
Never store completed labels inside the blind pack. Before sealing, convert it
from the `maintenance/` directory:

```bash
.venv/bin/python experiments/evaluation/annotation_sheet.py convert \
  --sheet <dataset>/labels/annotation-sheet.labelled.json \
  --output <dataset>/labels/{output_name}
```

The converter refuses to overwrite existing files. Use new filenames and seal
them explicitly; never overwrite tracked sealed labels. {repeat_instruction}
""" % "\n".join(f"- `{name}`" for name in REASON_CLASSES),
        encoding="utf-8",
    )

    manifest = {
        "pack_version": "2.0",
        "cases": len(sheet),
        "seed": args.seed,
        "artifacts": [
            {"path": "README.md", "sha256": sha256(pack / "README.md")},
            {"path": "annotation-sheet.json", "sha256": sha256(pack / "annotation-sheet.json")},
            {"path": "context/reference-tara.json", "sha256": sha256(pack / "context" / "reference-tara.json")},
            {"path": "context/item-definition.json", "sha256": sha256(pack / "context" / "item-definition.json")},
        ],
    }
    (pack / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"annotation pack: {pack} ({len(sheet)} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
