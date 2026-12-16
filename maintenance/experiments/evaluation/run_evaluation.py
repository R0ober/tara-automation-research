"""Seal annotations and run a reproducible, evidence-preserving evaluation."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

try:
    from experiments.evaluation.score import score_report, validate_mapping
except ModuleNotFoundError:  # Direct execution: python experiments/evaluation/run_evaluation.py
    from score import score_report, validate_mapping
from tara_maintenance import cli

ROOT = Path(__file__).resolve().parents[2]
DECISIONS = ("review_required", "no_review", "undecidable")
BOOTSTRAP_SEED = 7
BOOTSTRAP_ROUNDS = 2000


class EvaluationError(ValueError):
    """An evaluation input or output violates the audit protocol."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise EvaluationError(f"Required file does not exist: {path}") from exc
    except json.JSONDecodeError as exc:
        raise EvaluationError(f"Invalid JSON in {path}: {exc}") from exc


def _write_json(path: Path, document: Any) -> None:
    rendered = json.dumps(
        document, indent=2, ensure_ascii=False, allow_nan=False
    ) + "\n"
    path.write_text(rendered, encoding="utf-8")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _file(path: Path, description: str) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise EvaluationError(f"{description} is not a file: {path}")
    return resolved


def _labels(payload: Any, path: Path) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("labels"), list):
        raise EvaluationError(f"Labels require a 'labels' array: {path}")
    result = payload["labels"]
    seen: set[str] = set()
    for index, item in enumerate(result):
        if not isinstance(item, dict):
            raise EvaluationError(f"Label {index} is not an object: {path}")
        case_id = item.get("case_id")
        decision = item.get("decision")
        if not isinstance(case_id, str) or not case_id:
            raise EvaluationError(f"Label {index} has no case_id: {path}")
        if case_id in seen:
            raise EvaluationError(f"Duplicate label for {case_id}: {path}")
        if decision not in DECISIONS:
            raise EvaluationError(f"Unknown decision for {case_id}: {decision!r}")
        seen.add(case_id)
    return result


def _reference(payload: Any, path: Path) -> dict[str, dict[str, Any]]:
    if not isinstance(payload, dict):
        raise EvaluationError(f"Reference must be an object: {path}")
    entries = payload.get("labels") or payload.get("reference")
    if not isinstance(entries, list):
        raise EvaluationError(f"Reference requires a labels/reference array: {path}")
    result: dict[str, dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("case_id"), str):
            raise EvaluationError(f"Invalid reference entry in {path}")
        if item["case_id"] in result:
            raise EvaluationError(f"Duplicate reference case {item['case_id']}")
        if item.get("decision") not in DECISIONS:
            raise EvaluationError(
                f"Unknown decision for reference case {item['case_id']}: "
                f"{item.get('decision')!r}"
            )
        result[item["case_id"]] = item
    return result


def _metadata(
    payload: dict[str, Any], role: str, path: Path, dataset: Path
) -> dict[str, Any]:
    annotation = payload.get("annotation")
    model = payload.get("model")
    containers = [value for value in (annotation, model) if isinstance(value, dict)]

    def value(*names: str) -> Any:
        for container in containers:
            for name in names:
                if container.get(name) is not None:
                    return container[name]
        return None

    model_id = model if isinstance(model, str) else value("model_id", "id", "name")
    prompt_hash = value("prompt_sha256", "prompt_hash")
    temperature = value("temperature")
    date = value("annotated_at", "annotation_date", "date", "created_at")
    missing = [
        name
        for name, present in (
            ("model_id", model_id),
            ("prompt_hash", prompt_hash),
            ("temperature", temperature),
            ("date", date),
        )
        if present is None or present == ""
    ]
    return {
        "role": role,
        "path": os.path.relpath(path, dataset),
        "annotation": annotation,
        "model": model,
        "metadata_complete": not missing,
        "missing_metadata": missing,
    }


def _artifact(path: Path, dataset: Path, payload: dict[str, Any]) -> dict[str, Any]:
    try:
        path.relative_to(dataset)
    except ValueError as exc:
        raise EvaluationError(f"Sealed input escapes dataset: {path}") from exc
    return {
        "path": os.path.relpath(path, dataset),
        "relative_path": os.path.relpath(path, dataset),
        "sha256": _sha256(path),
        "annotation": payload.get("annotation"),
        "model": payload.get("model"),
    }


def _kappa(pairs: list[tuple[str, str]]) -> float:
    if not pairs:
        raise EvaluationError("Cannot calculate agreement without labels")
    observed = sum(a == b for a, b in pairs) / len(pairs)
    a_counts = Counter(a for a, _ in pairs)
    b_counts = Counter(b for _, b in pairs)
    expected = sum(a_counts[d] * b_counts[d] for d in DECISIONS) / len(pairs) ** 2
    if expected == 1.0:
        return 1.0
    return (observed - expected) / (1.0 - expected)


def _interval(values: list[float]) -> list[float | None]:
    if not values:
        return [None, None]
    values.sort()
    return [
        values[int(0.025 * len(values))],
        values[int(0.975 * len(values)) - 1],
    ]


def _agreement(
    label_a_path: Path,
    label_b_path: Path | None,
    reference_path: Path,
    dataset: Path,
    payloads: tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]],
) -> dict[str, Any]:
    payload_a, payload_b, reference_payload = payloads
    labels_a = _labels(payload_a, label_a_path)
    reference = _reference(reference_payload, reference_path)
    metadata = {"a": _metadata(payload_a, "a", label_a_path, dataset)}
    if not labels_a or set(reference) != {item["case_id"] for item in labels_a}:
        raise EvaluationError("Reference case IDs must exactly match annotation case IDs")
    result: dict[str, Any] = {
        "path_base": "dataset",
        "annotation_mode": "dual" if payload_b is not None else "single",
        "runs": [os.path.relpath(label_a_path, dataset)]
        + ([os.path.relpath(label_b_path, dataset)] if label_b_path is not None else []),
        "annotations": metadata,
        "cases": len(labels_a),
    }
    if payload_b is None or label_b_path is None:
        result.update(
            {
                "status": "single_annotator_descriptive",
                "cohen_kappa": None,
                "kappa_bootstrap_95": None,
            }
        )
    else:
        labels_b = _labels(payload_b, label_b_path)
        metadata["b"] = _metadata(payload_b, "b", label_b_path, dataset)
        by_a = {item["case_id"]: item for item in labels_a}
        by_b = {item["case_id"]: item for item in labels_b}
        if set(by_a) != set(by_b):
            raise EvaluationError("Dual annotation files must contain identical case IDs")
        case_ids = sorted(by_a)
        pairs = [(by_a[c]["decision"], by_b[c]["decision"]) for c in case_ids]
        raw = sum(a == b for a, b in pairs) / len(pairs) if pairs else None
        rng = random.Random(BOOTSTRAP_SEED)
        samples = []
        for _ in range(BOOTSTRAP_ROUNDS):
            draw = [pairs[rng.randrange(len(pairs))] for _ in pairs]
            samples.append(_kappa(draw))
        confusion = {
            f"{a}->{b}": count
            for (a, b), count in sorted(Counter(pairs).items())
        }
        for a in DECISIONS:
            for b in DECISIONS:
                confusion.setdefault(f"{a}->{b}", 0)
        disagreements = []
        for case_id in case_ids:
            a = by_a[case_id]["decision"]
            b = by_b[case_id]["decision"]
            if a == b:
                continue
            ref = reference.get(case_id, {})
            disagreements.append(
                {
                    "case_id": case_id,
                    "a": a,
                    "b": b,
                    "adjudicated": ref.get("decision")
                    if ref.get("adjudicated") is True
                    else None,
                    "reason": ref.get("note") if ref.get("adjudicated") is True else None,
                }
            )
        result.update(
            {
                "status": "complete",
                "raw_agreement": raw,
                "decision_agreement": raw,
                "cohen_kappa": _kappa(pairs),
                "kappa_bootstrap_95": _interval(samples),
                "bootstrap": {
                    "seed": BOOTSTRAP_SEED,
                    "rounds": BOOTSTRAP_ROUNDS,
                    "confidence": 0.95,
                    "percentile_method": "zero-based ranks: floor(0.025*N) lower; ceil(0.975*N)-1 upper",
                },
                "confusion_matrix": confusion,
                "adjudicated_count": sum(
                    item.get("adjudicated") is True for item in reference.values()
                ),
                "adjudicated_count_scope": "All reference adjudications, including reason-class-only cases; decision disagreements are listed separately",
                "disagreements": disagreements,
            }
        )
    complete = all(item["metadata_complete"] for item in metadata.values())
    result["metadata_complete"] = complete
    result["metadata_status"] = (
        "complete" if complete else "missing_historical_metadata"
    )
    return result


def _seal(args: argparse.Namespace) -> int:
    dataset = args.dataset.expanduser().resolve()
    if not dataset.is_dir():
        raise EvaluationError(f"Dataset is not a directory: {args.dataset}")
    label_a = _file(args.labels_a, "Labels A")
    label_b = _file(args.labels_b, "Labels B") if args.labels_b else None
    reference = _file(args.reference, "Reference")
    payload_a = _json(label_a)
    payload_b = _json(label_b) if label_b else None
    payload_reference = _json(reference)
    for payload, path in (
        (payload_a, label_a),
        (payload_b, label_b),
    ):
        if payload is not None and path is not None:
            _labels(payload, path)
            if not isinstance(payload, dict):
                raise EvaluationError(f"Labels must be an object: {path}")
    if not isinstance(payload_reference, dict):
        raise EvaluationError("Reference must be a JSON object")
    _reference(payload_reference, reference)
    agreement = _agreement(
        label_a,
        label_b,
        reference,
        dataset,
        (payload_a, payload_b, payload_reference),
    )
    files = {
        "labels_a": _artifact(label_a, dataset, payload_a),
        "reference": _artifact(reference, dataset, payload_reference),
    }
    if label_b is not None:
        files["labels_b"] = _artifact(label_b, dataset, payload_b)
    seal = {
        "seal_version": 1,
        "dataset": ".",
        "sealed_at": args.sealed_at or _utc_now(),
        "sealed_by": args.sealed_by,
        "annotation_mode": "dual" if label_b else "single",
        "files": files,
    }
    labels_directory = dataset / "labels"
    labels_directory.mkdir(parents=True, exist_ok=True)
    temporary_paths: list[Path] = []
    try:
        for name, document in (("agreement.json", agreement), ("seal.json", seal)):
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{name}.", suffix=".tmp", dir=labels_directory
            )
            temporary = Path(temporary_name)
            temporary_paths.append(temporary)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False)
                    + "\n"
                )
            os.replace(temporary, labels_directory / name)
            temporary_paths.remove(temporary)
    finally:
        for temporary in temporary_paths:
            temporary.unlink(missing_ok=True)
    return 0


def _sealed_path(dataset: Path, record: dict[str, Any], role: str) -> Path:
    relative = record.get("relative_path") or record.get("path")
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise EvaluationError(f"Unsafe sealed path for {role}: {relative!r}")
    path = (dataset / relative).resolve()
    try:
        path.relative_to(dataset)
    except ValueError as exc:
        raise EvaluationError(f"Sealed path escapes dataset for {role}: {relative}") from exc
    return path


def _sealed_input(
    dataset: Path,
    seal: dict[str, Any],
    role: str,
    explicit: Path | None,
    description: str,
) -> Path:
    if explicit:
        return _file(explicit, description)
    files = seal.get("files")
    record = files.get(role) if isinstance(files, dict) else None
    if not isinstance(record, dict):
        raise EvaluationError(f"Annotation seal has no {role} entry")
    return _file(_sealed_path(dataset, record, role), description)


def _manifest_path(dataset: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        raise EvaluationError(f"Unsafe dataset artifact path: {value!r}")
    if value == "shared" or value.startswith("shared/"):
        base = ROOT.parent
        path = (base / value).resolve()
        allowed = (base / "shared").resolve()
    else:
        path = (dataset / value).resolve()
        allowed = dataset
    try:
        path.relative_to(allowed)
    except ValueError as exc:
        raise EvaluationError(f"Dataset artifact escapes its base directory: {value}") from exc
    return _file(path, "Dataset artifact")


def _verify_dataset_manifest(dataset: Path) -> tuple[dict[str, Any], dict[str, Path]]:
    manifest_path = _file(dataset / "manifest.json", "Dataset manifest")
    manifest = _json(manifest_path)
    if not isinstance(manifest, dict):
        raise EvaluationError("Dataset manifest must be an object")
    paths: dict[str, Path] = {}
    for section in ("artifacts", "raw_records", "derived_records", "derived_artifacts"):
        entries = manifest.get(section, [])
        if not isinstance(entries, list):
            raise EvaluationError(f"Dataset manifest {section} must be an array")
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str):
                raise EvaluationError(f"Invalid entry in dataset manifest {section}")
            path = _manifest_path(dataset, entry.get("path"))
            actual = _sha256(path)
            if actual != entry["sha256"]:
                raise EvaluationError(f"Dataset artifact hash mismatch: {entry.get('path')}")
            if section == "artifacts" and entry.get("artifact") in {"tara", "architecture", "changes"}:
                paths[entry["artifact"]] = path
    if "changes" not in paths:
        raise EvaluationError("Dataset manifest requires a hashed changes artifact")
    return manifest, paths


def _verify_seal(
    dataset: Path, label_a: Path, label_b: Path | None, reference: Path
) -> dict[str, Any]:
    seal_path = _file(dataset / "labels" / "seal.json", "Annotation seal")
    seal = _json(seal_path)
    if not isinstance(seal, dict) or not isinstance(seal.get("files"), dict):
        raise EvaluationError("Annotation seal has no files object")
    expected_mode = "dual" if label_b else "single"
    if seal.get("annotation_mode") != expected_mode:
        raise EvaluationError("Annotation mode differs from the sealed inputs")
    for role, current in (
        ("labels_a", label_a),
        ("labels_b", label_b),
        ("reference", reference),
    ):
        record = seal["files"].get(role)
        if current is None:
            if record is not None:
                raise EvaluationError("Sealed second annotation is missing from this run")
            continue
        if not isinstance(record, dict):
            raise EvaluationError(f"Annotation seal has no valid {role} entry")
        relocated = _sealed_path(dataset, record, role)
        if current != relocated:
            raise EvaluationError(f"{role} path differs from the sealed input")
        if _sha256(current) != record.get("sha256"):
            raise EvaluationError(f"Sealed input hash mismatch: {role}")
    return seal


def _source_hashes() -> list[dict[str, str]]:
    result = []
    for directory in (ROOT / "src" / "tara_maintenance", ROOT / "experiments" / "evaluation"):
        for path in sorted(directory.rglob("*.py")):
            if path.is_file():
                result.append({"path": str(path.relative_to(ROOT)), "sha256": _sha256(path)})
    return result


def _git_provenance() -> tuple[str | None, bool | None]:
    try:
        commit = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        dirty = bool(subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=all"],
            check=True, capture_output=True, text=True,
        ).stdout.strip())
        return commit, dirty
    except (OSError, subprocess.CalledProcessError):
        return None, None


def _evidence_review(report: dict[str, Any], mapping_payload: list[dict[str, Any]]) -> dict[str, Any]:
    change_to_case = {item["change_id"]: item["case_id"] for item in mapping_payload}
    selected = []
    for item in report.get("recommendations", []):
        if item.get("decision") != "review_required":
            continue
        case_id = change_to_case.get(item.get("change_id"))
        if case_id is None:
            continue
        evidence = item.get("evidence") or {}
        source = (evidence.get("source") or {}).get("name")
        structural_support = bool(source and any(
            evidence.get(key)
            for key in ("matched_components", "component", "existing_vulnerability_references")
        ))
        evidence_bytes = json.dumps(
            evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        selected.append({
            "case_id": case_id,
            "change_id": item["change_id"],
            "evidence_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
            "structural_support": structural_support,
            "semantic_supported": None,
            "reviewer": None,
            "reviewed_at": None,
            "status": "pending_human_review",
        })
    selected.sort(key=lambda item: (item["case_id"], item["change_id"]))
    return {
        "status": "pending_human_review",
        "predicted_review_required": len(selected),
        "selected": len(selected[:10]),
        "cases": selected[:10],
    }


def _run(args: argparse.Namespace) -> int:
    dataset = args.dataset.expanduser().resolve()
    if not dataset.is_dir():
        raise EvaluationError(f"Dataset is not a directory: {args.dataset}")
    output = args.output_directory.expanduser().resolve()
    if output.is_symlink():
        raise EvaluationError("Output directory must not be a symbolic link")
    if output.exists():
        if not output.is_dir() or any(output.iterdir()):
            raise EvaluationError("Output directory must not exist or must be empty")
    config = _file(args.config, "Config")
    _, manifest_paths = _verify_dataset_manifest(dataset)
    changes = _file(dataset / "changes.json", "Changes")
    if changes != manifest_paths["changes"]:
        raise EvaluationError("Changes path differs from the dataset manifest")
    mapping_path = _file(dataset / "annotation-mapping.json", "Annotation mapping")
    seal_document = _json(_file(dataset / "labels" / "seal.json", "Annotation seal"))
    if not isinstance(seal_document, dict):
        raise EvaluationError("Annotation seal must be an object")
    label_a = _sealed_input(dataset, seal_document, "labels_a", args.labels_a, "Labels A")
    files = seal_document.get("files", {})
    label_b = (
        _sealed_input(dataset, seal_document, "labels_b", args.labels_b, "Labels B")
        if args.labels_b or (isinstance(files, dict) and files.get("labels_b") is not None)
        else None
    )
    reference = _sealed_input(dataset, seal_document, "reference", args.reference, "Reference")
    seal = _verify_seal(dataset, label_a, label_b, reference)
    tara = manifest_paths.get("tara")
    if tara is None:
        raise EvaluationError("Dataset manifest has no TARA artifact")
    architecture = _file(Path(args.architecture), "Architecture") if args.architecture else manifest_paths.get("architecture")
    if architecture is None:
        raise EvaluationError("Dataset manifest has no architecture artifact")

    payload_a = _json(label_a)
    payload_b = _json(label_b) if label_b else None
    payload_reference = _json(reference)
    agreement = _agreement(
        label_a, label_b, reference, dataset, (payload_a, payload_b, payload_reference)
    )
    reference_cases = _reference(payload_reference, reference)
    mapping_document = _json(mapping_path)
    if not isinstance(mapping_document, dict) or not isinstance(mapping_document.get("mapping"), list):
        raise EvaluationError("Annotation mapping requires a 'mapping' array")
    mapping_payload = mapping_document["mapping"]
    validate_mapping(mapping_payload)
    sample_groups = None
    regression_changes_path = None
    if args.regression_changes:
        regression_changes_path = _file(args.regression_changes, "Regression changes")
        regression_document = _json(regression_changes_path)
        if not isinstance(regression_document, dict) or not isinstance(regression_document.get("changes"), list):
            raise EvaluationError("Regression changes requires a 'changes' array")
        regression_ids = {
            item.get("change_id")
            for item in regression_document["changes"]
            if isinstance(item, dict) and isinstance(item.get("change_id"), str)
        }
        sample_groups = {
            item["case_id"]: "regression" if item["change_id"] in regression_ids else "new"
            for item in mapping_payload
        }

    commit, dirty = _git_provenance()
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.", suffix=".tmp", dir=output.parent))
    published = False
    created_files: list[Path] = []
    try:
        common = [
            "--config", str(config),
            "--changes", str(changes),
            "--tara", str(tara),
            "--architecture", str(architecture),
        ]
        for report_name in ("report.json", "report-second.json"):
            status = cli.main(common + ["--output", str(stage / report_name)])
            if status != 0:
                raise EvaluationError(f"Reviewer failed while producing {report_name} (exit {status})")
            _file(stage / report_name, "Reviewer report")
        report_bytes = (stage / "report.json").read_bytes()
        second_bytes = (stage / "report-second.json").read_bytes()
        identical = report_bytes == second_bytes
        if not identical:
            raise EvaluationError("Determinism check failed: reviewer reports differ")
        report = json.loads(report_bytes.decode("utf-8"))
        metrics, per_case = score_report(
            reference_cases, report, mapping_payload, sample_groups=sample_groups
        )
        _write_json(stage / "metrics.json", metrics)
        (stage / "per-case.md").write_text(per_case, encoding="utf-8")
        _write_json(stage / "agreement.json", agreement)
        _write_json(stage / "evidence-review.json", _evidence_review(report, mapping_payload))

        input_paths = {
            "config": config,
            "changes": changes,
            "reference": reference,
            "mapping": mapping_path,
            "seal": dataset / "labels" / "seal.json",
            "labels_a": label_a,
            "labels_b": label_b,
            "tara": tara,
            "architecture": architecture,
            "dataset_manifest": dataset / "manifest.json",
            "regression_changes": regression_changes_path,
        }
        inputs = {
            name: {"path": os.path.relpath(path, dataset), "sha256": _sha256(path)}
            for name, path in input_paths.items() if path is not None
        }
        manifest: dict[str, Any] = {
            "path_base": "dataset",
            "tool_commit": commit,
            "working_tree_dirty": dirty,
            "run_at_utc": _utc_now(),
            "config_path": os.path.relpath(config, dataset),
            "dataset": ".",
            "annotation_mode": seal["annotation_mode"],
            "sealed_at": seal.get("sealed_at"),
            "sealed_by": seal.get("sealed_by"),
            "seal_guarantee": "Sealed labels and reference predate this run's reports only; no historical experiment sealing is claimed.",
            "historical_experiment_seal_claimed": False,
            "model_annotation_metadata": agreement["annotations"],
            "metadata_complete": agreement["metadata_complete"],
            "metadata_status": agreement["metadata_status"],
            "inputs": inputs,
            "determinism": {
                "byte_identical": identical,
                "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
                "report_second_sha256": hashlib.sha256(second_bytes).hexdigest(),
            },
        }
        manifest["source_hashes"] = _source_hashes()
        manifest["source_hash_basis"] = "Working-tree source files; authoritative alongside tool_commit"
        outputs = {}
        for name in ("report.json", "report-second.json", "metrics.json", "per-case.md", "agreement.json", "evidence-review.json"):
            outputs[name] = {"path": name, "sha256": _sha256(stage / name)}
        manifest["outputs"] = outputs
        _write_json(stage / "manifest.json", manifest)

        if output.exists():
            for source in sorted(stage.iterdir()):
                destination = output / source.name
                os.replace(source, destination)
                created_files.append(destination)
            stage.rmdir()
        else:
            os.replace(stage, output)
        published = True
    finally:
        if not published:
            for path in reversed(created_files):
                path.unlink(missing_ok=True)
            shutil.rmtree(stage, ignore_errors=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    seal = commands.add_parser("seal", help="Freeze labels and reference decisions")
    seal.add_argument("--dataset", required=True, type=Path)
    seal.add_argument("--labels-a", required=True, type=Path)
    seal.add_argument("--labels-b", type=Path)
    seal.add_argument("--reference", required=True, type=Path)
    seal.add_argument("--sealed-at")
    seal.add_argument("--sealed-by")
    seal.set_defaults(handler=_seal)
    run = commands.add_parser("run", help="Run and score a sealed evaluation")
    run.add_argument("--dataset", required=True, type=Path)
    run.add_argument("--config", required=True, type=Path)
    run.add_argument("--output-directory", required=True, type=Path)
    run.add_argument("--architecture", type=Path)
    run.add_argument("--labels-a", type=Path)
    run.add_argument("--labels-b", type=Path)
    run.add_argument("--reference", type=Path)
    run.add_argument("--regression-changes", type=Path)
    run.set_defaults(handler=_run)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except Exception as exc:
        print(f"run-evaluation: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
