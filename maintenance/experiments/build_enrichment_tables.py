"""Derive the CWE-to-CAPEC and CAPEC-to-ATT&CK tables from frozen catalogues."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Sequence

from tara_maintenance.relationships import (
    build_capec_attack_table,
    build_cwe_capec_table,
    write_mapping_table,
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _update_manifest(
    path: Path,
    table_paths: dict[str, Path],
    generated_by: str,
    versions: dict[str, str],
) -> None:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise SystemExit(f"Manifest {path} requires an 'artifacts' array")
    records = {
        item.get("artifact"): item
        for item in artifacts
        if isinstance(item, dict)
    }
    for artifact, table_path in table_paths.items():
        record = records.get(artifact)
        if record is None:
            try:
                relative = table_path.relative_to(path.parent)
            except ValueError:
                relative = table_path
            record = {
                "artifact": artifact,
                "path": str(relative),
                "source": "derived mapping table",
            }
            artifacts.append(record)
            records[artifact] = record
        record["sha256"] = _sha256(table_path)
        record["bytes"] = table_path.stat().st_size
        record["generated_by"] = generated_by
        record["version"] = versions.get(artifact, "")
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cwe", required=True, type=Path)
    parser.add_argument("--capec", required=True, type=Path)
    parser.add_argument("--output-directory", required=True, type=Path)
    parser.add_argument("--retrieved-at", default="2026-12-06")
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args(argv)

    args.output_directory.mkdir(parents=True, exist_ok=True)
    cwe_output = args.output_directory / "cwe_capec.json"
    capec_output = args.output_directory / "capec_attack.json"
    command = (
        "python3 experiments/build_enrichment_tables.py "
        f"--cwe {args.cwe} --capec {args.capec} "
        f"--output-directory {args.output_directory}"
    )
    cwe_table = build_cwe_capec_table(
        args.cwe, retrieved_at=args.retrieved_at, generated_by=command
    )
    capec_table = build_capec_attack_table(
        args.capec, retrieved_at=args.retrieved_at, generated_by=command
    )
    write_mapping_table(cwe_table, cwe_output)
    write_mapping_table(capec_table, capec_output)
    if args.manifest is not None:
        _update_manifest(
            args.manifest,
            {"cwe_capec": cwe_output, "capec_attack": capec_output},
            command,
            {
                "cwe_capec": cwe_table.source_version,
                "capec_attack": capec_table.source_version,
            },
        )
    print(
        json.dumps(
            {
                "cwe_capec": str(cwe_output),
                "cwe_capec_sha256": _sha256(cwe_output),
                "capec_attack": str(capec_output),
                "capec_attack_sha256": _sha256(capec_output),
                "cwe_rows": len(cwe_table.rows),
                "capec_rows": len(capec_table.rows),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
