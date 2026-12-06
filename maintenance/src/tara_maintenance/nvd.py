"""Convert NVD CVE API 2.0 snapshots into maintenance change documents."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from .baseline import InputError, JsonObject, load_json

RANGE_FIELDS = {
    "versionStartIncluding": "version_start_including",
    "versionEndIncluding": "version_end_including",
    "versionStartExcluding": "version_start_excluding",
    "versionEndExcluding": "version_end_excluding",
}
UUID_PATTERN = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)
SHA256_PATTERN = re.compile(r"[0-9A-Fa-f]{64}")


def nvd_to_changes(
    document: JsonObject, *, provenance: Mapping[str, object] | None = None
) -> list[JsonObject]:
    """Convert all CVEs while preserving their NVD configuration expressions."""

    if not isinstance(document, dict):
        raise InputError("NVD document must be an object")
    source_snapshot = _source_snapshot(provenance)
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise InputError("NVD document requires a 'vulnerabilities' array")
    changes = []
    for item in vulnerabilities:
        if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
            raise InputError("Each NVD vulnerability requires a cve object")
        changes.append(_convert_cve(item["cve"], source_snapshot))
    return changes


def _source_snapshot(provenance: Mapping[str, object] | None) -> JsonObject:
    if provenance is None:
        return {
            "snapshot_id": None,
            "sha256": None,
            "api_timestamp": None,
            "api_url": None,
        }
    if not isinstance(provenance, Mapping):
        raise InputError("NVD provenance must be an object")

    fields = ("snapshot_id", "sha256", "api_timestamp", "source_url")
    values: dict[str, str] = {}
    for field in fields:
        value = provenance.get(field)
        if not isinstance(value, str) or not value.strip():
            raise InputError(f"NVD provenance requires a nonempty string '{field}'")
        values[field] = value
    if not SHA256_PATTERN.fullmatch(values["sha256"]):
        raise InputError("NVD provenance 'sha256' must contain exactly 64 hexadecimal characters")
    return {
        "snapshot_id": values["snapshot_id"],
        "sha256": values["sha256"],
        "api_timestamp": values["api_timestamp"],
        "api_url": values["source_url"],
    }


def _convert_cve(cve: JsonObject, source_snapshot: JsonObject) -> JsonObject:
    cve_id = cve.get("id")
    if not isinstance(cve_id, str):
        raise InputError("NVD vulnerability is missing cve.id")

    change: JsonObject = {
        "change_id": f"NVD-{cve_id}",
        "type": "vulnerability",
        "cve_id": cve_id,
        "configurations": _normalize_configurations(cve.get("configurations", [])),
        "source": "NVD",
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "summary": _english_description(cve),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vulnerability_status": cve.get("vulnStatus"),
        "source_snapshot": dict(source_snapshot),
        "weaknesses": _normalize_weaknesses(cve.get("weaknesses", [])),
    }
    if cve.get("cisaExploitAdd"):
        change["cisa"] = {
            "exploit_added": cve["cisaExploitAdd"],
            "action_due": cve.get("cisaActionDue"),
            "required_action": cve.get("cisaRequiredAction"),
            "vulnerability_name": cve.get("cisaVulnerabilityName"),
        }
    return change


def _normalize_weaknesses(weaknesses: object) -> list[JsonObject]:
    """Flatten NVD weaknesses into sorted, tagged CWE identifiers."""

    if not isinstance(weaknesses, list):
        raise InputError("NVD weaknesses must be an array")
    entries: dict[str, str] = {}
    for weakness in weaknesses:
        if not isinstance(weakness, dict):
            raise InputError("NVD weakness entries must be objects")
        kind = weakness.get("type")
        if kind not in ("Primary", "Secondary"):
            raise InputError("NVD weakness type must be Primary or Secondary")
        descriptions = weakness.get("description", [])
        if not isinstance(descriptions, list):
            raise InputError("NVD weakness description must be an array")
        for description in descriptions:
            if not isinstance(description, dict):
                raise InputError("NVD weakness descriptions must be objects")
            value = description.get("value")
            if not isinstance(value, str) or not value:
                continue
            if value.startswith("NVD-CWE-"):
                continue
            if not re.fullmatch(r"CWE-\d+", value):
                raise InputError(f"NVD weakness {value!r} is not a CWE identifier")
            if value not in entries or kind == "Primary":
                entries[value] = kind
    return [
        {"id": value, "kind": entries[value]} for value in sorted(entries)
    ]


def _normalize_configurations(configurations: object) -> list[JsonObject]:
    if not isinstance(configurations, list):
        raise InputError("NVD configurations must be an array")

    normalized = []
    for config_index, configuration in enumerate(configurations):
        if not isinstance(configuration, dict):
            raise InputError(f"NVD configuration {config_index} must be an object")
        converted: JsonObject = {"config_index": config_index}
        if "operator" in configuration:
            converted["operator"] = _operator(configuration["operator"], "configuration")
        converted["negate"] = _negate(configuration, "configuration")
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list) or not nodes:
            raise InputError(f"NVD configuration {config_index} requires a nonempty nodes array")
        converted["nodes"] = [
            _normalize_node(node, config_index, node_index)
            for node_index, node in enumerate(nodes)
        ]
        normalized.append(converted)
    return normalized


def _normalize_node(node: object, config_index: int, node_index: int) -> JsonObject:
    location = f"NVD configuration {config_index} node {node_index}"
    if not isinstance(node, dict):
        raise InputError(f"{location} must be an object")
    if "children" in node:
        raise InputError(f"{location} uses unsupported children")
    if "operator" not in node:
        raise InputError(f"{location} requires an operator")
    matches = node.get("cpeMatch")
    if not isinstance(matches, list) or not matches:
        raise InputError(f"{location} requires a nonempty cpeMatch array")

    return {
        "node_index": node_index,
        "operator": _operator(node["operator"], "node"),
        "negate": _negate(node, "node"),
        "cpe_match": [
            _normalize_cpe_match(match, config_index, node_index, cpe_index)
            for cpe_index, match in enumerate(matches)
        ],
    }


def _normalize_cpe_match(
    match: object, config_index: int, node_index: int, cpe_index: int
) -> JsonObject:
    location = (
        f"NVD configuration {config_index} node {node_index} cpeMatch {cpe_index}"
    )
    if not isinstance(match, dict):
        raise InputError(f"{location} must be an object")
    if not isinstance(match.get("vulnerable"), bool):
        raise InputError(f"{location} requires a boolean vulnerable field")
    if not isinstance(match.get("criteria"), str):
        raise InputError(f"{location} requires a string criteria field")
    match_criteria_id = match.get("matchCriteriaId")
    if not isinstance(match_criteria_id, str) or not UUID_PATTERN.fullmatch(match_criteria_id):
        raise InputError(f"{location} requires a UUID matchCriteriaId")

    converted: JsonObject = {
        "cpe_index": cpe_index,
        "vulnerable": match["vulnerable"],
        "criteria": match["criteria"],
        "match_criteria_id": match_criteria_id,
    }
    for source, target in RANGE_FIELDS.items():
        if source in match:
            if not isinstance(match[source], str):
                raise InputError(f"{location} field {source} must be a string")
            converted[target] = match[source]
    return converted


def _operator(operator: object, level: str) -> str:
    if not isinstance(operator, str) or operator not in ("AND", "OR"):
        raise InputError(f"NVD {level} operator must be AND or OR")
    return operator


def _negate(source: JsonObject, level: str) -> bool:
    negate = source.get("negate", False)
    if not isinstance(negate, bool):
        raise InputError(f"NVD {level} negate must be a boolean")
    return negate


def _english_description(cve: JsonObject) -> str:
    for description in cve.get("descriptions", []):
        if isinstance(description, dict) and description.get("lang") == "en":
            return str(description.get("value", ""))
    return ""


def _load_manifest(
    path: Path,
) -> tuple[str, list[tuple[Path, JsonObject]]]:
    manifest = load_json(path)
    dataset_id = manifest.get("dataset_id")
    records = manifest.get("records")
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        raise InputError("NVD manifest requires a nonempty string dataset_id")
    if not isinstance(records, list):
        raise InputError("NVD manifest requires a records array")

    parent = path.resolve().parent
    resolved_records = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("file"), str):
            raise InputError("Each NVD manifest record requires a string file")
        if not record["file"]:
            raise InputError("Each NVD manifest record requires a nonempty file")
        resolved_records.append(((parent / record["file"]).resolve(), record))
    return dataset_id, resolved_records


def _load_raw_json(path: Path, raw: bytes) -> JsonObject:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise InputError(f"Cannot load JSON from {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise InputError(f"JSON root in {path} must be an object")
    return value


def _convert_input(
    path: Path, manifest: tuple[str, list[tuple[Path, JsonObject]]] | None
) -> list[JsonObject]:
    if manifest is None:
        return nvd_to_changes(load_json(path))

    dataset_id, records = manifest
    resolved_path = path.resolve()
    matches = [record for record_path, record in records if record_path == resolved_path]
    if not matches:
        raise InputError(f"NVD input {path} has no manifest record")
    if len(matches) > 1:
        kind = "duplicate" if all(record == matches[0] for record in matches[1:]) else "ambiguous"
        raise InputError(f"NVD input {path} has {kind} manifest matches")

    record = matches[0]
    expected_hash = record.get("sha256")
    if not isinstance(expected_hash, str) or not SHA256_PATTERN.fullmatch(expected_hash):
        raise InputError(f"NVD manifest record for {path} has an invalid sha256")
    raw = path.read_bytes()
    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != expected_hash.lower():
        raise InputError(
            f"NVD input {path} SHA-256 mismatch: expected {expected_hash}, got {actual_hash}"
        )

    provenance = {
        "snapshot_id": f"{dataset_id}/{record['file']}",
        "sha256": expected_hash,
        "api_timestamp": record.get("api_timestamp"),
        "source_url": record.get("source_url"),
    }
    document = _load_raw_json(path, raw)
    return nvd_to_changes(document, provenance=provenance)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tara-maintenance-nvd")
    parser.add_argument("inputs", nargs="+", help="NVD API 2.0 JSON snapshots")
    parser.add_argument("--output", help="Write converted changes to this JSON file")
    parser.add_argument("--manifest", help="Verify inputs and attach snapshot provenance")
    args = parser.parse_args(argv)
    try:
        manifest = _load_manifest(Path(args.manifest)) if args.manifest else None
        changes = []
        for input_path in args.inputs:
            changes.extend(_convert_input(Path(input_path), manifest))
        rendered = json.dumps({"changes": changes}, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except (InputError, OSError, UnicodeError) as exc:
        print(f"tara-maintenance-nvd: {exc}", file=sys.stderr)
        return 2
    return 0


def entrypoint() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    entrypoint()
