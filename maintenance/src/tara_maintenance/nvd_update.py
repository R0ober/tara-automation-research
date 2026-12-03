"""Detect and validate monitored updates between paired NVD CVE snapshots."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from .baseline import InputError, JsonObject
from .nvd import _load_manifest, _load_raw_json, nvd_to_changes

FIELD_ORDER = (
    "last_modified",
    "vulnerability_status",
    "cvss",
    "cisa",
    "descriptions",
    "configurations",
)
POLICIES = {
    "last_modified": "record_only",
    "vulnerability_status": "analyst_review",
    "cvss": "analyst_review",
    "cisa": "analyst_review",
    "descriptions": "analyst_review",
    "configurations": "analyst_review",
}
CVSS_FIELDS = (
    ("v40", "cvssMetricV40"),
    ("v31", "cvssMetricV31"),
    ("v30", "cvssMetricV30"),
    ("v2", "cvssMetricV2"),
)
CISA_FIELDS = (
    ("exploit_added", "cisaExploitAdd"),
    ("action_due", "cisaActionDue"),
    ("required_action", "cisaRequiredAction"),
    ("vulnerability_name", "cisaVulnerabilityName"),
)
RANGE_FIELDS = (
    "version_start_including",
    "version_end_including",
    "version_start_excluding",
    "version_end_excluding",
)
LEGACY_FIELDS = frozenset(
    (
        "affected_components",
        "affected_cpes",
        "affected_cpe_ranges",
        "applicability_unknown",
    )
)
UPDATE_KEYS = frozenset(
    (
        "schema_version",
        "change_class",
        "raw_snapshots_differ",
        "changed_fields",
        "changes",
        "previous_source_snapshot",
        "current_source_snapshot",
    )
)
DIFFERENCE_KEYS = frozenset(("field", "operation", "before", "after", "policy"))
SNAPSHOT_KEYS = frozenset(("snapshot_id", "sha256", "api_timestamp", "api_url"))
PROVENANCE_KEYS = frozenset(("snapshot_id", "sha256", "api_timestamp", "source_url"))
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
UUID_PATTERN = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)
SHA256_PATTERN = re.compile(r"[0-9A-Fa-f]{64}")
ASCII_UPPER = str.maketrans(
    {chr(code): chr(code - 32) for code in range(ord("a"), ord("z") + 1)}
)


def _ascii_upper(value: str) -> str:
    return value.translate(ASCII_UPPER)


def _validate_finite_json_numbers(value: object, label: str, path: str = "") -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise InputError(f"{label}{path} contains a non-finite JSON number")
    if isinstance(value, Mapping):
        for key, item in value.items():
            _validate_finite_json_numbers(item, label, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _validate_finite_json_numbers(item, label, f"{path}[{index}]")


def _single_cve(document: object, label: str) -> tuple[JsonObject, str]:
    if not isinstance(document, dict):
        raise InputError(f"{label} NVD document must be an object")
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise InputError(f"{label} NVD document requires a 'vulnerabilities' array")
    if len(vulnerabilities) != 1:
        raise InputError(f"{label} NVD document must contain exactly one vulnerability")
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise InputError(f"{label} NVD vulnerability requires a cve object")
    cve = item["cve"]
    cve_id = cve.get("id")
    if not isinstance(cve_id, str):
        raise InputError(f"{label} NVD vulnerability is missing cve.id")
    normalized_id = _ascii_upper(cve_id)
    if not CVE_PATTERN.fullmatch(normalized_id):
        raise InputError(f"{label} NVD vulnerability has an invalid cve.id")
    return cve, normalized_id


def _input_provenance(provenance: object, label: str) -> tuple[JsonObject, JsonObject]:
    if not isinstance(provenance, Mapping):
        raise InputError(f"{label} provenance must be an object")
    if set(provenance) != PROVENANCE_KEYS:
        raise InputError(
            f"{label} provenance must contain exactly snapshot_id, sha256, "
            "api_timestamp, and source_url"
        )
    values: JsonObject = {}
    for field in ("snapshot_id", "sha256", "api_timestamp", "source_url"):
        value = provenance[field]
        if not isinstance(value, str) or not value.strip():
            raise InputError(f"{label} provenance requires a nonempty string '{field}'")
        values[field] = value
    if not SHA256_PATTERN.fullmatch(values["sha256"]):
        raise InputError(
            f"{label} provenance 'sha256' must contain exactly 64 hexadecimal characters"
        )
    source_snapshot = {
        "snapshot_id": values["snapshot_id"],
        "sha256": values["sha256"],
        "api_timestamp": values["api_timestamp"],
        "api_url": values["source_url"],
    }
    return values, source_snapshot


def _cvss_view(cve: JsonObject) -> JsonObject | None:
    metrics = cve.get("metrics", {})
    if not isinstance(metrics, dict):
        raise InputError("NVD cve.metrics must be an object")
    view: JsonObject = {}
    nonempty = False
    for target, source in CVSS_FIELDS:
        entries = metrics.get(source, [])
        if not isinstance(entries, list):
            raise InputError(f"NVD metrics.{source} must be an array")
        if any(not isinstance(entry, dict) for entry in entries):
            raise InputError(f"Every NVD metrics.{source} entry must be an object")
        view[target] = copy.deepcopy(entries)
        nonempty = nonempty or bool(entries)
    return view if nonempty else None


def _cisa_view(cve: JsonObject) -> JsonObject | None:
    if not any(source in cve for _, source in CISA_FIELDS):
        return None
    view: JsonObject = {}
    for target, source in CISA_FIELDS:
        value = cve.get(source)
        if source in cve and not isinstance(value, str):
            raise InputError(f"NVD cve.{source} must be a string when present")
        view[target] = value
    return view


def _descriptions_view(cve: JsonObject) -> list[JsonObject]:
    descriptions = cve.get("descriptions")
    if not isinstance(descriptions, list):
        raise InputError("NVD cve.descriptions must be an array")
    view = []
    for description in descriptions:
        if not isinstance(description, dict):
            raise InputError("Every NVD description must be an object")
        lang = description.get("lang")
        value = description.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise InputError("Every NVD description requires string lang and value fields")
        view.append({"lang": lang, "value": value})
    return view


def _monitored_views(cve: JsonObject) -> JsonObject:
    last_modified = cve.get("lastModified")
    if not isinstance(last_modified, str) or not last_modified.strip():
        raise InputError("NVD cve.lastModified must be a nonempty string")
    if "vulnStatus" in cve and not isinstance(cve["vulnStatus"], str):
        raise InputError("NVD cve.vulnStatus must be a string when present")
    return {
        "last_modified": last_modified,
        "vulnerability_status": cve.get("vulnStatus"),
        "cvss": _cvss_view(cve),
        "cisa": _cisa_view(cve),
        "descriptions": _descriptions_view(cve),
    }


def _json_equal(before: object, after: object) -> bool:
    if before is None or after is None:
        return before is None and after is None
    if isinstance(before, bool) or isinstance(after, bool):
        return isinstance(before, bool) and isinstance(after, bool) and before == after
    if isinstance(before, (int, float)) and isinstance(after, (int, float)):
        return before == after
    if isinstance(before, str) or isinstance(after, str):
        return isinstance(before, str) and isinstance(after, str) and before == after
    if isinstance(before, list) or isinstance(after, list):
        return (
            isinstance(before, list)
            and isinstance(after, list)
            and len(before) == len(after)
            and all(_json_equal(left, right) for left, right in zip(before, after))
        )
    if isinstance(before, dict) or isinstance(after, dict):
        return (
            isinstance(before, dict)
            and isinstance(after, dict)
            and before.keys() == after.keys()
            and all(_json_equal(before[key], after[key]) for key in before)
        )
    return type(before) is type(after) and before == after


def _multiset_equal(before: list[Any], after: list[Any], equality: Any) -> bool:
    if len(before) != len(after):
        return False
    unmatched = list(after)
    for left in before:
        for index, right in enumerate(unmatched):
            if equality(left, right):
                del unmatched[index]
                break
        else:
            return False
    return True


def _cvss_equal(before: object, after: object) -> bool:
    if before is None or after is None:
        return before is None and after is None
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    return all(
        _multiset_equal(before[field], after[field], _json_equal)
        for field, _ in CVSS_FIELDS
    )


def _descriptions_equal(before: object, after: object) -> bool:
    if not isinstance(before, list) or not isinstance(after, list):
        return False
    return _multiset_equal(before, after, _json_equal)


def _equivalence_configurations(configurations: list[JsonObject]) -> list[JsonObject]:
    result = []
    for configuration in configurations:
        converted = {
            key: copy.deepcopy(value)
            for key, value in configuration.items()
            if key not in {"config_index", "nodes"}
        }
        converted["negate"] = configuration.get("negate", False)
        nodes = []
        for node in configuration["nodes"]:
            converted_node = {
                key: copy.deepcopy(value)
                for key, value in node.items()
                if key not in {"node_index", "cpe_match"}
            }
            converted_node["negate"] = node.get("negate", False)
            rules = []
            for rule in node["cpe_match"]:
                converted_rule = {
                    key: copy.deepcopy(value)
                    for key, value in rule.items()
                    if key != "cpe_index"
                }
                converted_rule["match_criteria_id"] = rule["match_criteria_id"].lower()
                for field in RANGE_FIELDS:
                    converted_rule.setdefault(field, None)
                rules.append(converted_rule)
            converted_node["cpe_match"] = rules
            nodes.append(converted_node)
        converted["nodes"] = nodes
        result.append(converted)
    return result


def _configurations_equal(before: object, after: object) -> bool:
    if not isinstance(before, list) or not isinstance(after, list):
        return False
    before_configurations = _equivalence_configurations(cast(list[JsonObject], before))
    after_configurations = _equivalence_configurations(cast(list[JsonObject], after))

    def configuration_equal(left: JsonObject, right: JsonObject) -> bool:
        left_nodes = left["nodes"]
        right_nodes = right["nodes"]
        left_scalars = {key: value for key, value in left.items() if key != "nodes"}
        right_scalars = {key: value for key, value in right.items() if key != "nodes"}
        return _json_equal(left_scalars, right_scalars) and _multiset_equal(
            left_nodes, right_nodes, node_equal
        )

    def node_equal(left: JsonObject, right: JsonObject) -> bool:
        left_rules = left["cpe_match"]
        right_rules = right["cpe_match"]
        left_scalars = {key: value for key, value in left.items() if key != "cpe_match"}
        right_scalars = {key: value for key, value in right.items() if key != "cpe_match"}
        return _json_equal(left_scalars, right_scalars) and _multiset_equal(
            left_rules, right_rules, _json_equal
        )

    return _multiset_equal(before_configurations, after_configurations, configuration_equal)


def _values_equal(field: str, before: object, after: object) -> bool:
    if field == "cvss":
        return _cvss_equal(before, after)
    if field == "descriptions":
        return _descriptions_equal(before, after)
    if field == "configurations":
        return _configurations_equal(before, after)
    return _json_equal(before, after)


def _difference(field: str, before: object, after: object) -> JsonObject | None:
    if _values_equal(field, before, after):
        return None
    if before is None:
        operation = "added"
    elif after is None:
        operation = "removed"
    else:
        operation = "modified"
    return {
        "field": field,
        "operation": operation,
        "before": copy.deepcopy(before),
        "after": copy.deepcopy(after),
        "policy": POLICIES[field],
    }


def diff_nvd_snapshots(
    previous_document: JsonObject,
    current_document: JsonObject,
    *,
    previous_provenance: Mapping[str, object],
    current_provenance: Mapping[str, object],
) -> JsonObject:
    """Return the current normalized change with deterministic update evidence."""

    _validate_finite_json_numbers(previous_document, "Previous NVD document")
    _validate_finite_json_numbers(current_document, "Current NVD document")

    previous_input, previous_snapshot = _input_provenance(previous_provenance, "Previous")
    current_input, current_snapshot = _input_provenance(current_provenance, "Current")
    previous = copy.deepcopy(previous_document)
    current = copy.deepcopy(current_document)
    previous_cve, previous_id = _single_cve(previous, "Previous")
    current_cve, current_id = _single_cve(current, "Current")
    if previous_id != current_id:
        raise InputError("Previous and current NVD CVE identifiers do not match")
    previous_cve["id"] = previous_id
    current_cve["id"] = current_id

    previous_views = _monitored_views(previous_cve)
    current_views = _monitored_views(current_cve)
    previous_changes = nvd_to_changes(previous, provenance=previous_input)
    current_changes = nvd_to_changes(current, provenance=current_input)
    previous_views["configurations"] = previous_changes[0]["configurations"]
    current_views["configurations"] = current_changes[0]["configurations"]

    change = current_changes[0]
    if current_views["cisa"] is not None:
        change["cisa"] = copy.deepcopy(current_views["cisa"])

    differences = []
    for field in FIELD_ORDER:
        difference = _difference(field, previous_views[field], current_views[field])
        if difference is not None:
            differences.append(difference)
    changed_fields = [difference["field"] for difference in differences]
    if not changed_fields:
        change_class = "no_monitored_change"
    elif changed_fields == ["last_modified"]:
        change_class = "metadata_only"
    else:
        change_class = "content_updated"
    raw_snapshots_differ = (
        previous_snapshot["sha256"].lower() != current_snapshot["sha256"].lower()
    )
    if differences and not raw_snapshots_differ:
        raise InputError("Equal snapshot SHA-256 values cannot accompany monitored changes")
    change["cve_update"] = {
        "schema_version": "1.0",
        "change_class": change_class,
        "raw_snapshots_differ": raw_snapshots_differ,
        "changed_fields": changed_fields,
        "changes": differences,
        "previous_source_snapshot": previous_snapshot,
        "current_source_snapshot": current_snapshot,
    }
    validate_cve_update(change)
    return change


def _validate_snapshot(snapshot: object, label: str) -> None:
    if not isinstance(snapshot, dict) or set(snapshot) != SNAPSHOT_KEYS:
        raise InputError(
            f"{label} must contain exactly snapshot_id, sha256, api_timestamp, and api_url"
        )
    for field in ("snapshot_id", "sha256", "api_timestamp", "api_url"):
        if not isinstance(snapshot[field], str) or not snapshot[field].strip():
            raise InputError(f"{label}.{field} must be a nonempty string")
    if not SHA256_PATTERN.fullmatch(snapshot["sha256"]):
        raise InputError(f"{label}.sha256 must contain exactly 64 hexadecimal characters")


def _validate_cvss_value(value: object, label: str) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or set(value) != {field for field, _ in CVSS_FIELDS}:
        raise InputError(f"{label} must be null or a complete four-array CVSS view")
    nonempty = False
    for field, _ in CVSS_FIELDS:
        entries = value[field]
        if not isinstance(entries, list) or any(not isinstance(item, dict) for item in entries):
            raise InputError(f"{label}.{field} must be an array of objects")
        nonempty = nonempty or bool(entries)
    if not nonempty:
        raise InputError(f"{label} must contain at least one CVSS metric object")


def _validate_cisa_value(value: object, label: str) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or set(value) != {field for field, _ in CISA_FIELDS}:
        raise InputError(f"{label} must be null or a complete four-key CISA view")
    if any(value[field] is not None and not isinstance(value[field], str) for field, _ in CISA_FIELDS):
        raise InputError(f"{label} values must be strings or null")
    if all(value[field] is None for field, _ in CISA_FIELDS):
        raise InputError(f"{label} must contain at least one non-null CISA value")


def _validate_descriptions_value(value: object, label: str) -> None:
    if not isinstance(value, list):
        raise InputError(f"{label} must be a description array")
    for entry in value:
        if not isinstance(entry, dict) or set(entry) != {"lang", "value"}:
            raise InputError(f"{label} entries must contain exactly lang and value")
        if not isinstance(entry["lang"], str) or not isinstance(entry["value"], str):
            raise InputError(f"{label} lang and value must be strings")


def _validate_configurations_value(value: object, label: str) -> None:
    if not isinstance(value, list):
        raise InputError(f"{label} must be a configuration array")
    for config_index, configuration in enumerate(value):
        location = f"{label} configuration {config_index}"
        if not isinstance(configuration, dict):
            raise InputError(f"{location} must be an object")
        allowed = {"config_index", "operator", "negate", "nodes"}
        if set(configuration) - allowed or not {"config_index", "negate", "nodes"} <= set(configuration):
            raise InputError(f"{location} has an invalid source-view shape")
        if type(configuration["config_index"]) is not int or configuration["config_index"] != config_index:
            raise InputError(f"{location} has an invalid config_index")
        if "operator" in configuration and configuration["operator"] not in ("AND", "OR"):
            raise InputError(f"{location} operator must be AND or OR")
        if not isinstance(configuration["negate"], bool):
            raise InputError(f"{location} negate must be boolean")
        nodes = configuration["nodes"]
        if not isinstance(nodes, list) or not nodes:
            raise InputError(f"{location} requires a nonempty nodes array")
        for node_index, node in enumerate(nodes):
            node_location = f"{location} node {node_index}"
            if not isinstance(node, dict) or set(node) != {
                "node_index",
                "operator",
                "negate",
                "cpe_match",
            }:
                raise InputError(f"{node_location} has an invalid source-view shape")
            if type(node["node_index"]) is not int or node["node_index"] != node_index:
                raise InputError(f"{node_location} has an invalid node_index")
            if node["operator"] not in ("AND", "OR"):
                raise InputError(f"{node_location} operator must be AND or OR")
            if not isinstance(node["negate"], bool):
                raise InputError(f"{node_location} negate must be boolean")
            rules = node["cpe_match"]
            if not isinstance(rules, list) or not rules:
                raise InputError(f"{node_location} requires a nonempty cpe_match array")
            for cpe_index, rule in enumerate(rules):
                rule_location = f"{node_location} cpe_match {cpe_index}"
                required = {"cpe_index", "vulnerable", "criteria", "match_criteria_id"}
                allowed_rules = required | set(RANGE_FIELDS)
                if not isinstance(rule, dict) or not required <= set(rule) or set(rule) - allowed_rules:
                    raise InputError(f"{rule_location} has an invalid source-view shape")
                if type(rule["cpe_index"]) is not int or rule["cpe_index"] != cpe_index:
                    raise InputError(f"{rule_location} has an invalid cpe_index")
                if not isinstance(rule["vulnerable"], bool):
                    raise InputError(f"{rule_location} vulnerable must be boolean")
                if not isinstance(rule["criteria"], str):
                    raise InputError(f"{rule_location} criteria must be a string")
                if not isinstance(rule["match_criteria_id"], str) or not UUID_PATTERN.fullmatch(
                    rule["match_criteria_id"]
                ):
                    raise InputError(f"{rule_location} match_criteria_id must be a UUID")
                for field in RANGE_FIELDS:
                    if field in rule and not isinstance(rule[field], str):
                        raise InputError(f"{rule_location} {field} must be a string")


def _validate_difference_shape(field: str, before: object, after: object) -> None:
    for side, value in (("before", before), ("after", after)):
        label = f"cve_update {field} {side}"
        if field == "last_modified":
            if not isinstance(value, str) or not value.strip():
                raise InputError(f"{label} must be a nonempty string")
        elif field == "vulnerability_status":
            if value is not None and not isinstance(value, str):
                raise InputError(f"{label} must be a string or null")
        elif field == "cvss":
            _validate_cvss_value(value, label)
        elif field == "cisa":
            _validate_cisa_value(value, label)
        elif field == "descriptions":
            _validate_descriptions_value(value, label)
        else:
            _validate_configurations_value(value, label)


def validate_cve_update(change: JsonObject) -> None:
    """Validate the closed additive update contract when ``cve_update`` exists."""

    _validate_finite_json_numbers(change, "Change")
    if not isinstance(change, dict):
        raise InputError("Change must be an object")
    if "cve_update" not in change:
        return
    if change.get("source") != "NVD":
        raise InputError("cve_update requires source exactly 'NVD'")
    if change.get("type") != "vulnerability":
        raise InputError("cve_update requires type exactly 'vulnerability'")
    if "configurations" not in change:
        raise InputError("cve_update requires the configurations representation")
    legacy = LEGACY_FIELDS & set(change)
    if legacy:
        raise InputError("cve_update cannot be mixed with legacy applicability fields")
    _validate_configurations_value(change["configurations"], "change.configurations")

    update = change["cve_update"]
    if not isinstance(update, dict) or set(update) != UPDATE_KEYS:
        raise InputError("cve_update has unknown or missing keys")
    if update["schema_version"] != "1.0":
        raise InputError("cve_update.schema_version must be '1.0'")
    if not isinstance(update["change_class"], str) or update["change_class"] not in {
        "no_monitored_change",
        "metadata_only",
        "content_updated",
    }:
        raise InputError("cve_update.change_class is invalid")
    if not isinstance(update["raw_snapshots_differ"], bool):
        raise InputError("cve_update.raw_snapshots_differ must be boolean")
    changed_fields = update["changed_fields"]
    entries = update["changes"]
    if not isinstance(changed_fields, list) or not isinstance(entries, list):
        raise InputError("cve_update.changed_fields and changes must be arrays")
    if any(field not in FIELD_ORDER for field in changed_fields):
        raise InputError("cve_update.changed_fields contains an unknown field")
    if len(set(changed_fields)) != len(changed_fields):
        raise InputError("cve_update.changed_fields contains duplicates")
    if changed_fields != [field for field in FIELD_ORDER if field in changed_fields]:
        raise InputError("cve_update.changed_fields is not in canonical order")
    if any(not isinstance(entry, dict) for entry in entries):
        raise InputError("Every cve_update.changes entry must be an object")
    if changed_fields != [entry["field"] for entry in entries if "field" in entry] or any(
        "field" not in entry for entry in entries
    ):
        raise InputError("cve_update changed_fields and changes entries must correspond")

    previous_snapshot = update["previous_source_snapshot"]
    current_snapshot = update["current_source_snapshot"]
    _validate_snapshot(previous_snapshot, "previous_source_snapshot")
    _validate_snapshot(current_snapshot, "current_source_snapshot")
    if change.get("source_snapshot") != current_snapshot:
        raise InputError("current_source_snapshot must equal change.source_snapshot")
    expected_raw_difference = (
        previous_snapshot["sha256"].lower() != current_snapshot["sha256"].lower()
    )
    if update["raw_snapshots_differ"] != expected_raw_difference:
        raise InputError("cve_update.raw_snapshots_differ disagrees with snapshot hashes")

    for entry in entries:
        if set(entry) != DIFFERENCE_KEYS:
            raise InputError("Every cve_update difference must have exactly five keys")
        field = entry["field"]
        operation = entry["operation"]
        before = entry["before"]
        after = entry["after"]
        if entry["policy"] != POLICIES[field]:
            raise InputError(f"cve_update {field} has an invalid policy")
        allowed_operations = {
            "last_modified": {"modified"},
            "descriptions": {"modified"},
            "configurations": {"modified"},
        }.get(field, {"added", "removed", "modified"})
        if not isinstance(operation, str) or operation not in allowed_operations:
            raise InputError(f"cve_update {field} has an invalid operation")
        _validate_difference_shape(field, before, after)
        expected_operation = "added" if before is None else "removed" if after is None else "modified"
        if operation != expected_operation:
            raise InputError(f"cve_update {field} operation disagrees with before/after")
        if _values_equal(field, before, after):
            raise InputError(f"cve_update {field} describes equivalent values")
        if field == "last_modified" and (
            "last_modified" not in change or after != change["last_modified"]
        ):
            raise InputError("last_modified after value disagrees with the current change")
        if field == "vulnerability_status" and (
            "vulnerability_status" not in change or after != change["vulnerability_status"]
        ):
            raise InputError("vulnerability_status after value disagrees with the current change")
        if field == "configurations" and not _json_equal(after, change["configurations"]):
            raise InputError("configurations after value disagrees with the current change")
        if field == "cisa":
            if after is None and "cisa" in change:
                raise InputError("Removed CISA evidence requires top-level cisa to be absent")
            if after is not None and ("cisa" not in change or not _json_equal(after, change["cisa"])):
                raise InputError("CISA after value disagrees with the current change")
    if "cisa" in change:
        _validate_cisa_value(change["cisa"], "change.cisa")
        if change["cisa"] is None:
            raise InputError("Top-level cisa must be a non-null complete CISA view")

    if update["change_class"] == "no_monitored_change" and changed_fields:
        raise InputError("no_monitored_change requires empty difference lists")
    if update["change_class"] == "metadata_only":
        if changed_fields != ["last_modified"]:
            raise InputError("metadata_only requires only last_modified")
        if not update["raw_snapshots_differ"]:
            raise InputError("metadata_only requires different raw hashes")
    if update["change_class"] == "content_updated":
        if not changed_fields or changed_fields == ["last_modified"]:
            raise InputError("content_updated requires a non-metadata monitored change")
        if not update["raw_snapshots_differ"]:
            raise InputError("content_updated requires different raw hashes")


def _validate_manifest_record(record: JsonObject) -> None:
    sha256 = record.get("sha256")
    if not isinstance(sha256, str) or not SHA256_PATTERN.fullmatch(sha256):
        raise InputError("NVD manifest record has an invalid sha256")
    for field in ("source_url", "api_timestamp"):
        if not isinstance(record.get(field), str) or not record[field].strip():
            raise InputError(f"NVD manifest record requires a nonempty string {field}")
    for field in ("cve_id", "last_modified"):
        if field in record and not isinstance(record[field], str):
            raise InputError(f"NVD manifest record {field} must be a string when present")


def _load_verified_input(
    input_path: Path, manifest_path: Path
) -> tuple[JsonObject, JsonObject]:
    dataset_id, records = _load_manifest(manifest_path)
    for _, record in records:
        _validate_manifest_record(record)
    resolved_input = input_path.resolve()
    matches = [record for path, record in records if path == resolved_input]
    if not matches:
        raise InputError(f"NVD input {input_path} has no manifest record")
    if len(matches) > 1:
        kind = "duplicate" if all(record == matches[0] for record in matches[1:]) else "ambiguous"
        raise InputError(f"NVD input {input_path} has {kind} manifest matches")
    record = matches[0]
    raw = input_path.read_bytes()
    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != record["sha256"].lower():
        raise InputError(
            f"NVD input {input_path} SHA-256 mismatch: expected "
            f"{record['sha256']}, got {actual_hash}"
        )
    document = _load_raw_json(input_path, raw)
    cve, normalized_id = _single_cve(document, f"NVD input {input_path}")
    if "cve_id" in record and _ascii_upper(record["cve_id"]) != normalized_id:
        raise InputError(f"NVD manifest cve_id disagrees with raw input {input_path}")
    if "last_modified" in record and record["last_modified"] != cve.get("lastModified"):
        raise InputError(f"NVD manifest last_modified disagrees with raw input {input_path}")
    provenance = {
        "snapshot_id": f"{dataset_id}/{record['file']}",
        "sha256": record["sha256"],
        "api_timestamp": record["api_timestamp"],
        "source_url": record["source_url"],
    }
    return document, provenance


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tara-maintenance-nvd-diff")
    parser.add_argument(
        "--previous", required=True, help="Path to the previous NVD CVE JSON snapshot"
    )
    parser.add_argument(
        "--previous-manifest", required=True, help="Manifest verifying the previous snapshot"
    )
    parser.add_argument(
        "--current", required=True, help="Path to the current NVD CVE JSON snapshot"
    )
    parser.add_argument(
        "--current-manifest", required=True, help="Manifest verifying the current snapshot"
    )
    parser.add_argument(
        "--output", required=True, help="Path for the output change JSON document"
    )
    args = parser.parse_args(argv)
    previous = Path(args.previous)
    previous_manifest = Path(args.previous_manifest)
    current = Path(args.current)
    current_manifest = Path(args.current_manifest)
    output = Path(args.output)
    try:
        output_resolved = output.resolve()
        protected_paths = {
            previous.resolve(),
            previous_manifest.resolve(),
            current.resolve(),
            current_manifest.resolve(),
        }
        if output_resolved in protected_paths:
            raise InputError("Diff output path collides with an input or manifest")
        previous_document, previous_provenance = _load_verified_input(
            previous, previous_manifest
        )
        current_document, current_provenance = _load_verified_input(current, current_manifest)
        change = diff_nvd_snapshots(
            previous_document,
            current_document,
            previous_provenance=previous_provenance,
            current_provenance=current_provenance,
        )
        try:
            rendered = json.dumps(
                {"changes": [change]}, indent=2, ensure_ascii=False, allow_nan=False
            ) + "\n"
        except ValueError as exc:
            raise InputError(f"Cannot render diff output as standard JSON: {exc}") from exc
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    except (InputError, OSError, UnicodeError) as exc:
        print(f"tara-maintenance-nvd-diff: {exc}", file=sys.stderr)
        return 2
    return 0


def entrypoint() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    entrypoint()
