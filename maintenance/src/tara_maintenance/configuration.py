"""Pure validation and three-valued evaluation for normalized NVD configurations."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .cpe import (
    RANGE_FIELDS,
    CPEBinding,
    concrete_identity,
    configuration_version_match,
    parse_cpe23,
)

JsonObject = dict[str, Any]
UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
SNAPSHOT_FIELDS = {"snapshot_id", "sha256", "api_timestamp", "api_url"}
LEGACY_FIELDS = {
    "affected_components",
    "affected_cpes",
    "affected_cpe_ranges",
    "applicability_unknown",
}
UNSUPPORTED_ATTRIBUTES = (
    (4, "update"),
    (5, "edition"),
    (6, "language"),
    (7, "sw_edition"),
    (8, "target_sw"),
    (9, "target_hw"),
    (10, "other"),
)


@dataclass(frozen=True)
class Evaluation:
    applicability: str
    evidence: JsonObject
    classifications: tuple[str, ...]


@dataclass(frozen=True)
class Expression:
    result: str
    vulnerable: tuple[tuple[int, int, int], ...] = ()
    platform: tuple[tuple[int, int, int], ...] = ()
    disqualified: tuple[tuple[tuple[int, int, int], str, str], ...] = ()


def validate_change(change: JsonObject) -> None:
    """Validate the complete normalized configuration representation."""

    configurations = change.get("configurations")
    if not isinstance(configurations, list):
        raise ValueError("configurations must be an array")
    mixed = LEGACY_FIELDS.intersection(change)
    if mixed:
        raise ValueError(f"configuration change mixes legacy fields: {sorted(mixed)}")
    snapshot = change.get("source_snapshot")
    if snapshot is not None or "source_snapshot" in change:
        if not isinstance(snapshot, dict) or set(snapshot) != SNAPSHOT_FIELDS:
            raise ValueError("source_snapshot must contain exactly its four defined keys")
        for field, value in snapshot.items():
            if value is not None and (not isinstance(value, str) or not value):
                raise ValueError(f"source_snapshot.{field} must be a nonempty string or null")
        digest = snapshot["sha256"]
        if digest is not None and not SHA256.fullmatch(digest):
            raise ValueError("source_snapshot.sha256 must be 64 hexadecimal characters")

    rule_identities: set[tuple[int, int, int]] = set()
    for config_position, configuration in enumerate(configurations):
        if not isinstance(configuration, dict):
            raise ValueError("each configuration must be an object")
        _index(configuration, "config_index", config_position)
        _operator(configuration, required=False)
        _validate_negate(configuration)
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list) or not nodes:
            raise ValueError("configuration nodes must be a nonempty array")
        for node_position, node in enumerate(nodes):
            if not isinstance(node, dict):
                raise ValueError("each node must be an object")
            if "children" in node:
                raise ValueError("node children are not supported by NVD schema 2.2.4")
            _index(node, "node_index", node_position)
            _operator(node, required=True)
            _validate_negate(node)
            rules = node.get("cpe_match")
            if not isinstance(rules, list) or not rules:
                raise ValueError("node cpe_match must be a nonempty array")
            for cpe_position, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    raise ValueError("each cpe_match rule must be an object")
                _index(rule, "cpe_index", cpe_position)
                identity = (config_position, node_position, cpe_position)
                if identity in rule_identities:
                    raise ValueError("duplicate configuration rule identity")
                rule_identities.add(identity)
                if not isinstance(rule.get("vulnerable"), bool):
                    raise ValueError("rule vulnerable must be boolean")
                if not isinstance(rule.get("criteria"), str):
                    raise ValueError("rule criteria must be a string")
                match_id = rule.get("match_criteria_id")
                if not isinstance(match_id, str) or not UUID.fullmatch(match_id):
                    raise ValueError("match_criteria_id must be a hyphenated UUID")
                for field in RANGE_FIELDS:
                    if field in rule and not isinstance(rule[field], str):
                        raise ValueError(f"{field} must be a string")


ALL_CPE_PARTS = frozenset(("a", "o", "h"))


def authoritative_parts(architecture: JsonObject, inventory_mode: str) -> frozenset[str]:
    """Return the CPE parts for which an absent product is a definitive negative.

    Completeness is a property of the artifact, not of a global switch: the item
    definition declares which categories it enumerates exhaustively. Closed mode
    keeps its existing meaning and treats every part as authoritative.
    """

    if inventory_mode == "closed":
        return ALL_CPE_PARTS
    item = architecture.get("item_definition", {})
    declaration = item.get("software_inventory") if isinstance(item, dict) else None
    if not isinstance(declaration, dict):
        return frozenset()
    parts = declaration.get("authoritative_parts")
    if parts is None:
        return frozenset()
    if not isinstance(parts, list) or any(
        not isinstance(part, str) or part not in ALL_CPE_PARTS for part in parts
    ):
        raise ValueError(
            "software_inventory.authoritative_parts must list CPE parts from 'a', 'o', 'h'"
        )
    return frozenset(parts)


def validate_closed_architecture(architecture: JsonObject) -> None:
    """Validate the explicit declaration and every in-scope inventory container."""

    item = architecture.get("item_definition", {})
    declaration = item.get("software_inventory") if isinstance(item, dict) else None
    if not isinstance(declaration, dict) or any(
        declaration.get(field) is not True
        for field in ("complete_for_item", "product_aliases_resolved")
    ):
        raise ValueError(
            "closed inventory requires complete_for_item and product_aliases_resolved"
        )
    components = architecture.get("components", [])
    if not isinstance(components, list):
        raise ValueError("Architecture 'components' must be an array")
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("closed inventory components must be objects")
        os_entry = component.get("os")
        if "os" in component and not isinstance(os_entry, dict):
            raise ValueError("closed inventory os values must be objects")
        hosted = component.get("hosted_software", [])
        if not isinstance(hosted, list):
            raise ValueError("closed inventory hosted_software must be an array")
        if os_entry is not None:
            _closed_cpe(os_entry)
        for entry in hosted:
            if not isinstance(entry, dict):
                raise ValueError("closed inventory hosted entries must be objects")
            _closed_cpe(entry)


def evaluate(
    configurations: list[JsonObject],
    inventory: list[JsonObject],
    inventory_mode: str,
    authoritative: frozenset[str] = frozenset(),
) -> Evaluation:
    """Evaluate every normalized expression without short-circuiting evidence."""

    parsed_inventory = []
    for entry in inventory:
        binding = parse_cpe23(entry["cpe"])
        if binding is not None and concrete_identity(binding):
            parsed_inventory.append((entry, binding))

    configuration_evidence = []
    classifications = []
    all_disqualified = []
    for configuration in configurations:
        config_index = configuration["config_index"]
        nodes = []
        node_expressions = []
        for node in configuration["nodes"]:
            node_index = node["node_index"]
            rule_expressions = []
            rule_evidence = []
            for rule in node["cpe_match"]:
                expression, evidence = _evaluate_rule(
                    rule, config_index, node_index, parsed_inventory,
                    inventory_mode, authoritative,
                )
                rule_expressions.append(expression)
                rule_evidence.append(evidence)
            combined = _combine(
                [item.result for item in rule_expressions], node["operator"],
                rule_expressions, "node",
            )
            node_expression = _negate(combined, node.get("negate", False), "node")
            nodes.append(
                {
                    "node_index": node_index,
                    "operator": node["operator"],
                    "negate": node.get("negate", False),
                    "result": node_expression.result,
                    "reason": None,
                    "vulnerable_witnesses": _identities(node_expression.vulnerable),
                    "platform_witnesses": _identities(node_expression.platform),
                    "rules": rule_evidence,
                }
            )
            node_expressions.append(node_expression)

        reason = None
        if "operator" in configuration:
            combined = _combine(
                [item.result for item in node_expressions], configuration["operator"],
                node_expressions, "configuration",
            )
        elif len(node_expressions) == 1:
            combined = node_expressions[0]
        else:
            combined = Expression(
                "UNKNOWN",
                disqualified=tuple(
                    item for node in node_expressions for item in node.disqualified
                ) + tuple(
                    (identity, "configuration", "configuration_unknown")
                    for node in node_expressions
                    for identity in node.vulnerable
                ),
            )
            reason = "missing_configuration_operator"
        config_expression = _negate(
            combined, configuration.get("negate", False), "configuration"
        )
        configuration_evidence.append(
            {
                "config_index": config_index,
                "operator": configuration.get("operator"),
                "negate": configuration.get("negate", False),
                "result": config_expression.result,
                "reason": reason,
                "vulnerable_witnesses": _identities(config_expression.vulnerable),
                "platform_witnesses": _identities(config_expression.platform),
                "nodes": nodes,
            }
        )
        classifications.append(_classify(nodes, config_expression))
        all_disqualified.extend(config_expression.disqualified)

    if "applicable" in classifications:
        applicability = "APPLICABLE"
    elif any(
        result["result"] == "UNKNOWN" or classification == "unsupported_true"
        for result, classification in zip(
            configuration_evidence, classifications, strict=True
        )
    ):
        applicability = "UNKNOWN"
    elif configuration_evidence:
        applicability = "NOT_APPLICABLE"
    else:
        applicability = "UNKNOWN"

    positive = sorted(
        {
            _tuple_identity(witness)
            for expression, classification in zip(
                configuration_evidence, classifications, strict=True
            )
            if classification == "applicable"
            for witness in expression["vulnerable_witnesses"]
        }
    )
    platforms = sorted(
        {
            _tuple_identity(witness)
            for expression in configuration_evidence
            if expression["result"] == "TRUE"
            for witness in expression["platform_witnesses"]
        }
    )
    disqualified = sorted(
        set(all_disqualified), key=lambda item: (item[0], item[1], item[2])
    )
    evidence = {
        "configurations": configuration_evidence,
        "positive_vulnerable_rules": _identities(positive),
        "platform_matches": _identities(platforms),
        "disqualified_matches": [
            {**_identity(identity), "level": level, "reason": reason}
            for identity, level, reason in disqualified
        ],
    }
    return Evaluation(applicability, evidence, tuple(classifications))


def _evaluate_rule(
    rule: JsonObject,
    config_index: int,
    node_index: int,
    inventory: list[tuple[JsonObject, CPEBinding]],
    inventory_mode: str,
    authoritative: frozenset[str] = frozenset(),
) -> tuple[Expression, JsonObject]:
    identity = (config_index, node_index, rule["cpe_index"])
    binding = parse_cpe23(rule["criteria"])
    reason = None
    if binding is None:
        reason = "unsupported_cpe" if _supported_cpe22(rule["criteria"]) else "malformed_cpe"
    elif not concrete_identity(binding):
        reason = "unsupported_cpe"
    unsupported_attributes = []
    if binding is not None:
        unsupported_attributes = [
            {"attribute": name, "value": binding.attributes[position].source}
            for position, name in UNSUPPORTED_ATTRIBUTES
            if not binding.attributes[position].is_full_wildcard
        ]
    if reason is None and binding is not None:
        if (
            any(field in rule for field in RANGE_FIELDS)
            and not binding.version.is_full_wildcard
        ) or (binding.version.has_wildcard and not binding.version.is_full_wildcard):
            reason = "unsupported_version_constraint"

    inventory_results = []
    entry_expressions = []
    if reason is None and binding is not None:
        bounds = {field: rule[field] for field in RANGE_FIELDS if field in rule}
        for entry, installed in inventory:
            if binding.key != installed.key:
                continue
            outcome, entry_reason = configuration_version_match(binding, installed, bounds)
            if outcome is True and unsupported_attributes:
                outcome, entry_reason = None, "unsupported_cpe"
            result = _truth(outcome)
            inventory_results.append(
                {
                    "component_id": entry["component_id"],
                    "software_kind": entry["kind"],
                    "installed_cpe": entry["cpe"],
                    "installed_version": installed.version.value,
                    "result": result,
                    "reason": entry_reason,
                    "descriptive_version": entry["descriptive_version"],
                }
            )
            entry_expressions.append((outcome, entry_reason, entry))
        inventory_results.sort(
            key=lambda item: (
                item["component_id"],
                item["software_kind"],
                item["installed_cpe"],
            )
        )

    if reason is None:
        if any(outcome is True for outcome, _, _ in entry_expressions):
            result, reason = "TRUE", "matched"
        elif any(outcome is None for outcome, _, _ in entry_expressions):
            result = "UNKNOWN"
            reason = next(
                item["reason"]
                for item in inventory_results
                if item["result"] == "UNKNOWN"
            )
        elif entry_expressions:
            result, reason = "FALSE", "version_outside_rule"
        else:
            # Absence is a definitive negative only for categories the artifact
            # declares exhaustive. Everywhere else it stays unknown.
            part = binding.key[0] if binding is not None else None
            if part in authoritative:
                result, reason = "FALSE", "no_compatible_product"
            else:
                result, reason = "UNKNOWN", "no_compatible_product"
    else:
        result = "UNKNOWN"

    evidence = {
        "config_index": config_index,
        "node_index": node_index,
        "cpe_index": rule["cpe_index"],
        "match_criteria_id": rule["match_criteria_id"],
        "criteria": rule["criteria"],
        "vulnerable": rule["vulnerable"],
        **{field: rule.get(field) for field in RANGE_FIELDS},
        "result": result,
        "reason": reason,
        "unsupported_attributes": unsupported_attributes,
        "inventory_results": inventory_results,
    }
    expression = Expression(result)
    if result == "TRUE":
        if rule["vulnerable"]:
            expression = Expression(result, vulnerable=(identity,))
        else:
            expression = Expression(result, platform=(identity,))
    return expression, evidence


def _combine(
    results: list[str], operator: str, inputs: list[Expression], level: str
) -> Expression:
    if operator == "AND":
        result = "FALSE" if "FALSE" in results else "TRUE" if all(item == "TRUE" for item in results) else "UNKNOWN"
        selected = inputs if result == "TRUE" else []
    else:
        result = "TRUE" if "TRUE" in results else "FALSE" if all(item == "FALSE" for item in results) else "UNKNOWN"
        selected = [item for item in inputs if item.result == "TRUE"] if result == "TRUE" else []
    inherited = tuple(item for expression in inputs for item in expression.disqualified)
    if result == "TRUE":
        return Expression(
            result,
            tuple(dict.fromkeys(identity for item in selected for identity in item.vulnerable)),
            tuple(dict.fromkeys(identity for item in selected for identity in item.platform)),
            inherited,
        )
    reason = f"{level}_{result.lower()}"
    return Expression(
        result,
        disqualified=inherited + tuple(
            (identity, level, reason)
            for expression in inputs
            for identity in expression.vulnerable
        ),
    )


def _negate(expression: Expression, negate: bool, level: str) -> Expression:
    if not negate:
        return expression
    result = {"TRUE": "FALSE", "FALSE": "TRUE", "UNKNOWN": "UNKNOWN"}[expression.result]
    disqualified = list(expression.disqualified)
    if expression.result == "TRUE":
        disqualified.extend((identity, level, "negated") for identity in expression.vulnerable)
    return Expression(result, disqualified=tuple(disqualified))


def _classify(nodes: list[JsonObject], expression: Expression) -> str:
    if expression.result != "TRUE":
        return "false" if expression.result == "FALSE" else "unknown"
    if expression.vulnerable:
        return "applicable"
    vulnerable_results = [
        rule["result"]
        for node in nodes
        for rule in node["rules"]
        if rule["vulnerable"]
    ]
    if expression.platform and all(result == "FALSE" for result in vulnerable_results):
        return "platform_only"
    return "unsupported_true"


def _index(item: JsonObject, field: str, position: int) -> None:
    value = item.get(field)
    if isinstance(value, bool) or not isinstance(value, int) or value != position:
        raise ValueError(f"{field} must equal its zero-based source position")


def _operator(item: JsonObject, *, required: bool) -> None:
    if "operator" not in item:
        if required:
            raise ValueError("node operator is required")
        return
    if item["operator"] not in {"AND", "OR"}:
        raise ValueError("operator must be AND or OR")


def _validate_negate(item: JsonObject) -> None:
    if "negate" in item and not isinstance(item["negate"], bool):
        raise ValueError("negate must be boolean")


def _closed_cpe(entry: JsonObject) -> None:
    cpe = entry.get("cpe")
    binding = parse_cpe23(cpe) if isinstance(cpe, str) else None
    if binding is None or not concrete_identity(binding):
        raise ValueError("closed inventory entries require concrete valid CPE 2.3 identities")


def _supported_cpe22(value: str) -> bool:
    return bool(re.fullmatch(r"cpe:/[aho](?::[^\s]*)?", value))


def _truth(value: bool | None) -> str:
    return "TRUE" if value is True else "FALSE" if value is False else "UNKNOWN"


def _identity(identity: tuple[int, int, int]) -> JsonObject:
    return dict(zip(("config_index", "node_index", "cpe_index"), identity, strict=True))


def _identities(identities: Any) -> list[JsonObject]:
    return [_identity(identity) for identity in identities]

def _tuple_identity(identity: JsonObject) -> tuple[int, int, int]:
    return identity["config_index"], identity["node_index"], identity["cpe_index"]


