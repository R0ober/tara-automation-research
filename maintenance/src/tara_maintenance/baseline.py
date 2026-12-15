"""Rule-based TARA maintenance baseline.

The baseline links vulnerability and component changes to the supplied item
architecture. It never treats missing impact information as evidence that a
change is irrelevant.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator

from . import configuration
from .cpe import product_key, rule_matches_version

JsonObject = dict[str, Any]

if TYPE_CHECKING:
    from .enrichment import Enrichment
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class InputError(ValueError):
    """Raised when an input document cannot be used by the baseline."""


@dataclass(frozen=True)
class AttackReference:
    """An attack-tree node relevant to a component or vulnerability."""

    scenario_id: str
    node_id: str
    title: str
    target_component: str | None
    vulnerability_reference: str | None

    def as_dict(self) -> JsonObject:
        result: JsonObject = {
            "threat_scenario_id": self.scenario_id,
            "node_id": self.node_id,
            "title": self.title,
        }
        if self.target_component:
            result["target_component"] = self.target_component
        if self.vulnerability_reference:
            result["vulnerability_reference"] = self.vulnerability_reference
        return result


def load_json(path: str | Path) -> JsonObject:
    """Load a JSON object and convert file/parse failures to ``InputError``."""

    source = Path(path)
    try:
        with source.open(encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InputError(f"Cannot load JSON from {source}: {exc}") from exc
    if not isinstance(value, dict):
        raise InputError(f"JSON root in {source} must be an object")
    return value


def _configuration_update_decision(
    change: JsonObject,
    applicability: str,
    matched_component_ids: set[str],
    existing_references: list[JsonObject],
) -> tuple[str, str]:
    """Return the canonical decision and rationale for a validated CVE update."""

    update = change["cve_update"]
    status_difference = next(
        (
            item
            for item in update["changes"]
            if item["field"] == "vulnerability_status"
        ),
        None,
    )
    rejection_transition = bool(
        status_difference
        and status_difference["before"] != "Rejected"
        and status_difference["after"] == "Rejected"
    )
    on_target = any(
        reference.get("target_component") in matched_component_ids
        for reference in existing_references
    )

    if rejection_transition and existing_references:
        decision = "review_required"
        rationale = (
            f"{change['cve_id']} transitioned to Rejected while it is still "
            "referenced by the TARA; review the conflicting reference."
        )
    elif applicability == "UNKNOWN":
        decision = "unresolved"
        rationale = (
            "Configuration evidence is incomplete or unsupported; current "
            "applicability to the item remains UNKNOWN."
        )
    elif applicability == "NOT_APPLICABLE" and existing_references:
        decision = "review_required"
        rationale = (
            f"{change['cve_id']} is referenced by the TARA, but current "
            "configuration applicability is NOT_APPLICABLE; review the conflict."
        )
    elif applicability == "APPLICABLE" and on_target:
        if update["change_class"] == "content_updated":
            categories = {
                "vulnerability_status": "vulnerability status",
                "cvss": "CVSS",
                "cisa": "CISA",
                "descriptions": "descriptions",
                "configurations": "configurations",
            }
            changed_categories = ", ".join(
                categories[field]
                for field in update["changed_fields"]
                if field in categories
            )
            decision = "review_required"
            rationale = (
                f"NVD content update changed {changed_categories} for an "
                "applicable CVE with an on-target TARA reference; analyst "
                "review is required."
            )
        else:
            decision = "no_review"
            rationale = (
                f"{change['cve_id']} has an on-target TARA reference and the "
                "comparison contains no content-triggered review."
            )
    elif applicability == "APPLICABLE":
        decision = "review_required"
        if existing_references:
            rationale = (
                f"{change['cve_id']} is applicable, but its existing TARA "
                "references are off-target for every positively matched component."
            )
        else:
            rationale = (
                f"{change['cve_id']} is an applicable new CVE with affirmative "
                "vulnerable-product evidence and no on-target TARA reference."
            )
    else:
        decision = "no_review"
        rationale = (
            "The current configuration expression is NOT_APPLICABLE for the "
            "supplied architecture and inventory, and no TARA reference exists."
        )
    return decision, rationale


def evaluate_changes(
    tara: JsonObject,
    architecture: JsonObject,
    changes: JsonObject,
    *,
    inventory_mode: str = "open",
    enrichment: "Enrichment | None" = None,
) -> JsonObject:
    """Evaluate a change document against a TARA and its item architecture."""

    return MaintenanceBaseline(
        tara, architecture, inventory_mode=inventory_mode
    ).evaluate(changes, enrichment=enrichment)


class MaintenanceBaseline:
    """Index reference artifacts and produce deterministic review decisions."""

    def __init__(
        self, tara: JsonObject, architecture: JsonObject, *, inventory_mode: str = "open"
    ) -> None:
        if not isinstance(tara, dict) or not isinstance(architecture, dict):
            raise InputError("TARA and architecture roots must be objects")
        if inventory_mode not in {"open", "closed"}:
            raise InputError("inventory_mode must be 'open' or 'closed'")
        self.tara = tara
        self.architecture = architecture
        self.inventory_mode = inventory_mode
        if not isinstance(self.tara.get("tara_metadata", {}), dict):
            raise InputError("TARA 'tara_metadata' must be an object")
        if not isinstance(self.architecture.get("item_definition", {}), dict):
            raise InputError("Architecture 'item_definition' must be an object")
        self._validate_item_identity()
        if inventory_mode == "closed":
            try:
                configuration.validate_closed_architecture(architecture)
            except ValueError as error:
                raise InputError(str(error)) from error
        try:
            self._authoritative_parts = configuration.authoritative_parts(
                architecture, inventory_mode
            )
        except ValueError as error:
            raise InputError(str(error)) from error

        self._component_names: dict[str, str] = {}
        self._cpe_inventory: dict[str, list[JsonObject]] = defaultdict(list)
        self._cpe_products: dict[tuple[str, str, str], list[JsonObject]] = defaultdict(list)
        self._configuration_inventory: list[JsonObject] = []
        self._component_scenarios: dict[str, set[str]] = defaultdict(set)
        self._component_attacks: dict[str, list[AttackReference]] = defaultdict(list)
        self._cve_attacks: dict[str, list[AttackReference]] = defaultdict(list)
        self._index_architecture()
        self._index_tara()

    def evaluate(
        self, changes: JsonObject, *, enrichment: "Enrichment | None" = None
    ) -> JsonObject:
        """Return one recommendation per change, preserving input order."""

        if not isinstance(changes, dict) or not isinstance(changes.get("changes"), list):
            raise InputError("Change document must contain a 'changes' array")

        validated: list[JsonObject] = []
        seen_ids: set[str] = set()
        for position, raw_change in enumerate(changes["changes"]):
            if not isinstance(raw_change, dict):
                raise InputError(f"Change at index {position} must be an object")
            change = self._validate_change(raw_change, position)
            if change["change_id"] in seen_ids:
                raise InputError(f"Duplicate change_id: {change['change_id']}")
            seen_ids.add(change["change_id"])
            validated.append(change)

        recommendations: list[JsonObject] = []
        for change in validated:
            if change["type"] == "vulnerability":
                recommendations.append(self._evaluate_vulnerability(change))
            else:
                recommendations.append(self._evaluate_component_change(change))
        priority_order = None
        if enrichment is not None:
            from .enrichment import apply as apply_enrichment

            priority_order = apply_enrichment(
                recommendations,
                enrichment,
                {change["change_id"]: change for change in validated},
            )

        counts = {
            decision: sum(item["decision"] == decision for item in recommendations)
            for decision in ("review_required", "no_review", "unresolved")
        }
        metadata = self.tara.get("tara_metadata", {})
        report: JsonObject = {
            "schema_version": "1.0",
            "tara": {
                "document_id": metadata.get("document_id"),
                "version": metadata.get("version"),
                "item_id": metadata.get("item_id"),
            },
            "summary": {"total": len(recommendations), **counts},
            "recommendations": recommendations,
        }
        if priority_order is not None:
            report["priority_order"] = priority_order
        return report

    def _validate_item_identity(self) -> None:
        tara_item = self.tara.get("tara_metadata", {}).get("item_id")
        architecture_item = self.architecture.get("item_definition", {}).get("item_id")
        if tara_item and architecture_item and tara_item != architecture_item:
            raise InputError(
                f"TARA item_id {tara_item!r} does not match architecture "
                f"item_id {architecture_item!r}"
            )

    def _index_architecture(self) -> None:
        components = self.architecture.get("components", [])
        if not isinstance(components, list):
            raise InputError("Architecture 'components' must be an array")
        for component in components:
            if not isinstance(component, dict) or not component.get("component_id"):
                raise InputError("Each architecture component requires a component_id")
            component_id = component["component_id"]
            if component_id in self._component_names:
                raise InputError(f"Duplicate architecture component_id: {component_id}")
            self._component_names[component_id] = component.get("name", component_id)

            software_entries: list[tuple[str, JsonObject]] = []
            os_entry = component.get("os")
            if isinstance(os_entry, dict):
                software_entries.append(("operating_system", os_entry))
            hosted = component.get("hosted_software", [])
            if isinstance(hosted, list):
                software_entries.extend(
                    ("hosted_software", entry)
                    for entry in hosted
                    if isinstance(entry, dict)
                )
            for kind, software in software_entries:
                cpe = software.get("cpe")
                if not isinstance(cpe, str) or not cpe:
                    continue
                self._configuration_inventory.append(
                    {
                        "component_id": component_id,
                        "kind": kind,
                        "name": software.get("name"),
                        "descriptive_version": (
                            software.get("kernel_version")
                            if software.get("kernel_version") is not None
                            else software.get("version")
                        ),
                        "cpe": cpe,
                    }
                )
                inventory_entry = {
                    "component_id": component_id,
                    "kind": kind,
                    "name": software.get("name"),
                    "version": software.get("version")
                    or software.get("kernel_version"),
                    "cpe": cpe,
                }
                self._cpe_inventory[cpe].append(inventory_entry)
                key = product_key(cpe)
                if key:
                    self._cpe_products[key].append(inventory_entry)

    def _index_tara(self) -> None:
        scenarios = self.tara.get("threat_scenarios_and_attack_trees", [])
        if not isinstance(scenarios, list):
            raise InputError("TARA 'threat_scenarios_and_attack_trees' must be an array")
        for scenario in scenarios:
            if not isinstance(scenario, dict):
                continue
            scenario_id = str(scenario.get("threat_scenario_id", ""))
            asset = scenario.get("targeted_asset", {})
            if isinstance(asset, dict):
                parent_component = asset.get("parent_component")
                if parent_component is not None and not isinstance(parent_component, str):
                    raise InputError("TARA 'parent_component' must be a string or null")
                if parent_component:
                    self._component_scenarios[parent_component].add(scenario_id)
            root = scenario.get("attack_tree")
            if isinstance(root, dict):
                self._index_attack_node(root, scenario_id)

    def _index_attack_node(self, node: JsonObject, scenario_id: str) -> None:
        for field in ("target_component", "vulnerability_reference"):
            value = node.get(field)
            if value is not None and not isinstance(value, str):
                raise InputError(f"Attack node '{field}' must be a string or null")
        reference = AttackReference(
            scenario_id=scenario_id,
            node_id=str(node.get("node_id", "")),
            title=str(node.get("title", "")),
            target_component=node.get("target_component"),
            vulnerability_reference=node.get("vulnerability_reference"),
        )
        if reference.target_component:
            self._component_attacks[reference.target_component].append(reference)
        if reference.vulnerability_reference:
            for match in CVE_PATTERN.finditer(reference.vulnerability_reference):
                self._cve_attacks[match.group(0).upper()].append(reference)
        children = node.get("children", [])
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    self._index_attack_node(child, scenario_id)

    def _validate_change(self, change: JsonObject, position: int) -> JsonObject:
        if "cve_update" in change:
            # Imported lazily because nvd_update shares this module's InputError.
            from .nvd_update import validate_cve_update

            try:
                validate_cve_update(change)
            except InputError as error:
                change_id = change.get("change_id")
                context = (
                    f"Change {change_id} at index {position}"
                    if isinstance(change_id, str) and change_id.strip()
                    else f"Change at index {position}"
                )
                raise InputError(f"{context}: {error}") from error
        for field in ("change_id", "type", "source"):
            if not isinstance(change.get(field), str) or not change[field].strip():
                raise InputError(
                    f"Change at index {position} requires a non-empty string '{field}'"
                )
        if "source_url" in change and not isinstance(change["source_url"], str):
            raise InputError(f"Change {change['change_id']}: source_url must be a string")

        change_type = change["type"]
        if "configurations" in change:
            if change_type != "vulnerability":
                raise InputError("configurations are only valid on vulnerability changes")
            try:
                configuration.validate_change(change)
            except ValueError as error:
                raise InputError(f"Change {change['change_id']}: {error}") from error
            cve_id = change.get("cve_id")
            if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id.strip()):
                raise InputError(f"Change {change['change_id']}: cve_id must be a valid CVE identifier")
            normalized = dict(change)
            normalized["cve_id"] = cve_id.strip().upper()
            return normalized
        if change_type == "vulnerability":
            cve_id = change.get("cve_id")
            if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id.strip()):
                raise InputError(
                    f"Change {change['change_id']}: cve_id must be a valid CVE identifier"
                )
            normalized = dict(change)
            normalized["cve_id"] = cve_id.strip().upper()
            components = self._string_list(change, "affected_components")
            cpes = self._string_list(change, "affected_cpes")
            ranges = self._cpe_range_list(change)
            applicability_unknown = change.get("applicability_unknown", False)
            if not isinstance(applicability_unknown, bool):
                raise InputError(
                    f"Change {change['change_id']}: applicability_unknown must be boolean"
                )
            if not components and not cpes and not ranges and not applicability_unknown:
                raise InputError(
                    f"Change {change['change_id']}: vulnerability requires "
                    "affected_components, affected_cpes, or affected_cpe_ranges"
                )
            normalized["affected_components"] = components
            normalized["affected_cpes"] = cpes
            normalized["affected_cpe_ranges"] = ranges
            normalized["applicability_unknown"] = applicability_unknown
            return normalized

        if change_type == "component_change":
            if not isinstance(change.get("component_id"), str) or not change[
                "component_id"
            ].strip():
                raise InputError(
                    f"Change {change['change_id']}: component_change requires component_id"
                )
            if "before" not in change or "after" not in change:
                raise InputError(
                    f"Change {change['change_id']}: component_change requires before and after"
                )
            return change

        raise InputError(
            f"Change {change['change_id']}: unsupported type {change_type!r}; "
            "expected 'vulnerability' or 'component_change'"
        )

    @staticmethod
    def _string_list(change: JsonObject, field: str) -> list[str]:
        value = change.get(field, [])
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value
        ):
            raise InputError(f"Change {change['change_id']}: {field} must be a string array")
        return [item.strip() for item in value]

    @staticmethod
    def _cpe_range_list(change: JsonObject) -> list[JsonObject]:
        value = change.get("affected_cpe_ranges", [])
        if not isinstance(value, list):
            raise InputError(
                f"Change {change['change_id']}: affected_cpe_ranges must be an array"
            )
        for rule in value:
            if not isinstance(rule, dict) or not isinstance(rule.get("cpe"), str):
                raise InputError(
                    f"Change {change['change_id']}: each CPE range requires a cpe string"
                )
            for field in (
                "version_start_including",
                "version_end_including",
                "version_start_excluding",
                "version_end_excluding",
            ):
                if field in rule and not isinstance(rule[field], str):
                    raise InputError(
                        f"Change {change['change_id']}: {field} must be a string"
                    )
        return value

    def _evaluate_vulnerability(self, change: JsonObject) -> JsonObject:
        if "configurations" in change:
            return self._evaluate_configuration_vulnerability(change)
        return self._evaluate_legacy_vulnerability(change)

    def _evaluate_configuration_vulnerability(self, change: JsonObject) -> JsonObject:
        evaluation = configuration.evaluate(
            change["configurations"],
            self._configuration_inventory,
            self.inventory_mode,
            self._authoritative_parts,
        )
        structured = evaluation.evidence
        evidence = self._base_evidence(change)
        snapshot = change.get("source_snapshot") or {}
        evidence["source"].update(
            {
                "snapshot_id": snapshot.get("snapshot_id"),
                "snapshot_sha256": snapshot.get("sha256"),
                "api_timestamp": snapshot.get("api_timestamp"),
                "api_url": snapshot.get("api_url"),
            }
        )
        evidence["inventory_mode"] = self.inventory_mode
        evidence["applicability"] = evaluation.applicability
        evidence["applicability_unknown"] = evaluation.applicability == "UNKNOWN"
        evidence["configuration_evaluation"] = structured

        source_rules = {
            (config["config_index"], node["node_index"], rule["cpe_index"]): rule
            for config in change["configurations"]
            for node in config["nodes"]
            for rule in node["cpe_match"]
        }
        evaluated_rules = {
            (rule["config_index"], rule["node_index"], rule["cpe_index"]): rule
            for config in structured["configurations"]
            for node in config["nodes"]
            for rule in node["rules"]
        }
        positive = {
            (item["config_index"], item["node_index"], item["cpe_index"])
            for item in structured["positive_vulnerable_rules"]
        }
        matched_components: set[str] = set()
        matched_software = []
        matched_rules = []
        excluded = []
        for identity, rule_result in evaluated_rules.items():
            source_rule = source_rules[identity]
            for installed in rule_result["inventory_results"]:
                if identity in positive and installed["result"] == "TRUE":
                    matched_components.add(installed["component_id"])
                    matched_software.append(
                        {
                            "component_id": installed["component_id"],
                            "kind": installed["software_kind"],
                            "name": self._configuration_software_name(installed),
                            "version": installed["descriptive_version"],
                            "cpe": installed["installed_cpe"],
                            "cpe_version": installed["installed_version"],
                        }
                    )
                    matched_rules.append(
                        self._configuration_compatibility_rule(
                            source_rule, identity, installed
                        )
                    )
                if (
                    rule_result["vulnerable"]
                    and rule_result["result"] == "FALSE"
                    and installed["result"] == "FALSE"
                ):
                    excluded.append(
                        {
                            **self._configuration_compatibility_rule(
                                source_rule, identity, installed
                            ),
                            "software": self._configuration_software_name(installed),
                        }
                    )

        evidence["matched_components"] = [
            {
                "component_id": component_id,
                "name": self._component_names[component_id],
                "matched_by": ["configurations"],
            }
            for component_id in sorted(matched_components)
        ]
        evidence["matched_software"] = self._unique_configuration_views(
            matched_software,
            lambda item: (
                item["component_id"], item["kind"], item["cpe"], item["version"]
            ),
        )
        compatibility_key = lambda item: (
            item["config_index"], item["node_index"], item["cpe_index"],
            item["component_id"], item["kind"], item["cpe"],
            item["match_criteria_id"], item["installed_cpe"],
            item["descriptive_version"],
        )
        evidence["matched_cpe_rules"] = self._unique_configuration_views(
            matched_rules, compatibility_key
        )
        evidence["excluded_software"] = self._unique_configuration_views(
            excluded, compatibility_key
        )
        evidence["unresolved_identifiers"] = {"components": [], "cpes": []}
        matched_mapping = {component_id: ["configurations"] for component_id in matched_components}
        evidence["related_threat_scenarios"] = self._related_scenarios(matched_mapping)
        evidence["related_attack_steps"] = self._related_attacks(matched_mapping)

        existing_references = [
            reference.as_dict()
            for reference in self._deduplicate_references(
                self._cve_attacks.get(change["cve_id"], [])
            )
        ]
        if existing_references:
            evidence["existing_vulnerability_references"] = existing_references
        if "cve_update" in change:
            evidence["cve_update"] = deepcopy(change["cve_update"])
            decision, rationale = _configuration_update_decision(
                change,
                evaluation.applicability,
                matched_components,
                existing_references,
            )
        elif evaluation.applicability == "APPLICABLE":
            applicable_references = [
                reference
                for reference in existing_references
                if reference.get("target_component") in matched_components
            ]
            if applicable_references:
                decision = "no_review"
                rationale = (
                    f"{change['cve_id']} is already referenced by the existing TARA "
                    "for a positively matched component."
                )
            else:
                decision = "review_required"
                rationale = (
                    f"{change['cve_id']} has affirmative vulnerable-product evidence "
                    "for at least one component without an existing component reference."
                )
        elif evaluation.applicability == "NOT_APPLICABLE":
            if existing_references:
                decision = "review_required"
                rationale = (
                    f"{change['cve_id']} is referenced by the TARA, but configuration "
                    "applicability is negative for the supplied inventory and snapshot."
                )
            else:
                decision = "no_review"
                rationale = (
                    "The evaluated configuration expression is not applicable to the "
                    "supplied architecture, inventory declaration, and NVD snapshot."
                )
        else:
            decision = "unresolved"
            rationale = (
                "Configuration evidence is incomplete or unsupported; applicability "
                "to the item remains unknown."
            )
        return {
            "change_id": change["change_id"],
            "change_type": change["type"],
            "vulnerability_id": change["cve_id"],
            "decision": decision,
            "rationale": rationale,
            "evidence": evidence,
        }

    def _configuration_software_name(self, installed: JsonObject) -> Any:
        for entry in self._configuration_inventory:
            if (
                entry["component_id"] == installed["component_id"]
                and entry["kind"] == installed["software_kind"]
                and entry["cpe"] == installed["installed_cpe"]
                and entry["descriptive_version"] == installed["descriptive_version"]
            ):
                return entry["name"]
        return None

    @staticmethod
    def _configuration_compatibility_rule(
        source_rule: JsonObject, identity: tuple[int, int, int], installed: JsonObject
    ) -> JsonObject:
        return {
            "cpe": source_rule["criteria"],
            **{
                field: source_rule[field]
                for field in configuration.RANGE_FIELDS
                if field in source_rule
            },
            "config_index": identity[0],
            "node_index": identity[1],
            "cpe_index": identity[2],
            "match_criteria_id": source_rule["match_criteria_id"],
            "component_id": installed["component_id"],
            "kind": installed["software_kind"],
            "installed_cpe": installed["installed_cpe"],
            "installed_version": installed["installed_version"],
            "descriptive_version": installed["descriptive_version"],
        }

    @staticmethod
    def _unique_configuration_views(items: list[JsonObject], key: Any) -> list[JsonObject]:
        def normalized(item: JsonObject) -> tuple[Any, ...]:
            return tuple(
                (2, value)
                if isinstance(value, int)
                else (0, "")
                if value is None
                else (1, str(value))
                for value in key(item)
            )

        unique = {key(item): item for item in items}
        return sorted(unique.values(), key=normalized)

    def _evaluate_legacy_vulnerability(self, change: JsonObject) -> JsonObject:
        matched_components, matched_software, unknown, range_evidence = (
            self._match_vulnerability(change)
        )
        evidence = self._base_evidence(change)
        evidence["matched_components"] = [
            {
                "component_id": component_id,
                "name": self._component_names[component_id],
                "matched_by": matched_by,
            }
            for component_id, matched_by in sorted(matched_components.items())
        ]
        evidence["matched_software"] = matched_software
        evidence["matched_cpe_rules"] = range_evidence["matched"]
        evidence["excluded_software"] = range_evidence["excluded"]
        evidence["unresolved_identifiers"] = unknown
        if change["applicability_unknown"]:
            evidence["applicability_unknown"] = True
        evidence["related_threat_scenarios"] = self._related_scenarios(matched_components)
        evidence["related_attack_steps"] = self._related_attacks(matched_components)

        existing_references = self._deduplicate_references(
            self._cve_attacks.get(change["cve_id"], [])
        )
        applicable_references = [
            reference
            for reference in existing_references
            if reference.target_component in matched_components
        ]
        if existing_references:
            evidence["existing_vulnerability_references"] = [
                reference.as_dict() for reference in existing_references
            ]

        # Exclusion can leave matched_components empty; any existing reference still conflicts.
        if existing_references and range_evidence["excluded"]:
            decision = "review_required"
            rationale = (
                f"{change['cve_id']} is referenced by the TARA, but current version-range "
                "evidence excludes the installed software. Review the conflicting reference."
            )
        elif not matched_components:
            unknown_applicability = (
                change["applicability_unknown"] or unknown["components"] or unknown["cpes"]
            )
            if range_evidence["excluded"] and not unknown_applicability:
                decision = "no_review"
                rationale = (
                    "The installed same-product software version is outside all supplied "
                    "vulnerable ranges; no matching affected component was found."
                )
            else:
                decision = "unresolved"
                rationale = (
                    "No affected component or CPE rule could be linked to the reference "
                    "architecture; applicability to the item is unknown."
                )
        elif applicable_references:
            decision = "no_review"
            rationale = (
                f"{change['cve_id']} is already referenced by the existing TARA; "
                "the baseline does not reassess severity or exploitability updates."
            )
        else:
            decision = "review_required"
            rationale = (
                f"{change['cve_id']} affects at least one component in the item and is "
                "not referenced by the existing TARA for any affected component."
            )

        return {
            "change_id": change["change_id"],
            "change_type": change["type"],
            "vulnerability_id": change["cve_id"],
            "decision": decision,
            "rationale": rationale,
            "evidence": evidence,
        }

    def _match_vulnerability(
        self, change: JsonObject
    ) -> tuple[dict[str, list[str]], list[JsonObject], JsonObject, JsonObject]:
        matched: dict[str, set[str]] = defaultdict(set)
        matched_software: list[JsonObject] = []
        matched_rules: list[JsonObject] = []
        excluded_software: list[JsonObject] = []
        unknown_components = [
            component_id
            for component_id in change["affected_components"]
            if component_id not in self._component_names
        ]
        unknown_cpes: list[str] = []
        range_rules: dict[str, list[JsonObject]] = defaultdict(list)
        for rule in change["affected_cpe_ranges"]:
            range_rules[rule["cpe"]].append(rule)

        for component_id in change["affected_components"]:
            if component_id in self._component_names:
                matched[component_id].add("affected_components")
        cpe_candidates = list(
            dict.fromkeys(
                [
                    *change["affected_cpes"],
                    *(rule["cpe"] for rule in change["affected_cpe_ranges"]),
                ]
            )
        )
        for cpe in cpe_candidates:
            exact_inventory = self._cpe_inventory.get(cpe, [])
            if exact_inventory:
                for software in exact_inventory:
                    matched[software["component_id"]].add("affected_cpes")
                    matched_software.append(software)
                continue

            key = product_key(cpe)
            candidates = self._cpe_products.get(key, []) if key is not None else []
            if not candidates:
                unknown_cpes.append(cpe)
                continue
            rules = range_rules.get(cpe) or [{"cpe": cpe}]
            cpe_has_unknown = False
            for software in candidates:
                outcomes = [rule_matches_version(rule, software["cpe"]) for rule in rules]
                positive_rules = [
                    rule for rule, outcome in zip(rules, outcomes, strict=True) if outcome is True
                ]
                if positive_rules:
                    matched[software["component_id"]].add("affected_cpe_ranges")
                    matched_software.append(software)
                    for rule in positive_rules:
                        matched_rules.append(
                            {
                                **rule,
                                "component_id": software["component_id"],
                                "installed_version": software["version"],
                            }
                        )
                elif any(outcome is None for outcome in outcomes):
                    cpe_has_unknown = True
                else:
                    for rule in rules:
                        excluded_software.append(
                            {
                                **rule,
                                "component_id": software["component_id"],
                                "software": software["name"],
                                "installed_version": software["version"],
                            }
                        )
            if cpe_has_unknown and not any(
                item["cpe"] == cpe for item in matched_rules
            ):
                unknown_cpes.append(cpe)

        unique_software = {
            (item["component_id"], item["cpe"], item["kind"]): item
            for item in matched_software
        }
        return (
            {key: sorted(value) for key, value in matched.items()},
            sorted(
                unique_software.values(),
                key=lambda item: (item["component_id"], item["cpe"], item["kind"]),
            ),
            {"components": unknown_components, "cpes": unknown_cpes},
            {"matched": matched_rules, "excluded": excluded_software},
        )

    def _evaluate_component_change(self, change: JsonObject) -> JsonObject:
        component_id = change["component_id"].strip()
        evidence = self._base_evidence(change)
        evidence["changed_fields"] = self._changed_fields(change["before"], change["after"])
        evidence["before"] = change["before"]
        evidence["after"] = change["after"]

        if component_id not in self._component_names:
            decision = "unresolved"
            rationale = (
                f"Component {component_id} is not present in the reference architecture; "
                "its relationship to the item is unknown."
            )
            evidence["related_threat_scenarios"] = []
            evidence["related_attack_steps"] = []
        else:
            evidence["component"] = {
                "component_id": component_id,
                "name": self._component_names[component_id],
            }
            evidence["related_threat_scenarios"] = self._related_scenarios(
                {component_id: []}
            )
            evidence["related_attack_steps"] = self._related_attacks({component_id: []})
            if change["before"] == change["after"]:
                decision = "no_review"
                rationale = "The before and after component states are identical."
            else:
                decision = "review_required"
                fields = ", ".join(evidence["changed_fields"])
                rationale = (
                    f"Known component {component_id} changed in: {fields}. "
                    "Existing attack paths and missing cross-component chains require review."
                )

        return {
            "change_id": change["change_id"],
            "change_type": change["type"],
            "component_id": component_id,
            "decision": decision,
            "rationale": rationale,
            "evidence": evidence,
        }

    @staticmethod
    def _changed_fields(before: Any, after: Any) -> list[str]:
        if isinstance(before, dict) and isinstance(after, dict):
            missing = object()
            return sorted(
                key
                for key in set(before) | set(after)
                if before.get(key, missing) != after.get(key, missing)
            )
        return [] if before == after else ["value"]

    @staticmethod
    def _base_evidence(change: JsonObject) -> JsonObject:
        source: JsonObject = {"name": change["source"]}
        if change.get("source_url"):
            source["url"] = change["source_url"]
        for field in ("published", "last_modified", "vulnerability_status"):
            if field in change:
                source[field] = change[field]
        evidence: JsonObject = {"source": source}
        if "cisa" in change:
            evidence["cisa"] = change["cisa"]
        return evidence

    def _related_scenarios(self, components: dict[str, list[str]]) -> list[str]:
        scenarios: set[str] = set()
        for component_id in components:
            scenarios.update(self._component_scenarios.get(component_id, set()))
            scenarios.update(
                reference.scenario_id
                for reference in self._component_attacks.get(component_id, [])
            )
        return sorted(scenarios)

    def _related_attacks(self, components: dict[str, list[str]]) -> list[JsonObject]:
        references: list[AttackReference] = []
        for component_id in components:
            references.extend(self._component_attacks.get(component_id, []))
        return [
            reference.as_dict()
            for reference in self._deduplicate_references(references)
        ]

    @staticmethod
    def _deduplicate_references(
        references: list[AttackReference],
    ) -> list[AttackReference]:
        unique = {(item.scenario_id, item.node_id): item for item in references}
        return [unique[key] for key in sorted(unique)]
