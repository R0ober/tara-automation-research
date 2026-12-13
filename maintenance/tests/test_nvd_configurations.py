from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

from tara_maintenance import InputError, evaluate_changes, load_json
from tara_maintenance.nvd import nvd_to_changes

MAINTENANCE_DIR = Path(__file__).resolve().parents[1]
FIXTURE_PATH = (
    MAINTENANCE_DIR
    / "experiments"
    / "datasets"
    / "nvd-configuration"
    / "synthetic-configurations.json"
)
JsonObject = dict[str, Any]
DEFAULT_MATCH_ID = "11111111-1111-1111-1111-111111111111"


def cpe23(
    part: str = "a",
    vendor: str = "acme",
    product: str = "widget",
    version: str = "1.0",
    update: str = "*",
    edition: str = "*",
    language: str = "*",
    sw_edition: str = "*",
    target_sw: str = "*",
    target_hw: str = "*",
    other: str = "*",
) -> str:
    return "cpe:2.3:" + ":".join(
        (
            part,
            vendor,
            product,
            version,
            update,
            edition,
            language,
            sw_edition,
            target_sw,
            target_hw,
            other,
        )
    )


WIDGET = cpe23()
LINUX = cpe23(part="o", vendor="linux", product="linux_kernel", version="5.10")
ABSENT = cpe23(vendor="other", product="absent")
ABSENT_OS = cpe23(part="o", vendor="debian", product="debian_linux", version="10.0")


def software(installed_cpe: str, descriptive_version: str = "1.0") -> JsonObject:
    return {
        "name": "synthetic software",
        "version": descriptive_version,
        "cpe": installed_cpe,
    }


def architecture(
    components: list[JsonObject] | None = None,
    *,
    declaration: Any = None,
    declare: bool = False,
) -> JsonObject:
    item_definition: JsonObject = {"item_id": "ITEM-CONFIG"}
    if declare:
        item_definition["software_inventory"] = declaration
    return {
        "item_definition": item_definition,
        "components": copy.deepcopy(
            components
            if components is not None
            else [
                {
                    "component_id": "COMP-OS",
                    "os": {
                        "name": "Linux",
                        "kernel_version": "5.10",
                        "cpe": LINUX,
                    },
                },
                {
                    "component_id": "COMP-APP",
                    "hosted_software": [software(WIDGET)],
                },
            ]
        ),
    }


COMPLETE = {
    "complete_for_item": True,
    "product_aliases_resolved": True,
}


def tara(existing_cve: str | None = None, component_id: str = "COMP-APP") -> JsonObject:
    reference = f"{existing_cve} in synthetic software" if existing_cve else None
    return {
        "tara_metadata": {
            "document_id": "TARA-CONFIG",
            "version": "1",
            "item_id": "ITEM-CONFIG",
        },
        "threat_scenarios_and_attack_trees": [
            {
                "threat_scenario_id": "TS-CONFIG",
                "targeted_asset": {"parent_component": component_id},
                "attack_tree": {
                    "node_id": "ROOT-CONFIG",
                    "title": "Synthetic attack tree",
                    "children": [
                        {
                            "node_id": "LEAF-CONFIG",
                            "title": "Synthetic vulnerability reference",
                            "target_component": component_id,
                            "vulnerability_reference": reference,
                        }
                    ],
                },
            }
        ],
    }


def rule(
    criteria: str = WIDGET,
    *,
    vulnerable: bool = True,
    match_criteria_id: str = DEFAULT_MATCH_ID,
    cpe_index: int = 0,
    **ranges: str,
) -> JsonObject:
    return {
        "cpe_index": cpe_index,
        "vulnerable": vulnerable,
        "criteria": criteria,
        "match_criteria_id": match_criteria_id,
        **ranges,
    }


def node(*rules: JsonObject, operator: str = "OR", negate: bool = False) -> JsonObject:
    normalized_rules = copy.deepcopy(list(rules))
    for index, item in enumerate(normalized_rules):
        item["cpe_index"] = index
    return {
        "node_index": 0,
        "operator": operator,
        "negate": negate,
        "cpe_match": normalized_rules,
    }


def configuration(
    *nodes: JsonObject, operator: str | None = None, negate: bool = False
) -> JsonObject:
    normalized_nodes = copy.deepcopy(list(nodes))
    for index, item in enumerate(normalized_nodes):
        item["node_index"] = index
    result: JsonObject = {
        "config_index": 0,
        "negate": negate,
        "nodes": normalized_nodes,
    }
    if operator is not None:
        result["operator"] = operator
    return result


def change(*configurations: JsonObject, cve_id: str = "CVE-2026-2001") -> JsonObject:
    normalized_configurations = copy.deepcopy(list(configurations))
    for index, item in enumerate(normalized_configurations):
        item["config_index"] = index
    return {
        "change_id": cve_id,
        "type": "vulnerability",
        "cve_id": cve_id,
        "source": "synthetic configuration acceptance test",
        "configurations": normalized_configurations,
    }


def single_rule_change(criteria: str = WIDGET, **ranges: str) -> JsonObject:
    return change(configuration(node(rule(criteria, **ranges))))


def evaluate(
    input_change: JsonObject,
    *,
    architecture_document: JsonObject | None = None,
    tara_document: JsonObject | None = None,
    inventory_mode: str = "open",
) -> JsonObject:
    report = evaluate_changes(
        tara_document or tara(),
        architecture_document or architecture(),
        {"changes": [input_change]},
        inventory_mode=inventory_mode,
    )
    return report["recommendations"][0]


def evaluation(recommendation: JsonObject) -> JsonObject:
    return recommendation["evidence"]["configuration_evaluation"]


def first_rule(recommendation: JsonObject) -> JsonObject:
    return evaluation(recommendation)["configurations"][0]["nodes"][0]["rules"][0]


def identity(config_index: int = 0, node_index: int = 0, cpe_index: int = 0) -> JsonObject:
    return {
        "config_index": config_index,
        "node_index": node_index,
        "cpe_index": cpe_index,
    }


class ConfigurationAcceptanceTestCase(unittest.TestCase):
    def assert_rule_result(
        self, recommendation: JsonObject, result: str, reason: str
    ) -> JsonObject:
        evidence = first_rule(recommendation)
        self.assertEqual((evidence["result"], evidence["reason"]), (result, reason))
        return evidence

    def assert_applicability(
        self, recommendation: JsonObject, applicability: str, decision: str
    ) -> None:
        self.assertEqual(recommendation["evidence"]["applicability"], applicability)
        self.assertEqual(recommendation["decision"], decision)
        self.assertEqual(
            recommendation["evidence"]["applicability_unknown"],
            applicability == "UNKNOWN",
        )


class RuleAcceptanceTests(ConfigurationAcceptanceTestCase):
    def test_01_exact_match_case_folds_identity_and_version(self) -> None:
        installed = cpe23(version="2.0.10-rc1")
        item = architecture(
            [{"component_id": "COMP-APP", "hosted_software": [software(installed)]}]
        )
        recommendation = evaluate(
            single_rule_change(cpe23(part="A", vendor="ACME", product="WIDGET", version="2.0.10-RC1")),
            architecture_document=item,
        )

        self.assert_applicability(recommendation, "APPLICABLE", "review_required")
        self.assert_rule_result(recommendation, "TRUE", "matched")
        self.assertEqual(
            evaluation(recommendation)["positive_vulnerable_rules"], [identity()]
        )

    def test_02_wildcard_version_inclusive_range_accepts_both_boundaries(self) -> None:
        for installed_version in ("2.0.0", "2.0.10"):
            with self.subTest(installed_version=installed_version):
                item = architecture(
                    [
                        {
                            "component_id": "COMP-APP",
                            "hosted_software": [software(cpe23(version=installed_version))],
                        }
                    ]
                )
                recommendation = evaluate(
                    single_rule_change(
                        cpe23(version="*"),
                        version_start_including="2.0.0",
                        version_end_including="2.0.10",
                    ),
                    architecture_document=item,
                )
                self.assert_applicability(recommendation, "APPLICABLE", "review_required")

    def test_03_each_exclusive_boundary_rejects_equality(self) -> None:
        for range_field in ("version_start_excluding", "version_end_excluding"):
            with self.subTest(range_field=range_field):
                recommendation = evaluate(
                    single_rule_change(cpe23(version="*"), **{range_field: "1.0"})
                )
                self.assert_applicability(
                    recommendation, "NOT_APPLICABLE", "no_review"
                )
                self.assert_rule_result(recommendation, "FALSE", "version_outside_rule")

    def test_04_version_guards_return_unknown_not_input_errors(self) -> None:
        nonnumeric_item = architecture(
            [
                {
                    "component_id": "COMP-APP",
                    "hosted_software": [software(cpe23(version="release"))],
                }
            ]
        )
        cases: list[tuple[str, JsonObject, JsonObject, str]] = [
            (
                "nonnumeric installed version",
                single_rule_change(cpe23(version="*"), version_start_including="1.0"),
                nonnumeric_item,
                "nonnumeric_version",
            ),
            (
                "nonnumeric range bound",
                single_rule_change(cpe23(version="*"), version_end_including="release"),
                architecture(),
                "nonnumeric_version",
            ),
            (
                "N/A rule with installed wildcard",
                single_rule_change(cpe23(version="-")),
                architecture(
                    [
                        {
                            "component_id": "COMP-APP",
                            "hosted_software": [software(cpe23(version="*"))],
                        }
                    ]
                ),
                "unknown_version",
            ),
            (
                "exact rule with range",
                single_rule_change(WIDGET, version_start_including="0.5"),
                architecture(),
                "unsupported_version_constraint",
            ),
            (
                "N/A rule with range",
                single_rule_change(cpe23(version="-"), version_end_including="2.0"),
                architecture(),
                "unsupported_version_constraint",
            ),
            (
                "partial wildcard rule with range",
                single_rule_change(cpe23(version="1.*"), version_end_including="2.0"),
                architecture(),
                "unsupported_version_constraint",
            ),
        ]
        for name, input_change, item, reason in cases:
            with self.subTest(name=name):
                recommendation = evaluate(input_change, architecture_document=item)
                self.assert_applicability(recommendation, "UNKNOWN", "unresolved")
                self.assert_rule_result(recommendation, "UNKNOWN", reason)

    def test_04_malformed_identities_and_escapes_are_rule_unknowns(self) -> None:
        malformed = {
            "bad prefix": WIDGET.replace("cpe:2.3:", "cpe:2.4:", 1),
            "missing attribute": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*",
            "empty attribute": cpe23(language=""),
            "dangling escape": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:\\",
            "non-ASCII": cpe23(product="wîdget"),
            "nonprintable": cpe23(product="wid\nget"),
            "invalid hyphen escape": cpe23(product=r"foo\-bar"),
        }
        for invalid_part in ("x", "?", "a*", "", r"\*", r"\?"):
            malformed[f"part {invalid_part!r}"] = cpe23(part=invalid_part)

        closed_item = architecture(declaration=COMPLETE, declare=True)
        for name, criteria in malformed.items():
            for mode, item in (("open", architecture()), ("closed", closed_item)):
                with self.subTest(name=name, inventory_mode=mode):
                    recommendation = evaluate(
                        single_rule_change(criteria),
                        architecture_document=item,
                        inventory_mode=mode,
                    )
                    self.assert_applicability(recommendation, "UNKNOWN", "unresolved")
                    evidence = self.assert_rule_result(
                        recommendation, "UNKNOWN", "malformed_cpe"
                    )
                    self.assertEqual(evidence["inventory_results"], [])

    def test_04_unsupported_identities_are_not_malformed_or_input_errors(self) -> None:
        unsupported = {"CPE 2.2 URI": "cpe:/a:acme:widget:1.0"}
        for part in ("*", "-"):
            unsupported[f"part {part}"] = cpe23(part=part)
        for field in ("vendor", "product"):
            for token in ("*", "acme*", "?" , "-"):
                values = {field: token}
                unsupported[f"{field} {token}"] = cpe23(**values)

        closed_item = architecture(declaration=COMPLETE, declare=True)
        for name, criteria in unsupported.items():
            for mode, item in (("open", architecture()), ("closed", closed_item)):
                with self.subTest(name=name, inventory_mode=mode):
                    recommendation = evaluate(
                        single_rule_change(criteria),
                        architecture_document=item,
                        inventory_mode=mode,
                    )
                    self.assert_applicability(recommendation, "UNKNOWN", "unresolved")
                    self.assert_rule_result(recommendation, "UNKNOWN", "unsupported_cpe")

    def test_04_escaped_wildcards_and_literal_hyphens_match_exactly(self) -> None:
        cases = (
            (cpe23(product=r"wid\*get"), cpe23(product=r"wid\*get")),
            (cpe23(version=r"1\?0"), cpe23(version=r"1\?0")),
            (cpe23(product="foo-bar"), cpe23(product="foo-bar")),
        )
        for rule_cpe, installed_cpe in cases:
            with self.subTest(rule_cpe=rule_cpe):
                item = architecture(
                    [
                        {
                            "component_id": "COMP-APP",
                            "hosted_software": [software(installed_cpe)],
                        }
                    ]
                )
                recommendation = evaluate(single_rule_change(rule_cpe), architecture_document=item)
                self.assert_applicability(recommendation, "APPLICABLE", "review_required")

    def test_04_specific_unsupported_attributes_are_conjunctive(self) -> None:
        constrained = cpe23(
            update="rc1",
            edition="-",
            language="en",
            target_sw="linux",
            other=r"\*",
        )
        recommendation = evaluate(single_rule_change(constrained))
        evidence = self.assert_rule_result(recommendation, "UNKNOWN", "unsupported_cpe")
        self.assertEqual(
            evidence["unsupported_attributes"],
            [
                {"attribute": "update", "value": "rc1"},
                {"attribute": "edition", "value": "-"},
                {"attribute": "language", "value": "en"},
                {"attribute": "target_sw", "value": "linux"},
                {"attribute": "other", "value": r"\*"},
            ],
        )

        mismatch = evaluate(single_rule_change(cpe23(version="2.0", update="rc1")))
        self.assert_applicability(mismatch, "NOT_APPLICABLE", "no_review")
        self.assert_rule_result(mismatch, "FALSE", "version_outside_rule")

    def test_04_unsupported_identity_retains_specific_attribute_evidence(self) -> None:
        recommendation = evaluate(
            single_rule_change(cpe23(product="acme*", update="rc1"))
        )

        evidence = self.assert_rule_result(recommendation, "UNKNOWN", "unsupported_cpe")
        self.assertEqual(
            evidence["unsupported_attributes"],
            [{"attribute": "update", "value": "rc1"}],
        )


class OperatorAndConfigurationAcceptanceTests(ConfigurationAcceptanceTestCase):
    def assert_truth(self, input_change: JsonObject, expected: str) -> JsonObject:
        recommendation = evaluate(input_change)
        result = evaluation(recommendation)["configurations"][0]["result"]
        self.assertEqual(result, expected)
        return recommendation

    def test_05_through_09_kleene_and_or(self) -> None:
        true_rule = rule(WIDGET)
        false_rule = rule(cpe23(version="2.0"))
        unknown_rule = rule(ABSENT)
        cases = (
            ("AND(TRUE,FALSE)", "AND", (true_rule, false_rule), "FALSE", "NOT_APPLICABLE"),
            ("AND(FALSE,UNKNOWN)", "AND", (false_rule, unknown_rule), "FALSE", "NOT_APPLICABLE"),
            ("AND(TRUE,UNKNOWN)", "AND", (true_rule, unknown_rule), "UNKNOWN", "UNKNOWN"),
            ("OR(TRUE,UNKNOWN)", "OR", (true_rule, unknown_rule), "TRUE", "APPLICABLE"),
            ("OR(FALSE,UNKNOWN)", "OR", (false_rule, unknown_rule), "UNKNOWN", "UNKNOWN"),
        )
        for name, operator, rules, truth, applicability in cases:
            with self.subTest(name=name):
                recommendation = evaluate(
                    change(configuration(node(*rules, operator=operator)))
                )
                self.assertEqual(
                    evaluation(recommendation)["configurations"][0]["result"], truth
                )
                self.assertEqual(recommendation["evidence"]["applicability"], applicability)

    def test_10_not_unknown_remains_unknown(self) -> None:
        recommendation = self.assert_truth(
            change(configuration(node(rule(ABSENT), negate=True))), "UNKNOWN"
        )
        self.assert_applicability(recommendation, "UNKNOWN", "unresolved")

    def test_11_double_negation_preserves_truth_without_recreating_witnesses(self) -> None:
        for criteria, truth in ((WIDGET, "TRUE"), (cpe23(version="2.0"), "FALSE"), (ABSENT, "UNKNOWN")):
            with self.subTest(truth=truth):
                recommendation = self.assert_truth(
                    change(
                        configuration(
                            node(rule(criteria), negate=True),
                            negate=True,
                        )
                    ),
                    truth,
                )
                config = evaluation(recommendation)["configurations"][0]
                self.assertEqual(config["vulnerable_witnesses"], [])
                self.assertEqual(config["platform_witnesses"], [])
                self.assertEqual(evaluation(recommendation)["positive_vulnerable_rules"], [])

    def test_12_configuration_and_combines_product_and_required_platform(self) -> None:
        applicable = change(
            configuration(
                node(rule(WIDGET)),
                node(rule(LINUX, vulnerable=False)),
                operator="AND",
            )
        )
        recommendation = evaluate(applicable)
        self.assert_applicability(recommendation, "APPLICABLE", "review_required")
        self.assertEqual(
            evaluation(recommendation)["platform_matches"],
            [identity(node_index=1)],
        )
        self.assertEqual(
            [item["component_id"] for item in recommendation["evidence"]["matched_components"]],
            ["COMP-APP"],
        )

        missing_platform = change(
            configuration(
                node(rule(WIDGET)),
                node(rule(ABSENT, vulnerable=False)),
                operator="AND",
            )
        )
        open_result = evaluate(missing_platform)
        # Without an authority declaration, absence stays unknown.
        self.assert_applicability(open_result, "UNKNOWN", "unresolved")
        self.assertEqual(open_result["evidence"]["matched_components"], [])
        closed_result = evaluate(
            missing_platform,
            architecture_document=architecture(declaration=COMPLETE, declare=True),
            inventory_mode="closed",
        )
        self.assert_applicability(closed_result, "NOT_APPLICABLE", "no_review")
        self.assertEqual(closed_result["evidence"]["matched_components"], [])
        self.assertEqual(evaluation(closed_result)["positive_vulnerable_rules"], [])

    def test_13_node_or_permits_alternative_vulnerable_products(self) -> None:
        recommendation = evaluate(
            change(configuration(node(rule(ABSENT), rule(WIDGET))))
        )
        self.assert_applicability(recommendation, "APPLICABLE", "review_required")
        config = evaluation(recommendation)["configurations"][0]
        self.assertEqual(config["vulnerable_witnesses"], [identity(cpe_index=1)])
        self.assertEqual(len(config["nodes"][0]["rules"]), 2)

    def test_14_multiple_configurations_are_alternatives(self) -> None:
        recommendation = evaluate(
            change(
                configuration(node(rule(ABSENT))),
                configuration(node(rule(WIDGET))),
            )
        )
        self.assert_applicability(recommendation, "APPLICABLE", "review_required")
        configs = evaluation(recommendation)["configurations"]
        self.assertEqual([item["config_index"] for item in configs], [0, 1])
        self.assertEqual([item["result"] for item in configs], ["UNKNOWN", "TRUE"])
        self.assertEqual(
            evaluation(recommendation)["positive_vulnerable_rules"],
            [identity(config_index=1)],
        )

    def test_15_negation_and_first_disqualifying_level_are_retained(self) -> None:
        closed_item = architecture(declaration=COMPLETE, declare=True)
        cases = (
            (
                "node negation",
                change(configuration(node(rule(WIDGET), negate=True))),
                architecture(),
                "open",
                "node",
                "negated",
            ),
            (
                "configuration negation",
                change(configuration(node(rule(WIDGET)), negate=True)),
                architecture(),
                "open",
                "configuration",
                "negated",
            ),
            (
                "unknown node sibling",
                change(
                    configuration(
                        node(rule(WIDGET), rule(ABSENT, vulnerable=False), operator="AND")
                    )
                ),
                architecture(),
                "open",
                "node",
                "node_unknown",
            ),
            (
                "false configuration sibling",
                change(
                    configuration(
                        node(rule(WIDGET)),
                        node(rule(ABSENT, vulnerable=False)),
                        operator="AND",
                    )
                ),
                closed_item,
                "closed",
                "configuration",
                "configuration_false",
            ),
        )
        for name, input_change, item, mode, level, reason in cases:
            with self.subTest(name=name):
                recommendation = evaluate(
                    input_change, architecture_document=item, inventory_mode=mode
                )
                expected_truth = "UNKNOWN" if reason == "node_unknown" else "FALSE"
                self.assertEqual(
                    evaluation(recommendation)["configurations"][0]["result"],
                    expected_truth,
                )
                disqualified = evaluation(recommendation)["disqualified_matches"]
                self.assertEqual(len(disqualified), 1)
                self.assertEqual(disqualified[0]["level"], level)
                self.assertEqual(disqualified[0]["reason"], reason)
                self.assertEqual(
                    {key: disqualified[0][key] for key in identity()}, identity()
                )

    def test_16_platform_only_and_unsupported_true_are_distinguished(self) -> None:
        platform_only = change(
            configuration(
                node(
                    rule(cpe23(version="2.0")),
                    rule(LINUX, vulnerable=False),
                )
            )
        )
        recommendation = evaluate(platform_only)
        self.assert_applicability(recommendation, "NOT_APPLICABLE", "no_review")
        details = evaluation(recommendation)
        self.assertEqual(details["positive_vulnerable_rules"], [])
        self.assertEqual(details["platform_matches"], [identity(cpe_index=1)])
        self.assertEqual(recommendation["evidence"]["matched_components"], [])

        unknown_vulnerable = change(
            configuration(node(rule(ABSENT), rule(LINUX, vulnerable=False)))
        )
        unknown_and_platform = change(
            configuration(
                node(rule(WIDGET), rule(ABSENT, vulnerable=False), operator="AND"),
                node(rule(LINUX, vulnerable=False)),
                operator="OR",
            )
        )
        false_and_platform = change(
            configuration(
                node(rule(WIDGET), rule(ABSENT, vulnerable=False), operator="AND"),
                node(rule(LINUX, vulnerable=False)),
                operator="OR",
            )
        )
        cases = (
            ("unknown vulnerable", unknown_vulnerable, architecture(), "open", "UNKNOWN", None),
            ("unknown AND platform", unknown_and_platform, architecture(), "open", "UNKNOWN", "node_unknown"),
            (
                "definitive false AND platform",
                false_and_platform,
                architecture(declaration=COMPLETE, declare=True),
                "closed",
                "UNKNOWN",
                "node_false",
            ),
        )
        for name, input_change, item, mode, decision, reason in cases:
            with self.subTest(name=name):
                result = evaluate(input_change, architecture_document=item, inventory_mode=mode)
                self.assert_applicability(
                    result, decision, "no_review" if decision == "NOT_APPLICABLE" else "unresolved"
                )
                details = evaluation(result)
                self.assertTrue(details["platform_matches"])
                self.assertEqual(details["positive_vulnerable_rules"], [])
                self.assertEqual(result["evidence"]["matched_components"], [])
                if reason is None:
                    self.assertEqual(details["disqualified_matches"], [])
                else:
                    self.assertEqual(details["disqualified_matches"][0]["reason"], reason)

    def test_16_closed_or_platform_true_preserves_intrinsic_unknown(self) -> None:
        input_change = change(
            configuration(
                node(
                    rule(cpe23(vendor="*")),
                    rule(LINUX, vulnerable=False),
                    operator="OR",
                )
            )
        )

        recommendation = evaluate(
            input_change,
            architecture_document=architecture(declaration=COMPLETE, declare=True),
            inventory_mode="closed",
        )

        self.assert_applicability(recommendation, "UNKNOWN", "unresolved")
        details = evaluation(recommendation)
        rules = details["configurations"][0]["nodes"][0]["rules"]
        self.assertEqual(details["configurations"][0]["result"], "TRUE")
        self.assertEqual(
            (rules[0]["result"], rules[0]["reason"]),
            ("UNKNOWN", "unsupported_cpe"),
        )
        self.assertEqual((rules[1]["result"], rules[1]["reason"]), ("TRUE", "matched"))
        self.assertEqual(details["platform_matches"], [identity(cpe_index=1)])
        self.assertEqual(details["positive_vulnerable_rules"], [])
        self.assertEqual(recommendation["evidence"]["matched_components"], [])

    def test_17_negated_absence_cannot_create_positive_evidence(self) -> None:
        input_change = change(configuration(node(rule(ABSENT), negate=True)))
        recommendation = evaluate(
            input_change,
            architecture_document=architecture(declaration=COMPLETE, declare=True),
            inventory_mode="closed",
        )
        self.assert_applicability(recommendation, "UNKNOWN", "unresolved")
        self.assertEqual(
            evaluation(recommendation)["configurations"][0]["result"], "TRUE"
        )
        self.assertEqual(evaluation(recommendation)["positive_vulnerable_rules"], [])
        self.assertEqual(evaluation(recommendation)["platform_matches"], [])

    def test_19_missing_configuration_operator_and_single_node_default(self) -> None:
        missing = change(configuration(node(rule(WIDGET)), node(rule(WIDGET))))
        recommendation = evaluate(missing)
        self.assert_applicability(recommendation, "UNKNOWN", "unresolved")
        config = evaluation(recommendation)["configurations"][0]
        self.assertIsNone(config["operator"])
        self.assertEqual(config["reason"], "missing_configuration_operator")
        self.assertEqual(
            evaluation(recommendation)["disqualified_matches"],
            [
                {**identity(node_index=0), "level": "configuration", "reason": "configuration_unknown"},
                {**identity(node_index=1), "level": "configuration", "reason": "configuration_unknown"},
            ],
        )

        single = evaluate(change(configuration(node(rule(WIDGET)))))
        self.assert_applicability(single, "APPLICABLE", "review_required")
        self.assertIsNone(evaluation(single)["configurations"][0]["operator"])

        malformed = single_rule_change()
        del malformed["configurations"][0]["nodes"][0]["operator"]
        with self.assertRaises(InputError):
            evaluate(malformed)

    def test_20_empty_and_missing_configurations_and_legacy_dispatch(self) -> None:
        empty = evaluate(change())
        self.assert_applicability(empty, "UNKNOWN", "unresolved")

        raw = load_json(FIXTURE_PATH)
        missing_source = next(
            item for item in nvd_to_changes(raw) if item["cve_id"] == "CVE-2026-1003"
        )
        self.assertEqual(missing_source["configurations"], [])
        self.assert_applicability(evaluate(missing_source), "UNKNOWN", "unresolved")

        legacy = {
            "change_id": "LEGACY-EXACT",
            "type": "vulnerability",
            "cve_id": "CVE-2026-2002",
            "source": "legacy dispatch acceptance test",
            "affected_cpes": [WIDGET],
        }
        legacy_result = evaluate(legacy)
        self.assertEqual(legacy_result["decision"], "review_required")
        self.assertNotIn("configuration_evaluation", legacy_result["evidence"])
        self.assertNotIn("applicability_unknown", legacy_result["evidence"])


class InventoryAndMaintenanceAcceptanceTests(ConfigurationAcceptanceTestCase):
    def test_18_open_and_closed_absence_and_declaration_validation(self) -> None:
        malformed_declaration = architecture(declaration="not an object", declare=True)
        open_result = evaluate(
            single_rule_change(ABSENT), architecture_document=malformed_declaration
        )
        self.assert_applicability(open_result, "UNKNOWN", "unresolved")
        self.assert_rule_result(open_result, "UNKNOWN", "no_compatible_product")

        closed_result = evaluate(
            single_rule_change(ABSENT),
            architecture_document=architecture(declaration=COMPLETE, declare=True),
            inventory_mode="closed",
        )
        self.assert_applicability(closed_result, "NOT_APPLICABLE", "no_review")
        self.assert_rule_result(closed_result, "FALSE", "no_compatible_product")
        self.assertEqual(closed_result["evidence"]["excluded_software"], [])

        declarations: list[Any] = [
            None,
            {},
            {"complete_for_item": True},
            {"complete_for_item": True, "product_aliases_resolved": False},
            {"complete_for_item": 1, "product_aliases_resolved": True},
            {"complete_for_item": True, "product_aliases_resolved": "true"},
        ]
        for declaration in declarations:
            with self.subTest(declaration=declaration):
                with self.assertRaises(InputError):
                    evaluate(
                        single_rule_change(ABSENT),
                        architecture_document=architecture(
                            declaration=declaration, declare=declaration is not None
                        ),
                        inventory_mode="closed",
                    )
        with self.assertRaises(InputError):
            evaluate(single_rule_change(), inventory_mode="inferred")

    def test_18_closed_containers_and_identities_are_strictly_validated(self) -> None:
        invalid_containers: list[list[JsonObject] | list[Any]] = [
            [42],
            [{"component_id": "COMP-APP", "os": "Linux"}],
            [{"component_id": "COMP-APP", "hosted_software": {}}],
            [{"component_id": "COMP-APP", "hosted_software": [42]}],
        ]
        for components in invalid_containers:
            with self.subTest(components=components):
                with self.assertRaises(InputError):
                    evaluate(
                        single_rule_change(ABSENT),
                        architecture_document=architecture(
                            components, declaration=COMPLETE, declare=True
                        ),
                        inventory_mode="closed",
                    )

        invalid_cpes: list[Any] = [
            None,
            "not a CPE",
            cpe23(vendor="*"),
            cpe23(vendor="acme*"),
            cpe23(product="-"),
            cpe23(part=r"\*"),
        ]
        for invalid_cpe in invalid_cpes:
            for container in ("os", "hosted_software"):
                with self.subTest(invalid_cpe=invalid_cpe, container=container):
                    entry = {} if invalid_cpe is None else {"cpe": invalid_cpe}
                    component: JsonObject = {"component_id": "COMP-APP"}
                    component[container] = entry if container == "os" else [entry]
                    with self.assertRaises(InputError):
                        evaluate(
                            single_rule_change(ABSENT),
                            architecture_document=architecture(
                                [component], declaration=COMPLETE, declare=True
                            ),
                            inventory_mode="closed",
                        )

    def test_21_through_24_maintenance_decision_mapping(self) -> None:
        applicable = single_rule_change()
        new_applicable = evaluate(applicable)
        self.assert_applicability(new_applicable, "APPLICABLE", "review_required")
        existing_applicable = evaluate(
            applicable, tara_document=tara("CVE-2026-2001")
        )
        self.assert_applicability(existing_applicable, "APPLICABLE", "no_review")

        not_applicable = single_rule_change(cpe23(version="2.0"))
        new_negative = evaluate(not_applicable)
        self.assert_applicability(new_negative, "NOT_APPLICABLE", "no_review")
        self.assertTrue(new_negative["evidence"]["excluded_software"])
        conflict = evaluate(
            not_applicable, tara_document=tara("CVE-2026-2001")
        )
        self.assert_applicability(conflict, "NOT_APPLICABLE", "review_required")

        unknown = single_rule_change(ABSENT)
        for existing in (None, "CVE-2026-2001"):
            with self.subTest(existing=existing):
                unresolved = evaluate(unknown, tara_document=tara(existing))
                self.assert_applicability(unresolved, "UNKNOWN", "unresolved")

    def test_22_closed_absence_and_platform_only_negative_evidence(self) -> None:
        closed_item = architecture(declaration=COMPLETE, declare=True)
        absence = evaluate(
            single_rule_change(ABSENT),
            architecture_document=closed_item,
            inventory_mode="closed",
        )
        platform_only_change = change(
            configuration(
                node(rule(ABSENT)),
                node(rule(LINUX, vulnerable=False)),
                operator="AND",
            )
        )
        platform_only = evaluate(
            platform_only_change,
            architecture_document=closed_item,
            inventory_mode="closed",
        )
        for result in (absence, platform_only):
            with self.subTest(cve=result["vulnerability_id"]):
                self.assert_applicability(result, "NOT_APPLICABLE", "no_review")
                self.assertEqual(result["evidence"]["excluded_software"], [])
                self.assertTrue(evaluation(result)["configurations"])

        false_platform = change(
            configuration(
                node(
                    rule(cpe23(version="2.0")),
                    rule(cpe23(part="o", vendor="linux", product="linux_kernel", version="4.0"), vulnerable=False),
                )
            )
        )
        result = evaluate(false_platform)
        self.assert_applicability(result, "NOT_APPLICABLE", "no_review")
        excluded = result["evidence"]["excluded_software"]
        self.assertTrue(excluded)
        self.assertTrue(all(item["installed_cpe"] == WIDGET for item in excluded))
        platform_rule = evaluation(result)["configurations"][0]["nodes"][0]["rules"][1]
        self.assertEqual(platform_rule["result"], "FALSE")
        self.assertTrue(platform_rule["inventory_results"])


class ValidationAcceptanceTests(ConfigurationAcceptanceTestCase):
    def assert_invalid(self, input_change: JsonObject) -> None:
        with self.assertRaises(InputError):
            evaluate(input_change)

    def test_25_structural_shape_and_required_field_validation(self) -> None:
        invalid: list[JsonObject] = []
        nonarray = single_rule_change()
        nonarray["configurations"] = {}
        invalid.append(nonarray)
        nonobject_config = single_rule_change()
        nonobject_config["configurations"] = [42]
        invalid.append(nonobject_config)
        for value in (None, {}, []):
            malformed = single_rule_change()
            config = malformed["configurations"][0]
            if value is None:
                del config["nodes"]
            else:
                config["nodes"] = value
            invalid.append(malformed)
        nonobject_node = single_rule_change()
        nonobject_node["configurations"][0]["nodes"] = [42]
        invalid.append(nonobject_node)
        for operator in (None, "XOR", 1):
            malformed = single_rule_change()
            malformed["configurations"][0]["nodes"][0]["operator"] = operator
            invalid.append(malformed)
        for operator in (None, "XOR", 1):
            malformed = single_rule_change()
            malformed["configurations"][0]["operator"] = operator
            invalid.append(malformed)
        for value in (None, {}, []):
            malformed = single_rule_change()
            target = malformed["configurations"][0]["nodes"][0]
            if value is None:
                del target["cpe_match"]
            else:
                target["cpe_match"] = value
            invalid.append(malformed)
        nonobject_rule = single_rule_change()
        nonobject_rule["configurations"][0]["nodes"][0]["cpe_match"] = [42]
        invalid.append(nonobject_rule)
        for field in ("vulnerable", "criteria", "match_criteria_id"):
            malformed = single_rule_change()
            del malformed["configurations"][0]["nodes"][0]["cpe_match"][0][field]
            invalid.append(malformed)
        nonstring_criteria = single_rule_change()
        nonstring_criteria["configurations"][0]["nodes"][0]["cpe_match"][0][
            "criteria"
        ] = 42
        invalid.append(nonstring_criteria)
        for field in ("vulnerable", "negate"):
            for value in (None, 0, "true"):
                malformed = single_rule_change()
                if field == "vulnerable":
                    malformed["configurations"][0]["nodes"][0]["cpe_match"][0][field] = value
                else:
                    malformed["configurations"][0]["nodes"][0][field] = value
                invalid.append(malformed)
        for value in (None, 0, "false"):
            malformed = single_rule_change()
            malformed["configurations"][0]["negate"] = value
            invalid.append(malformed)
        for range_field in (
            "version_start_including",
            "version_start_excluding",
            "version_end_including",
            "version_end_excluding",
        ):
            malformed = single_rule_change()
            malformed["configurations"][0]["nodes"][0]["cpe_match"][0][range_field] = 1
            invalid.append(malformed)

        for index, malformed in enumerate(invalid):
            with self.subTest(case=index):
                self.assert_invalid(malformed)

    def test_25_indices_uuid_children_extensions_and_mixed_representations(self) -> None:
        paths = (
            ("configurations", 0, "config_index"),
            ("configurations", 0, "nodes", 0, "node_index"),
            ("configurations", 0, "nodes", 0, "cpe_match", 0, "cpe_index"),
        )
        for path in paths:
            for value in (None, -1, True, 1.5, "0", 99):
                with self.subTest(path=path[-1], value=value):
                    malformed = single_rule_change()
                    target: Any = malformed
                    for segment in path[:-1]:
                        target = target[segment]
                    if value is None:
                        del target[path[-1]]
                    else:
                        target[path[-1]] = value
                    self.assert_invalid(malformed)

        duplicate_indices = change(
            configuration(node(rule(WIDGET)), node(rule(WIDGET)), operator="OR")
        )
        duplicate_indices["configurations"][0]["nodes"][1]["node_index"] = 0
        self.assert_invalid(duplicate_indices)
        noncontiguous = copy.deepcopy(duplicate_indices)
        noncontiguous["configurations"][0]["nodes"][1]["node_index"] = 2
        self.assert_invalid(noncontiguous)
        duplicate_configurations = change(
            configuration(node(rule(WIDGET))),
            configuration(node(rule(WIDGET))),
        )
        duplicate_configurations["configurations"][1]["config_index"] = 0
        self.assert_invalid(duplicate_configurations)
        noncontiguous_configurations = copy.deepcopy(duplicate_configurations)
        noncontiguous_configurations["configurations"][1]["config_index"] = 2
        self.assert_invalid(noncontiguous_configurations)
        duplicate_rules = change(configuration(node(rule(WIDGET), rule(WIDGET))))
        duplicate_rules["configurations"][0]["nodes"][0]["cpe_match"][1]["cpe_index"] = 0
        self.assert_invalid(duplicate_rules)

        for match_id in ("", "not-a-uuid", "111111111111111111111111111111111111", 42):
            with self.subTest(match_id=match_id):
                malformed = single_rule_change()
                malformed["configurations"][0]["nodes"][0]["cpe_match"][0][
                    "match_criteria_id"
                ] = match_id
                self.assert_invalid(malformed)

        uppercase = single_rule_change()
        uppercase["configurations"][0]["nodes"][0]["cpe_match"][0][
            "match_criteria_id"
        ] = DEFAULT_MATCH_ID.upper()
        self.assert_applicability(evaluate(uppercase), "APPLICABLE", "review_required")

        for legacy_field, value in (
            ("affected_components", []),
            ("affected_cpes", []),
            ("affected_cpe_ranges", []),
            ("applicability_unknown", False),
        ):
            with self.subTest(legacy_field=legacy_field):
                malformed = single_rule_change()
                malformed[legacy_field] = value
                self.assert_invalid(malformed)

        children = single_rule_change()
        children["configurations"][0]["nodes"][0]["children"] = []
        self.assert_invalid(children)

        extension = single_rule_change()
        extension["configurations"][0]["nodes"][0]["future_extension"] = {"ignored": True}
        self.assert_applicability(evaluate(extension), "APPLICABLE", "review_required")

    def test_25_source_snapshot_validation_and_null_defaults(self) -> None:
        valid_values: list[Any] = [
            None,
            {"snapshot_id": None, "sha256": None, "api_timestamp": None, "api_url": None},
            {
                "snapshot_id": "snapshot",
                "sha256": "A" * 64,
                "api_timestamp": "2026-12-01T00:00:00.000",
                "api_url": "https://example.invalid/api",
            },
            {
                "snapshot_id": "snapshot",
                "sha256": "a" * 64,
                "api_timestamp": "2026-12-01T00:00:00.000",
                "api_url": "https://example.invalid/api",
            },
        ]
        for snapshot in valid_values:
            with self.subTest(valid_snapshot=snapshot):
                valid = single_rule_change()
                if snapshot is not None:
                    valid["source_snapshot"] = snapshot
                result = evaluate(valid)
                source = result["evidence"]["source"]
                for field in ("snapshot_id", "snapshot_sha256", "api_timestamp", "api_url"):
                    self.assertIn(field, source)

        base = {
            "snapshot_id": "snapshot",
            "sha256": "a" * 64,
            "api_timestamp": "timestamp",
            "api_url": "https://example.invalid/api",
        }
        invalid: list[Any] = [None, [], "snapshot"]
        for field in base:
            missing = copy.deepcopy(base)
            del missing[field]
            invalid.append(missing)
        additional = {**base, "additional": None}
        invalid.append(additional)
        for field in base:
            for value in ("", 0, False, []):
                malformed = copy.deepcopy(base)
                malformed[field] = value
                invalid.append(malformed)
        for digest in ("", "a" * 63, "a" * 65, "g" * 64, 42):
            malformed = copy.deepcopy(base)
            malformed["sha256"] = digest
            invalid.append(malformed)
        for index, snapshot in enumerate(invalid):
            with self.subTest(case=index):
                malformed = single_rule_change()
                malformed["source_snapshot"] = snapshot
                self.assert_invalid(malformed)

    def test_25_all_changes_validate_before_any_public_report_is_returned(self) -> None:
        valid = single_rule_change()
        invalid = single_rule_change()
        invalid["change_id"] = "CVE-2026-2002"
        invalid["cve_id"] = "CVE-2026-2002"
        invalid["configurations"][0]["nodes"] = []
        with self.assertRaises(InputError):
            evaluate_changes(
                tara(), architecture(), {"changes": [valid, invalid]}
            )


class AdapterAndDeterminismAcceptanceTests(ConfigurationAcceptanceTestCase):
    def test_raw_fixture_drives_public_adapter_and_evaluation(self) -> None:
        converted = nvd_to_changes(load_json(FIXTURE_PATH))
        self.assertEqual(
            [item["cve_id"] for item in converted],
            ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"],
        )
        exact, inclusive, missing = converted
        for item in converted:
            self.assertIn("configurations", item)
            self.assertNotIn("affected_cpes", item)
            self.assertNotIn("affected_cpe_ranges", item)
        self.assertEqual(exact["configurations"][0]["config_index"], 0)
        self.assertEqual(exact["configurations"][0]["nodes"][1]["negate"], False)
        self.assertNotIn("operator", inclusive["configurations"][0])
        self.assertEqual(missing["configurations"], [])

        exact_item = architecture(
            [
                {
                    "component_id": "COMP-OS",
                    "os": {"kernel_version": "5.10", "cpe": LINUX},
                },
                {
                    "component_id": "COMP-APP",
                    "hosted_software": [software(cpe23(version="2.0.10-rc1"))],
                },
            ]
        )
        self.assert_applicability(
            evaluate(exact, architecture_document=exact_item),
            "APPLICABLE",
            "review_required",
        )
        range_item = architecture(
            [
                {
                    "component_id": "COMP-APP",
                    "hosted_software": [software(cpe23(version="2.0.10"))],
                }
            ]
        )
        self.assert_applicability(
            evaluate(inclusive, architecture_document=range_item),
            "APPLICABLE",
            "review_required",
        )

    def test_27_provenance_null_defaults_and_input_order_are_deterministic(self) -> None:
        document = load_json(FIXTURE_PATH)
        provenance = {
            "snapshot_id": "nvd-configuration/synthetic-configurations.json",
            "sha256": "0123456789abcdef" * 4,
            "api_timestamp": "2026-12-01T00:00:00.000",
            "source_url": "https://services.nvd.nist.gov/rest/json/cves/2.0?synthetic=true",
        }
        converted = nvd_to_changes(document, provenance=provenance)
        for item in converted:
            self.assertEqual(
                item["source_snapshot"],
                {
                    "snapshot_id": provenance["snapshot_id"],
                    "sha256": provenance["sha256"],
                    "api_timestamp": provenance["api_timestamp"],
                    "api_url": provenance["source_url"],
                },
            )
        report = evaluate_changes(tara(), architecture(), {"changes": converted})
        self.assertEqual(
            [item["vulnerability_id"] for item in report["recommendations"]],
            ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"],
        )
        source = report["recommendations"][0]["evidence"]["source"]
        self.assertEqual(source["snapshot_id"], provenance["snapshot_id"])
        self.assertEqual(source["snapshot_sha256"], provenance["sha256"])
        self.assertEqual(source["api_timestamp"], provenance["api_timestamp"])
        self.assertEqual(source["api_url"], provenance["source_url"])

        reversed_report = evaluate_changes(
            tara(), architecture(), {"changes": list(reversed(converted))}
        )
        self.assertEqual(
            [item["vulnerability_id"] for item in reversed_report["recommendations"]],
            ["CVE-2026-1003", "CVE-2026-1002", "CVE-2026-1001"],
        )

        without_provenance = nvd_to_changes(document)
        self.assertEqual(
            without_provenance[0]["source_snapshot"],
            {"snapshot_id": None, "sha256": None, "api_timestamp": None, "api_url": None},
        )
        null_report = evaluate_changes(
            tara(), architecture(), {"changes": without_provenance[:1]}
        )
        null_source = null_report["recommendations"][0]["evidence"]["source"]
        for field in ("snapshot_id", "snapshot_sha256", "api_timestamp", "api_url"):
            self.assertIsNone(null_source[field])

    def test_27_reports_are_byte_identical_across_processes(self) -> None:
        payload = {
            "tara": tara(),
            "architecture": architecture(),
            "changes": {"changes": nvd_to_changes(load_json(FIXTURE_PATH))},
        }
        script = (
            "import json, sys\n"
            "from tara_maintenance import evaluate_changes\n"
            "payload = json.load(sys.stdin)\n"
            "report = evaluate_changes(\n"
            "    payload['tara'], payload['architecture'], payload['changes']\n"
            ")\n"
            "sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False))\n"
        )
        serialized = json.dumps(payload)
        outputs = []
        for hash_seed in ("1", "2"):
            completed = subprocess.run(
                [sys.executable, "-c", script],
                input=serialized,
                capture_output=True,
                text=True,
                check=True,
                env={**os.environ, "PYTHONHASHSEED": hash_seed},
            )
            outputs.append(completed.stdout.encode("utf-8"))

        self.assertEqual(outputs[0], outputs[1])

    def test_27_duplicate_criteria_retain_identities_and_repeat_is_byte_identical(self) -> None:
        first_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        second_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        input_change = change(
            configuration(
                node(
                    rule(WIDGET, match_criteria_id=second_id),
                    rule(WIDGET, match_criteria_id=first_id),
                )
            )
        )
        first = evaluate_changes(tara(), architecture(), {"changes": [input_change]})
        second = evaluate_changes(tara(), architecture(), {"changes": [input_change]})
        serialized_first = json.dumps(first, indent=2, ensure_ascii=False)
        serialized_second = json.dumps(second, indent=2, ensure_ascii=False)
        self.assertEqual(serialized_first, serialized_second)
        for forbidden_key in ("evaluation_timestamp", "evaluated_at", "random_identifier"):
            self.assertNotIn(f'"{forbidden_key}"', serialized_first)
        details = evaluation(first["recommendations"][0])
        self.assertEqual(
            details["positive_vulnerable_rules"],
            [identity(cpe_index=0), identity(cpe_index=1)],
        )
        rules = details["configurations"][0]["nodes"][0]["rules"]
        self.assertEqual([item["criteria"] for item in rules], [WIDGET, WIDGET])
        self.assertEqual([item["cpe_index"] for item in rules], [0, 1])
        self.assertEqual(
            [item["match_criteria_id"] for item in rules], [second_id, first_id]
        )
        compatibility = first["recommendations"][0]["evidence"]["matched_cpe_rules"]
        self.assertEqual(len(compatibility), 2)
        self.assertEqual(
            {item["match_criteria_id"] for item in compatibility},
            {first_id, second_id},
        )

    def test_27_mixed_unknown_reasons_use_sorted_inventory_evidence(self) -> None:
        item = architecture(
            [
                {
                    "component_id": "COMP-Z",
                    "hosted_software": [software(cpe23(version="release"))],
                },
                {
                    "component_id": "COMP-A",
                    "hosted_software": [software(cpe23(version="*"))],
                },
            ]
        )
        recommendation = evaluate(
            single_rule_change(cpe23(version="*"), version_start_including="1.0"),
            architecture_document=item,
        )
        evidence = self.assert_rule_result(recommendation, "UNKNOWN", "unknown_version")
        self.assertEqual(
            [entry["component_id"] for entry in evidence["inventory_results"]],
            ["COMP-A", "COMP-Z"],
        )
        self.assertEqual(
            [entry["reason"] for entry in evidence["inventory_results"]],
            ["unknown_version", "nonnumeric_version"],
        )

    @staticmethod
    def nullable_string(value: Any) -> tuple[bool, str]:
        return (value is not None, value or "")

    def compatibility_key(self, item: JsonObject) -> tuple[Any, ...]:
        return (
            item["config_index"],
            item["node_index"],
            item["cpe_index"],
            item["component_id"],
            item["kind"],
            self.nullable_string(item["cpe"]),
            self.nullable_string(item["match_criteria_id"]),
            self.nullable_string(item["installed_cpe"]),
            self.nullable_string(item["descriptive_version"]),
        )

    def test_27_compatibility_views_deduplicate_sort_and_keep_descriptive_versions(self) -> None:
        older = cpe23(version="1.0")
        newer = cpe23(version="2.0")
        duplicate_z = software(older, "same-z")
        item = architecture(
            [
                {
                    "component_id": "COMP-Z",
                    "hosted_software": [duplicate_z, copy.deepcopy(duplicate_z)],
                },
                {
                    "component_id": "COMP-A",
                    "hosted_software": [
                        software(older, "description-b"),
                        software(older, "description-a"),
                    ],
                    "os": {
                        "kernel_version": "kernel-description",
                        "cpe": newer,
                    },
                },
            ]
        )
        matched = evaluate(single_rule_change(cpe23(version="*")), architecture_document=item)
        evidence = matched["evidence"]
        self.assertEqual(
            [entry["component_id"] for entry in evidence["matched_components"]],
            ["COMP-A", "COMP-Z"],
        )
        software_keys = [
            (entry["component_id"], entry["kind"], entry["cpe"], entry["version"])
            for entry in evidence["matched_software"]
        ]
        self.assertEqual(software_keys, sorted(set(software_keys)))
        self.assertIn(("COMP-A", "hosted_software", older, "description-a"), software_keys)
        self.assertIn(("COMP-A", "hosted_software", older, "description-b"), software_keys)
        self.assertEqual(software_keys.count(("COMP-Z", "hosted_software", older, "same-z")), 1)

        matched_rule_keys = [self.compatibility_key(entry) for entry in evidence["matched_cpe_rules"]]
        self.assertEqual(matched_rule_keys, sorted(set(matched_rule_keys)))
        descriptive = next(
            entry
            for entry in evidence["matched_cpe_rules"]
            if entry["component_id"] == "COMP-A"
            and entry["kind"] == "operating_system"
        )
        self.assertEqual(descriptive["installed_version"], "2.0")
        self.assertEqual(descriptive["descriptive_version"], "kernel-description")
        matched_software = next(
            entry
            for entry in evidence["matched_software"]
            if entry["component_id"] == "COMP-A"
            and entry["kind"] == "operating_system"
        )
        self.assertEqual(matched_software["cpe_version"], "2.0")
        self.assertEqual(matched_software["version"], "kernel-description")
        inventory_results = first_rule(matched)["inventory_results"]
        inventory_keys = [
            (entry["component_id"], entry["software_kind"], entry["installed_cpe"])
            for entry in inventory_results
        ]
        self.assertEqual(inventory_keys, sorted(inventory_keys))
        self.assertEqual(len(inventory_results), 5)

        excluded = evaluate(single_rule_change(cpe23(version="9.0")), architecture_document=item)
        excluded_keys = [
            self.compatibility_key(entry)
            for entry in excluded["evidence"]["excluded_software"]
        ]
        self.assertEqual(excluded_keys, sorted(set(excluded_keys)))
        self.assertEqual(excluded["evidence"]["unresolved_identifiers"], {"components": [], "cpes": []})


if __name__ == "__main__":
    unittest.main()

class AuthorityDeclarationTests(unittest.TestCase):
    def assert_applicability(self, recommendation, applicability, decision):
        self.assertEqual(recommendation["evidence"]["applicability"], applicability)
        self.assertEqual(recommendation["decision"], decision)

    def declared(self, parts: list[str]) -> dict:
        item = architecture(declare=False)
        item["item_definition"]["software_inventory"] = {
            "authoritative_parts": parts,
        }
        return item

    def test_declared_operating_system_absence_is_negative(self) -> None:
        input_change = change(configuration(node(rule(ABSENT_OS, vulnerable=False))))
        result = evaluate(input_change, architecture_document=self.declared(["o"]))
        self.assert_applicability(result, "NOT_APPLICABLE", "no_review")

    def test_undeclared_category_absence_stays_unknown(self) -> None:
        input_change = change(configuration(node(rule(ABSENT, vulnerable=False))))
        result = evaluate(input_change, architecture_document=self.declared(["o"]))
        self.assert_applicability(result, "UNKNOWN", "unresolved")
        rule_evidence = {
            (item["config_index"], item["node_index"], item["cpe_index"]): item
            for item in result["evidence"]["configuration_evaluation"]["configurations"][0][
                "nodes"
            ][0]["rules"]
        }
        self.assertEqual(rule_evidence[(0, 0, 0)]["reason"], "no_compatible_product")

    def test_invalid_declaration_is_input_error(self) -> None:
        from tara_maintenance.baseline import InputError

        item = architecture(declare=False)
        item["item_definition"]["software_inventory"] = {
            "authoritative_parts": ["x"],
        }
        with self.assertRaises(InputError):
            evaluate(
                change(configuration(node(rule(WIDGET)))),
                architecture_document=item,
            )
