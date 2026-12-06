"""Tests for KEV and EPSS enrichment (specification v0.2, M0-M2)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tara_maintenance.baseline import InputError, evaluate_changes
from tara_maintenance.enrichment import (
    Enrichment,
    apply,
    classify,
    kev_status,
    load_epss_snapshot,
    load_kev_snapshot,
)
from tara_maintenance.nvd import _normalize_weaknesses

KEV_HEADER = (
    "cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription,"
    "requiredAction,dueDate,knownRansomwareCampaignUse,forensicTriage,notes,cwes\n"
)


def kev_row(cve_id: str, added: str = "2026-11-01", ransomware: str = "Unknown",
            cwes: str = "") -> str:
    return (
        f"{cve_id},Vendor,Product,Name,{added},Desc,Act,2026-12-01,"
        f"{ransomware},Yes,Notes,{cwes}\n"
    )


def write_kev(directory: Path, name: str, rows: list[str], header: str = KEV_HEADER) -> Path:
    path = directory / name
    path.write_text(header + "".join(rows), encoding="utf-8")
    return path


ARCHITECTURE = {
    "item_definition": {"item_id": "ITEM-1"},
    "components": [
        {
            "component_id": "COMP-A",
            "name": "A",
            "hosted_software": [
                {
                    "name": "lib",
                    "version": "1.0",
                    "cpe": "cpe:2.3:a:vendor:lib:1.0:*:*:*:*:*:*:*",
                }
            ],
        },
        {"component_id": "COMP-B", "name": "B", "hosted_software": []},
    ],
    "connections": [],
    "assets": [],
}

TARA = {
    "tara_metadata": {"item_id": "ITEM-1", "document_id": "TARA-1", "version": "1.0.0"},
    "threat_scenarios_and_attack_trees": [
        {
            "threat_scenario_id": "TS-1",
            "targeted_asset": {"asset_id": "A-1", "parent_component": "COMP-A"},
            "attack_tree": {
                "node_id": "N-1",
                "target_component": "COMP-A",
                "vulnerability_reference": "related weakness, CVE-2020-12351",
                "children": [],
            },
        }
    ],
    "traceability_and_risk_summary": [],
}


def change(cve_id: str, components: list[str] | None = None) -> dict:
    return {
        "change_id": f"CHG-{cve_id}",
        "type": "vulnerability",
        "cve_id": cve_id,
        "affected_components": components or ["COMP-A"],
        "source": "test",
    }


class KevLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def test_csv_quirks_parse(self) -> None:
        header = "﻿" + KEV_HEADER
        path = self.directory / "kev.csv"
        path.write_text(
            header + 'CVE-2020-12351,V,"Prod, with comma",N,2026-11-01,"d,esc",A,'
            "2026-12-01,Known,Yes,notes,\n",
            encoding="utf-8",
        )
        snapshot = load_kev_snapshot(path, retrieved_at="2026-12-01")
        row = snapshot.rows["CVE-2020-12351"]
        self.assertEqual(row.ransomware_use, "Known")
        self.assertEqual(row.cwes, ())

    def test_missing_required_column_is_input_error(self) -> None:
        path = write_kev(self.directory, "kev.csv", [], header="cveID,dateAdded\n")
        with self.assertRaises(InputError):
            load_kev_snapshot(path, retrieved_at="2026-12-01")

    def test_duplicate_and_case_are_normalised(self) -> None:
        path = write_kev(
            self.directory, "kev.csv",
            [kev_row("cve-2020-12351"), kev_row("CVE-2020-12351")],
        )
        with self.assertRaises(InputError):
            load_kev_snapshot(path, retrieved_at="2026-12-01")

    def test_invalid_date_and_ransomware_value(self) -> None:
        bad_date = write_kev(
            self.directory, "bad-date.csv", [kev_row("CVE-2020-12351", added="01/11/2026")]
        )
        with self.assertRaises(InputError):
            load_kev_snapshot(bad_date, retrieved_at="2026-12-01")
        bad_enum = write_kev(
            self.directory, "bad-enum.csv", [kev_row("CVE-2020-12351", ransomware="Maybe")]
        )
        with self.assertRaises(InputError):
            load_kev_snapshot(bad_enum, retrieved_at="2026-12-01")

    def test_unknown_column_is_ignored_and_cwes_split(self) -> None:
        header = KEV_HEADER.rstrip("\n") + ",futureColumn\n"
        path = self.directory / "kev.csv"
        path.write_text(
            header + "CVE-2020-12351,V,P,N,2026-11-01,D,A,2026-12-01,Unknown,Yes,N,"
            '"CWE-306; CWE-863",value\n',
            encoding="utf-8",
        )
        row = load_kev_snapshot(path, retrieved_at="2026-12-01").rows["CVE-2020-12351"]
        self.assertEqual(row.cwes, ("CWE-306", "CWE-863"))

    def test_manifest_declaring_partial_is_rejected(self) -> None:
        path = write_kev(self.directory, "kev.csv", [kev_row("CVE-2020-12351")])
        manifest = self.directory / "manifest.json"
        manifest.write_text(
            json.dumps({"artifact": "kev", "complete": False}), encoding="utf-8"
        )
        with self.assertRaises(InputError):
            load_kev_snapshot(path, retrieved_at="2026-12-01", manifest_path=manifest)


class KevTransitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.previous = load_kev_snapshot(
            write_kev(self.directory, "prev.csv", [kev_row("CVE-2020-12351")]),
            retrieved_at="2026-11-01",
        )
        self.current = load_kev_snapshot(
            write_kev(
                self.directory, "cur.csv",
                [kev_row("CVE-2020-12351"), kev_row("CVE-2026-11111")],
            ),
            retrieved_at="2026-12-01",
        )

    def test_transitions(self) -> None:
        self.assertEqual(kev_status(self.previous, self.current, "CVE-2026-11111"), "added")
        self.assertEqual(kev_status(self.previous, self.current, "CVE-2020-12351"), "present")
        self.assertEqual(kev_status(self.current, self.previous, "CVE-2026-11111"), "removed")
        self.assertIsNone(kev_status(self.previous, self.current, "CVE-1999-0001"))

    def test_reversed_pair_is_input_error(self) -> None:
        with self.assertRaises(InputError):
            Enrichment(kev_previous=self.current, kev_current=self.previous)


class EpssLoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, body: str, name: str = "epss.csv") -> Path:
        path = self.directory / name
        path.write_text(
            "#model_version:v2025.01.01,score_date:2026-12-01T00:00:00+0000\n" + body,
            encoding="utf-8",
        )
        return path

    def test_comment_and_scientific_notation(self) -> None:
        snapshot = load_epss_snapshot(
            self.write("cve,epss,percentile\nCVE-2020-12351,2.469e-02,0.95\n"),
            retrieved_at="2026-12-01",
        )
        self.assertEqual(snapshot.score_date, "2026-12-01T00:00:00+0000")
        self.assertAlmostEqual(snapshot.score("cve-2020-12351")[0], 0.02469)

    def test_out_of_range_and_nan_rejected(self) -> None:
        for body in ("CVE-2020-12351,1.5,0.9\n", "CVE-2020-12351,nan,0.9\n"):
            with self.assertRaises(InputError):
                load_epss_snapshot(
                    self.write("cve,epss,percentile\n" + body), retrieved_at="2026-12-01"
                )

    def test_duplicate_cve_rejected(self) -> None:
        with self.assertRaises(InputError):
            load_epss_snapshot(
                self.write(
                    "cve,epss,percentile\nCVE-2020-1,0.1,0.1\nCVE-2020-1,0.2,0.2\n"
                ),
                retrieved_at="2026-12-01",
            )


class EnrichmentBehaviourTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.previous = load_kev_snapshot(
            write_kev(self.directory, "prev.csv", []), retrieved_at="2026-11-01"
        )
        self.current = load_kev_snapshot(
            write_kev(
                self.directory, "cur.csv",
                [kev_row("CVE-2020-12351", added="2026-11-15", ransomware="Known")],
            ),
            retrieved_at="2026-12-01",
        )
        epss_path = self.directory / "epss.csv"
        epss_path.write_text(
            "#model_version:v1,score_date:2026-12-01T00:00:00+0000\n"
            "cve,epss,percentile\nCVE-2020-12351,0.42,0.97\n",
            encoding="utf-8",
        )
        self.epss = load_epss_snapshot(epss_path, retrieved_at="2026-12-01")

    def report(self, enrichment=None):
        return evaluate_changes(
            TARA, ARCHITECTURE, {"changes": [change("CVE-2020-12351")]},
            enrichment=enrichment,
        )

    def test_without_enrichment_report_is_unchanged(self) -> None:
        baseline = self.report()
        self.assertNotIn("priority_order", baseline)
        self.assertNotIn("rationale_class", baseline["recommendations"][0])
        self.assertEqual(baseline["recommendations"][0]["decision"], "no_review")

    def test_existing_reference_is_annotated_without_trigger(self) -> None:
        present_before = load_kev_snapshot(
            write_kev(self.directory, "before.csv", [kev_row("CVE-2020-12351")]),
            retrieved_at="2026-11-01",
        )
        present_after = load_kev_snapshot(
            write_kev(self.directory, "after.csv", [kev_row("CVE-2020-12351")]),
            retrieved_at="2026-12-01",
        )
        enrichment = Enrichment(
            kev_previous=present_before,
            kev_current=present_after,
            epss=self.epss,
        )
        report = self.report(enrichment)
        recommendation = report["recommendations"][0]
        self.assertEqual(recommendation["decision"], "no_review")
        self.assertEqual(recommendation["evidence"]["enrichment"]["kev"]["status"], "present")
        self.assertEqual(recommendation["rationale_class"], "existing_reference")

    def test_added_with_on_target_reference_triggers_review(self) -> None:
        report = self.report(
            Enrichment(kev_previous=self.previous, kev_current=self.current, epss=self.epss)
        )
        recommendation = report["recommendations"][0]
        self.assertEqual(recommendation["decision"], "review_required")
        self.assertEqual(recommendation["rationale_class"], "kev_added")
        self.assertIn("CISA KEV", recommendation["rationale"])
        self.assertEqual(report["summary"]["review_required"], 1)
        self.assertEqual(report["summary"]["no_review"], 0)

    def test_annotations_only_mode_does_not_trigger(self) -> None:
        from tara_maintenance.enrichment import annotations_only

        enrichment = annotations_only(
            Enrichment(kev_previous=self.previous, kev_current=self.current)
        )
        report = self.report(enrichment)
        self.assertEqual(report["recommendations"][0]["decision"], "no_review")

    def test_added_without_on_target_reference_keeps_decision(self) -> None:
        tara = json.loads(json.dumps(TARA))
        tara["threat_scenarios_and_attack_trees"][0]["attack_tree"]["vulnerability_reference"] = ""
        report = evaluate_changes(
            tara, ARCHITECTURE, {"changes": [change("CVE-2020-12351")]},
            enrichment=Enrichment(kev_previous=self.previous, kev_current=self.current),
        )
        recommendation = report["recommendations"][0]
        self.assertEqual(recommendation["decision"], "review_required")
        self.assertEqual(recommendation["rationale_class"], "new_cve")
        self.assertEqual(recommendation["evidence"]["enrichment"]["kev"]["status"], "added")

    def test_unresolved_keeps_kev_evidence(self) -> None:
        report = evaluate_changes(
            TARA, ARCHITECTURE,
            {"changes": [change("CVE-2020-12351", ["COMP-UNKNOWN"])]},
            enrichment=Enrichment(kev_previous=self.previous, kev_current=self.current),
        )
        recommendation = report["recommendations"][0]
        self.assertEqual(recommendation["decision"], "unresolved")
        self.assertEqual(recommendation["evidence"]["enrichment"]["kev"]["status"], "added")

    def test_removed_uses_previous_row_and_does_not_trigger(self) -> None:
        listed = load_kev_snapshot(
            write_kev(
                self.directory, "listed.csv",
                [kev_row("CVE-2020-12351", added="2026-11-15")],
            ),
            retrieved_at="2026-11-01",
        )
        unlisted = load_kev_snapshot(
            write_kev(self.directory, "unlisted.csv", []), retrieved_at="2026-12-01"
        )
        enrichment = Enrichment(kev_previous=listed, kev_current=unlisted)
        report = self.report(enrichment)
        kev = report["recommendations"][0]["evidence"]["enrichment"]["kev"]
        self.assertEqual(kev["status"], "removed")
        self.assertEqual(kev["date_added"], "2026-11-15")
        self.assertEqual(report["recommendations"][0]["decision"], "no_review")

    def test_priority_order_is_deterministic_and_kev_first(self) -> None:
        enrichment = Enrichment(kev_previous=self.previous, kev_current=self.current)
        changes = {
            "changes": [
                change("CVE-1999-0001", ["COMP-UNKNOWN"]),
                change("CVE-2020-12351"),
            ]
        }
        first = evaluate_changes(TARA, ARCHITECTURE, changes, enrichment=enrichment)
        second = evaluate_changes(TARA, ARCHITECTURE, changes, enrichment=enrichment)
        self.assertEqual(first["priority_order"], second["priority_order"])
        self.assertEqual(first["priority_order"][0], "CHG-CVE-2020-12351")
        self.assertEqual([r["change_id"] for r in first["recommendations"]],
                         ["CHG-CVE-1999-0001", "CHG-CVE-2020-12351"])

    def test_every_recommendation_has_a_rationale_class(self) -> None:
        report = self.report(Enrichment(epss=self.epss))
        for recommendation in report["recommendations"]:
            self.assertIn(recommendation["rationale_class"], {
                "kev_added", "rejected_reference", "unknown_applicability",
                "negative_conflict", "content_update", "new_cve",
                "existing_reference", "negative_applicability",
                "component_change", "component_unchanged",
            })


class WeaknessTests(unittest.TestCase):
    def test_weaknesses_are_filtered_tagged_and_sorted(self) -> None:
        raw = [
            {"source": "nvd@nist.gov", "type": "Secondary",
             "description": [{"lang": "en", "value": "CWE-863"}]},
            {"source": "nvd@nist.gov", "type": "Primary",
             "description": [{"lang": "en", "value": "CWE-285"},
                              {"lang": "en", "value": "NVD-CWE-noinfo"}]},
        ]
        self.assertEqual(
            _normalize_weaknesses(raw),
            [{"id": "CWE-285", "kind": "Primary"}, {"id": "CWE-863", "kind": "Secondary"}],
        )

    def test_primary_wins_over_secondary_for_same_cwe(self) -> None:
        raw = [
            {"type": "Secondary", "description": [{"value": "CWE-79"}]},
            {"type": "Primary", "description": [{"value": "CWE-79"}]},
        ]
        self.assertEqual(_normalize_weaknesses(raw), [{"id": "CWE-79", "kind": "Primary"}])

    def test_invalid_weakness_entry_is_input_error(self) -> None:
        with self.assertRaises(InputError):
            _normalize_weaknesses([{"type": "Tertiary", "description": []}])


class ClassificationTests(unittest.TestCase):
    def test_component_change_classes(self) -> None:
        self.assertEqual(
            classify({"change_type": "component_change", "decision": "no_review"}),
            "component_unchanged",
        )
        self.assertEqual(
            classify({"change_type": "component_change", "decision": "review_required"}),
            "component_change",
        )


if __name__ == "__main__":
    unittest.main()


class ConfigAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, payload: dict) -> Path:
        path = self.directory / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_config_accepts_enrichment_paths(self) -> None:
        from tara_maintenance.config import load_config

        path = self.write("config.json", {
            "schema_version": "1.0",
            "kev_path": "kev.csv",
            "kev_previous_path": "kev.previous.csv",
            "epss_path": "epss.csv",
            "attack_bundle_path": "attack.json",
            "cwe_capec_path": "cwe_capec.json",
            "capec_attack_path": "capec_attack.json",
        })
        config = load_config(path)
        self.assertEqual(config["kev_path"], "kev.csv")
        self.assertEqual(config["capec_attack_path"], "capec_attack.json")

    def test_cli_requires_complete_relationship_inputs(self) -> None:
        from tara_maintenance import cli
        import io
        from contextlib import redirect_stderr, redirect_stdout

        tara = self.write("tara.json", TARA)
        architecture = self.write("arch.json", ARCHITECTURE)
        changes = self.write("changes.json", {"changes": [change("CVE-2020-12351")]})
        kev = write_kev(self.directory, "kev.csv", [kev_row("CVE-2020-12351")])
        previous = write_kev(self.directory, "prev.csv", [])
        capec_attack = self.write("capec_attack.json", {
            "table": "capec_attack", "source_sha256": "a" * 64,
            "generated_by": "test", "retrieved_at": "2026-12-06",
            "rows": [{"key": "CAPEC-1", "values": ["T1078"]}],
        })
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = cli.main([
                "--tara", str(tara), "--architecture", str(architecture),
                "--changes", str(changes),
                "--kev-previous", str(previous), "--kev", str(kev),
                "--capec-attack", str(capec_attack),
                "--enrichment-retrieved-at", "2026-12-06",
                "--kev-previous-retrieved-at", "2026-11-01",
                "--stdout",
            ])
        self.assertEqual(status, 2)
        self.assertIn("--attack-bundle", stderr.getvalue())
