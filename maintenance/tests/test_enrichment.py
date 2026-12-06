"""Tests for KEV and EPSS enrichment (specification v0.2, M0-M2)."""

from __future__ import annotations

import gzip
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tara_maintenance.baseline import InputError, evaluate_changes
from tara_maintenance.enrichment import (
    Enrichment,
    SnapshotMeta,
    apply,
    classify,
    kev_epss_only,
    kev_status,
    load_enrichment,
    load_epss_snapshot,
    load_kev_snapshot,
)
from tara_maintenance.nvd import _normalize_weaknesses
from tara_maintenance.relationships import AttackIndex, AttackTechnique, MappingTable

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

    def test_crlf_lines_parse(self) -> None:
        path = self.directory / "crlf.csv"
        path.write_bytes(
            ("\ufeff" + KEV_HEADER + kev_row("CVE-2020-12351")).replace("\n", "\r\n").encode("utf-8")
        )
        snapshot = load_kev_snapshot(path, retrieved_at="2026-12-01")
        self.assertIn("CVE-2020-12351", snapshot.rows)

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
        bad_calendar = write_kev(
            self.directory, "bad-calendar.csv",
            [kev_row("CVE-2020-12351", added="2026-13-99")],
        )
        with self.assertRaises(InputError):
            load_kev_snapshot(bad_calendar, retrieved_at="2026-12-01")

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

    def test_out_of_range_and_nonfinite_rejected(self) -> None:
        for body in (
            "CVE-2020-12351,1.5,0.9\n",
            "CVE-2020-12351,nan,0.9\n",
            "CVE-2020-12351,inf,0.9\n",
        ):
            with self.assertRaises(InputError):
                load_epss_snapshot(
                    self.write("cve,epss,percentile\n" + body), retrieved_at="2026-12-01"
                )

    def test_gzip_bom_comment_is_skipped(self) -> None:
        path = self.directory / "epss.csv.gz"
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            handle.write(
                "\ufeff#model_version:v1,score_date:2026-12-01T00:00:00+0000\n"
                "cve,epss,percentile\nCVE-2020-12351,0.1,0.5\n"
            )
        snapshot = load_epss_snapshot(path, retrieved_at="2026-12-01")
        self.assertAlmostEqual(snapshot.score("CVE-2020-12351")[0], 0.1)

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
        self.assertEqual(
            json.dumps(baseline, sort_keys=True),
            json.dumps(self.report(), sort_keys=True),
        )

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
                "component_change", "component_unchanged", "component_unknown",
            })


class WeaknessTests(unittest.TestCase):
    def test_nvd_conversion_preserves_weaknesses(self) -> None:
        from tara_maintenance.nvd import nvd_to_changes

        document = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2020-12351",
                        "configurations": [],
                        "descriptions": [{"lang": "en", "value": "test"}],
                        "weaknesses": [
                            {
                                "type": "Primary",
                                "description": [{"lang": "en", "value": "CWE-285"}],
                            }
                        ],
                    }
                }
            ]
        }
        changes = nvd_to_changes(document)
        self.assertEqual(
            changes[0]["weaknesses"], [{"id": "CWE-285", "kind": "Primary"}]
        )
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

    def test_config_accepts_enrichment_dates_and_manifest(self) -> None:
        from tara_maintenance.config import load_config

        path = self.write("config-dates.json", {
            "schema_version": "1.0",
            "enrichment_retrieved_at": "2026-12-06",
            "kev_previous_retrieved_at": "2022-04-01",
            "enrichment_manifest_path": "manifest.json",
        })
        config = load_config(path)
        self.assertEqual(config["enrichment_retrieved_at"], "2026-12-06")
        self.assertEqual(config["kev_previous_retrieved_at"], "2022-04-01")
        self.assertEqual(config["enrichment_manifest_path"], "manifest.json")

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


class ManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def manifest(self, name: str, payload: dict) -> Path:
        path = self.directory / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_complete_and_synthetic_manifest_validation(self) -> None:
        path = write_kev(self.directory, "kev.csv", [kev_row("CVE-2020-12351")])
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        complete = self.manifest(
            "complete.json",
            {"artifact": "kev", "complete": True, "sha256": digest},
        )
        snapshot = load_kev_snapshot(
            path, retrieved_at="2026-12-06", manifest_path=complete
        )
        self.assertIn("CVE-2020-12351", snapshot.rows)

        synthetic = self.manifest(
            "synthetic.json",
            {
                "artifact": "kev",
                "synthetic": True,
                "derived_from": "kev.csv",
                "rule": "dateAdded <= 2022-04-01",
                "sha256": digest,
            },
        )
        load_kev_snapshot(path, retrieved_at="2026-12-06", manifest_path=synthetic)

        incomplete = self.manifest(
            "incomplete.json",
            {"artifact": "kev", "synthetic": True, "sha256": digest},
        )
        with self.assertRaises(InputError):
            load_kev_snapshot(
                path, retrieved_at="2026-12-06", manifest_path=incomplete
            )
        mismatch = self.manifest(
            "mismatch.json",
            {"artifact": "kev", "complete": True, "sha256": "0" * 64},
        )
        with self.assertRaises(InputError):
            load_kev_snapshot(path, retrieved_at="2026-12-06", manifest_path=mismatch)

    def test_pipeline_requires_sibling_manifests_and_verifies_generic_hashes(self) -> None:
        current = write_kev(
            self.directory, "kev.csv", [kev_row("CVE-2020-12351")]
        )
        previous = write_kev(self.directory, "kev.previous.csv", [])
        with self.assertRaises(InputError):
            load_enrichment(
                {"kev": current, "kev_previous": previous},
                retrieved_at="2026-12-06",
                previous_retrieved_at="2022-04-01",
            )

        current_digest = hashlib.sha256(current.read_bytes()).hexdigest()
        previous_digest = hashlib.sha256(previous.read_bytes()).hexdigest()
        self.manifest(
            "kev.manifest.json",
            {"artifact": "kev", "complete": True, "sha256": current_digest},
        )
        self.manifest(
            "kev.previous.manifest.json",
            {
                "artifact": "kev",
                "synthetic": True,
                "derived_from": "kev.csv",
                "rule": "dateAdded <= 2022-04-01",
                "sha256": previous_digest,
            },
        )
        generic = self.manifest(
            "manifest.json",
            {
                "artifacts": [
                    {"artifact": "kev", "path": "kev.csv", "sha256": current_digest},
                    {
                        "artifact": "kev-previous",
                        "path": "kev.previous.csv",
                        "sha256": previous_digest,
                    },
                ]
            },
        )
        enrichment = load_enrichment(
            {"kev": current, "kev_previous": previous},
            retrieved_at="2026-12-06",
            previous_retrieved_at="2022-04-01",
            manifest_path=generic,
        )
        self.assertIsNotNone(enrichment)
        current.write_text(
            current.read_text(encoding="utf-8") + kev_row("CVE-2020-9999"),
            encoding="utf-8",
        )
        with self.assertRaises(InputError):
            load_enrichment(
                {"kev": current, "kev_previous": previous},
                retrieved_at="2026-12-06",
                previous_retrieved_at="2022-04-01",
                manifest_path=generic,
            )

    def test_cwe_and_capec_without_attack_bundle_is_rejected(self) -> None:
        with self.assertRaises(InputError):
            load_enrichment(
                {"cwe_capec": "cwe.json", "capec_attack": "capec.json"},
                retrieved_at="2026-12-06",
            )


class ClassificationRegressionTests(unittest.TestCase):
    def test_rejection_without_reference_is_not_a_reference_conflict(self) -> None:
        recommendation = {
            "change_type": "vulnerability",
            "decision": "review_required",
            "evidence": {
                "applicability": "APPLICABLE",
                "matched_components": [{"component_id": "C"}],
                "cve_update": {
                    "change_class": "content_updated",
                    "changes": [
                        {
                            "field": "vulnerability_status",
                            "before": "Analyzed",
                            "after": "Rejected",
                        }
                    ],
                },
            },
        }
        self.assertEqual(classify(recommendation), "new_cve")

    def test_content_update_without_on_target_reference_is_new_cve(self) -> None:
        recommendation = {
            "change_type": "vulnerability",
            "decision": "review_required",
            "evidence": {
                "applicability": "APPLICABLE",
                "matched_components": [{"component_id": "C"}],
                "cve_update": {
                    "change_class": "content_updated",
                    "changes": [{"field": "cvss"}],
                },
            },
        }
        self.assertEqual(classify(recommendation), "new_cve")

    def test_content_update_with_on_target_reference_is_content_update(self) -> None:
        recommendation = {
            "change_type": "vulnerability",
            "decision": "review_required",
            "evidence": {
                "applicability": "APPLICABLE",
                "matched_components": [{"component_id": "C"}],
                "existing_vulnerability_references": [{"target_component": "C"}],
                "cve_update": {
                    "change_class": "content_updated",
                    "changes": [{"field": "cvss"}],
                },
            },
        }
        self.assertEqual(classify(recommendation), "content_update")

    def test_legacy_conflict_and_negative_classes(self) -> None:
        conflict = {
            "change_type": "vulnerability",
            "decision": "review_required",
            "evidence": {
                "existing_vulnerability_references": [{"target_component": "C"}],
                "excluded_software": [{"component_id": "C"}],
            },
        }
        self.assertEqual(classify(conflict), "negative_conflict")
        negative = {
            "change_type": "vulnerability",
            "decision": "no_review",
            "evidence": {"excluded_software": [{"component_id": "C"}]},
        }
        self.assertEqual(classify(negative), "negative_applicability")

    def test_component_unresolved_has_its_own_class(self) -> None:
        self.assertEqual(
            classify(
                {
                    "change_type": "component_change",
                    "decision": "unresolved",
                    "evidence": {},
                }
            ),
            "component_unknown",
        )


class EvidenceRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.previous = load_kev_snapshot(
            write_kev(self.directory, "prev.csv", []), retrieved_at="2026-11-01"
        )
        self.current = load_kev_snapshot(
            write_kev(
                self.directory,
                "cur.csv",
                [kev_row("CVE-2020-12351", added="2026-11-15")],
            ),
            retrieved_at="2026-12-01",
        )
        self.attack = AttackIndex(
            meta=SnapshotMeta("attack-stix", "a" * 64, "2026-12-06", "attack.json"),
            version="20.1",
            techniques={"T1": AttackTechnique("T1", "Technique")},
            excluded_deprecated=0,
        )
        self.cwe = MappingTable(
            name="cwe_capec",
            meta=SnapshotMeta(
                "cwe-capec-table", "b" * 64, "2026-12-06", "cwe.json"
            ),
            source_artifact="cwe",
            source_sha256="c" * 64,
            generated_by="test",
            rows={"CWE-1": ("CAPEC-1",)},
            natures={"CWE-1": {"CAPEC-1": ("Implements",)}},
        )
        self.capec = MappingTable(
            name="capec_attack",
            meta=SnapshotMeta(
                "capec-attack-table", "d" * 64, "2026-12-06", "capec.json"
            ),
            source_artifact="capec",
            source_sha256="e" * 64,
            generated_by="test",
            rows={"CAPEC-1": ("T1",)},
        )

    def test_sources_carry_raw_and_table_hashes_without_nested_sources(self) -> None:
        recommendation = {
            "change_id": "C1",
            "change_type": "vulnerability",
            "vulnerability_id": "CVE-2020-12351",
            "decision": "no_review",
            "evidence": {},
        }
        apply(
            [recommendation],
            Enrichment(
                attack=self.attack,
                cwe_capec=self.cwe,
                capec_attack=self.capec,
            ),
            {"C1": {"weaknesses": [{"id": "CWE-1", "kind": "Primary"}]}},
        )
        payload = recommendation["evidence"]["enrichment"]
        self.assertEqual(payload["sources"]["cwe_capec"]["artifact"], "cwe")
        self.assertEqual(payload["sources"]["cwe_capec"]["sha256"], "c" * 64)
        self.assertEqual(payload["sources"]["cwe_capec"]["table_sha256"], "b" * 64)
        self.assertEqual(payload["sources"]["capec_attack"]["sha256"], "e" * 64)
        self.assertEqual(payload["sources"]["capec_attack"]["table_sha256"], "d" * 64)
        self.assertNotIn("sources", payload["relationship"])
        self.assertEqual(payload["relationship"]["counts"]["natures"], {"Implements": 1})

    def test_component_change_does_not_receive_enrichment_evidence(self) -> None:
        recommendation = {
            "change_id": "C1",
            "change_type": "component_change",
            "decision": "no_review",
            "evidence": {"source": {"name": "test"}},
        }
        apply(
            [recommendation],
            Enrichment(kev_previous=self.previous, kev_current=self.current),
            {},
        )
        self.assertNotIn("enrichment", recommendation["evidence"])
        self.assertEqual(recommendation["rationale_class"], "component_unchanged")

    def test_rejection_transition_wins_over_kev_addition(self) -> None:
        recommendation = {
            "change_id": "C1",
            "change_type": "vulnerability",
            "vulnerability_id": "CVE-2020-12351",
            "decision": "review_required",
            "evidence": {
                "applicability": "APPLICABLE",
                "matched_components": [{"component_id": "C"}],
                "existing_vulnerability_references": [{"target_component": "C"}],
                "cve_update": {
                    "change_class": "content_updated",
                    "changes": [
                        {
                            "field": "vulnerability_status",
                            "before": "Analyzed",
                            "after": "Rejected",
                        }
                    ],
                },
            },
        }
        apply(
            [recommendation],
            Enrichment(kev_previous=self.previous, kev_current=self.current),
            {},
        )
        self.assertEqual(recommendation["decision"], "review_required")
        self.assertEqual(recommendation["rationale_class"], "rejected_reference")
        self.assertEqual(
            recommendation["evidence"]["enrichment"]["kev"]["status"], "added"
        )

    def test_cisa_disagreement_is_reported_without_overwriting_either_source(self) -> None:
        recommendation = {
            "change_id": "C1",
            "change_type": "vulnerability",
            "vulnerability_id": "CVE-2020-12351",
            "decision": "review_required",
            "evidence": {
                "applicability": "APPLICABLE",
                "matched_components": [{"component_id": "C"}],
                "existing_vulnerability_references": [{"target_component": "C"}],
                "cisa": {"exploit_added": "2026-01-01", "action_due": "2026-02-01"},
            },
        }
        apply(
            [recommendation],
            Enrichment(kev_previous=self.previous, kev_current=self.current),
            {},
        )
        kev = recommendation["evidence"]["enrichment"]["kev"]
        self.assertEqual(kev["status"], "added")
        self.assertEqual(kev["cisa_disagreement"]["differences"], ["exploit_added", "action_due"])
        self.assertEqual(recommendation["evidence"]["cisa"]["exploit_added"], "2026-01-01")

    def test_missing_epss_sorts_after_a_zero_percentile(self) -> None:
        epss_path = self.directory / "epss.csv"
        epss_path.write_text(
            "#model_version:v1,score_date:2026-12-01T00:00:00+0000\n"
            "cve,epss,percentile\nCVE-2020-0001,0.0,0.0\n",
            encoding="utf-8",
        )
        epss = load_epss_snapshot(epss_path, retrieved_at="2026-12-01")
        recommendations = [
            {
                "change_id": "C-MISSING",
                "change_type": "vulnerability",
                "vulnerability_id": "CVE-2020-0002",
                "decision": "review_required",
                "evidence": {},
            },
            {
                "change_id": "C-ZERO",
                "change_type": "vulnerability",
                "vulnerability_id": "CVE-2020-0001",
                "decision": "no_review",
                "evidence": {},
            },
        ]
        order = apply(recommendations, Enrichment(epss=epss), {})
        self.assertEqual(order, ["C-ZERO", "C-MISSING"])

    def test_kev_epss_only_strips_relationship_inputs(self) -> None:
        reduced = kev_epss_only(
            Enrichment(
                kev_previous=self.previous,
                kev_current=self.current,
                attack=self.attack,
                cwe_capec=self.cwe,
                capec_attack=self.capec,
            ),
            trigger=False,
        )
        self.assertIsNone(reduced.attack)
        self.assertIsNone(reduced.cwe_capec)
        self.assertIsNone(reduced.capec_attack)


class AblationRegressionTests(unittest.TestCase):
    def test_b_has_no_relationship_but_c_does(self) -> None:
        from experiments.enrichment_ablation import run_ablation

        current = load_kev_snapshot(
            write_kev(
                Path(tempfile.mkdtemp()),
                "current.csv",
                [kev_row("CVE-2020-12351", added="2026-11-15")],
            ),
            retrieved_at="2026-12-01",
        )
        previous = load_kev_snapshot(
            write_kev(Path(tempfile.mkdtemp()), "previous.csv", []),
            retrieved_at="2026-11-01",
        )
        attack = AttackIndex(
            meta=SnapshotMeta("attack-stix", "a" * 64, "2026-12-06", "attack.json"),
            version="20.1",
            techniques={"T1": AttackTechnique("T1", "Technique")},
            excluded_deprecated=0,
        )
        cwe = MappingTable(
            name="cwe_capec",
            meta=SnapshotMeta("cwe-capec-table", "b" * 64, "2026-12-06", "cwe.json"),
            source_artifact="cwe",
            source_sha256="c" * 64,
            generated_by="test",
            rows={"CWE-1": ("CAPEC-1",)},
        )
        capec = MappingTable(
            name="capec_attack",
            meta=SnapshotMeta("capec-attack-table", "d" * 64, "2026-12-06", "capec.json"),
            source_artifact="capec",
            source_sha256="e" * 64,
            generated_by="test",
            rows={"CAPEC-1": ("T1",)},
        )
        change = {
            "change_id": "C1",
            "type": "vulnerability",
            "cve_id": "CVE-2020-12351",
            "affected_components": ["COMP-A"],
            "source": "test",
            "weaknesses": [{"id": "CWE-1", "kind": "Primary"}],
        }
        report = run_ablation(
            TARA,
            ARCHITECTURE,
            {"changes": [change]},
            Enrichment(
                kev_previous=previous,
                kev_current=current,
                attack=attack,
                cwe_capec=cwe,
                capec_attack=capec,
            ),
        )
        self.assertEqual(report["coverage"]["relationship_paths"]["B"], 0)
        self.assertEqual(report["coverage"]["relationship_paths"]["B+"], 0)
        self.assertEqual(report["coverage"]["relationship_paths"]["C"], 1)
        self.assertEqual(
            report["configurations"]["B"]["decisions"]["C1"], "no_review"
        )
        self.assertEqual(
            report["configurations"]["B+"]["decisions"]["C1"], "review_required"
        )
        self.assertEqual(
            report["deltas"]["Bplus_to_C"]["decision_changes"], {}
        )


if __name__ == "__main__":
    unittest.main()
