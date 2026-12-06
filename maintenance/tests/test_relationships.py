"""Tests for the ATT&CK index and the CWE/CAPEC mapping tables (spec tests 17-23)."""

from __future__ import annotations

import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from tara_maintenance.baseline import InputError, evaluate_changes
from tara_maintenance.enrichment import Enrichment, load_kev_snapshot
from tara_maintenance.relationships import (
    build_capec_attack_table,
    build_cwe_capec_table,
    build_paths,
    load_attack_index,
    load_mapping_table,
    write_mapping_table,
)

CWE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Name="CWE" Version="4.0">
  <Weaknesses>
    <Weakness ID="306" Name="Missing Authentication">
      <Related_Attack_Patterns>
        <Related_Attack_Pattern CAPEC_ID="115" Nature="Implements"/>
      </Related_Attack_Patterns>
    </Weakness>
    <Weakness ID="79" Name="XSS">
      <Related_Attack_Patterns>
        <Related_Attack_Pattern CAPEC_ID="63"/>
      </Related_Attack_Patterns>
    </Weakness>
    <Weakness ID="999" Name="No mapping"/>
  </Weaknesses>
</Weakness_Catalog>
"""

CAPEC_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3">
  <Attack_Patterns>
    <Attack_Pattern ID="115" Name="Authentication Bypass">
      <Taxonomy_Mappings>
        <Taxonomy_Mapping Taxonomy_Name="ATTACK">
          <Entry_ID>1078</Entry_ID>
        </Taxonomy_Mapping>
        <Taxonomy_Mapping Taxonomy_Name="OWASP Attacks">
          <Entry_ID>Ignore Me</Entry_ID>
        </Taxonomy_Mapping>
      </Taxonomy_Mappings>
    </Attack_Pattern>
    <Attack_Pattern ID="63" Name="Cross-Site Scripting">
      <Taxonomy_Mappings>
        <Taxonomy_Mapping Taxonomy_Name="ATTACK">
          <Entry_ID>1059.007</Entry_ID>
        </Taxonomy_Mapping>
      </Taxonomy_Mappings>
    </Attack_Pattern>
  </Attack_Patterns>
</Attack_Pattern_Catalog>
"""

ATTACK_BUNDLE = {
    "type": "bundle",
    "objects": [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1",
         "x_mitre_version": "19.1"},
        {"type": "attack-pattern", "name": "Valid Accounts",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}]},
        {"type": "attack-pattern", "name": "Command and Scripting Interpreter",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}]},
        {"type": "attack-pattern", "name": "Revoked Technique", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
        {"type": "attack-pattern", "name": "Deprecated Technique", "x_mitre_deprecated": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T8888"}]},
        {"type": "attack-pattern", "name": "Not MITRE",
         "external_references": [{"source_name": "other", "external_id": "T7777"}]},
        {"type": "intrusion-set", "name": "Group",
         "external_references": [{"source_name": "mitre-attack", "external_id": "G0001"}]},
        {"type": "attack-pattern", "name": "Software S",
         "external_references": [{"source_name": "mitre-attack", "external_id": "S0001"}]},
    ],
}


class Fixture:
    def __init__(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, content: str) -> Path:
        path = self.directory / name
        path.write_text(textwrap.dedent(content), encoding="utf-8")
        return path

    def bundle(self) -> Path:
        path = self.directory / "attack.json"
        path.write_text(json.dumps(ATTACK_BUNDLE), encoding="utf-8")
        return path


class AttackIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = Fixture()
        self.index = load_attack_index(self.fixture.bundle(), retrieved_at="2026-12-06")

    def test_only_attack_patterns_with_mitre_references(self) -> None:
        self.assertEqual(sorted(self.index.techniques), ["T1059", "T1078"])
        self.assertEqual(self.index.version, "19.1")

    def test_revoked_and_deprecated_are_excluded_and_counted(self) -> None:
        self.assertEqual(self.index.excluded_deprecated, 2)

    def test_duplicate_identifier_is_input_error(self) -> None:
        objects = ATTACK_BUNDLE["objects"] + [ATTACK_BUNDLE["objects"][1]]
        path = self.fixture.directory / "duplicate.json"
        path.write_text(json.dumps({"objects": objects}), encoding="utf-8")
        with self.assertRaises(InputError):
            load_attack_index(path, retrieved_at="2026-12-06")


class MappingTableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = Fixture()
        self.cwe_xml = self.fixture.write("cwe.xml", CWE_XML)
        self.capec_xml = self.fixture.write("capec.xml", CAPEC_XML)

    def test_builders_extract_lowercase_taxonomy_and_ids(self) -> None:
        cwe = build_cwe_capec_table(self.cwe_xml, retrieved_at="2026-12-06",
                                    generated_by="test")
        capec = build_capec_attack_table(self.capec_xml, retrieved_at="2026-12-06",
                                         generated_by="test")
        self.assertEqual(cwe.rows["CWE-306"], ("CAPEC-115",))
        self.assertEqual(capec.rows["CAPEC-115"], ("T1078",))
        self.assertEqual(capec.rows["CAPEC-63"], ("T1059.007",))
        self.assertEqual(cwe.natures["CWE-306"]["CAPEC-115"], ("Implements",))
        self.assertEqual(cwe.source_version, "4.0")

    def test_round_trip_and_validation(self) -> None:
        cwe = build_cwe_capec_table(self.cwe_xml, retrieved_at="2026-12-06",
                                    generated_by="test")
        path = self.fixture.directory / "table.json"
        write_mapping_table(cwe, path)
        loaded = load_mapping_table(path, expected_name="cwe_capec")
        self.assertEqual(loaded.rows, cwe.rows)
        self.assertEqual(loaded.natures, cwe.natures)
        self.assertEqual(loaded.source_version, "4.0")

    def test_wrong_table_name_is_input_error(self) -> None:
        cwe = build_cwe_capec_table(self.cwe_xml, retrieved_at="2026-12-06",
                                    generated_by="test")
        path = self.fixture.directory / "table.json"
        write_mapping_table(cwe, path)
        with self.assertRaises(InputError):
            load_mapping_table(path, expected_name="capec_attack")

    def test_invalid_row_value_is_input_error(self) -> None:
        payload = {"table": "cwe_capec", "source_artifact": "cwe",
                   "source_sha256": "a" * 64,
                   "generated_by": "test", "retrieved_at": "2026-12-06",
                   "rows": [{"key": "CWE-306", "values": ["NOT-A-CAPEC"]}]}
        path = self.fixture.directory / "bad.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaises(InputError):
            load_mapping_table(path, expected_name="cwe_capec")


class PathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = Fixture()
        self.cwe = build_cwe_capec_table(
            self.fixture.write("cwe.xml", CWE_XML),
            retrieved_at="2026-12-06", generated_by="test")
        self.capec = build_capec_attack_table(
            self.fixture.write("capec.xml", CAPEC_XML),
            retrieved_at="2026-12-06", generated_by="test")
        self.attack = load_attack_index(self.fixture.bundle(), retrieved_at="2026-12-06")

    def test_complete_path_is_deduplicated_and_sorted(self) -> None:
        context = build_paths(["CWE-306", "CWE-306"],
                              self.cwe, self.capec, self.attack)
        self.assertEqual(context.paths,
                         [{"cwe": "CWE-306", "capec": "CAPEC-115", "attack": ["T1078"]}])
        self.assertEqual(context.counts["paths"], 1)
        self.assertEqual(context.counts["natures"], {"Implements": 1})

    def test_unresolved_hop_is_counted_not_guessed(self) -> None:
        context = build_paths(["CWE-999"], self.cwe, self.capec, self.attack)
        self.assertEqual(context.paths, [])
        self.assertEqual(context.counts["unresolved_edges"], 1)

    def test_technique_missing_from_bundle_is_reported(self) -> None:
        capec_path = self.fixture.write(
            "capec-missing.xml",
            CAPEC_XML.replace("<Entry_ID>1078</Entry_ID>", "<Entry_ID>5555</Entry_ID>"),
        )
        capec = build_capec_attack_table(capec_path, retrieved_at="2026-12-06",
                                         generated_by="test")
        context = build_paths(["CWE-306"], self.cwe, capec, self.attack)
        self.assertEqual(context.counts["bundle_missing"], 1)
        self.assertEqual(context.counts["unresolved_edges"], 1)
        self.assertEqual(context.paths, [])

    def test_partial_missing_technique_edge_is_still_counted(self) -> None:
        capec_path = self.fixture.write(
            "capec-mixed.xml",
            CAPEC_XML.replace(
                "<Entry_ID>1078</Entry_ID>",
                "<Entry_ID>1078</Entry_ID><Entry_ID>5555</Entry_ID>",
            ),
        )
        capec = build_capec_attack_table(capec_path, retrieved_at="2026-12-06",
                                         generated_by="test")
        context = build_paths(["CWE-306"], self.cwe, capec, self.attack)
        self.assertEqual(context.counts["bundle_missing"], 1)
        self.assertEqual(context.counts["unresolved_edges"], 1)
        self.assertEqual(len(context.paths), 1)

    def test_bundle_mapping_replaces_the_table_and_reports_differences(self) -> None:
        bundle = json.loads(json.dumps(ATTACK_BUNDLE))
        bundle["objects"].append({
            "type": "attack-pattern",
            "name": "Bundle-only technique",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1079"},
                {"source_name": "capec", "external_id": "CAPEC-115"},
            ],
        })
        path = self.fixture.directory / "bundle-capec.json"
        path.write_text(json.dumps(bundle), encoding="utf-8")
        attack = load_attack_index(path, retrieved_at="2026-12-06")
        context = build_paths(["CWE-306"], self.cwe, self.capec, attack)
        self.assertEqual(
            context.paths,
            [{"cwe": "CWE-306", "capec": "CAPEC-115", "attack": ["T1079"]}],
        )
        self.assertEqual(context.counts["bundle_only"], 1)
        self.assertEqual(context.counts["table_only"], 1)

    def test_missing_nature_is_reported_as_unspecified(self) -> None:
        cwe_path = self.fixture.write(
            "cwe-no-nature.xml", CWE_XML.replace(' Nature="Implements"', "")
        )
        cwe = build_cwe_capec_table(cwe_path, retrieved_at="2026-12-06",
                                    generated_by="test")
        context = build_paths(["CWE-306"], cwe, self.capec, self.attack)
        self.assertEqual(context.counts["natures"], {"unspecified": 1})

    def test_path_cap_is_reported(self) -> None:
        context = build_paths(["CWE-79"], self.cwe, self.capec, self.attack, max_paths=1)
        self.assertLessEqual(len(context.paths), 1)


class EnrichmentRelationshipTests(unittest.TestCase):
    def test_evidence_reports_cwe_sources_and_counts(self) -> None:
        fixture = Fixture()
        cwe = build_cwe_capec_table(fixture.write("cwe.xml", CWE_XML),
                                    retrieved_at="2026-12-06", generated_by="test")
        capec = build_capec_attack_table(fixture.write("capec.xml", CAPEC_XML),
                                         retrieved_at="2026-12-06", generated_by="test")
        attack = load_attack_index(fixture.bundle(), retrieved_at="2026-12-06")
        architecture = {
            "item_definition": {"item_id": "ITEM-1"},
            "components": [{"component_id": "COMP-A", "name": "A", "hosted_software": []}],
            "connections": [], "assets": [],
        }
        tara = {
            "tara_metadata": {"item_id": "ITEM-1", "document_id": "T", "version": "1"},
            "threat_scenarios_and_attack_trees": [],
            "traceability_and_risk_summary": [],
        }
        change = {
            "change_id": "C1", "type": "vulnerability", "cve_id": "CVE-2020-12351",
            "affected_components": ["COMP-A"], "source": "test",
            "weaknesses": [{"id": "CWE-306", "kind": "Primary"}],
        }
        report = evaluate_changes(
            tara, architecture, {"changes": [change]},
            enrichment=Enrichment(attack=attack, cwe_capec=cwe, capec_attack=capec),
        )
        relationship = report["recommendations"][0]["evidence"]["enrichment"]["relationship"]
        self.assertEqual(relationship["cwe_sources"]["nvd"], ["CWE-306"])
        self.assertEqual(relationship["counts"]["paths"], 1)
        self.assertEqual(relationship["counts"]["cves_without_cwe"], 0)

    def test_cve_without_cwe_is_counted(self) -> None:
        fixture = Fixture()
        cwe = build_cwe_capec_table(fixture.write("cwe.xml", CWE_XML),
                                    retrieved_at="2026-12-06", generated_by="test")
        capec = build_capec_attack_table(fixture.write("capec.xml", CAPEC_XML),
                                         retrieved_at="2026-12-06", generated_by="test")
        attack = load_attack_index(fixture.bundle(), retrieved_at="2026-12-06")
        architecture = {"item_definition": {"item_id": "I"},
                        "components": [{"component_id": "COMP-A", "name": "A",
                                        "hosted_software": []}],
                        "connections": [], "assets": []}
        tara = {"tara_metadata": {"item_id": "I"}, "threat_scenarios_and_attack_trees": []}
        change = {"change_id": "C1", "type": "vulnerability", "cve_id": "CVE-2020-1234",
                  "affected_components": ["COMP-A"], "source": "t"}
        report = evaluate_changes(
            tara, architecture, {"changes": [change]},
            enrichment=Enrichment(attack=attack, cwe_capec=cwe, capec_attack=capec),
        )
        counts = report["recommendations"][0]["evidence"]["enrichment"]["relationship"]["counts"]
        self.assertEqual(counts["cves_without_cwe"], 1)


if __name__ == "__main__":
    unittest.main()
