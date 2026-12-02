import sys
import unittest
from pathlib import Path

GENERATION = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GENERATION / "src"))

from tara_generation.tools.item_definition import get_item_definition
from tara_generation.tools.path_validator import (
    verify_attack_tree_node,
    verify_logic_gate_consistency,
    verify_trust_zone_traversal,
)


class PathValidatorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        generation_root = Path(__file__).resolve().parents[2]
        architecture = generation_root.parent / "shared" / "architecture"
        cls.bbw = get_item_definition(architecture / "bbw/item-definition.json")
    def test_verify_attack_tree_node_accepts_declared_interfaces_and_instances(self):
        valid_cases = [
            ("COMP-VDCM", "INT-BLE-DIAG"),
            ("COMP-VDCM", "INT-ETH-TSN-BRAKE"),
            ("COMP-BPSU", "INT-SWD-HEADER"),
            ("COMP-EMBA-FL", "INT-CANFD-ACTUATOR"),
        ]
        for component_id, entry_point in valid_cases:
            with self.subTest(component_id=component_id, entry_point=entry_point):
                res = verify_attack_tree_node(self.bbw, component_id, entry_point)
                self.assertTrue(res["valid"], res)

    def test_verify_attack_tree_node_rejects_missing_interfaces_or_unknown_components(self):
        # COMP-BPSU only has INT-CAN-CHASSIS and INT-SWD-HEADER (no Ethernet)
        res = verify_attack_tree_node(self.bbw, "COMP-BPSU", "INT-ETH-TSN-BRAKE")
        self.assertFalse(res["valid"])
        self.assertIn("does not declare interface", res["error"])

        missing = verify_attack_tree_node(self.bbw, "COMP-NONEXISTENT", "INT-CAN-CHASSIS")
        self.assertFalse(missing["valid"])
        self.assertIn("Invalid component ID", missing["error"])

    def test_verify_trust_zone_traversal_validates_connections_and_diagnostic_routes(self):
        # Direct bus & TSN hops
        res_can = verify_trust_zone_traversal(self.bbw, "COMP-BPSU", "COMP-VDCM")
        self.assertTrue(res_can["valid"])
        self.assertEqual(res_can["connection_id"], "CONN-BRK-02")
        self.assertTrue(res_can["crosses_trust_zone"])

        # Sub-instance normalization hop
        res_actuator = verify_trust_zone_traversal(self.bbw, "COMP-EBCM", "COMP-EMBA-RR")
        self.assertTrue(res_actuator["valid"])
        self.assertEqual(res_actuator["connection_id"], "CONN-BRK-04")

        # Diagnostic downstream routing (EXTERNAL_ATTACKER_SURFACE -> COMP-EBCM via CONN-BRK-03)
        res_diag = verify_trust_zone_traversal(self.bbw, "EXTERNAL_ATTACKER_SURFACE", "COMP-EBCM")
        self.assertTrue(res_diag["valid"])
        self.assertEqual(res_diag["connection_id"], "CONN-BRK-03")

        # Intra-component pivot
        res_same = verify_trust_zone_traversal(self.bbw, "COMP-VDCM", "COMP-VDCM")
        self.assertTrue(res_same["valid"])
        self.assertIsNone(res_same["connection_id"])

    def test_verify_trust_zone_traversal_rejects_unconnected_components(self):
        # COMP-BPSU cannot hop directly to COMP-EBCM without pivoting through COMP-VDCM
        res = verify_trust_zone_traversal(self.bbw, "COMP-BPSU", "COMP-EBCM")
        self.assertFalse(res["valid"])
        self.assertIn("No valid connection path", res["error"])

    def test_verify_logic_gate_consistency(self):
        self.assertTrue(verify_logic_gate_consistency("ROOT", None, [{"id": "N1"}])["valid"])
        self.assertFalse(verify_logic_gate_consistency("ROOT", "N0", [{"id": "N1"}])["valid"])
        self.assertFalse(verify_logic_gate_consistency("AND_GATE", "ROOT", [])["valid"])
        self.assertFalse(verify_logic_gate_consistency("OR_GATE", "ROOT", [])["valid"])

    def test_all_four_wheel_instances_normalize_and_validate(self):
        for suffix in ("FL", "FR", "RL", "RR"):
            instance_id = f"COMP-EMBA-{suffix}"
            with self.subTest(instance=instance_id):
                node_res = verify_attack_tree_node(self.bbw, instance_id, "INT-CANFD-ACTUATOR")
                self.assertTrue(node_res["valid"])
                self.assertEqual(node_res["component_id"], "COMP-EMBA")

                hop_res = verify_trust_zone_traversal(self.bbw, "COMP-EBCM", instance_id)
                self.assertTrue(hop_res["valid"])
                self.assertEqual(hop_res["connection_id"], "CONN-BRK-04")
                self.assertEqual(hop_res["source_zone"], "Safety_Critical_Braking_Zone")
                self.assertEqual(hop_res["target_zone"], "Wheel_End_Actuator_Zone")

    def test_exhaustive_bbw_valid_and_invalid_hops(self):
        valid_hops = [
            ("EXTERNAL_ATTACKER_SURFACE", "COMP-VDCM", "CONN-BRK-01"),
            ("EXTERNAL_ATTACKER_SURFACE", "COMP-EBCM", "CONN-BRK-03"),  # DoIP diagnostic route
            ("COMP-BPSU", "COMP-VDCM", "CONN-BRK-02"),
            ("COMP-BPSU", "COMP-RIC", "CONN-BRK-02"),   # Adjacent component on shared CAN-FD bus
            ("COMP-RIC", "COMP-VDCM", "CONN-BRK-02"),
            ("COMP-VDCM", "COMP-EBCM", "CONN-BRK-03"),
            ("COMP-EBCM", "COMP-EMBA", "CONN-BRK-04"),
        ]
        for src, dst, expected_conn in valid_hops:
            with self.subTest(src=src, dst=dst):
                res = verify_trust_zone_traversal(self.bbw, src, dst)
                self.assertTrue(res["valid"], res)
                self.assertEqual(res["connection_id"], expected_conn)

        # Physically/logically isolated pairs that MUST fail without an intermediate pivot
        invalid_hops = [
            ("EXTERNAL_ATTACKER_SURFACE", "COMP-BPSU"),
            ("EXTERNAL_ATTACKER_SURFACE", "COMP-RIC"),
            ("EXTERNAL_ATTACKER_SURFACE", "COMP-EMBA"),
            ("COMP-BPSU", "COMP-EBCM"),
            ("COMP-BPSU", "COMP-EMBA-FL"),
            ("COMP-RIC", "COMP-EBCM"),
            ("COMP-VDCM", "COMP-EMBA"),
        ]
        for src, dst in invalid_hops:
            with self.subTest(blocked_src=src, blocked_dst=dst):
                res = verify_trust_zone_traversal(self.bbw, src, dst)
                self.assertFalse(res["valid"])
                self.assertIn("No valid connection path", res["error"])

    def test_interface_matching_handles_empty_and_case_variations(self):
        # Empty entry_point still validates component existence
        res_empty = verify_attack_tree_node(self.bbw, "COMP-RIC", "")
        self.assertTrue(res_empty["valid"])

        # Case-insensitive match
        res_case = verify_attack_tree_node(self.bbw, "COMP-RIC", "int-can-chassis")
        self.assertTrue(res_case["valid"])

        # Interface belonging to another ECU must fail
        res_wrong = verify_attack_tree_node(self.bbw, "COMP-RIC", "INT-BLE-DIAG")
        self.assertFalse(res_wrong["valid"])

    def test_logic_gate_structural_edge_cases(self):
        self.assertTrue(verify_logic_gate_consistency("AND_GATE", "N-ROOT", [{"id": "N1"}, {"id": "N2"}])["valid"])
        self.assertFalse(verify_logic_gate_consistency("AND_GATE", "N-ROOT", [])["valid"])
        self.assertFalse(verify_logic_gate_consistency("OR_GATE", "N-ROOT", [])["valid"])
        self.assertFalse(verify_logic_gate_consistency("ROOT", "N-PARENT", [{"id": "N1"}])["valid"])