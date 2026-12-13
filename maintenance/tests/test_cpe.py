from __future__ import annotations

import unittest

from tara_maintenance.cpe import (
    concrete_identity,
    configuration_version_match,
    cpe_version,
    parse_cpe23,
    product_key,
    rule_matches_version,
)

INSTALLED = "cpe:2.3:o:linux:linux_kernel:5.10.70:*:*:*:*:*:*:*"
WILDCARD = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"


class CpeVersionTests(unittest.TestCase):
    def test_product_key_ignores_version_and_handles_escaped_separators(self) -> None:
        self.assertEqual(
            product_key(WILDCARD), ("o", "linux", "linux_kernel")
        )
        self.assertEqual(
            product_key("cpe:2.3:o:ti:sys\\/bios:6.83:*:*:*:*:*:*:*"),
            ("o", "ti", "sys\\/bios"),
        )
        self.assertIsNone(product_key("not-a-cpe"))

    def test_version_is_read_from_formatted_binding(self) -> None:
        self.assertEqual(cpe_version(INSTALLED), "5.10.70")

    def test_inclusive_boundaries_include_equal_versions(self) -> None:
        rule = {
            "cpe": WILDCARD,
            "version_start_including": "5.8",
            "version_end_including": "5.10.70",
        }

        self.assertTrue(rule_matches_version(rule, INSTALLED))

    def test_exclusive_end_rejects_equal_version(self) -> None:
        rule = {"cpe": WILDCARD, "version_end_excluding": "5.10.70"}

        self.assertFalse(rule_matches_version(rule, INSTALLED))

    def test_exclusive_start_rejects_equal_version(self) -> None:
        rule = {"cpe": WILDCARD, "version_start_excluding": "5.10.70"}

        self.assertFalse(rule_matches_version(rule, INSTALLED))

    def test_numeric_comparison_is_not_lexicographic(self) -> None:
        rule = {
            "cpe": WILDCARD,
            "version_start_including": "5.8",
            "version_end_excluding": "5.10.102",
        }

        self.assertTrue(rule_matches_version(rule, INSTALLED))

    def test_equivalent_trailing_zero_versions_match_boundary(self) -> None:
        rule = {"cpe": WILDCARD, "version_start_including": "2.0.0"}
        installed = "cpe:2.3:a:eclipse:mosquitto:2.0:*:*:*:*:*:*:*"

        self.assertTrue(rule_matches_version(rule, installed))

    def test_nonnumeric_version_is_unresolved(self) -> None:
        rule = {"cpe": WILDCARD, "version_end_including": "5.9.0-rc1"}

        self.assertIsNone(rule_matches_version(rule, INSTALLED))

    def test_wildcard_without_range_matches_all_versions(self) -> None:
        self.assertTrue(rule_matches_version({"cpe": WILDCARD}, INSTALLED))

    def test_not_applicable_version_does_not_mean_all_versions(self) -> None:
        rule = {"cpe": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}

        self.assertFalse(rule_matches_version(rule, INSTALLED))

    def test_exact_different_version_is_excluded(self) -> None:
        rule = {"cpe": "cpe:2.3:o:linux:linux_kernel:5.9.1:*:*:*:*:*:*:*"}

        self.assertFalse(rule_matches_version(rule, INSTALLED))


    def test_configuration_binding_distinguishes_escaped_literals(self) -> None:
        binding = parse_cpe23(
            "cpe:2.3:a:vendor:foo\\*bar:2\\?0:*:*:*:*:*:*:*"
        )
        self.assertIsNotNone(binding)
        assert binding is not None
        self.assertTrue(concrete_identity(binding))
        self.assertEqual(binding.attributes[2].value, "foo*bar")
        self.assertFalse(binding.attributes[2].has_wildcard)
        self.assertEqual(binding.version.value, "2?0")

    def test_configuration_binding_accepts_logical_part_as_nonconcrete(self) -> None:
        for part in ("*", "-"):
            with self.subTest(part=part):
                binding = parse_cpe23(WILDCARD.replace(":o:", f":{part}:", 1))
                self.assertIsNotNone(binding)
                assert binding is not None
                self.assertFalse(concrete_identity(binding))

        for part in ("?", "a*", "x", r"\*"):
            with self.subTest(part=part):
                self.assertIsNone(parse_cpe23(WILDCARD.replace(":o:", f":{part}:", 1)))

    def test_configuration_binding_rejects_invalid_escapes(self) -> None:
        self.assertIsNone(
            parse_cpe23("cpe:2.3:a:vendor:foo\\-bar:1:*:*:*:*:*:*:*")
        )
        for escaped in (r"\.", r"\_"):
            with self.subTest(escaped=escaped):
                malformed = WILDCARD.replace("linux_kernel", f"foo{escaped}bar")
                self.assertIsNone(parse_cpe23(malformed))

    def test_configuration_version_match_rejects_exact_and_partial_wildcard_constraints(self) -> None:
        installed = parse_cpe23(INSTALLED)
        exact = parse_cpe23(INSTALLED)
        partial = parse_cpe23(WILDCARD.replace(":*:", ":5.*:", 1))
        assert installed is not None and exact is not None and partial is not None

        self.assertEqual(
            configuration_version_match(exact, installed, {"version_start_including": "5.8"}),
            (None, "unsupported_version_constraint"),
        )
        self.assertEqual(
            configuration_version_match(partial, installed, {}),
            (None, "unsupported_version_constraint"),
        )

    def test_configuration_version_match_reports_unknown_installed_version(self) -> None:
        exact = parse_cpe23(INSTALLED)
        unknown = parse_cpe23(WILDCARD)
        assert exact is not None and unknown is not None

        self.assertEqual(
            configuration_version_match(exact, unknown, {}),
            (None, "unknown_version"),
        )

    def test_configuration_version_match_handles_not_applicable_rule(self) -> None:
        rule = parse_cpe23(INSTALLED.replace(":5.10.70:", ":-:", 1))
        matching = parse_cpe23(rule.source) if rule is not None else None
        different = parse_cpe23(INSTALLED)
        unknown = parse_cpe23(WILDCARD)
        assert rule is not None and matching is not None
        assert different is not None and unknown is not None

        self.assertEqual(configuration_version_match(rule, matching, {}), (True, "matched"))
        # A not-applicable version leaves applicability undetermined; see
        # docs/findings/0001-noncomparable-version-handling.md.
        self.assertEqual(
            configuration_version_match(rule, different, {}),
            (None, "unknown_version"),
        )
        self.assertEqual(
            configuration_version_match(rule, unknown, {}),
            (None, "unknown_version"),
        )

    def test_configuration_binding_retains_unescaped_hyphen(self) -> None:
        binding = parse_cpe23("cpe:2.3:a:vendor:foo-bar:1:*:*:*:*:*:*:*")
        self.assertIsNotNone(binding)
        assert binding is not None
        self.assertEqual(binding.attributes[2].value, "foo-bar")

if __name__ == "__main__":
    unittest.main()
