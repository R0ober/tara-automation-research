"""Minimal CPE 2.3 product and numeric-version range matching."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

NUMERIC_VERSION = re.compile(r"\d+(?:\.\d+)*")
RANGE_FIELDS = (
    "version_start_including",
    "version_end_including",
    "version_start_excluding",
    "version_end_excluding",
)


@dataclass(frozen=True)
class CPEAttribute:
    """One unbound CPE attribute plus its formatted-binding metadata."""

    value: str
    source: str
    has_wildcard: bool = False
    is_na: bool = False
    is_full_wildcard: bool = False


@dataclass(frozen=True)
class CPEBinding:
    """A syntactically valid CPE 2.3 formatted string."""

    source: str
    attributes: tuple[CPEAttribute, ...]

    @property
    def key(self) -> tuple[str, str, str]:
        part, vendor, product = self.attributes[:3]
        return (part.value.casefold(), vendor.value.casefold(), product.value.casefold())

    @property
    def version(self) -> CPEAttribute:
        return self.attributes[3]


def parse_cpe23(value: str) -> CPEBinding | None:
    """Parse the supported CPE 2.3 formatted-string binding without unbinding loss."""

    if not isinstance(value, str) or not value.startswith("cpe:2.3:"):
        return None
    raw_fields: list[str] = []
    current: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            current.extend(("\\", character))
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            raw_fields.append("".join(current))
            current = []
        else:
            current.append(character)
    if escaped:
        return None
    raw_fields.append("".join(current))
    if len(raw_fields) != 13 or raw_fields[:2] != ["cpe", "2.3"]:
        return None

    attributes: list[CPEAttribute] = []
    for raw in raw_fields[2:]:
        if not raw or any(ord(character) < 0x21 or ord(character) > 0x7E for character in raw):
            return None
        logical: list[str] = []
        has_wildcard = False
        escaped_wildcard = False
        escaped_any = False
        position = 0
        while position < len(raw):
            character = raw[position]
            if character == "\\":
                position += 1
                if position == len(raw):
                    return None
                character = raw[position]
                # CPE 2.3 quotes special characters, not unreserved URI characters.
                if character.isalnum() or character in "_.-":
                    return None
                logical.append(character)
                escaped_any = True
                if character in "*?":
                    escaped_wildcard = True
            elif character.isalnum() or character in "_.-":
                logical.append(character)
            elif character in "*?":
                logical.append(character)
                has_wildcard = True
            else:
                # Reserved punctuation must be quoted in a formatted string.
                return None
            position += 1
        value_text = "".join(logical)
        attributes.append(
            CPEAttribute(
                value=value_text,
                source=raw,
                has_wildcard=has_wildcard,
                is_na=value_text == "-" and not escaped_any,
                is_full_wildcard=value_text == "*" and has_wildcard and not escaped_wildcard,
            )
        )
    part = attributes[0]
    literal_part = (
        part.value.casefold() in {"a", "o", "h"}
        and not part.has_wildcard
        and not part.is_na
    )
    if not literal_part and not part.is_full_wildcard and not part.is_na:
        return None
    return CPEBinding(value, tuple(attributes))


def concrete_identity(binding: CPEBinding) -> bool:
    """Whether part, vendor and product are concrete, case-foldable identities."""

    return all(
        not attribute.has_wildcard and not attribute.is_na
        for attribute in binding.attributes[:3]
    )


def configuration_version_match(
    rule: CPEBinding, installed: CPEBinding, bounds: dict[str, str]
) -> tuple[bool | None, str]:
    """Match configuration versions and return the specified diagnostic reason."""

    rule_version = rule.version
    installed_version = installed.version
    has_range = bool(bounds)
    if has_range and not rule_version.is_full_wildcard:
        return None, "unsupported_version_constraint"
    if rule_version.has_wildcard and not rule_version.is_full_wildcard:
        return None, "unsupported_version_constraint"

    if not has_range and not rule_version.is_full_wildcard and not rule_version.is_na:
        if (
            installed_version.has_wildcard
            or installed_version.is_na
            or installed_version.is_full_wildcard
        ):
            return None, "unknown_version"
        return (
            installed_version.value.casefold() == rule_version.value.casefold(),
            "matched" if installed_version.value.casefold() == rule_version.value.casefold() else "version_outside_rule",
        )

    if not has_range and rule_version.is_na:
        if installed_version.is_na:
            return True, "matched"
        # A criterion whose version is "not applicable" does not exclude the
        # installed version; it leaves applicability undetermined. Returning a
        # negative match here would turn insufficient information into a silent
        # "no review" (finding 0001).
        return None, "unknown_version"

    if installed_version.has_wildcard or installed_version.is_na:
        return None, "unknown_version"
    if not has_range:
        return True, "matched"

    installed_numeric = _numeric_version(installed_version.value)
    if installed_numeric is None:
        return None, "nonnumeric_version"
    comparisons = (
        ("version_start_including", lambda bound: installed_numeric >= bound),
        ("version_end_including", lambda bound: installed_numeric <= bound),
        ("version_start_excluding", lambda bound: installed_numeric > bound),
        ("version_end_excluding", lambda bound: installed_numeric < bound),
    )
    for field, comparison in comparisons:
        if field not in bounds:
            continue
        bound = _numeric_version(bounds[field])
        if bound is None:
            return None, "nonnumeric_version"
        if not comparison(bound):
            return False, "version_outside_rule"
    return True, "matched"


def product_key(cpe: str) -> tuple[str, str, str] | None:
    """Return CPE part/vendor/product, or None for unsupported bindings."""

    fields = _split_unescaped(cpe)
    if len(fields) != 13 or fields[:2] != ["cpe", "2.3"]:
        return None
    return (fields[2].casefold(), fields[3].casefold(), fields[4].casefold())


def cpe_version(cpe: str) -> str | None:
    fields = _split_unescaped(cpe)
    if len(fields) != 13 or fields[:2] != ["cpe", "2.3"]:
        return None
    return fields[5]


def rule_matches_version(rule: dict[str, Any], installed_cpe: str) -> bool | None:
    """Return True/False, or None when a version cannot be compared safely."""

    installed_version = cpe_version(installed_cpe)
    rule_version = cpe_version(rule["cpe"])
    if installed_version is None or rule_version is None:
        return None
    if rule_version not in {"*", "-"} and not any(field in rule for field in RANGE_FIELDS):
        if installed_version in {"*", "-"}:
            return None
        return installed_version == rule_version
    if not any(field in rule for field in RANGE_FIELDS):
        return installed_version == "-" if rule_version == "-" else True
    if installed_version in {"*", "-"}:
        return None
    installed = _numeric_version(installed_version)
    if installed is None:
        return None

    comparisons = (
        ("version_start_including", lambda bound: installed >= bound),
        ("version_end_including", lambda bound: installed <= bound),
        ("version_start_excluding", lambda bound: installed > bound),
        ("version_end_excluding", lambda bound: installed < bound),
    )
    for field, comparison in comparisons:
        if field not in rule:
            continue
        bound = _numeric_version(str(rule[field]))
        if bound is None:
            return None
        if not comparison(bound):
            return False
    return True


def _numeric_version(value: str) -> tuple[int, ...] | None:
    if not NUMERIC_VERSION.fullmatch(value):
        return None
    parts = [int(part) for part in value.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _split_unescaped(value: str) -> list[str]:
    fields = []
    current = []
    escaped = False
    for character in value:
        if escaped:
            current.extend(("\\", character))
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(character)
    if escaped:
        current.append("\\")
    fields.append("".join(current))
    return fields
