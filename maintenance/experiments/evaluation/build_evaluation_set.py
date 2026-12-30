"""Build the stratified evaluation set and an empty annotation pack.

The builder fetches additional real NVD records, classifies each record by the
*shape* of its CPE constraints against the frozen inventory, generates component
changes from the reference architecture, freezes everything with hashes, and
writes an annotation pack whose label fields are empty.

Classification here uses a standalone CPE/version check, deliberately not the
reviewer under test, so that stratum assignment does not depend on the
implementation being evaluated.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Sequence

ROOT = Path(__file__).resolve().parents[2]
SHARED = ROOT.parent / "shared"
TARA = SHARED / "reference-tara" / "bbw" / "reference-tara.json"
ARCHITECTURE = SHARED / "architecture" / "bbw" / "item-definition.json"
OTA_ADAS_TARA = SHARED / "reference-tara" / "ota-adas" / "reference-tara.json"
OTA_ADAS_ARCHITECTURE = SHARED / "architecture" / "ota-adas" / "item-definition.json"
KEV = ROOT / "experiments" / "datasets" / "enrichment" / "kev.csv"
OUTPUT = ROOT / "experiments" / "datasets" / "evaluation"
NVD_DIR = ROOT / "experiments" / "datasets" / "nvd-bbw"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NUMERIC = re.compile(r"\d+(?:\.\d+)*")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
KEV_CUTOFF = "2022-04-01"

PROFILES: dict[str, dict[str, Any]] = {
    "bbw": {
        "queries": [
            {"virtualMatchString": "cpe:2.3:a:bluez:bluez", "resultsPerPage": "60"},
            {"virtualMatchString": "cpe:2.3:a:eclipse:mosquitto", "resultsPerPage": "40"},
            {"virtualMatchString": "cpe:2.3:a:lwip_project:lwip", "resultsPerPage": "40"},
            {"virtualMatchString": "cpe:2.3:o:linux:linux_kernel", "resultsPerPage": "60"},
        ],
        "include_tracked_nvd": True,
        "selection": "newest",
    },
    "ota-adas": {
        "tara": OTA_ADAS_TARA,
        "architecture": OTA_ADAS_ARCHITECTURE,
        "queries": [
            {"virtualMatchString": "cpe:2.3:a:f5:nginx", "resultsPerPage": "2000"},
            {"virtualMatchString": "cpe:2.3:a:openssl:openssl", "resultsPerPage": "2000"},
            {"virtualMatchString": "cpe:2.3:a:thekelleys:dnsmasq", "resultsPerPage": "2000"},
            {"virtualMatchString": "cpe:2.3:a:w1.fi:wpa_supplicant", "resultsPerPage": "2000"},
            {"virtualMatchString": "cpe:2.3:o:amazon:freertos", "resultsPerPage": "2000"},
        ],
        "include_tracked_nvd": False,
        "selection": "balanced",
    },
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def version_tuple(value: str) -> tuple[int, ...] | None:
    if not NUMERIC.fullmatch(value):
        return None
    parts = [int(part) for part in value.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def split_cpe(cpe: str) -> list[str]:
    fields, current, escaped = [], [], False
    for character in cpe:
        if escaped:
            current.extend(("\\", character)); escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current)); current = []
        else:
            current.append(character)
    fields.append("".join(current))
    return fields


def inventory(architecture: dict[str, Any]) -> list[dict[str, str]]:
    entries = []
    for component in architecture.get("components", []):
        for software in [component.get("os") or {}, *(component.get("hosted_software") or [])]:
            cpe = software.get("cpe")
            if not isinstance(cpe, str) or not cpe:
                continue
            fields = split_cpe(cpe)
            entries.append({
                "component_id": component["component_id"],
                "name": str(software.get("name") or ""),
                "cpe": cpe,
                "version": str(software.get("version") or software.get("kernel_version") or fields[5]),
            })
    return entries


def product_key(cpe: str) -> tuple[str, str, str] | None:
    fields = split_cpe(cpe)
    return (fields[2], fields[3], fields[4]) if len(fields) == 13 else None


def rule_matches(rule: dict[str, Any], installed: str) -> bool | None:
    criteria = rule.get("criteria") or ""
    fields = split_cpe(criteria)
    if len(fields) != 13:
        return None
    installed_parts = split_cpe(installed)
    if product_key(installed) != product_key(criteria):
        return None
    if fields[5] == "-" or installed_parts[5] == "-":
        return None
    current = version_tuple(installed_parts[5])
    if current is None:
        return None
    exact = fields[5]
    if exact not in {"*", "-"} and not any(key.startswith("version") for key in rule):
        # An exact CPE version is a textual identifier; equality decides it even
        # when the version is not numeric (for example "2.2.15_pre20").
        return installed_parts[5] == exact
    checks = (
        ("versionStartIncluding", lambda bound: current >= bound),
        ("versionEndIncluding", lambda bound: current <= bound),
        ("versionStartExcluding", lambda bound: current > bound),
        ("versionEndExcluding", lambda bound: current < bound),
    )
    for key, compare in checks:
        if key not in rule:
            continue
        bound = version_tuple(str(rule[key]))
        if bound is None:
            return None
        if not compare(bound):
            return False
    return True


def classify(cve: dict[str, Any], entries: list[dict[str, str]]) -> str:
    configurations = cve.get("configurations") or []
    rules = [
        rule
        for configuration in configurations
        for node in configuration.get("nodes") or []
        for rule in node.get("cpeMatch") or []
        if rule.get("vulnerable") is not False
    ]
    if not rules:
        return "undecidable"
    by_product: dict[tuple[str, str, str], list[dict[str, str]]] = {}
    for entry in entries:
        key = product_key(entry["cpe"])
        if key:
            by_product.setdefault(key, []).append(entry)

    touched = False
    unknown = False
    for rule in rules:
        key = product_key(rule.get("criteria") or "")
        if key is None or key not in by_product:
            continue
        touched = True
        for entry in by_product[key]:
            outcome = rule_matches(rule, entry["cpe"])
            if outcome is True:
                return "applicable"
            if outcome is None:
                unknown = True
    if not touched:
        return "other_product"
    return "undecidable" if unknown else "excluded"


def referenced_cves(tara: dict[str, Any]) -> set[str]:
    """Return every CVE identifier named anywhere in the TARA artifact."""

    found: set[str] = set()

    def visit(value: Any) -> None:
        if isinstance(value, str):
            found.update(match.upper() for match in CVE_ID.findall(value))
        elif isinstance(value, dict):
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(tara)
    return found


def inventory_products(
    entries: list[dict[str, str]],
) -> dict[tuple[str, str, str], str]:
    products: dict[tuple[str, str, str], str] = {}
    for entry in entries:
        key = product_key(entry["cpe"])
        if key:
            products[key] = entry["name"]
    return products


def touched_products(
    cve: dict[str, Any], products: dict[tuple[str, str, str], str]
) -> tuple[str, ...]:
    """Inventory products named by the vulnerable rules of a record."""

    names: set[str] = set()
    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for rule in node.get("cpeMatch") or []:
                if rule.get("vulnerable") is False:
                    continue
                key = product_key(rule.get("criteria") or "")
                if key in products:
                    names.add(products[key])
    return tuple(sorted(names))


def select_balanced(
    pool: list[dict[str, Any]], quota: int, entries: list[dict[str, str]]
) -> list[dict[str, Any]]:
    """Pick newest records round-robin across inventory products."""

    products = inventory_products(entries)
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for cve in pool:
        groups.setdefault(touched_products(cve, products), []).append(cve)
    for group in groups.values():
        group.sort(
            key=lambda item: (item.get("published") or "", item["id"]), reverse=True
        )
    chosen: list[dict[str, Any]] = []
    position = 0
    while len(chosen) < quota and any(
        position < len(group) for group in groups.values()
    ):
        for key in sorted(groups):
            group = groups[key]
            if position < len(group) and len(chosen) < quota:
                chosen.append(group[position])
        position += 1
    return chosen


def choose_cases(
    buckets: dict[str, list[dict[str, Any]]],
    quotas: dict[str, int],
    entries: list[dict[str, str]],
    referenced: set[str],
    kev: dict[str, str],
    selection: str,
) -> dict[str, list[dict[str, Any]]]:
    """Select the cases for each stratum from the classified buckets."""

    chosen: dict[str, list[dict[str, Any]]] = {}
    for stratum, quota in quotas.items():
        pool = [
            item for item in buckets.get(stratum, [])
            if item.get("vulnStatus") != "Rejected"
        ]
        if selection == "balanced":
            chosen[stratum] = select_balanced(pool, quota, entries)
        else:
            pool.sort(key=lambda item: (item.get("published") or ""), reverse=True)
            chosen[stratum] = pool[:quota]
    if selection == "balanced":
        # TARA-referenced CVEs and applicable KEV transitions must always be in
        # the set, because strata S2 and S6 depend on them.
        applicable = [
            item for item in buckets.get("applicable", [])
            if item.get("vulnStatus") != "Rejected"
        ]
        forced_ids = {
            item["id"] for item in applicable
            if item["id"] in referenced
            or (item["id"] in kev and kev[item["id"]] > KEV_CUTOFF)
        }
        forced = [item for item in applicable if item["id"] in forced_ids]
        remaining = [
            item for item in chosen["applicable"] if item["id"] not in forced_ids
        ]
        chosen["applicable"] = forced + remaining[
            : max(quotas["applicable"] - len(forced), 0)
        ]
    return chosen


def fetch(url: str) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"User-Agent": "tara-evaluation/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def query(**params: str) -> list[dict[str, Any]]:
    url = f"{API}?{urllib.parse.urlencode(params)}"
    payload = fetch(url)
    return [item["cve"] for item in payload.get("vulnerabilities") or []]


def component_changes(
    architecture: dict[str, Any], variant: str = "a"
) -> list[dict[str, Any]]:
    vdcm = next(c for c in architecture["components"] if c["component_id"] == "COMP-VDCM")
    software = {item["name"]: item for item in vdcm.get("hosted_software", [])}
    coordinator = software["brake_blending_coordinator"]
    current = dict(coordinator["security_configuration"])

    # Every flip starts from the value declared in the item definition.
    recipes = {
        "a": [
            ("someip_tls_or_ipsec_enabled", False),
            ("allow_diagnostic_brake_override_while_driving", True),
            ("uds_0x2F_io_control_auth_required", False),
            ("pedal_demand_mac_verification_enabled", False),
            ("regen_feedback_e2e_crc_enabled", True),
            ("runs_as_root", True),
        ],
        "b": [
            ("regen_feedback_mac_verification_enabled", False),
            ("pedal_demand_freshness_counter_verification_enabled", False),
            ("regen_feedback_freshness_counter_verification_enabled", False),
            ("regen_feedback_independent_deceleration_check_enabled", False),
            ("someip_tls_or_ipsec_enabled", False),
            ("allow_diagnostic_brake_override_while_driving", True),
        ],
    }
    flips = recipes[variant]
    cases = []
    for index, (name, expected) in enumerate(flips, start=1):
        if name not in current:
            raise SystemExit(f"security_configuration has no key {name!r}")
        if current[name] is not expected:
            raise SystemExit(f"{name} is {current[name]!r} in the architecture, "
                             f"expected {expected!r}")
        after = dict(current)
        after[name] = not expected
        cases.append({
            "change_id": f"EV-COMP-{index:03d}",
            "type": "component_change",
            "component_id": "COMP-VDCM",
            "before": {"security_configuration": dict(current)},
            "after": {"security_configuration": after},
            "source": "derived from the reference architecture",
            "note": f"security_configuration.{name}: {expected} -> {not expected}",
        })

    version_recipes = {
        "a": [({"version": "5.54"}, {"version": "5.66"}),
              ({"kernel_version": "5.10.70"}, {"kernel_version": "5.10.102"}),
              ({"version": "2.0.10"}, {"version": "2.0.18"})],
        "b": [({"version": "5.54"}, {"version": "5.50"}),
              ({"kernel_version": "5.10.70"}, {"kernel_version": "5.4.0"}),
              ({"version": "2.0.10"}, {"version": "2.0.11"})],
    }
    for index, (before, after) in enumerate(version_recipes[variant], start=7):
        cases.append({
            "change_id": f"EV-COMP-{index:03d}",
            "type": "component_change",
            "component_id": "COMP-VDCM",
            "before": before,
            "after": after,
            "source": "derived from the reference architecture",
            "note": f"{next(iter(before))}: {next(iter(before.values()))} -> {next(iter(after.values()))}",
        })

    for index in (10, 11):
        cases.append({
            "change_id": f"EV-COMP-{index:03d}",
            "type": "component_change",
            "component_id": "COMP-VDCM",
            "before": {"state": "unchanged"},
            "after": {"state": "unchanged"},
            "source": "derived from the reference architecture",
            "note": "identical before and after",
        })

    unknown_names = ("COMP-UNKNOWN-A", "COMP-UNKNOWN-B") if variant == "a" else ("COMP-UNKNOWN-C", "COMP-UNKNOWN-D")
    for offset, name in enumerate(unknown_names):
        cases.append({
            "change_id": f"EV-COMP-{12 + offset:03d}",
            "type": "component_change",
            "component_id": name,
            "before": {"state": "absent"},
            "after": {"state": "present"},
            "source": "derived from the reference architecture",
            "note": "component outside the reference architecture",
        })
    return cases


def component_changes_ota_adas(
    architecture: dict[str, Any], variant: str = "a"
) -> list[dict[str, Any]]:
    """Component changes derived from the ota-adas item definition."""

    components = {
        component["component_id"]: component
        for component in architecture.get("components", [])
    }

    def hosted(component_id: str, name: str) -> dict[str, Any]:
        component = components.get(component_id)
        if component is None:
            raise SystemExit(f"Architecture has no component {component_id!r}")
        for software in component.get("hosted_software") or []:
            if software.get("name") == name:
                return software
        raise SystemExit(f"{component_id} has no hosted software {name!r}")

    cases: list[dict[str, Any]] = []
    # Every flip starts from the boolean declared in the item definition.
    flips = [
        ("COMP-TCU", "ota_agent_daemon", "runs_as_root"),
        ("COMP-TCU", "ota_agent_daemon", "verify_firmware_signature"),
        ("COMP-CGW", "doip_uds_router", "vlan_isolation_enabled"),
        ("COMP-CGW", "doip_uds_router", "uds_0x27_security_access_required_for_routing"),
        ("COMP-EBCM", "brake_torque_controller", "secoc_mac_verification"),
        ("COMP-EBCM", "brake_torque_controller", "uds_flash_programming_locked"),
    ]
    for index, (component_id, software_name, key) in enumerate(flips, start=1):
        software = hosted(component_id, software_name)
        current = dict(software.get("security_configuration") or {})
        value = current.get(key)
        if not isinstance(value, bool):
            raise SystemExit(
                f"{component_id}.{software_name}.security_configuration.{key} "
                f"is {value!r}, expected a boolean"
            )
        after = dict(current)
        after[key] = not value
        cases.append({
            "change_id": f"EV-COMP-{index:03d}",
            "type": "component_change",
            "component_id": component_id,
            "before": {"security_configuration": current},
            "after": {"security_configuration": after},
            "source": "derived from the reference architecture",
            "note": (
                f"{component_id}.{software_name}.security_configuration.{key}: "
                f"{value} -> {not value}"
            ),
        })

    version_recipes = {
        "a": [
            ("COMP-CLOUD", "hosted", "nginx", "version", "1.22.0", "1.24.0"),
            ("COMP-TCU", "os", None, "kernel_version", "5.15.32", "5.15.33"),
            ("COMP-TCU", "hosted", "dnsmasq", "version", "2.82", "2.83"),
        ],
        "b": [
            ("COMP-CLOUD", "hosted", "nginx", "version", "1.22.0", "1.20.2"),
            ("COMP-TCU", "os", None, "kernel_version", "5.15.32", "5.15.31"),
            ("COMP-TCU", "hosted", "dnsmasq", "version", "2.82", "2.81"),
        ],
    }
    for index, (component_id, kind, software_name, field, before, after) in enumerate(
        version_recipes[variant], start=7
    ):
        if kind == "os":
            source = components.get(component_id, {}).get("os")
        else:
            source = hosted(component_id, software_name)
        if not isinstance(source, dict) or source.get(field) != before:
            actual = source.get(field) if isinstance(source, dict) else None
            raise SystemExit(
                f"{component_id} {kind} {software_name or ''} {field} is "
                f"{actual!r}, expected {before!r}"
            )
        cases.append({
            "change_id": f"EV-COMP-{index:03d}",
            "type": "component_change",
            "component_id": component_id,
            "before": {field: before},
            "after": {field: after},
            "source": "derived from the reference architecture",
            "note": f"{field}: {before} -> {after}",
        })

    for index in (10, 11):
        cases.append({
            "change_id": f"EV-COMP-{index:03d}",
            "type": "component_change",
            "component_id": "COMP-TCU",
            "before": {"state": "unchanged"},
            "after": {"state": "unchanged"},
            "source": "derived from the reference architecture",
            "note": "identical before and after",
        })

    unknown_names = (
        ("COMP-UNKNOWN-OTA-A", "COMP-UNKNOWN-OTA-B")
        if variant == "a"
        else ("COMP-UNKNOWN-OTA-C", "COMP-UNKNOWN-OTA-D")
    )
    for offset, name in enumerate(unknown_names):
        cases.append({
            "change_id": f"EV-COMP-{12 + offset:03d}",
            "type": "component_change",
            "component_id": name,
            "before": {"state": "absent"},
            "after": {"state": "present"},
            "source": "derived from the reference architecture",
            "note": "component outside the reference architecture",
        })
    return cases


def kev_dates() -> dict[str, str]:
    import csv

    with KEV.open(encoding="utf-8-sig", newline="") as handle:
        return {row["cveID"]: row["dateAdded"] for row in csv.DictReader(handle)}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the evaluation set.")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--delay", type=float, default=6.0)
    parser.add_argument("--variant", choices=("a", "b"), default="a")
    parser.add_argument("--profile", choices=sorted(PROFILES), default="bbw")
    parser.add_argument("--architecture", type=Path)
    parser.add_argument("--tara", type=Path)
    parser.add_argument(
        "--exclude",
        type=Path,
        help="Cases file whose CVE identifiers must not be selected again",
    )
    args = parser.parse_args(argv)

    profile = PROFILES[args.profile]
    if args.architecture is not None:
        architecture_path = args.architecture
    elif args.profile == "bbw":
        architecture_path = ARCHITECTURE
    else:
        architecture_path = profile["architecture"]
    if args.tara is not None:
        tara_path = args.tara
    elif args.profile == "bbw":
        tara_path = TARA
    else:
        tara_path = profile["tara"]
    architecture = json.loads(architecture_path.read_text(encoding="utf-8"))
    tara = json.loads(tara_path.read_text(encoding="utf-8"))
    if args.output.exists() and (
        not args.output.is_dir() or any(args.output.iterdir())
    ):
        raise SystemExit(
            f"Refusing to overwrite non-empty evaluation dataset: {args.output}"
        )
    excluded: set[str] = set()
    if args.exclude is not None:
        for case in json.loads(args.exclude.read_text(encoding="utf-8"))["cases"]:
            if case.get("cve_id"):
                excluded.add(case["cve_id"])
    entries = inventory(architecture)
    raw_dir = args.output / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    selected: dict[str, dict[str, Any]] = {}
    for params in profile["queries"]:
        for cve in query(**params):
            selected[cve["id"]] = cve
        time.sleep(args.delay)
    referenced = referenced_cves(tara)
    for cve_id in sorted(referenced):
        for cve in query(cveId=cve_id):
            selected[cve["id"]] = cve
        time.sleep(args.delay)

    if profile["include_tracked_nvd"]:
        # Keep the eight frozen records that the subproject already uses.
        for path in sorted(NVD_DIR.glob("CVE-*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            for item in document["vulnerabilities"]:
                selected[item["cve"]["id"]] = item["cve"]

    buckets: dict[str, list[dict[str, Any]]] = {}
    for cve in selected.values():
        if cve["id"] in excluded:
            continue
        buckets.setdefault(classify(cve, entries), []).append(cve)
    quotas = {"applicable": 12, "excluded": 10, "undecidable": 6}
    kev = kev_dates()
    chosen = choose_cases(
        buckets, quotas, entries, referenced, kev, profile["selection"]
    )

    cases: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    counts = {"S1": 0, "S2": 0, "S3": 0, "S4": 0, "S5": 0, "S6": 0}

    from tara_maintenance.nvd import nvd_to_changes

    for stratum, cves in chosen.items():
        for cve in cves:
            cve_id = cve["id"]
            raw_path = raw_dir / f"{cve_id}.json"
            raw_path.write_text(
                json.dumps({"vulnerabilities": [{"cve": cve}]}, indent=2) + "\n",
                encoding="utf-8",
            )
            converted = nvd_to_changes({"vulnerabilities": [{"cve": cve}]})[0]
            if cve_id in referenced:
                label = "S2"
            elif stratum == "applicable":
                label = "S1"
            elif stratum == "excluded":
                label = "S3"
            else:
                label = "S4"
            if label == "S1" and cve_id in kev and kev[cve_id] > KEV_CUTOFF:
                label = "S6"
            counts[label] += 1
            cases.append({
                "case_id": f"EV-{label}-{counts[label]:03d}",
                "stratum": label,
                "change_id": converted["change_id"],
                "cve_id": cve_id,
                "raw_record": f"raw/{cve_id}.json",
                "kev": kev.get(cve_id),
            })
            changes.append(converted)

    if args.variant == "b" and len(chosen.get("applicable", [])) >= 3:
        # Two controlled non-comparable-version cases: a real record whose CPE
        # version field is replaced by "-". Disclosed as derived in the case.
        offenders = list(chosen["applicable"][-2:])
        offender_changes = {f"NVD-{cve['id']}" for cve in offenders}
        cases[:] = [case for case in cases if case["change_id"] not in offender_changes]
        changes[:] = [c for c in changes if c["change_id"] not in offender_changes]
        counts["S1"] -= len(offenders)
        for offender in offenders:
            chosen["applicable"].remove(offender)
            converted = nvd_to_changes({"vulnerabilities": [{"cve": offender}]})[0]
            for configuration in converted["configurations"]:
                for node in configuration["nodes"]:
                    for rule in node["cpe_match"]:
                        fields = split_cpe(rule["criteria"])
                        fields[5] = "-"
                        rule["criteria"] = ":".join(fields)
            counts["S4"] += 1
            transform = "cpe criteria version replaced with '-'"
            converted["derived_transform"] = transform
            derived_dir = args.output / "derived"
            derived_dir.mkdir(exist_ok=True)
            derived_path = derived_dir / f"{offender['id']}.json"
            derived_path.write_text(
                json.dumps({"change": converted}, indent=2) + "\n", encoding="utf-8"
            )
            cases.append({
                "case_id": f"EV-S4-{counts['S4']:03d}",
                "stratum": "S4",
                "change_id": converted["change_id"],
                "cve_id": offender["id"],
                "raw_record": f"raw/{offender['id']}.json",
                "kev": kev.get(offender["id"]),
                "derived_transform": transform,
            })
            changes.append(converted)

    if args.profile == "bbw":
        derived_changes = component_changes(architecture, args.variant)
    else:
        derived_changes = component_changes_ota_adas(architecture, args.variant)
    for change in derived_changes:
        counts["S5"] += 1
        cases.append({
            "case_id": f"EV-S5-{counts['S5']:03d}",
            "stratum": "S5",
            "change_id": change["change_id"],
            "cve_id": None,
            "raw_record": None,
            "kev": None,
            "note": change.get("note"),
        })
        changes.append(change)

    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "changes.json").write_text(
        json.dumps({"changes": changes}, indent=2) + "\n", encoding="utf-8"
    )
    (args.output / "cases.json").write_text(
        json.dumps({"cases": cases}, indent=2) + "\n", encoding="utf-8"
    )
    manifest = {
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "profile": args.profile,
        "queries": profile["queries"],
        "referenced_cves": sorted(referenced),
        "artifacts": [
            {"artifact": "tara", "path": str(tara_path.relative_to(ROOT.parent)), "sha256": sha256(tara_path)},
            {"artifact": "architecture", "path": str(architecture_path.relative_to(ROOT.parent)), "sha256": sha256(architecture_path)},
            {"artifact": "cases", "path": "cases.json", "sha256": sha256(args.output / "cases.json")},
            {"artifact": "changes", "path": "changes.json", "sha256": sha256(args.output / "changes.json")},
        ],
        "raw_records": [
            {"path": str(path.relative_to(args.output)), "sha256": sha256(path)}
            for path in sorted(raw_dir.glob("CVE-*.json"))
        ],
        "derived_records": [
            {
                "path": str(path.relative_to(args.output)),
                "derived_from": f"raw/{path.name}",
                "transform": "cpe criteria version replaced with '-'; historical range fields retained",
                "sha256": sha256(path),
            }
            for path in sorted((args.output / "derived").glob("CVE-*.json"))
        ] if (args.output / "derived").is_dir() else [],
        "strata": {name: counts[name] for name in sorted(counts)},
        "total": len(cases),
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest["strata"], indent=1), "total:", manifest["total"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
