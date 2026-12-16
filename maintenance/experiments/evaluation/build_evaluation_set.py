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
KEV = ROOT / "experiments" / "datasets" / "enrichment" / "kev.csv"
OUTPUT = ROOT / "experiments" / "datasets" / "evaluation"
NVD_DIR = ROOT / "experiments" / "datasets" / "nvd-bbw"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NUMERIC = re.compile(r"\d+(?:\.\d+)*")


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


def kev_dates() -> dict[str, str]:
    import csv

    with KEV.open(encoding="utf-8-sig", newline="") as handle:
        return {row["cveID"]: row["dateAdded"] for row in csv.DictReader(handle)}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the evaluation set.")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--delay", type=float, default=6.0)
    parser.add_argument("--variant", choices=("a", "b"), default="a")
    parser.add_argument(
        "--exclude",
        type=Path,
        help="Cases file whose CVE identifiers must not be selected again",
    )
    args = parser.parse_args(argv)

    architecture = json.loads(ARCHITECTURE.read_text(encoding="utf-8"))
    if args.output.exists() and any(args.output.iterdir()):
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
    queries = [
        {"virtualMatchString": "cpe:2.3:a:bluez:bluez", "resultsPerPage": "60"},
        {"virtualMatchString": "cpe:2.3:a:eclipse:mosquitto", "resultsPerPage": "40"},
        {"virtualMatchString": "cpe:2.3:a:lwip_project:lwip", "resultsPerPage": "40"},
        {"virtualMatchString": "cpe:2.3:o:linux:linux_kernel", "resultsPerPage": "60"},
    ]
    for params in queries:
        for cve in query(**params):
            selected[cve["id"]] = cve
        time.sleep(args.delay)
    for cve_id in ("CVE-2020-24490",):
        for cve in query(cveId=cve_id):
            selected[cve["id"]] = cve
        time.sleep(args.delay)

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
    chosen: dict[str, list[dict[str, Any]]] = {}
    for stratum, quota in quotas.items():
        pool = [
            item for item in buckets.get(stratum, [])
            if item.get("vulnStatus") != "Rejected"
        ]
        pool.sort(key=lambda item: (item.get("published") or ""), reverse=True)
        chosen[stratum] = pool[:quota]

    kev = kev_dates()
    cases: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    counts = {"S1": 0, "S2": 0, "S3": 0, "S4": 0, "S5": 0, "S6": 0}
    referenced = {"CVE-2020-24490"}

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
            if label == "S1" and cve_id in kev and kev[cve_id] > "2022-04-01":
                label = "S6"
            counts[label] += 1
            cases.append({
                "case_id": f"EV-{label}-{counts[label]:03d}",
                "stratum": label,
                "change_id": converted["change_id"],
                "cve_id": cve_id,
                "raw_record": f"raw/{cve_id}.json",
                "raw_sha256": sha256(raw_path),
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
                        for key in (
                            "versionStartIncluding",
                            "versionEndIncluding",
                            "versionStartExcluding",
                            "versionEndExcluding",
                            "version_start_including",
                            "version_end_including",
                            "version_start_excluding",
                            "version_end_excluding",
                        ):
                            rule.pop(key, None)
            counts["S4"] += 1
            transform = "cpe criteria version replaced with '-' and version bounds removed"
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
                "raw_sha256": sha256(raw_dir / f"{offender['id']}.json"),
                "derived_record": f"derived/{offender['id']}.json",
                "derived_sha256": sha256(derived_path),
                "kev": kev.get(offender["id"]),
                "derived_transform": transform,
            })
            changes.append(converted)

    for change in component_changes(architecture, args.variant):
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
        "build": {"variant": args.variant},
        "artifacts": [
            {"artifact": "tara", "path": str(TARA.relative_to(ROOT.parent)), "sha256": sha256(TARA)},
            {"artifact": "architecture", "path": str(ARCHITECTURE.relative_to(ROOT.parent)), "sha256": sha256(ARCHITECTURE)},
            {"artifact": "cases", "path": "cases.json", "sha256": sha256(args.output / "cases.json")},
            {"artifact": "changes", "path": "changes.json", "sha256": sha256(args.output / "changes.json")},
        ],
        "raw_records": [
            {"path": case["raw_record"], "sha256": case["raw_sha256"]}
            for case in cases
            if case.get("raw_record")
        ],
        "derived_records": [
            {
                "path": case["derived_record"],
                "derived_from": case["raw_record"],
                "transform": case["derived_transform"],
                "sha256": case["derived_sha256"],
            }
            for case in cases
            if case.get("derived_record")
        ],
        "strata": {name: counts[name] for name in sorted(counts)},
        "total": len(cases),
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest["strata"], indent=1), "total:", manifest["total"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
