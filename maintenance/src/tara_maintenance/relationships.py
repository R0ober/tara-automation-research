"""Offline ATT&CK index and CWE/CAPEC mapping tables.

ATT&CK has no direct CVE relationship, so technique context is reached through
``CWE -> CAPEC -> ATT&CK``. Both hops are derived from the official catalogues
into versioned tables; unresolvable hops are counted, never guessed.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ElementTree
import zipfile
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Iterable, Mapping

from .baseline import InputError, JsonObject
from .enrichment import SnapshotMeta, file_sha256

CWE_PATTERN = re.compile(r"CWE-\d+")
RAW_TECHNIQUE_PATTERN = re.compile(r"(\d{4}(?:\.\d{3})?)")
CAPEC_PATTERN = re.compile(r"CAPEC-\d+")
TECHNIQUE_PATTERN = re.compile(r"T\d{4}(?:\.\d{3})?")
ATTACK_TAXONOMY_NAMES = {"attack", "att&ck", "mitre att&ck", "mitre attack"}
TABLE_NAMES = ("cwe_capec", "capec_attack")


@dataclass(frozen=True)
class AttackTechnique:
    technique_id: str
    name: str


@dataclass(frozen=True)
class AttackIndex:
    meta: SnapshotMeta
    version: str
    techniques: Mapping[str, AttackTechnique]
    excluded_deprecated: int
    capec_techniques: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class MappingTable:
    name: str
    meta: SnapshotMeta
    source_artifact: str
    source_sha256: str
    generated_by: str
    rows: Mapping[str, tuple[str, ...]]
    source_version: str = ""
    natures: Mapping[str, Mapping[str, tuple[str, ...]]] = field(default_factory=dict)


@dataclass(frozen=True)
class RelationshipContext:
    paths: list[JsonObject]
    counts: JsonObject
    truncated: int


def _require_date(value: str, label: str) -> str:
    if not isinstance(value, str) or not re.match(r"\d{4}-\d{2}-\d{2}", value):
        raise InputError(f"{label} must start with YYYY-MM-DD")
    try:
        date.fromisoformat(value[:10])
    except ValueError as error:
        raise InputError(f"{label} is not a valid calendar date") from error
    return value


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _iter_local(element: ElementTree.Element, name: str):
    for child in element.iter():
        if _local_name(child.tag) == name:
            yield child


def _normalise_technique(text: str) -> str | None:
    text = text.strip()
    if TECHNIQUE_PATTERN.fullmatch(text):
        return text
    match = RAW_TECHNIQUE_PATTERN.fullmatch(text)
    return f"T{match.group(1)}" if match else None


def _read_xml(path: str | Path) -> ElementTree.Element:
    source = Path(path)
    try:
        if source.suffix == ".zip":
            with zipfile.ZipFile(source) as archive:
                names = [n for n in archive.namelist() if n.endswith(".xml")]
                if len(names) != 1:
                    raise InputError(f"{source} must contain exactly one XML file")
                with archive.open(names[0]) as handle:
                    return ElementTree.parse(handle).getroot()
        return ElementTree.parse(source).getroot()
    except (OSError, zipfile.BadZipFile, ElementTree.ParseError) as error:
        raise InputError(f"Cannot read XML from {source}: {error}") from error


def build_cwe_capec_table(
    xml_path: str | Path, *, retrieved_at: str, generated_by: str
) -> MappingTable:
    """Derive ``CWE -> CAPEC`` from the official CWE catalogue."""

    _require_date(retrieved_at, "CWE retrieved_at")
    root = _read_xml(xml_path)
    rows: dict[str, set[str]] = {}
    natures: dict[str, dict[str, set[str]]] = {}
    for weakness in _iter_local(root, "Weakness"):
        identifier = weakness.get("ID")
        if not identifier:
            continue
        cwe = f"CWE-{identifier}"
        if not CWE_PATTERN.fullmatch(cwe):
            continue
        for mapping in _iter_local(weakness, "Related_Attack_Pattern"):
            capec_id = mapping.get("CAPEC_ID")
            if not capec_id:
                continue
            capec = f"CAPEC-{capec_id}"
            if not CAPEC_PATTERN.fullmatch(capec):
                continue
            rows.setdefault(cwe, set()).add(capec)
            nature = (mapping.get("Nature") or "").strip()
            if nature:
                natures.setdefault(cwe, {}).setdefault(capec, set()).add(nature)
    if not rows:
        raise InputError("CWE catalogue produced no CWE to CAPEC mappings")
    return MappingTable(
        name="cwe_capec",
        meta=SnapshotMeta(
            artifact="cwe-capec-table",
            sha256="",
            retrieved_at=retrieved_at,
            source_path=str(xml_path),
        ),
        source_artifact="cwe",
        source_sha256=file_sha256(xml_path),
        generated_by=generated_by,
        rows={key: tuple(sorted(value)) for key, value in sorted(rows.items())},
        source_version=str(root.get("Version") or ""),
        natures={
            key: {capec: tuple(sorted(values)) for capec, values in sorted(value.items())}
            for key, value in sorted(natures.items())
        },
    )


def build_capec_attack_table(
    xml_path: str | Path, *, retrieved_at: str, generated_by: str
) -> MappingTable:
    """Derive ``CAPEC -> ATT&CK`` from the official CAPEC catalogue."""

    _require_date(retrieved_at, "CAPEC retrieved_at")
    root = _read_xml(xml_path)
    rows: dict[str, set[str]] = {}
    for pattern in _iter_local(root, "Attack_Pattern"):
        identifier = pattern.get("ID")
        if not identifier:
            continue
        capec = f"CAPEC-{identifier}"
        if not CAPEC_PATTERN.fullmatch(capec):
            continue
        for mapping in _iter_local(pattern, "Taxonomy_Mapping"):
            taxonomy = (mapping.get("Taxonomy_Name") or "").strip().lower()
            if taxonomy not in ATTACK_TAXONOMY_NAMES:
                continue
            for entry in _iter_local(mapping, "Entry_ID"):
                technique = _normalise_technique(entry.text or "")
                if technique:
                    rows.setdefault(capec, set()).add(technique)
    if not rows:
        raise InputError("CAPEC catalogue produced no CAPEC to ATT&CK mappings")
    return MappingTable(
        name="capec_attack",
        meta=SnapshotMeta(
            artifact="capec-attack-table",
            sha256="",
            retrieved_at=retrieved_at,
            source_path=str(xml_path),
        ),
        source_artifact="capec",
        source_sha256=file_sha256(xml_path),
        generated_by=generated_by,
        rows={key: tuple(sorted(value)) for key, value in sorted(rows.items())},
        source_version=str(root.get("Version") or ""),
    )


def write_mapping_table(table: MappingTable, path: str | Path) -> None:
    rows = []
    for key, values in table.rows.items():
        row: JsonObject = {"key": key, "values": list(values)}
        if key in table.natures:
            row["natures"] = {
                capec: list(natures)
                for capec, natures in sorted(table.natures[key].items())
            }
        rows.append(row)
    payload = {
        "table": table.name,
        "source_artifact": table.source_artifact,
        "source_sha256": table.source_sha256,
        "generated_by": table.generated_by,
        "source_version": table.source_version,
        "retrieved_at": table.meta.retrieved_at,
        "rows": rows,
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_mapping_table(path: str | Path, *, expected_name: str) -> MappingTable:
    """Load and validate one derived mapping table."""

    source = Path(path)
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
        digest = file_sha256(source)
    except (OSError, UnicodeError, ValueError) as error:
        raise InputError(f"Cannot read mapping table {source}: {error}") from error
    if not isinstance(payload, dict):
        raise InputError("Mapping table must be an object")
    if payload.get("table") != expected_name:
        raise InputError(f"Expected a {expected_name!r} mapping table")
    rows_payload = payload.get("rows")
    if not isinstance(rows_payload, list) or not rows_payload:
        raise InputError("Mapping table requires a non-empty 'rows' array")
    pattern = CWE_PATTERN if expected_name == "cwe_capec" else CAPEC_PATTERN
    value_pattern = CAPEC_PATTERN if expected_name == "cwe_capec" else TECHNIQUE_PATTERN
    expected_source = "cwe" if expected_name == "cwe_capec" else "capec"
    source_artifact = payload.get("source_artifact")
    if source_artifact != expected_source:
        raise InputError(
            f"A {expected_name!r} table must declare source_artifact {expected_source!r}"
        )
    rows: dict[str, tuple[str, ...]] = {}
    natures: dict[str, dict[str, tuple[str, ...]]] = {}
    for row in rows_payload:
        if not isinstance(row, dict):
            raise InputError("Mapping table rows must be objects")
        key = row.get("key")
        values = row.get("values")
        if not isinstance(key, str) or not pattern.fullmatch(key):
            raise InputError(f"Invalid mapping table key {key!r}")
        if not isinstance(values, list) or not values:
            raise InputError(f"Mapping table row {key} requires values")
        for value in values:
            if not isinstance(value, str) or not value_pattern.fullmatch(value):
                raise InputError(f"Invalid mapping value {value!r} for {key}")
        if key in rows:
            raise InputError(f"Duplicate mapping table key {key}")
        rows[key] = tuple(sorted(set(values)))
        nature_payload = row.get("natures", {})
        if not isinstance(nature_payload, dict):
            raise InputError(f"Mapping table row {key} natures must be an object")
        parsed_natures: dict[str, tuple[str, ...]] = {}
        for capec, nature_values in nature_payload.items():
            if capec not in values:
                raise InputError(f"Mapping table nature target {capec!r} is not in {key}")
            if not isinstance(nature_values, list) or not nature_values:
                raise InputError(f"Mapping table nature for {key}/{capec} requires values")
            if any(
                not isinstance(value, str) or not value.strip()
                for value in nature_values
            ):
                raise InputError(f"Mapping table nature for {key}/{capec} is invalid")
            parsed_natures[capec] = tuple(sorted(set(nature_values)))
        if parsed_natures:
            natures[key] = parsed_natures
    source_sha256 = payload.get("source_sha256")
    if not isinstance(source_sha256, str) or not re.fullmatch(
        r"[0-9a-fA-F]{64}", source_sha256
    ):
        raise InputError("Mapping table requires a hexadecimal source_sha256")
    generated_by = payload.get("generated_by")
    if not isinstance(generated_by, str) or not generated_by:
        raise InputError("Mapping table requires generated_by")
    source_version = payload.get("source_version", "")
    if not isinstance(source_version, str):
        raise InputError("Mapping table source_version must be a string")
    return MappingTable(
        name=expected_name,
        meta=SnapshotMeta(
            artifact=f"{expected_name}-table",
            sha256=digest,
            retrieved_at=_require_date(payload.get("retrieved_at"), "Table retrieved_at"),
            source_path=str(source),
        ),
        source_artifact=source_artifact,
        source_sha256=source_sha256,
        generated_by=generated_by,
        rows=rows,
        source_version=source_version,
        natures=natures,
    )


def load_mapping_tables(
    cwe_capec_path: str | Path, capec_attack_path: str | Path
) -> tuple[MappingTable, MappingTable]:
    """Load both derived tables through the same validation path."""

    return (
        load_mapping_table(cwe_capec_path, expected_name="cwe_capec"),
        load_mapping_table(capec_attack_path, expected_name="capec_attack"),
    )


def load_attack_index(path: str | Path, *, retrieved_at: str) -> AttackIndex:
    """Index ATT&CK techniques from an official STIX bundle."""

    source = Path(path)
    _require_date(retrieved_at, "ATT&CK retrieved_at")
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
        digest = file_sha256(source)
    except (OSError, UnicodeError, ValueError) as error:
        raise InputError(f"Cannot read ATT&CK bundle {source}: {error}") from error
    objects = payload.get("objects") if isinstance(payload, dict) else None
    if not isinstance(objects, list):
        raise InputError("ATT&CK bundle requires an 'objects' array")

    techniques: dict[str, AttackTechnique] = {}
    capec_techniques: dict[str, set[str]] = {}
    excluded = 0
    version = ""
    for item in objects:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "x-mitre-collection" and not version:
            candidate = item.get("x_mitre_version")
            if isinstance(candidate, str):
                version = candidate
        if item.get("type") != "attack-pattern":
            continue
        if item.get("revoked") or item.get("x_mitre_deprecated"):
            excluded += 1
            continue
        identifier = None
        for reference in item.get("external_references") or []:
            if not isinstance(reference, dict):
                continue
            if reference.get("source_name") != "mitre-attack":
                continue
            candidate = reference.get("external_id")
            if isinstance(candidate, str) and TECHNIQUE_PATTERN.fullmatch(candidate):
                identifier = candidate
                break
        if identifier is None:
            continue
        if identifier in techniques:
            raise InputError(f"Duplicate ATT&CK technique identifier {identifier}")
        techniques[identifier] = AttackTechnique(
            technique_id=identifier, name=str(item.get("name") or "")
        )
        for reference in item.get("external_references") or []:
            if not isinstance(reference, dict):
                continue
            if reference.get("source_name") != "capec":
                continue
            capec = reference.get("external_id")
            if isinstance(capec, str) and CAPEC_PATTERN.fullmatch(capec):
                capec_techniques.setdefault(capec, set()).add(identifier)
    if not techniques:
        raise InputError("ATT&CK bundle produced no technique index")
    if not version:
        raise InputError("ATT&CK bundle is missing the collection version")

    return AttackIndex(
        meta=SnapshotMeta(
            artifact="attack-stix",
            sha256=digest,
            retrieved_at=retrieved_at,
            source_path=str(source),
        ),
        version=version,
        techniques={key: techniques[key] for key in sorted(techniques)},
        excluded_deprecated=excluded,
        capec_techniques={
            key: tuple(sorted(value)) for key, value in sorted(capec_techniques.items())
        },
    )


def build_paths(
    cwes: Iterable[str],
    cwe_capec: MappingTable,
    capec_attack: MappingTable,
    attack: AttackIndex,
    *,
    max_paths: int = 50,
) -> RelationshipContext:
    """Resolve CWE identifiers into deduplicated ATT&CK technique paths."""

    if max_paths <= 0:
        raise InputError("max_paths must be positive")
    resolved_cwes: set[str] = set()
    resolved_capecs: set[str] = set()
    resolved_techniques: set[str] = set()
    unresolved_edges = 0
    missing_cwe_edges: set[str] = set()
    missing_attack_edges: set[tuple[str, str | None]] = set()
    bundle_missing: set[str] = set()
    bundle_only: set[tuple[str, str]] = set()
    table_only: set[tuple[str, str]] = set()
    nature_counts: dict[str, int] = {}
    paths: list[JsonObject] = []
    seen: set[tuple[str, str, str]] = set()
    truncated = 0

    for cwe in sorted({cwe.upper() for cwe in cwes if cwe}):
        capecs = cwe_capec.rows.get(cwe)
        if not capecs:
            if cwe not in missing_cwe_edges:
                missing_cwe_edges.add(cwe)
                unresolved_edges += 1
            continue
        any_capec = False
        for capec in capecs:
            table_techniques = set(capec_attack.rows.get(capec) or ())
            bundle_techniques = set(attack.capec_techniques.get(capec) or ())
            if bundle_techniques:
                techniques = bundle_techniques
                table_only.update((capec, t) for t in table_techniques - bundle_techniques)
            else:
                techniques = table_techniques
            bundle_only.update((capec, t) for t in bundle_techniques - table_techniques)
            if not techniques:
                key = (capec, None)
                if key not in missing_attack_edges:
                    missing_attack_edges.add(key)
                    unresolved_edges += 1
                continue
            known = [t for t in sorted(techniques) if t in attack.techniques]
            missing = [t for t in sorted(techniques) if t not in attack.techniques]
            for technique in missing:
                key = (capec, technique)
                if key not in missing_attack_edges:
                    missing_attack_edges.add(key)
                    unresolved_edges += 1
            bundle_missing.update(missing)
            if not known:
                continue
            any_capec = True
            natures = cwe_capec.natures.get(cwe, {}).get(capec) or ("unspecified",)
            for nature in natures:
                nature_counts[nature] = nature_counts.get(nature, 0) + 1
            for technique in known:
                key = (cwe, capec, technique)
                if key in seen:
                    continue
                seen.add(key)
                if len(paths) >= max_paths:
                    truncated += 1
                    continue
                paths.append({"cwe": cwe, "capec": capec, "attack": [technique]})
                resolved_techniques.add(technique)
            resolved_capecs.add(capec)
        if any_capec:
            resolved_cwes.add(cwe)

    paths.sort(key=lambda item: (item["cwe"], item["capec"], item["attack"][0]))
    return RelationshipContext(
        paths=paths,
        counts={
            "cwes": len(resolved_cwes),
            "capecs": len(resolved_capecs),
            "techniques": len(resolved_techniques),
            "paths": len(paths),
            "unresolved_edges": unresolved_edges,
            "bundle_missing": len(bundle_missing),
            "bundle_only": len(bundle_only),
            "table_only": len(table_only),
            "natures": dict(sorted(nature_counts.items())),
        },
        truncated=truncated,
    )
