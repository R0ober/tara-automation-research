"""KEV and EPSS enrichment for maintenance recommendations.

The enrichment layer is additive: presence of a KEV listing is an annotation,
and only the ``absent -> present`` transition can change a decision, and only
when the CVE is applicable with an on-target TARA reference (specification
Section 7.2).
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .baseline import InputError, JsonObject

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")
CWE_PATTERN = re.compile(r"CWE-\d+")
DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")
RANSOMWARE_VALUES = {"Known", "Unknown"}
KEV_REQUIRED_COLUMNS = (
    "cveID",
    "dateAdded",
    "dueDate",
    "knownRansomwareCampaignUse",
)
KEV_OPTIONAL_COLUMNS = ("cwes",)
EPSS_REQUIRED_COLUMNS = ("cve", "epss", "percentile")


@dataclass(frozen=True)
class SnapshotMeta:
    """Provenance for one frozen enrichment artifact."""

    artifact: str
    sha256: str
    retrieved_at: str
    source_path: str

    def as_dict(self) -> JsonObject:
        return {
            "artifact": self.artifact,
            "sha256": self.sha256,
            "retrieved_at": self.retrieved_at,
        }


@dataclass(frozen=True)
class KevRow:
    cve_id: str
    date_added: str
    due_date: str
    ransomware_use: str
    cwes: tuple[str, ...]


@dataclass(frozen=True)
class KevSnapshot:
    meta: SnapshotMeta
    rows: Mapping[str, KevRow]


@dataclass(frozen=True)
class EpssSnapshot:
    meta: SnapshotMeta
    score_date: str
    model_version: str
    scores: Mapping[str, tuple[float, float]]

    def score(self, cve_id: str) -> tuple[float, float] | None:
        return self.scores.get(cve_id.upper())


@dataclass(frozen=True)
class Enrichment:
    """Frozen enrichment inputs. Any component may be absent."""

    kev_previous: KevSnapshot | None = None
    kev_current: KevSnapshot | None = None
    epss: EpssSnapshot | None = None
    attack: object | None = None
    cwe_capec: object | None = None
    capec_attack: object | None = None
    trigger: bool = True
    relationship_trigger: bool = False

    def __post_init__(self) -> None:
        if (self.kev_previous is None) != (self.kev_current is None):
            raise InputError(
                "KEV enrichment requires both a previous and a current snapshot"
            )
        if self.kev_previous is not None and self.kev_current is not None:
            previous = self.kev_previous.meta.retrieved_at
            current = self.kev_current.meta.retrieved_at
            if current < previous:
                raise InputError(
                    "KEV current snapshot is older than the previous snapshot"
                )
        relationship_inputs = (self.attack, self.cwe_capec, self.capec_attack)
        if any(item is not None for item in relationship_inputs) and not all(
            item is not None for item in relationship_inputs
        ):
            raise InputError(
                "Relationship context requires the ATT&CK index and both mapping tables"
            )


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _require_text(value: Any, message: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InputError(message)
    return value.strip()


def _parse_kev_row(row: Mapping[str, str], line: int) -> KevRow:
    cve_id = _require_text(row.get("cveID"), f"KEV line {line}: cveID is required").upper()
    if not CVE_PATTERN.fullmatch(cve_id):
        raise InputError(f"KEV line {line}: cveID {cve_id!r} is not a CVE identifier")
    date_added = _require_text(row.get("dateAdded"), f"KEV line {line}: dateAdded is required")
    due_date = _require_text(row.get("dueDate"), f"KEV line {line}: dueDate is required")
    for label, value in (("dateAdded", date_added), ("dueDate", due_date)):
        if not DATE_PATTERN.fullmatch(value):
            raise InputError(f"KEV line {line}: {label} must use YYYY-MM-DD")
    ransomware = _require_text(
        row.get("knownRansomwareCampaignUse"),
        f"KEV line {line}: knownRansomwareCampaignUse is required",
    )
    if ransomware not in RANSOMWARE_VALUES:
        raise InputError(
            f"KEV line {line}: knownRansomwareCampaignUse must be Known or Unknown"
        )
    cwes: list[str] = []
    raw_cwes = (row.get("cwes") or "").strip()
    if raw_cwes:
        for token in re.split(r"[,;]", raw_cwes):
            token = token.strip().upper()
            if not token:
                continue
            if not CWE_PATTERN.fullmatch(token):
                raise InputError(f"KEV line {line}: invalid CWE token {token!r}")
            cwes.append(token)
    return KevRow(
        cve_id=cve_id,
        date_added=date_added,
        due_date=due_date,
        ransomware_use=ransomware,
        cwes=tuple(sorted(set(cwes))),
    )


def _read_manifest(path: Path) -> JsonObject | None:
    if not path.is_file():
        return None
    try:
        import json

        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise InputError(f"Cannot read manifest {path}: {error}") from error
    if not isinstance(value, dict):
        raise InputError(f"Manifest {path} must be an object")
    return value


def load_kev_snapshot(
    path: str | Path,
    *,
    retrieved_at: str,
    manifest_path: str | Path | None = None,
) -> KevSnapshot:
    """Load and validate one complete KEV catalogue export."""

    source = Path(path)
    retrieved_at = _require_text(retrieved_at, "KEV snapshot requires retrieved_at")
    if not DATE_PATTERN.fullmatch(retrieved_at[:10]):
        raise InputError("KEV retrieved_at must start with YYYY-MM-DD")

    manifest = _read_manifest(Path(manifest_path)) if manifest_path else None
    digest = file_sha256(source)
    if manifest is not None:
        if manifest.get("artifact") != "kev":
            raise InputError("KEV manifest must declare artifact 'kev'")
        if manifest.get("complete") is not True:
            raise InputError(
                "KEV manifest must declare a complete catalogue export; filtered "
                "subsets fabricate additions and removals"
            )
        declared = manifest.get("sha256")
        if isinstance(declared, str) and declared.lower() != digest:
            raise InputError("KEV manifest sha256 does not match the snapshot file")

    rows: dict[str, KevRow] = {}
    try:
        with source.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            header = reader.fieldnames or []
            missing = [name for name in KEV_REQUIRED_COLUMNS if name not in header]
            if missing:
                raise InputError(f"KEV snapshot is missing required columns: {missing}")
            for line_number, raw in enumerate(reader, start=2):
                row = _parse_kev_row(raw, line_number)
                if row.cve_id in rows:
                    raise InputError(f"KEV snapshot has a duplicate cveID: {row.cve_id}")
                rows[row.cve_id] = row
    except (OSError, UnicodeError, csv.Error) as error:
        raise InputError(f"Cannot read KEV snapshot {source}: {error}") from error

    return KevSnapshot(
        meta=SnapshotMeta(
            artifact="kev",
            sha256=digest,
            retrieved_at=retrieved_at,
            source_path=str(source),
        ),
        rows=rows,
    )


def _parse_epss_comment(line: str) -> dict[str, str]:
    payload = line.lstrip("#").strip()
    values: dict[str, str] = {}
    for part in payload.split(","):
        if ":" in part:
            key, _, value = part.partition(":")
            values[key.strip()] = value.strip()
    return values


def load_epss_snapshot(path: str | Path, *, retrieved_at: str) -> EpssSnapshot:
    """Load one frozen EPSS score file, gzip or plain CSV."""

    source = Path(path)
    retrieved_at = _require_text(retrieved_at, "EPSS snapshot requires retrieved_at")
    digest = file_sha256(source)

    if source.suffix == ".gz":
        with gzip.open(source, "rt", encoding="utf-8", newline="") as handle:
            text = handle.read()
    else:
        text = source.read_text(encoding="utf-8-sig")
    if not text.strip():
        raise InputError("EPSS snapshot is empty")

    lines = text.splitlines()
    comment: dict[str, str] = {}
    index = 0
    while index < len(lines) and lines[index].startswith("#"):
        comment.update(_parse_epss_comment(lines[index]))
        index += 1
    body = "\n".join(lines[index:])
    if not body.strip():
        raise InputError("EPSS snapshot has no data rows")
    if not comment.get("score_date"):
        raise InputError("EPSS snapshot is missing the score_date comment")
    if not comment.get("model_version"):
        raise InputError("EPSS snapshot is missing the model_version comment")

    scores: dict[str, tuple[float, float]] = {}
    reader = csv.DictReader(io.StringIO(body))
    header = reader.fieldnames or []
    missing = [name for name in EPSS_REQUIRED_COLUMNS if name not in header]
    if missing:
        raise InputError(f"EPSS snapshot is missing required columns: {missing}")
    for line_number, raw in enumerate(reader, start=index + 2):
        cve_id = _require_text(raw.get("cve"), f"EPSS line {line_number}: cve is required")
        cve_id = cve_id.upper()
        if not CVE_PATTERN.fullmatch(cve_id):
            raise InputError(f"EPSS line {line_number}: {cve_id!r} is not a CVE identifier")
        values = []
        for field_name in ("epss", "percentile"):
            raw_value = _require_text(
                raw.get(field_name), f"EPSS line {line_number}: {field_name} is required"
            )
            try:
                number = float(raw_value)
            except ValueError as error:
                raise InputError(
                    f"EPSS line {line_number}: {field_name} is not a number"
                ) from error
            if not math.isfinite(number) or not 0.0 <= number <= 1.0:
                raise InputError(
                    f"EPSS line {line_number}: {field_name} must be a finite value in [0, 1]"
                )
            values.append(number)
        if cve_id in scores:
            raise InputError(f"EPSS snapshot has a duplicate cve: {cve_id}")
        scores[cve_id] = (values[0], values[1])

    return EpssSnapshot(
        meta=SnapshotMeta(
            artifact="epss",
            sha256=digest,
            retrieved_at=retrieved_at,
            source_path=str(source),
        ),
        score_date=comment["score_date"],
        model_version=comment["model_version"],
        scores=scores,
    )


def load_enrichment(
    paths: Mapping[str, Any],
    *,
    retrieved_at: str,
    previous_retrieved_at: str | None = None,
) -> Enrichment | None:
    """Build an Enrichment from a mapping of optional artifact paths."""

    kev = paths.get("kev")
    kev_previous = paths.get("kev_previous")
    if (kev is None) != (kev_previous is None):
        raise InputError(
            "KEV enrichment requires both --kev and --kev-previous"
        )
    if kev is None and not paths.get("epss") and not paths.get("attack_bundle"):
        return None
    if kev is not None and previous_retrieved_at is None:
        raise InputError(
            "--kev-previous requires --kev-previous-retrieved-at"
        )

    attack = None
    cwe_table = None
    capec_table = None
    relationship_paths = (
        paths.get("attack_bundle"), paths.get("cwe_capec"), paths.get("capec_attack")
    )
    if any(item is not None for item in relationship_paths):
        if not all(item is not None for item in relationship_paths):
            raise InputError(
                "Relationship context requires --attack-bundle, --cwe-capec and "
                "--capec-attack together"
            )
        from .relationships import load_attack_index, load_mapping_table

        attack = load_attack_index(paths["attack_bundle"], retrieved_at=retrieved_at)
        cwe_table = load_mapping_table(paths["cwe_capec"], expected_name="cwe_capec")
        capec_table = load_mapping_table(
            paths["capec_attack"], expected_name="capec_attack"
        )

    return Enrichment(
        kev_previous=load_kev_snapshot(
            kev_previous, retrieved_at=previous_retrieved_at
        ) if kev_previous else None,
        kev_current=load_kev_snapshot(kev, retrieved_at=retrieved_at) if kev else None,
        epss=load_epss_snapshot(paths["epss"], retrieved_at=retrieved_at)
        if paths.get("epss") else None,
        attack=attack,
        cwe_capec=cwe_table,
        capec_attack=capec_table,
    )


def kev_status(
    previous: KevSnapshot, current: KevSnapshot, cve_id: str
) -> str | None:
    """Return added/removed/present, or None when the CVE is absent from both."""

    normalised = cve_id.upper()
    before = normalised in previous.rows
    after = normalised in current.rows
    if before and after:
        return "present"
    if after:
        return "added"
    if before:
        return "removed"
    return None


def classify(recommendation: JsonObject) -> str:
    """Return the machine-readable rationale class for one recommendation."""

    evidence = recommendation.get("evidence") or {}
    decision = recommendation.get("decision")
    if recommendation.get("change_type") != "vulnerability":
        if decision == "unresolved":
            return "unknown_applicability"
        if decision == "review_required":
            return "component_change"
        return "component_unchanged"

    applicability = evidence.get("applicability")
    references = evidence.get("existing_vulnerability_references") or []
    update = evidence.get("cve_update")

    if isinstance(update, dict) and _has_rejection_transition(update):
        return "rejected_reference"
    if applicability == "UNKNOWN" or evidence.get("applicability_unknown"):
        return "unknown_applicability"
    if decision == "unresolved":
        return "unknown_applicability"
    if applicability == "NOT_APPLICABLE":
        return "negative_conflict" if references else "negative_applicability"
    if isinstance(update, dict) and update.get("change_class") == "content_updated":
        return "content_update"
    if decision == "review_required":
        return "new_cve"
    return "existing_reference"


def _has_rejection_transition(update: Mapping[str, Any]) -> bool:
    changes = update.get("changes")
    if not isinstance(changes, list):
        return False
    for item in changes:
        if not isinstance(item, dict) or item.get("field") != "vulnerability_status":
            continue
        before = item.get("before")
        after = item.get("after")
        if before != "Rejected" and after == "Rejected":
            return True
    return False


def _applicability_state(recommendation: JsonObject) -> tuple[bool, bool]:
    """Return (applicable, on_target_reference) for a vulnerability recommendation."""

    evidence = recommendation.get("evidence") or {}
    matched = {
        item.get("component_id")
        for item in evidence.get("matched_components") or []
        if isinstance(item, dict)
    }
    references = evidence.get("existing_vulnerability_references") or []
    referenced = {
        item.get("target_component")
        for item in references
        if isinstance(item, dict)
    }
    applicability = evidence.get("applicability")
    applicable = applicability == "APPLICABLE" if applicability else bool(matched)
    return applicable, bool(matched & referenced)


def _priority_key(recommendation: JsonObject) -> tuple:
    evidence = recommendation.get("evidence") or {}
    enrichment = evidence.get("enrichment") or {}
    kev_status = (enrichment.get("kev") or {}).get("status")
    kev_rank = 0 if kev_status in ("added", "present") else 1
    epss = (enrichment.get("epss") or {}).get("percentile")
    epss_rank = -float(epss) if isinstance(epss, (int, float)) else 0.0
    decision_rank = {"review_required": 0, "unresolved": 1, "no_review": 2}
    return (
        kev_rank,
        epss_rank,
        decision_rank.get(recommendation.get("decision"), 3),
        str(recommendation.get("change_id")),
    )


def apply(
    recommendations: list[JsonObject],
    enrichment: Enrichment,
    changes_by_id: Mapping[str, JsonObject] | None = None,
) -> list[str]:
    """Attach enrichment evidence, apply the KEV trigger, return priority order."""

    sources: JsonObject = {}
    if enrichment.kev_previous is not None and enrichment.kev_current is not None:
        sources["kev_previous"] = enrichment.kev_previous.meta.as_dict()
        sources["kev_current"] = enrichment.kev_current.meta.as_dict()
    if enrichment.epss is not None:
        epss_source = enrichment.epss.meta.as_dict()
        epss_source["score_date"] = enrichment.epss.score_date
        epss_source["model_version"] = enrichment.epss.model_version
        sources["epss"] = epss_source

    for recommendation in recommendations:
        evidence = recommendation.setdefault("evidence", {})
        block: JsonObject = {}
        if sources:
            block["sources"] = dict(sources)

        cve_id = recommendation.get("vulnerability_id")
        if isinstance(cve_id, str):
            kev_block = _kev_evidence(enrichment, cve_id)
            if kev_block is not None:
                block["kev"] = kev_block
                if (
                    enrichment.trigger
                    and kev_block["status"] == "added"
                    and _is_trigger(recommendation)
                ):
                    recommendation["decision"] = "review_required"
                    recommendation["rationale"] = (
                        f"{cve_id} is applicable, referenced by the TARA for a matched "
                        f"component, and was newly listed in the CISA KEV catalogue on "
                        f"{kev_block['date_added']}; review the affected attack path."
                    )
                    recommendation["rationale_class"] = "kev_added"
            epss_block = _epss_evidence(enrichment, cve_id)
            if epss_block is not None:
                block["epss"] = epss_block

        if isinstance(cve_id, str) and enrichment.attack is not None:
            relationship = _relationship_evidence(
                enrichment, cve_id, (changes_by_id or {}).get(recommendation.get("change_id"))
            )
            if relationship is not None:
                block["relationship"] = relationship

        if block:
            evidence["enrichment"] = block

        if "rationale_class" not in recommendation:
            recommendation["rationale_class"] = classify(recommendation)

    return [
        str(item.get("change_id"))
        for item in sorted(recommendations, key=_priority_key)
    ]


def _relationship_evidence(
    enrichment: Enrichment, cve_id: str, change: JsonObject | None
) -> JsonObject | None:
    from .relationships import build_paths

    sources: JsonObject = {
        "attack": enrichment.attack.meta.as_dict(),  # type: ignore[union-attr]
        "cwe_capec": enrichment.cwe_capec.meta.as_dict(),  # type: ignore[union-attr]
        "capec_attack": enrichment.capec_attack.meta.as_dict(),  # type: ignore[union-attr]
    }
    sources["attack"]["version"] = getattr(enrichment.attack, "version", None)
    sources["cwe_capec"]["table_sha256"] = enrichment.cwe_capec.meta.sha256  # type: ignore[union-attr]
    sources["capec_attack"]["table_sha256"] = enrichment.capec_attack.meta.sha256  # type: ignore[union-attr]

    nvd_cwes = [
        item.get("id")
        for item in (change or {}).get("weaknesses") or []
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    ]
    kev_cwes: list[str] = []
    if enrichment.kev_current is not None:
        row = enrichment.kev_current.rows.get(cve_id.upper())
        if row is not None:
            kev_cwes = list(row.cwes)

    cwes = sorted({*nvd_cwes, *kev_cwes})
    context = build_paths(
        cwes,
        enrichment.cwe_capec,  # type: ignore[arg-type]
        enrichment.capec_attack,  # type: ignore[arg-type]
        enrichment.attack,  # type: ignore[arg-type]
    )
    counts = dict(context.counts)
    counts["cves_without_cwe"] = 0 if cwes else 1
    counts["paths"] = len(context.paths)
    if context.truncated:
        counts["truncated_paths"] = context.truncated
    return {
        "cwe_sources": {"nvd": sorted(set(nvd_cwes)), "kev": sorted(set(kev_cwes))},
        "paths": context.paths,
        "counts": counts,
        "sources": sources,
    }


def _is_trigger(recommendation: JsonObject) -> bool:
    applicable, on_target = _applicability_state(recommendation)
    return applicable and on_target


def _kev_evidence(enrichment: Enrichment, cve_id: str) -> JsonObject | None:
    if enrichment.kev_previous is None or enrichment.kev_current is None:
        return None
    status = kev_status(enrichment.kev_previous, enrichment.kev_current, cve_id)
    if status is None:
        return None
    row = (
        enrichment.kev_current.rows.get(cve_id.upper())
        if status in ("added", "present")
        else enrichment.kev_previous.rows.get(cve_id.upper())
    )
    if row is None:
        return None
    return {
        "status": status,
        "date_added": row.date_added,
        "due_date": row.due_date,
        "ransomware_use": row.ransomware_use,
        "cwes": list(row.cwes),
    }


def _epss_evidence(enrichment: Enrichment, cve_id: str) -> JsonObject | None:
    if enrichment.epss is None:
        return None
    score = enrichment.epss.score(cve_id)
    if score is None:
        return None
    return {"score": score[0], "percentile": score[1]}


def annotations_only(enrichment: Enrichment) -> Enrichment:
    """Return the same inputs with the KEV trigger disabled."""

    return Enrichment(
        kev_previous=enrichment.kev_previous,
        kev_current=enrichment.kev_current,
        epss=enrichment.epss,
        attack=enrichment.attack,
        cwe_capec=enrichment.cwe_capec,
        capec_attack=enrichment.capec_attack,
        trigger=False,
        relationship_trigger=enrichment.relationship_trigger,
    )
