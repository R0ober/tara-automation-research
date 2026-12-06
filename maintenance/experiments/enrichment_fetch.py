"""Fetch frozen KEV, EPSS, ATT&CK, CWE, and CAPEC snapshots.

The raw downloads are ignored by Git; the tracked KEV catalogue and derived
mapping tables are regenerated separately. Every download is hashed, and
``--check`` verifies an existing dataset against ``manifest.json`` without
network access.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence
from urllib.request import Request, urlopen

ARTIFACTS = (
    (
        "kev",
        "kev.csv",
        "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv",
    ),
    (
        "epss",
        "raw/epss_scores-current.csv.gz",
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    ),
    (
        "attack-stix",
        "raw/enterprise-attack.json",
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack.json",
    ),
    (
        "cwe",
        "raw/cwec_latest.xml.zip",
        "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    ),
    (
        "capec",
        "raw/capec_latest.xml",
        "https://capec.mitre.org/data/xml/capec_latest.xml",
    ),
)
USER_AGENT = "tara-maintenance-research"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _load_manifest(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise SystemExit(f"Cannot read manifest {path}: {error}") from error
    if not isinstance(value, dict):
        raise SystemExit(f"Manifest {path} must be an object")
    return value


def check_dataset(directory: Path, manifest_path: Path) -> int:
    """Verify all tracked and downloaded artifacts against the manifest."""

    manifest = _load_manifest(manifest_path)
    failures = 0
    for artifact in manifest.get("artifacts", []):
        if not isinstance(artifact, dict):
            failures += 1
            continue
        path = directory / str(artifact.get("path", ""))
        expected = artifact.get("sha256")
        if not path.is_file():
            print(f"MISSING {artifact.get('artifact')}: {path}", file=sys.stderr)
            failures += 1
            continue
        actual = _sha256(path)
        if actual != expected:
            print(f"MISMATCH {artifact.get('artifact')}: {path}", file=sys.stderr)
            failures += 1
    if failures:
        return 1
    print(f"Verified {len(manifest.get('artifacts', []))} artifacts in {directory}")
    return 0


def _download(url: str, destination: Path) -> bytes:
    request = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=120) as response:
        payload = response.read()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(payload)
    return payload


def _derive_previous_kev(current: Path, destination: Path, cutoff: str) -> None:
    with current.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames
        if not fieldnames:
            raise SystemExit(f"KEV catalogue {current} has no header")
        rows = [row for row in reader if row.get("dateAdded", "") <= cutoff]
    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def fetch_dataset(
    directory: Path, *, previous_cutoff: str, retrieved_at: str | None = None
) -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = retrieved_at or datetime.now(timezone.utc).date().isoformat()
    artifacts = []
    for artifact, relative, url in ARTIFACTS:
        destination = directory / relative
        payload = _download(url, destination)
        entry = {
            "artifact": artifact,
            "path": relative,
            "source": url,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
        }
        if artifact == "attack-stix":
            bundle = json.loads(payload)
            for item in bundle.get("objects", []):
                if item.get("type") == "x-mitre-collection":
                    version = item.get("x_mitre_version")
                    if isinstance(version, str) and version:
                        entry["version"] = version
                    break
        elif artifact == "epss":
            first = gzip.decompress(payload).decode("utf-8-sig").splitlines()[0]
            for part in first.lstrip("#").split(","):
                if ":" in part:
                    key, _, value = part.partition(":")
                    if key.strip() in ("score_date", "model_version"):
                        entry[key.strip()] = value.strip()
        artifacts.append(entry)

    kev_path = directory / "kev.csv"
    previous_path = directory / "kev.previous.csv"
    _derive_previous_kev(kev_path, previous_path, previous_cutoff)
    previous_payload = previous_path.read_bytes()
    artifacts.insert(
        1,
        {
            "artifact": "kev-previous",
            "path": "kev.previous.csv",
            "source": f"derived from kev.csv by filtering dateAdded <= {previous_cutoff}",
            "sha256": hashlib.sha256(previous_payload).hexdigest(),
            "bytes": len(previous_payload),
        },
    )
    # Preserve derived-table records; the table builder refreshes their hashes.
    existing_manifest = directory / "manifest.json"
    if existing_manifest.is_file():
        try:
            existing = json.loads(existing_manifest.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            existing = {}
        if isinstance(existing, dict):
            artifacts.extend(
                item
                for item in existing.get("artifacts", [])
                if isinstance(item, dict)
                and item.get("artifact") in ("cwe_capec", "capec_attack")
            )

    manifest = {"retrieved_at": stamp, "artifacts": artifacts}
    (directory / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    kev_entry = next(item for item in artifacts if item["artifact"] == "kev")
    (directory / "kev.manifest.json").write_text(
        json.dumps(
            {
                "artifact": "kev",
                "complete": True,
                "sha256": kev_entry["sha256"],
                "source": kev_entry["source"],
                "retrieved_at": stamp,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (directory / "kev.previous.manifest.json").write_text(
        json.dumps(
            {
                "artifact": "kev",
                "synthetic": True,
                "derived_from": "kev.csv",
                "rule": f"dateAdded <= {previous_cutoff}",
                "sha256": hashlib.sha256(previous_payload).hexdigest(),
                "source": f"derived from kev.csv by filtering dateAdded <= {previous_cutoff}",
                "retrieved_at": stamp,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return manifest


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-directory",
        type=Path,
        default=Path("experiments/datasets/enrichment"),
    )
    parser.add_argument(
        "--previous-cutoff",
        default="2022-04-01",
        help="dateAdded cutoff for the documented synthetic previous KEV snapshot",
    )
    parser.add_argument("--retrieved-at", help="Override the manifest retrieval date")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify existing files against manifest.json without downloading",
    )
    args = parser.parse_args(argv)
    if args.check:
        return check_dataset(args.output_directory, args.output_directory / "manifest.json")
    manifest = fetch_dataset(
        args.output_directory,
        previous_cutoff=args.previous_cutoff,
        retrieved_at=args.retrieved_at,
    )
    print(
        json.dumps(
            {
                "artifacts": len(manifest["artifacts"]),
                "directory": str(args.output_directory),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
