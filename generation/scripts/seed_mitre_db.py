"""Build the MITRE ATT&CK catalog, data/mitre_attack.db, from the STIX JSON files.

Download the two STIX bundles from https://github.com/mitre-attack/attack-stix-data
into generation/data/ (ics-attack.json and enterprise-attack.json), then run:

    python3 generation/scripts/seed_mitre_db.py

The Stage 2 agent searches this catalog with its lookup_mitre tool.
"""

import argparse
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"

# (STIX bundle, domain label stored in the catalog)
SOURCES = [("ics-attack.json", "ICS"), ("enterprise-attack.json", "Enterprise")]

SCHEMA = """
DROP TABLE IF EXISTS techniques;
DROP TABLE IF EXISTS cve_cache;

CREATE TABLE techniques (
    attack_id TEXT PRIMARY KEY,
    domain TEXT,
    name TEXT,
    tactics TEXT,
    platforms TEXT,
    description TEXT,
    detection TEXT
);
CREATE INDEX idx_tech_search ON techniques(name, description);

-- Not used yet: reserved for caching CVE lookups.
CREATE TABLE cve_cache (
    cpe TEXT PRIMARY KEY,
    response_json TEXT,
    updated_at INTEGER
);
"""


def clean_mitre_text(text: str) -> str:
    """Removes citation tags and link URLs, and collapses whitespace."""
    if not text:
        return ""
    text = re.sub(r"\(Citation:[^)]+\)", "", text)  # "(Citation: ...)" tags
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)  # [Text](URL) -> Text
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def techniques_in(bundle: dict, domain: str):
    """Yields one catalog row per current (not revoked or deprecated) technique."""
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        references = obj.get("external_references", [])
        attack_id = next(
            (ref.get("external_id") for ref in references if ref.get("source_name") == "mitre-attack"), None
        )
        if not attack_id:
            continue
        yield (
            attack_id,
            domain,
            obj.get("name", ""),
            ", ".join(phase.get("phase_name", "") for phase in obj.get("kill_chain_phases", [])),
            ", ".join(obj.get("x_mitre_platforms", [])),
            clean_mitre_text(obj.get("description", "")),
            clean_mitre_text(obj.get("x_mitre_detection", "")),
        )


def seed_database(source_dir: Path, output: Path) -> None:
    with closing(sqlite3.connect(output)) as db:
        db.executescript(SCHEMA)
        with db:
            for file_name, domain in SOURCES:
                path = source_dir / file_name
                print(f"Processing {path}...")
                bundle = json.loads(path.read_text(encoding="utf-8"))
                db.executemany(
                    "INSERT OR REPLACE INTO techniques "
                    "(attack_id, domain, name, tactics, platforms, description, detection) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    techniques_in(bundle, domain),
                )
    print(f"Built {output}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-dir", type=Path, default=DATA, help="Folder with the STIX JSON files.")
    parser.add_argument("--output", type=Path, default=DATA / "mitre_attack.db")
    args = parser.parse_args()
    seed_database(args.source_dir, args.output)


if __name__ == "__main__":
    main()
