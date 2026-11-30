"""Keyword search in the MITRE ATT&CK catalog (data/mitre_attack.db).

Build the catalog with ``scripts/seed_mitre_db.py``.
"""

import sqlite3
from contextlib import closing
from pathlib import Path


def search_mitre_attack(keyword: str, limit: int = 50, *, db_path: Path) -> list[dict]:
    """Finds ICS and Enterprise techniques whose ID, name, description or platforms contain ``keyword``.

    Args:
        keyword: Text to look for, case-insensitive.
        limit: The maximum number of techniques to return.
        db_path: The catalog database.

    Returns:
        One dict per technique with ``attack_id``, ``domain``, ``name``,
        ``tactics``, ``platforms`` and ``description``.
    """
    search_term = f"%{keyword.lower()}%"
    query = """
        SELECT attack_id, domain, name, tactics, platforms, description
        FROM techniques
        WHERE LOWER(attack_id) LIKE ? OR LOWER(name) LIKE ? OR LOWER(description) LIKE ? OR LOWER(platforms) LIKE ?
        LIMIT ?
    """
    with closing(_connect_read_only(db_path)) as connection:
        rows = connection.execute(query, (search_term, search_term, search_term, search_term, limit)).fetchall()
    return [dict(row) for row in rows]


def _connect_read_only(db_path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    return connection
