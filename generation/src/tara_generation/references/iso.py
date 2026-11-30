"""Full-text search in the indexed ISO/SAE 21434 standard (data/iso21434.db).

Build the index with ``scripts/seed_iso_db.py``. The Minerva pipeline does not
use this tool yet; ``threat_scenarios/run_one_asset.py --iso-db`` does.
"""

import re
import sqlite3
from contextlib import closing
from pathlib import Path


def search_iso_21434(query: str, top_k: int = 4, *, db_path: Path) -> str:
    """Finds the passages of the standard that best match the words in ``query``.

    Args:
        query: A question or list of keywords.
        top_k: The maximum number of passages to return.
        db_path: The SQLite FTS5 index.

    Returns:
        The passages with their page numbers, separated by ``---``, or a
        short message if nothing matched.
    """
    # Keep words of 3+ letters, digits or dashes, and match any of them.
    words = re.findall(r"\b[a-zA-Z0-9-]{3,}\b", query)
    if not words:
        return "No valid search terms provided."
    fts_query = " OR ".join(f'"{word}"' for word in words)

    with closing(sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        # bm25() ranks results by relevance (lower score = better match).
        results = connection.execute(
            """
            SELECT page_num, content
            FROM iso_chunks
            WHERE iso_chunks MATCH ?
            ORDER BY bm25(iso_chunks)
            LIMIT ?
            """,
            (fts_query, top_k),
        ).fetchall()

    if not results:
        return "No matching sections found in ISO/SAE 21434."
    return "\n\n---\n\n".join(f"[Page {page_num}]:\n{content}" for page_num, content in results)
