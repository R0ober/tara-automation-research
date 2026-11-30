import re
import sqlite3
from pathlib import Path

TARA_DB_PATH = "./databases/tara_scenarios.db"


def search_local_iso_database(query: str, top_k: int = 4, *, db_path: Path | None = None) -> str:
    """Searches the indexed ISO/SAE 21434 SQLite FTS5 database for relevant clauses."""
    # Extract clean alphanumeric keywords and join with OR for broad matching
    words = re.findall(r"\b[a-zA-Z0-9-]{3,}\b", query)
    if not words:
        return "No valid search terms provided."
    
    fts_query = " OR ".join(f'"{word}"' for word in words)

    # The ISO seeder writes iso21434.db. Older local setups kept iso_chunks
    # inside the scenario database.
    index = db_path or Path("databases/iso21434.db")
    if db_path is None and not index.is_file():
        index = Path(TARA_DB_PATH)
    conn = sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True)
    cursor = conn.cursor()
    
    # bm25() ranks results by relevance (lower score = better match)
    cursor.execute("""
        SELECT page_num, content 
        FROM iso_chunks 
        WHERE iso_chunks MATCH ? 
        ORDER BY bm25(iso_chunks) 
        LIMIT ?
    """, (fts_query, top_k))
    
    results = cursor.fetchall()
    conn.close()

    if not results:
        return "No matching sections found in ISO/SAE 21434."

    formatted = []
    for page_num, content in results:
        formatted.append(f"[Page {page_num}]:\n{content}")
        
    return "\n\n---\n\n".join(formatted)
