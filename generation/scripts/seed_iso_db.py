"""Build the ISO/SAE 21434 full-text index, data/iso21434.db, from the standard's PDF.

Needs PyMuPDF: pip install -e "./generation[seed]"

    python3 generation/scripts/seed_iso_db.py

The standard is licensed. Check your licence before sharing the PDF or the index.
"""

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path

import pymupdf

DATA = Path(__file__).resolve().parents[1] / "data"

# Skip page headers, footers and other short fragments.
MIN_PARAGRAPH_CHARS = 60


def build_database(pdf_path: Path, output: Path) -> None:
    document = pymupdf.open(pdf_path)
    added = 0
    with closing(sqlite3.connect(output)) as db, db:
        db.execute("DROP TABLE IF EXISTS iso_chunks")
        db.execute("CREATE VIRTUAL TABLE iso_chunks USING fts5(page_num UNINDEXED, content)")
        for page_index, page in enumerate(document):
            # One row per paragraph (blocks separated by a blank line).
            paragraphs = [p.strip() for p in page.get_text("text").split("\n\n")]
            for paragraph in paragraphs:
                if len(paragraph) > MIN_PARAGRAPH_CHARS:
                    db.execute("INSERT INTO iso_chunks (page_num, content) VALUES (?, ?)", (page_index + 1, paragraph))
                    added += 1
    print(f"Indexed {added} sections from {len(document)} pages into {output}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pdf", type=Path, default=DATA / "SS_ISO_SAE_21434_2021_EN.pdf")
    parser.add_argument("--output", type=Path, default=DATA / "iso21434.db")
    args = parser.parse_args()
    build_database(args.pdf, args.output)


if __name__ == "__main__":
    main()
