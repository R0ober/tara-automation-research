"""Run threat scenario identification for one asset in a prepared database."""

import argparse
import os
import sqlite3
from pathlib import Path

from langchain_openai import ChatOpenAI

from tara_generation.agents.stage_2.asset_pass import run_asset_pass
from tara_generation.model_client import read_model_settings


def create_agent_model() -> tuple[ChatOpenAI, str]:
    """Builds the configured chat client and returns the model name."""
    base_url, model_name = read_model_settings()
    client = ChatOpenAI(
        model=model_name,
        base_url=base_url,
        api_key=os.environ.get("OPENAI_API_KEY") or "unused",
        temperature=0.1,
        timeout=1440,
        max_tokens=32768,
        max_retries=0,
    )
    return client, model_name


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--asset-id", required=True)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--mitre-db", type=Path)
    parser.add_argument("--iso-db", type=Path)
    args = parser.parse_args()
    try:
        model, _ = create_agent_model()
        count = run_asset_pass(model, args.item, args.database, args.asset_id,
                               mitre_db=args.mitre_db, iso_db=args.iso_db)
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Asset pass failed: {error}\n")
    print(f"Saved {count} scenarios for {args.asset_id}")


if __name__ == "__main__":
    main()
