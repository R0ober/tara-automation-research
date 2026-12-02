"""Run attack tree generation for one threat scenario in a prepared database."""

import argparse
import os
import sqlite3
from pathlib import Path

from langchain_openai import ChatOpenAI

from tara_generation.agents.stage_3.asset_pass import run_tree_pass
from tara_generation.model_client import read_model_settings


def create_agent_model() -> tuple[ChatOpenAI, str]:
    """Builds the configured chat client and returns the model name."""
    base_url, model_name = read_model_settings()
    client = ChatOpenAI(
        model=model_name,
        base_url=base_url,
        api_key=os.environ.get("OPENAI_API_KEY") or "unused",
        temperature=0.1,
        timeout=720,
        max_retries=0,
    )
    return client, model_name


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--item", required=True, type=Path)
    parser.add_argument("--threat-id", required=True)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--iso-db", type=Path)
    args = parser.parse_args()

    try:
        model, _ = create_agent_model()
        count = run_tree_pass(
            model,
            args.item,
            args.database,
            args.threat_id,
            iso_db=args.iso_db,
        )
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(1, f"Attack tree pass failed: {error}\n")

    print(f"Saved {count} attack tree nodes for {args.threat_id}")


if __name__ == "__main__":
    main()