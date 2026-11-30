"""Run Stage 2 (threat scenarios) again for a finished Stage 1 run folder.

Run from the repository root:

    # A fresh Stage 2 run:
    python3 -m generation.launcher.rerun_scenarios --run-dir tmp/minerva/stage1-abc123

    # Retry only the assets that failed or did not finish in an earlier Stage 2 run:
    python3 -m generation.launcher.rerun_scenarios --run-dir tmp/minerva/stage1-abc123 \\
        --resume-from tmp/minerva/stage1-abc123/stage2-xyz/scenarios.db

Each run writes to a new stage2-* folder, so earlier results are never changed.
"""

import argparse
import sqlite3
import subprocess
from pathlib import Path

from generation.launcher.pipeline import run_scenarios


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Stage 2 from a saved Stage 1 directory.")
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--resume-from", type=Path, help="Retry unfinished assets from this Stage 2 database.")
    parser.add_argument("--verbose", action="store_true", help="Show all file transfers.")
    args = parser.parse_args()
    try:
        run_scenarios(args.run_dir.resolve(), args.verbose, resume_from=args.resume_from)
    except (ValueError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Stage 2 failed: {error}\n")


if __name__ == "__main__":
    main()
