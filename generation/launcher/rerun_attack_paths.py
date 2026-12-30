"""Run Stage 3 (attack trees) again for a finished Stage 2 folder.

Run from the repository root:

    # A fresh Stage 3 run:
    python3 -m generation.launcher.rerun_attack_paths --stage2-dir tmp/minerva/stage1-abc123/stage2-xyz

    # Retry only the threats that failed or did not finish in an earlier Stage 3 run:
    python3 -m generation.launcher.rerun_attack_paths --stage2-dir tmp/minerva/stage1-abc123/stage2-xyz \\
        --resume-from tmp/minerva/stage1-abc123/stage2-xyz/attack-paths.partial.db

scenarios.db is only replaced when every tree has completed.
"""

import argparse
import sqlite3
import subprocess
from pathlib import Path

from generation.launcher import pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Stage 3 from a saved Stage 2 directory.")
    parser.add_argument("--stage2-dir", type=Path, required=True)
    parser.add_argument("--resume-from", type=Path, help="Retry unfinished threats from this partial database.")
    parser.add_argument("--verbose", action="store_true", help="Show all file transfers.")
    args = parser.parse_args()
    try:
        pipeline.run_attack_paths(args.stage2_dir.resolve(), args.verbose, resume_from=args.resume_from)
    except (ValueError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Stage 3 failed: {error}\n")


if __name__ == "__main__":
    main()
