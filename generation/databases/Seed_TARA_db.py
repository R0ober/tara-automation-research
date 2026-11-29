"""Create the scenario database from the command line."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tara_generation.tools.scenarios import create_database


if __name__ == "__main__":
    create_database()
