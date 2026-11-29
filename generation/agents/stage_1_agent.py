"""Run Stage 1 from a source checkout."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tara_generation.agents.stage_1.agent import main


if __name__ == "__main__":
    main()
