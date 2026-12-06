"""Rule-based reviewer: mechanical and structural checks of a TARA.

This package must stay independent of the injector. It imports nothing from
tara_verification.injection, so it cannot share code with the validator.
It uses only the contract types for its output.
"""

from .case import Case, CaseError, load_case, load_files, load_split, load_split_context
from .engine import CHECKS, review

__all__ = ["CHECKS", "Case", "CaseError", "load_case", "load_files", "load_split",
           "load_split_context", "review"]
