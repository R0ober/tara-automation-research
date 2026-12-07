from pathlib import Path

import pytest

from tara_verification.injection.load import (
    BASELINE_REV, BASELINE_SHA256, PINNED_SHA256, REV_5ED3AE1, load_inputs,
)

REPO = Path(__file__).resolve().parents[2]
SYSTEMS = tuple(BASELINE_SHA256)


@pytest.fixture(scope="session")
def repo():
    return REPO


@pytest.fixture(scope="session")
def baseline():
    """Inputs of every system at the pinned baseline revision, keyed by system."""
    return {s: load_inputs(REPO, s, rev=BASELINE_REV, expected=BASELINE_SHA256[s])
            for s in SYSTEMS}


@pytest.fixture(scope="session")
def bbw(baseline):
    return baseline["bbw"]


@pytest.fixture(scope="session")
def pinned():
    """Inputs of every system at every pinned revision, keyed by (system, rev)."""
    return {(s, rev): load_inputs(REPO, s, rev=rev, expected=hashes)
            for rev, systems in PINNED_SHA256.items() for s, hashes in systems.items()}


@pytest.fixture(scope="session")
def bbw_5ed3ae1(pinned):
    """BBW at 5ed3ae1, the baseline that still has B1."""
    return pinned[("bbw", REV_5ED3AE1)]
