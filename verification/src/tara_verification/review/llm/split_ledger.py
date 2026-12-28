"""The ledger of the test split: each configuration is staged on test once.

test-configs.md names three configurations, T1 to T3. The first staging step
of a configuration registers it with all its run IDs. After that the name is
used up, and each named run can be planned once. A failed job is submitted
again from the bundle that exists, so it needs no second entry.

Reads and writes the ledger only: no case, no label.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..run_record import code_state, utc_now, write_json
from .reviewer_a import ReviewerError

TEST_CONFIGS = ("T1", "T2", "T3")
DEFAULT_TEST_LEDGER = Path(__file__).resolve().parents[4] / "docs/experiments/test-runs.json"


class LedgerError(ReviewerError):
    """The test ledger does not allow this run."""


def is_test(path: Path) -> bool:
    return "test" in {p.lower() for p in (*Path(path).parts, *Path(path).resolve().parts)}


def entries(ledger: Path) -> list[dict]:
    if not Path(ledger).exists():
        return []
    try:
        return json.loads(Path(ledger).read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LedgerError(f"cannot read {ledger}: {exc}") from exc


def register_test(name: str, run_ids: list[str], ledger: Path) -> None:
    """Register a configuration with all its runs. A second call is accepted only
    with the same run IDs and before any of them is planned."""
    if name not in TEST_CONFIGS:
        raise LedgerError(f"unknown test configuration {name!r}; known: {TEST_CONFIGS}")
    if not run_ids or len(set(run_ids)) != len(run_ids):
        raise LedgerError("a test configuration needs run IDs, each named once")
    known = entries(ledger)
    for e in known:
        if e["config"] == name:
            if e["run_ids"] == list(run_ids) and not e["planned"]:
                return
            raise LedgerError(f"{name} is used up on test (see {ledger})")
        if set(e["run_ids"]) & set(run_ids):
            raise LedgerError(f"a run ID already belongs to {e['config']}")
    write_json(ledger, [*known, {"config": name, "run_ids": list(run_ids), "planned": [],
                                 "registered_at": utc_now(), "commit": code_state()["commit"]}])


def check_test_run(name: str, run_id: str, ledger: Path) -> None:
    """Refuse a run that is not registered for the configuration, or is planned."""
    entry = next((e for e in entries(ledger) if e["config"] == name), None)
    if entry is None or run_id not in entry["run_ids"]:
        raise LedgerError(f"{run_id} is not registered for {name} on test (see {ledger})")
    if run_id in entry["planned"]:
        raise LedgerError(f"{run_id} is used up on test (see {ledger})")


def record_test_run(name: str, run_id: str, ledger: Path) -> None:
    write_json(ledger, [{**e, "planned": [*e["planned"], run_id]} if e["config"] == name else e
                        for e in entries(ledger)])
