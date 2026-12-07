"""Known issues of the pinned reference baselines (load.PINNED_SHA256).

Do not fix these in the injector. Baseline violations cancel out because the
validator only looks at violations(mutant) - violations(base).

Issues that a later baseline fixed are recorded per revision, in the same
layout as evaluation/issues.py REV_KNOWN_DEFECTS: keyed by (system, revision).
"""

from __future__ import annotations

from .load import REV_05C511E, REV_5ED3AE1

# (code, system, description) of the issues of every pinned baseline.
KNOWN_ISSUES = (
    ("B2", "bbw", "CSR-BRK-02.1 and CSR-BRK-03.1 target_component disagrees with the text. "
                  "The IDs are valid, so M-tier rules do not report it."),
    ("B4", "all", "There is no structured attacker model (decision D2)."),
    ("B5", "all", "Feasibility bands and the risk matrix come from tara_metadata.methodology."),
    ("B6", "bbw", "TS-BRK-02 inherent risk is null on purpose."),
    ("B7", "ota-adas", "AT-OTA-03-B1.target_interface is null on purpose."),
    ("B8", "bbw", "Requirement numbers have gaps (CSR-BRK-01.2 and CSR-BRK-04.2 have no .1)."),
)

# (code, description) of the issues of one pinned baseline only, keyed by
# (system, revision).
REV_KNOWN_ISSUES: dict[tuple[str, str], tuple[tuple[str, str], ...]] = {
    ("bbw", REV_5ED3AE1): (
        ("B1", "AT-BRK-02-B2.target_interface holds the connection ID CONN-BRK-01."),
        ("B3", "The name of INT-ETH-TSN-BRAKE contains an extra 'Redundant'."),
        ("B9", "The BBW TARA version is still 1.0.0, and its date is earlier than the "
               "valid_as_of of the item definition version it cites."),
    ),
    ("bbw", REV_05C511E): (
        ("B9", "The BBW TARA cites item definition version 1.1.0, but the item "
               "definition is version 1.1.1 (the B3 fix)."),
    ),
}

# Exact baseline output of validate.violations(), as (rule, object_id, field),
# keyed by (system, revision).
KNOWN_VIOLATIONS: dict[tuple[str, str], frozenset[tuple[str, str, str]]] = {
    ("bbw", REV_5ED3AE1): frozenset({
        ("R-REF", "AT-BRK-02-B2", "target_interface"),  # B1
    }),
    ("ota-adas", REV_5ED3AE1): frozenset(),
    ("bbw", REV_05C511E): frozenset(),
    ("ota-adas", REV_05C511E): frozenset(),
}


def known_issues(system: str, rev: str) -> list[str]:
    """Codes of the known issues of system at a pinned revision, sorted."""
    codes = [c for c, s, _ in KNOWN_ISSUES if s in (system, "all")]
    codes += [c for c, _ in REV_KNOWN_ISSUES.get((system, rev), ())]
    return sorted(codes, key=lambda c: int(c[1:]))


# (object_id, field) pairs that hold an intentional null. No rule may report them.
INTENTIONAL_NULLS: dict[str, tuple[tuple[str, str], ...]] = {
    "bbw": (  # B6
        ("TS-BRK-02", "risk_determination.inherent_risk_value"),
        ("TS-BRK-02", "risk_determination.inherent_risk_level"),
        ("TS-BRK-02", "traceability_and_risk_summary.inherent_risk"),
    ),
    "ota-adas": (  # B7
        ("AT-OTA-03-B1", "target_interface"),
    ),
}
