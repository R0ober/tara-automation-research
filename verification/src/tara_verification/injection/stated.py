"""The words in which a scoring_basis states its step's factor estimates.

node_id -> factor -> the phrase that states the factor's current label in
the step's scoring_basis, for the development baseline. C7 cites the phrase
as evidence when it changes the label without the text. Left out:
- AT-BRK-02-B2: AT-BRK-03-B2 reuses its estimates ("the workshop access,
  service knowledge and equipment assumptions from TS-BRK-02"), so a change
  there could also contradict another scenario.
- AT-BRK-03-B1 time, expertise, knowledge and equipment, and all of
  AT-BRK-03-B2: their bases refer to other estimates instead of stating them.
A phrase that no longer occurs exactly once disables its site.
"""

from __future__ import annotations

STATED: dict[str, dict[str, str]] = {
    "AT-BRK-01-B3": {
        "elapsed_time": "up to one week",
        "specialist_expertise": "proficient personnel",
        "knowledge_of_item": "restricted calibration knowledge",
        "window_of_opportunity": "a moderate opportunity for board access",
        "equipment": "specialized equipment",
    },
    "AT-BRK-03-B1": {
        "window_of_opportunity": "a moderate opportunity",
    },
    "AT-OTA-03-B1": {
        "elapsed_time": "at most a day",
        "specialist_expertise": "ordinary user skill",
        "knowledge_of_item": "report knowledge is restricted",
        "window_of_opportunity": "a moderate opportunity",
        "equipment": "standard equipment",
    },
}


def stated_phrase(node: dict, factor: str) -> str | None:
    """The phrase if the node's scoring_basis states it exactly once."""
    phrase = STATED.get(node.get("node_id"), {}).get(factor)
    basis = node.get("scoring_basis")
    if phrase is None or not isinstance(basis, str) or basis.count(phrase) != 1:
        return None
    return phrase


# threat_scenario_id -> the part of its risk_determination_rationale that
# states the tree score and what follows from it. C7 rewrites it with the
# propagated values, so the rationale stays true and the scoring_basis is
# the only contradiction. Fields: score (tree score), band (its feasibility),
# impact (overall impact), risk (matrix value for impact and band), top
# (the highest risk value).
RATIONALE: dict[str, str] = {
    "TS-BRK-01": "The calibration case scores {score}. The project matrix assigns risk "
                 "{risk} to {band} feasibility",
    "TS-BRK-03": "The lower of the two path scores is {score}. The project matrix assigns "
                 "risk {risk} to {band} feasibility",
    "TS-OTA-03": "the estimate is {score} ({band} feasibility). The supplied {impact} "
                 "privacy impact gives risk {risk}",
}


def rationale_after(text: str, scenario_id: str, old: dict, new: dict) -> str | None:
    """The rationale with the stated values replaced, or None if the scenario
    has no template or its text does not contain the old values exactly once."""
    template = RATIONALE.get(scenario_id)
    if template is None or not isinstance(text, str):
        return None
    before = template.format(**old)
    if text.count(before) != 1:
        return None
    return text.replace(before, template.format(**new))
