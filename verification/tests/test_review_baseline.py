"""Step 6 of the rule-based reviewer: the expected findings on the baselines.

The baseline TARAs are the clean reference, so every finding on them is a false
positive unless it is a known baseline issue. At 5ed3ae1 the only one the
reviewer can see is B1: AT-BRK-02-B2 names the connection CONN-BRK-01 as its
target interface. When the baseline fix (B1) is merged and the baseline
revision moves, BBW_EXPECTED becomes empty.
"""

from tara_verification.contract import to_dict
from tara_verification.review.rules import review
from tara_verification.review.rules.case import Case

BBW_EXPECTED = [{
    "category": "contradiction",
    "location": {"scenario_id": "TS-BRK-02", "object_id": "AT-BRK-02-B2",
                 "field": "target_interface"},
    "claim": "target_interface must hold an interface ID, but CONN-BRK-01 is a connection.",
    "evidence": [
        {"document": "tara", "object_id": "AT-BRK-02-B2", "field": "target_interface",
         "quote": "CONN-BRK-01", "relation": "quote"},
        {"document": "item_definition", "object_id": "CONN-BRK-01", "field": "connection_id",
         "quote": "CONN-BRK-01", "relation": "quote"},
    ],
}]


def _review(inputs):
    return [to_dict(f) for f in review(Case("baseline", inputs.tara, inputs.item,
                                            inputs.spec_text))]


def test_bbw_baseline_gives_only_b1(bbw):
    assert _review(bbw) == BBW_EXPECTED


def test_ota_adas_baseline_gives_nothing(baseline):
    assert _review(baseline["ota-adas"]) == []


def test_b1_is_the_known_violation_of_the_injector(bbw):
    """The reviewer and the injector agree on B1 without sharing code: compare
    with the location the injector's manifest uses, written out by hand."""
    (f,) = _review(bbw)
    loc = f["location"]
    assert (loc["scenario_id"], loc["object_id"], loc["field"]) == \
        ("TS-BRK-02", "AT-BRK-02-B2", "target_interface")
