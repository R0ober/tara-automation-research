"""Step 6 of the rule-based reviewer: the expected findings on the baselines.

The baseline TARAs are the clean reference, so every finding on them is a false
positive unless it is a known baseline issue. The development baseline gives
no finding. At the older baseline 5ed3ae1 the reviewer sees B1: AT-BRK-02-B2
names the connection CONN-BRK-01 as its target interface.
"""

from tara_verification.contract import to_dict
from tara_verification.injection.load import REV_5ED3AE1
from tara_verification.review.rules import review
from tara_verification.review.rules.case import Case

B1_FINDINGS = [{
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


def test_pinned_baselines(pinned):
    """No finding on any pinned baseline except B1 on BBW at 5ed3ae1."""
    for (system, rev), inputs in pinned.items():
        want = B1_FINDINGS if (system, rev) == ("bbw", REV_5ED3AE1) else []
        assert _review(inputs) == want, (system, rev)


def test_b1_is_the_known_violation_of_the_injector(bbw_5ed3ae1):
    """The reviewer and the injector agree on B1 without sharing code: compare
    with the location the injector's manifest uses, written out by hand."""
    (f,) = _review(bbw_5ed3ae1)
    loc = f["location"]
    assert (loc["scenario_id"], loc["object_id"], loc["field"]) == \
        ("TS-BRK-02", "AT-BRK-02-B2", "target_interface")
