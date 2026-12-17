"""I2 and I3: the template entries of injection/templates.py."""

import dataclasses
import json
from collections import Counter

import pytest

from tara_verification.crosscheck.targets import select
from tara_verification.injection.__main__ import run, run_config
from tara_verification.injection.config import load_config
from tara_verification.injection.patches import _shape, apply_all
from tara_verification.injection.pointer import get_at
from tara_verification.injection.templates import (
    ENTRIES, OPERATORS, REWRITE, TemplateError, template_patches,
)
from tara_verification.injection.write import DatasetError

from conftest import REPO, SYSTEMS

V1 = REPO / "verification" / "configs" / "dataset-v1.json"


@pytest.fixture(scope="module")
def applied(baseline):
    return {a.patch.patch_id: a for s in SYSTEMS
            for a in apply_all(template_patches(baseline[s]), baseline[s])}


def scenario(tara, ts):
    (s,) = [s for s in tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == ts]
    return s


def test_every_entry_applies_and_validates(applied):
    assert set(applied) == {e["patch_id"] for e in ENTRIES}


def test_entry_shape_and_one_per_scenario_and_operator(baseline):
    for s in SYSTEMS:
        for p in template_patches(baseline[s]):
            assert _shape(p.data, p.patch_id, OPERATORS) == []
    keys = Counter((e["scenario_id"], e["operator"]) for e in ENTRIES)
    assert max(keys.values()) == 1
    assert set(REWRITE) == {e["patch_id"] for e in ENTRIES}


def test_labels(applied):
    for pid, a in applied.items():
        d = a.case.candidate.defect
        assert (d.category, d.tier, d.policy) == ("infeasible", "L", "local"), pid
        assert not d.effect.band_changed and not d.effect.risk_changed
        assert d.operator == pid[:2]
        assert d.location.field == "technical_detail"
        assert any(e.document != "tara" for e in d.evidence), pid


def test_the_step_is_a_new_last_child_and_changes_no_score(baseline, applied):
    for e in ENTRIES:
        base = scenario(baseline[e["system"]].tara, e["scenario_id"])
        case = scenario(applied[e["patch_id"]].case.candidate.mutant, e["scenario_id"])
        old, new = base["attack_tree"], case["attack_tree"]
        assert [c["node_id"] for c in new["children"]] == \
            [*(c["node_id"] for c in old["children"]), e["step"]["node_id"]]
        assert applied[e["patch_id"]].case.candidate.defect.location.object_id == \
            e["step"]["node_id"]
        for key in ("aggregated_attack_potential_score", "aggregated_attack_feasibility",
                    "critical_attack_path"):
            assert new.get(key) == old.get(key)
        assert case["risk_determination"]["inherent_risk_value"] == \
            base["risk_determination"]["inherent_risk_value"]


def test_scored_steps_are_above_the_tree_minimum(applied):
    seen = Counter()
    for e in ENTRIES:
        tree = scenario(applied[e["patch_id"]].case.candidate.mutant,
                        e["scenario_id"])["attack_tree"]
        *others, step = tree["children"]
        totals = [c["attack_potential"]["total_score"] for c in others
                  if isinstance(c.get("attack_potential"), dict)]
        if totals:
            ap = step["attack_potential"]
            assert ap["total_score"] > min(totals)
            assert ap["total_score"] == sum(ap[f]["score"] for f in
                                            ("elapsed_time", "specialist_expertise",
                                             "knowledge_of_item", "window_of_opportunity",
                                             "equipment"))
            assert step["scoring_basis"]
            seen["scored"] += 1
        else:
            assert step["attack_potential"] is None and "scoring_basis" not in step
            seen["unscored"] += 1
    assert seen["scored"] and seen["unscored"]


def test_the_stated_denials_are_gone(baseline, applied):
    for e in ENTRIES:
        text = json.dumps(applied[e["patch_id"]].case.candidate.mutant)
        for object_id, field, old, *new in REWRITE[e["patch_id"]]:
            assert old in json.dumps(baseline[e["system"]].tara)
            assert old not in text, (e["patch_id"], old)


def test_other_inputs_are_refused(baseline):
    other = dataclasses.replace(baseline["bbw"], tara_sha256="0" * 64)
    with pytest.raises(TemplateError, match="written for the baseline"):
        template_patches(other)
    assert template_patches(other, operators=()) == []


def test_a_wrong_entry_is_refused(baseline, monkeypatch):
    entry = next(e for e in ENTRIES if e["patch_id"] == "I2-BRK-02-obd-regen-frame")
    low = {**entry["step"], "attack_potential": {**entry["step"]["attack_potential"],
                                                  "elapsed_time": "<=1d",
                                                  "specialist_expertise": "Layman"}}
    monkeypatch.setitem(entry, "step", low)
    with pytest.raises(TemplateError, match="not above the tree minimum"):
        template_patches(baseline["bbw"], ["I2"])


def test_single_system_run_refuses_template_operators(tmp_path):
    with pytest.raises(DatasetError, match="use --config"):
        run(repo=REPO, system="bbw", scenarios=["TS-BRK-01"], operators=["I2"], seed=1,
            out=tmp_path / "ds")


def test_v1_records_and_selects_the_entries(tmp_path):
    out = tmp_path / "ds"
    manifest = run_config(repo=REPO, config=load_config(V1), out=out)
    entries = manifest["templates"]["entries"]
    assert {r["patch_id"] for r in entries} == {e["patch_id"] for e in ENTRIES}
    assert all(r["selected"] and r["case_id"] and r["file"] == f"templates.py#{r['patch_id']}"
               for r in entries)
    dev = {r["patch_id"] for r in entries if r["split"] == "dev"}
    assert dev == {"I2-OTA-02-tcu-raw-can", "I3-BRK-04-untrusted-signer"}
    for r in entries:
        label = json.loads((out / "labels" / f"{r['case_id']}.json").read_text())
        assert label["split"] == r["split"]
        assert [d["operator"] for d in label["defects"]] == [r["operator"]]
    assert manifest["samples"]["dev"]["by_operator"]["I2"] == 1
    # The cross-check takes every entry and names it as the source.
    sources = {t.source.get("patch_id") for t in select(out)}
    assert {e["patch_id"] for e in ENTRIES} <= sources


def test_new_steps_copy_no_sibling_sentence(applied):
    for e in ENTRIES:
        tree = scenario(applied[e["patch_id"]].case.candidate.mutant,
                        e["scenario_id"])["attack_tree"]
        *others, step = tree["children"]

        def sentences(node):
            return {x.strip() for k in ("vulnerability_reference", "technical_detail")
                    for x in (node.get(k) or "").split(". ") if x.strip()}

        for other in others:
            assert not sentences(step) & sentences(other), (e["patch_id"], other["node_id"])


def test_bbw_steps_do_not_use_the_ota_actor_phrase():
    """The BBW baseline never writes "Actor assumption", so a BBW step that
    did would stand out as the inserted one."""
    for e in ENTRIES:
        if e["system"] == "bbw":
            assert "Actor assumption" not in json.dumps(e["step"]), e["patch_id"]


def test_an_entry_may_rewrite_another_scenario(baseline):
    (patch,) = [p for p in template_patches(baseline["bbw"], ["I2"])
                if p.patch_id == "I2-BRK-02-obd-regen-frame"]
    other = [e for e in patch.data["edits"] if e.get("scenario_id") == "TS-BRK-01"]
    assert {e["field"] for e in other} == {"risk_determination.risk_determination_rationale",
                                           "risk_determination.unscored_pedal_message_case"}
    assert all(e["object_id"] == "TS-BRK-01" and "replace" in e for e in other)


def test_an_unknown_rewrite_object_is_refused(baseline, monkeypatch):
    monkeypatch.setitem(REWRITE, "I2-BRK-02-obd-regen-frame",
                        [("TS-BRK-09", "risk_determination.risk_determination_rationale", "x")])
    with pytest.raises(TemplateError, match="neither a scenario nor a step"):
        template_patches(baseline["bbw"], ["I2"])
