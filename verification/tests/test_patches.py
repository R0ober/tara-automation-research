"""B5: hand-written patches are applied, validated and sampled."""

import json
from pathlib import Path

import pytest

from tara_verification.contract import Label, check_label
from tara_verification.injection.__main__ import run_config
from tara_verification.injection.config import ConfigError, load_config
from tara_verification.injection.patches import (
    PatchError, apply_all, apply_patch, load_patches, main,
)
from tara_verification.injection.pointer import from_rfc6901, get_at
from tara_verification.injection.validate import changed_pointers

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures" / "patches"
FIXTURES_REL = "verification/tests/fixtures/patches"
V1 = HERE.parent / "configs" / "dataset-v1.json"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text())


def write(directory: Path, data: dict, name: str | None = None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name or data['patch_id']}.json"
    path.write_text(json.dumps(data))
    return path


def one(tmp_path, data, inputs):
    write(tmp_path, data)
    (patch,) = load_patches(tmp_path)
    return apply_patch(patch, inputs)


def test_the_fixture_patches_apply(bbw):
    applied = apply_all(load_patches(FIXTURES), bbw)
    assert sorted(a.patch.operator for a in applied) == ["I4", "U3", "benign"]


def test_a_defect_patch_makes_a_single_l_case(bbw, tmp_path):
    a = one(tmp_path, fixture("U3-BRK-04-seed-retry"), bbw)
    d = a.case.candidate.defect
    assert (d.operator, d.category, d.tier, d.origin, d.policy) == \
        ("U3", "unsupported", "L", "historical", "local")
    assert a.case.candidate.expected == frozenset() and a.benign is None
    mutant = json.loads(a.case.text)
    assert changed_pointers(bbw.tara, mutant) == {e.path for e in d.edits}
    (e,) = d.edits
    text = get_at(mutant, from_rfc6901(e.path, mutant))
    assert "256 attempts" in text and "retry policy are unspecified" not in text
    assert e.before == get_at(bbw.tara, from_rfc6901(e.path, bbw.tara))


def test_a_benign_patch_makes_a_benign_case(bbw, tmp_path):
    a = one(tmp_path, fixture("benign-BRK-04-title"), bbw)
    assert a.case.candidate is None and a.case.benign == a.benign.edits
    assert a.benign.patch_id == "benign-BRK-04-title"
    assert a.benign.record("dev")["patch_id"] == "benign-BRK-04-title"


def test_insert_adds_a_step(bbw, tmp_path):
    a = one(tmp_path, fixture("I4-BRK-04-moving"), bbw)
    (e,) = a.case.candidate.defect.edits
    assert len(e.after) == len(e.before) + 1 and e.after[1]["node_id"] == "AT-BRK-04-B2"


@pytest.mark.parametrize("change, message", [
    (lambda d: d.update(operator="C3"), "operator"),
    (lambda d: d.update(tier="M"), "tier must be one of"),
    (lambda d: d.update(tier="S"), "tier must be one of"),
    (lambda d: d.pop("effect"), "keys must be"),
    (lambda d: d.update(patch_id="other"), "must equal the file name"),
    (lambda d: d["edits"][0].update(after="x"), "exactly one of"),
    (lambda d: d.update(evidence=[]), "evidence must be"),
    (lambda d: d.update(location={"object_id": "AT-BRK-04-B1"}), "location must be"),
])
def test_shape_errors(tmp_path, change, message):
    data = fixture("U3-BRK-04-seed-retry")
    change(data)
    write(tmp_path, data, "U3-BRK-04-seed-retry")
    with pytest.raises(PatchError, match=message):
        load_patches(tmp_path)


def replace_old(d, old):
    d["edits"][0]["replace"][0]["old"] = old


@pytest.mark.parametrize("change, message", [
    (lambda d: replace_old(d, "not in the text"), "occurs 0 times"),
    (lambda d: d["edits"][0].update(object_id="AT-BRK-01-B3"), "not in scenario"),
    (lambda d: d["edits"][0].update(field="no_such_field"), "does not exist"),
    (lambda d: d["edits"].append(dict(d["edits"][0])), "overlaps"),
    (lambda d: d["evidence"][0].update(quote="Limited to 3 attempts"), "fails validation"),
    (lambda d: d.update(scenario_id="TS-BRK-99"), "unknown scenario"),
])
def test_apply_errors(bbw, tmp_path, change, message):
    data = fixture("U3-BRK-04-seed-retry")
    change(data)
    with pytest.raises(PatchError, match=message):
        one(tmp_path, data, bbw)


def test_an_edit_must_change_something(bbw, tmp_path):
    data = fixture("benign-BRK-04-title")
    data["edits"][0]["after"] = data["edits"][0]["before"]
    with pytest.raises(PatchError, match="changes nothing"):
        one(tmp_path, data, bbw)


def test_before_must_match_the_baseline(bbw, tmp_path):
    data = fixture("benign-BRK-04-title")
    data["edits"][0]["before"] = "Something else"
    with pytest.raises(PatchError, match="'before' does not match"):
        one(tmp_path, data, bbw)


def test_deleting_a_sentence_must_take_its_space(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"][0]["replace"] = [{"old": "The 8-bit seed alone does not establish "
                                           "unauthorized programming access.", "new": ""}]
    with pytest.raises(PatchError, match="double or edge space"):
        one(tmp_path, data, bbw)
    data["edits"][0]["replace"][0]["old"] += " "
    a = one(tmp_path, data, bbw)
    assert "8-bit seed alone" not in a.case.text


def test_a_patch_that_adds_an_m_violation_is_rejected(bbw, tmp_path):
    data = fixture("benign-BRK-04-title")
    data["edits"] = [{"object_id": "AT-BRK-04-B1", "field": "target_component",
                      "before": "COMP-EBCM", "after": "COMP-NOPE"}]
    with pytest.raises(PatchError, match="adds M violations|benign"):
        one(tmp_path, data, bbw)


def test_a_trace_in_the_text_is_rejected(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"][0]["replace"][0]["new"] = "Injected by U3."
    with pytest.raises(PatchError, match="injection traces"):
        one(tmp_path, data, bbw)


def test_two_patches_with_the_same_content(bbw, tmp_path):
    data = fixture("benign-BRK-04-title")
    write(tmp_path, data)
    write(tmp_path, {**data, "patch_id": "benign-copy"})
    with pytest.raises(PatchError, match="same case as"):
        apply_all(load_patches(tmp_path), bbw)


def test_all_problems_are_listed(bbw, tmp_path):
    for name in ("U3-BRK-04-seed-retry", "benign-BRK-04-title"):
        data = fixture(name)
        data["scenario_id"] = "TS-BRK-99"
        write(tmp_path, data)
    with pytest.raises(PatchError) as exc:
        apply_all(load_patches(tmp_path), bbw)
    assert str(exc.value).count("unknown scenario") == 2


def test_cli_checks_a_directory(repo, capsys):
    assert main(["--repo", str(repo), "--dir", str(FIXTURES)]) == 0
    assert "3 patches apply and validate" in capsys.readouterr().err


def test_cli_reports_a_bad_patch(repo, tmp_path, capsys):
    data = fixture("benign-BRK-04-title")
    data["edits"][0]["before"] = "x"
    write(tmp_path, data)
    assert main(["--repo", str(repo), "--dir", str(tmp_path)]) == 2
    assert "'before' does not match" in capsys.readouterr().err


def config_with_patches(tmp_path, quota=True) -> Path:
    data = json.loads(V1.read_text())
    data.pop("crosscheck", None)  # it covers the real v1 build only
    data["patches"] = FIXTURES_REL
    for split in data["splits"].values():
        if quota:
            # v1 has no room for a benign case beyond its own.
            split["quota"]["clean_or_benign"] += 1
        else:
            split.pop("quota")
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(data))
    return path


def v1_without_patches(tmp_path) -> Path:
    """The v1 configuration without its patch directory."""
    data = json.loads(V1.read_text())
    data.pop("crosscheck", None)  # it covers the real v1 build only
    data.pop("patches")
    path = tmp_path / "v1-no-patches.json"
    path.write_text(json.dumps(data))
    return path


def labels(out: Path) -> dict[str, Label]:
    return {f.stem: Label.from_dict(json.loads(f.read_text()))
            for f in (out / "labels").glob("*.json")}


def test_v1_with_patches(tmp_path, repo):
    m = run_config(repo=repo, config=load_config(config_with_patches(tmp_path)),
                   out=tmp_path / "ds")
    files = {r["patch_id"]: r for r in m["patches"]["files"]}
    assert m["patches"]["dir"] == FIXTURES_REL and len(files) == 3
    assert all(r["split"] == "dev" and r["case_id"] for r in files.values())
    # dev is short of U cases and of benign cases, so every patch is taken.
    assert all(r["selected"] for r in files.values())
    got = labels(tmp_path / "ds")
    u3 = got[files["U3-BRK-04-seed-retry"]["case_id"]]
    assert u3.case_type == "single" and u3.defects[0].operator == "U3"
    assert check_label(u3) == []
    assert got[files["benign-BRK-04-title"]["case_id"]].case_type == "benign"
    assert any(b.get("patch_id") == "benign-BRK-04-title" for b in m["benign_cases"])
    assert m["samples"]["dev"]["by_operator"]["U3"] == 1
    assert m["splits"]["dev"]["bbw"]["patches"] == {"applied": 3, "selected": 3}
    assert m["splits"]["dev"]["ota-adas"]["patches"] == {"applied": 0, "selected": 0}


def test_patches_only_compete_for_their_own_category(tmp_path, repo):
    """A patch takes a quota place only by its operator's turn: generated
    singles of other categories stay, and a full category loses at most one
    generated case per selected patch of that category."""
    run_config(repo=repo, config=load_config(v1_without_patches(tmp_path)), out=tmp_path / "a")
    m = run_config(repo=repo, config=load_config(config_with_patches(tmp_path)),
                   out=tmp_path / "b")
    a, b = labels(tmp_path / "a"), labels(tmp_path / "b")
    patched = {r["case_id"] for r in m["patches"]["files"]}

    def singles(got):
        return {k: v.defects[0].category for k, v in got.items()
                if v.case_type == "single" and k not in patched}

    sa, sb = singles(a), singles(b)
    assert set(sb) <= set(sa)
    lost: dict[str, int] = {}
    for k in set(sa) - set(sb):
        lost[sa[k]] = lost.get(sa[k], 0) + 1
    per_category: dict[str, int] = {}
    for k in patched:
        if b[k].case_type == "single":
            c = b[k].defects[0].category
            per_category[c] = per_category.get(c, 0) + 1
    assert all(n <= per_category.get(c, 0) for c, n in lost.items())


def test_without_a_quota_every_patch_is_kept(tmp_path, repo):
    m = run_config(repo=repo, config=load_config(config_with_patches(tmp_path, quota=False)),
                   out=tmp_path / "ds")
    assert all(r["selected"] for r in m["patches"]["files"])
    assert [b["patch_id"] for b in m["benign_cases"]] == ["benign-BRK-04-title"]


def test_a_patch_outside_every_split(tmp_path, repo):
    data = json.loads(config_with_patches(tmp_path).read_text())
    data["splits"]["dev"]["scenarios"]["bbw"].remove("TS-BRK-04")
    path = tmp_path / "cfg2.json"
    path.write_text(json.dumps(data))
    m = run_config(repo=repo, config=load_config(path), out=tmp_path / "ds")
    assert all(r["split"] is None and not r["selected"] for r in m["patches"]["files"])


@pytest.mark.parametrize("value", ["/abs/patches", "../patches", "", 3])
def test_config_rejects_a_bad_patch_directory(tmp_path, value):
    data = json.loads(V1.read_text())
    data.pop("crosscheck", None)  # it covers the real v1 build only
    data["patches"] = value
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigError, match="patches"):
        load_config(path)


# --- review fixes ---------------------------------------------------------------

@pytest.mark.parametrize("location, message", [
    ({"object_id": "AT-BRK-01-ROOT", "field": "title"}, "not in scenario"),
    ({"object_id": "AT-BRK-04-B1", "field": "title"}, "no edit changes this field"),
    ({"object_id": "AT-BRK-04-B1", "field": "nope"}, "does not exist"),
])
def test_the_location_must_be_an_edited_field_of_the_scenario(bbw, tmp_path, location,
                                                              message):
    data = fixture("U3-BRK-04-seed-retry")
    data["location"] = location
    with pytest.raises(PatchError, match=message):
        one(tmp_path, data, bbw)


def test_an_accepted_location_must_resolve_in_its_scenario(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["accepted_locations"] = [{"object_id": "AT-BRK-04-B1", "field": "title"}]
    assert one(tmp_path, data, bbw).case.candidate.defect.accepted_locations
    data["accepted_locations"] = [{"object_id": "AT-BRK-04-B1", "field": "title",
                                   "scenario_id": "TS-BRK-01"}]
    with pytest.raises(PatchError, match="not in scenario"):
        one(tmp_path, data, bbw)


def test_the_site_pointer_is_the_location(bbw, tmp_path):
    a = one(tmp_path, fixture("I4-BRK-04-moving"), bbw)
    assert a.case.candidate.site.pointer[-1] == "technical_detail"


def test_a_summary_field_and_several_replacements(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"][0]["replace"].append({"old": "The EBCM accepts", "new": "The EBCM takes"})
    data["edits"].append({"object_id": "TS-BRK-04",
                          "field": "traceability_and_risk_summary.unscored_finding",
                          "replace": [{"old": "remain unresolved", "new": "are open"}]})
    a = one(tmp_path, data, bbw)
    paths = [e.path for e in a.case.candidate.defect.edits]
    assert paths[1].startswith("/traceability_and_risk_summary/")
    assert "The EBCM takes" in a.case.text and "are open" in a.case.text
    data["edits"][1]["object_id"] = "AT-BRK-04-B1"
    with pytest.raises(PatchError, match="needs the scenario ID"):
        one(tmp_path, data, bbw)


def test_an_existing_double_space_does_not_hide_a_new_one(bbw, tmp_path, monkeypatch):
    import copy
    from tara_verification.injection.load import Inputs
    tara = copy.deepcopy(bbw.tara)
    (s,) = [s for s in tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == "TS-BRK-04"]
    leaf = s["attack_tree"]["children"][0]
    leaf["technical_detail"] = leaf["technical_detail"].replace(
        "Programming requires", "Programming  requires")
    inputs = Inputs(**{**bbw.__dict__, "tara": tara})
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"][0]["replace"] = [{"old": "The EBCM accepts a complete, compatible older "
                                           "image with a valid signature from a trusted "
                                           "signer.", "new": ""}]
    with pytest.raises(PatchError, match="double or edge space"):
        one(tmp_path, data, inputs)


def test_a_file_that_is_not_a_patch_is_an_error(tmp_path):
    write(tmp_path, fixture("benign-BRK-04-title"))
    (tmp_path / "README.md").write_text("notes")
    (tmp_path / "old.JSON").write_text("{}")
    (tmp_path / "sub").mkdir()
    with pytest.raises(PatchError) as exc:
        load_patches(tmp_path)
    assert "old.JSON" in str(exc.value) and "sub" in str(exc.value)
    assert "README.md" not in str(exc.value)


def leaf_patch(bbw, node_id: str) -> dict:
    data = fixture("U3-BRK-04-seed-retry")
    (s,) = [s for s in bbw.tara["threat_scenarios_and_attack_trees"]
            if s["threat_scenario_id"] == "TS-BRK-03"]
    (leaf,) = [c for c in s["attack_tree"]["children"] if c["node_id"] == node_id]
    return {**data, "patch_id": f"U3-{node_id}", "scenario_id": "TS-BRK-03",
            "location": {"object_id": node_id, "field": "technical_detail"},
            "edits": [{"object_id": node_id, "field": "technical_detail",
                       "before": leaf["technical_detail"],
                       "after": leaf["technical_detail"] + " No retry limit applies."}]}


def test_two_patches_on_one_field_of_two_steps_are_both_sampled(bbw, tmp_path):
    from tara_verification.injection.sample import sample
    for node_id in ("AT-BRK-03-B1", "AT-BRK-03-B2"):
        write(tmp_path, leaf_patch(bbw, node_id))
    hand = [("bbw", a.case) for a in apply_all(load_patches(tmp_path), bbw)]
    quota = {"C": 0, "U": 5, "I": 0, "clean_or_benign": 1}
    got = sample([], quota, ["U3"], 295, "dev", clean=1, hand=hand)
    assert len(got.selected) == 2 and got.record["near_duplicates"] == 0


def test_a_benign_patch_does_not_change_the_generated_pick(baseline):
    from tara_verification.injection.benign import benign_cases, pick
    pool = [b for i in baseline.values()
            for b in benign_cases(i, [s["threat_scenario_id"]
                                      for s in i.tara["threat_scenarios_and_attack_trees"]]).cases]
    hand = apply_all(load_patches(FIXTURES), baseline["bbw"])
    (extra,) = [a.benign for a in hand if a.benign is not None]
    alone, _ = pick(pool, 99, 295, "dev")
    both, _ = pick(pool, 99, 295, "dev", hand=[extra])
    assert both[:len(alone)] == alone and both[len(alone):] == [extra]


def test_a_broken_patch_in_no_split_stops_the_run(tmp_path, repo, monkeypatch):
    import tara_verification.injection.__main__ as cli
    data = json.loads(config_with_patches(tmp_path).read_text())
    data["splits"]["dev"]["scenarios"]["bbw"].remove("TS-BRK-04")
    path = tmp_path / "cfg2.json"
    path.write_text(json.dumps(data))
    broken = fixture("benign-BRK-04-title")
    broken["edits"][0]["before"] = "x"
    write(tmp_path / "p", broken)
    monkeypatch.setattr(cli, "load_patches", lambda _: load_patches(tmp_path / "p"))
    with pytest.raises(PatchError, match="'before' does not match"):
        run_config(repo=repo, config=load_config(path), out=tmp_path / "ds")


def test_a_patch_of_a_system_not_in_the_config(tmp_path, repo, monkeypatch):
    import tara_verification.injection.__main__ as cli
    from tara_verification.injection.write import DatasetError
    write(tmp_path / "p", {**fixture("benign-BRK-04-title"), "system": "other"})
    monkeypatch.setattr(cli, "load_patches", lambda _: load_patches(tmp_path / "p"))
    with pytest.raises(DatasetError, match="not in the configuration"):
        run_config(repo=repo, config=load_config(config_with_patches(tmp_path)),
                   out=tmp_path / "ds")


def test_a_config_without_patches_writes_no_patch_keys(tmp_path, repo):
    m = run_config(repo=repo, config=load_config(v1_without_patches(tmp_path)),
                   out=tmp_path / "ds")
    assert "patches" not in m
    assert all("patches" not in part for systems in m["splits"].values()
               for part in systems.values())


def test_cli_with_a_config(repo, tmp_path, capsys):
    path = config_with_patches(tmp_path)
    assert main(["--repo", str(repo), "--config", str(path)]) == 0
    assert "3 patches apply and validate" in capsys.readouterr().err
    with pytest.raises(SystemExit):  # a configuration without a patch directory
        main(["--repo", str(repo), "--config", str(v1_without_patches(tmp_path))])


STATUS = "Inherent risk remains open for TS-BRK-02 and TS-BRK-04."


def metadata_edit(field="assessment_status", old=STATUS,
                  new="Inherent risk remains open for TS-BRK-02."):
    return {"object_id": "tara_metadata", "field": field,
            "replace": [{"old": old, "new": new}]}


def test_the_assessment_status_may_name_the_scenario_no_longer(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(metadata_edit())
    applied = one(tmp_path, data, bbw)
    status = applied.case.candidate.mutant["tara_metadata"]["assessment_status"]
    assert "remains open for TS-BRK-02." in status
    assert "/tara_metadata/assessment_status" in {e.path for e in applied.case.candidate.defect.edits}


@pytest.mark.parametrize("edit, message", [
    (metadata_edit(field="version", old="x", new="y"), "only \\['assessment_status'\\]"),
])
def test_other_metadata_fields_are_refused(bbw, tmp_path, edit, message):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(edit)
    with pytest.raises(PatchError, match=message):
        one(tmp_path, data, bbw)


def test_the_status_must_name_the_patch_scenario(bbw, tmp_path):
    data = fixture("benign-BRK-04-title")
    data.update(scenario_id="TS-BRK-01", patch_id="benign-BRK-04-title")
    data["edits"] = [metadata_edit()]
    with pytest.raises(PatchError, match="does not name TS-BRK-01"):
        one(tmp_path, data, bbw)


def test_the_metadata_cannot_be_the_location(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(metadata_edit())
    data["location"] = {"object_id": "tara_metadata", "field": "assessment_status"}
    with pytest.raises(PatchError, match="not in scenario"):
        one(tmp_path, data, bbw)


def test_the_v1_patches_apply_and_validate(repo, capsys):
    assert main(["--repo", str(repo), "--config", str(V1)]) == 0
    assert "patches apply and validate" in capsys.readouterr().err


def test_bbw_patches_do_not_use_the_ota_actor_phrase(repo):
    """The BBW baseline never writes "Actor assumption" (see templates.py)."""
    for path in sorted((repo / "verification" / "patches").glob("*.json")):
        data = json.loads(path.read_text())
        if data["system"] == "bbw":
            assert "Actor assumption" not in json.dumps(data["edits"]), path.name


CHASSIS = " The item establishes no raw chassis-bus access through workshop diagnostics."


def other_scenario_edit(**extra):
    return {"scenario_id": "TS-BRK-01", "object_id": "TS-BRK-01",
            "field": "risk_determination.risk_determination_rationale",
            "replace": [{"old": CHASSIS, "new": ""}], **extra}


def test_an_edit_may_delete_a_sentence_of_another_scenario(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(other_scenario_edit())
    applied = one(tmp_path, data, bbw)
    mutant = applied.case.candidate.mutant
    (s,) = [x for x in mutant["threat_scenarios_and_attack_trees"]
            if x["threat_scenario_id"] == "TS-BRK-01"]
    assert CHASSIS.strip() not in s["risk_determination"]["risk_determination_rationale"]
    assert ("/threat_scenarios_and_attack_trees/0/risk_determination/"
            "risk_determination_rationale") in {e.path for e in applied.case.candidate.defect.edits}


@pytest.mark.parametrize("edit, message", [
    (other_scenario_edit(scenario_id="TS-BRK-09"), "unknown scenario TS-BRK-09"),
    ({**metadata_edit(), "scenario_id": "TS-BRK-01"}, "only for a scenario object"),
    ({**metadata_edit(), "scenario_id": "TS-BRK-04"}, "only for a scenario object"),
    ({"scenario_id": "TS-BRK-04", "object_id": "TS-BRK-04",
      "field": "risk_determination.risk_determination_rationale",
      "replace": [{"old": "x", "new": "y"}]}, "names another scenario"),
])
def test_bad_edits_of_another_scenario_are_refused(bbw, tmp_path, edit, message):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(edit)
    with pytest.raises(PatchError, match=message):
        one(tmp_path, data, bbw)


def test_an_empty_edit_scenario_id_is_a_shape_error(tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(other_scenario_edit(scenario_id=""))
    write(tmp_path, data)
    with pytest.raises(PatchError, match="scenario_id must be a non-empty string"):
        load_patches(tmp_path)


def test_another_scenario_cannot_be_the_location(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(other_scenario_edit())
    data["location"] = {"object_id": "TS-BRK-01",
                        "field": "risk_determination.risk_determination_rationale"}
    with pytest.raises(PatchError, match="not in scenario"):
        one(tmp_path, data, bbw)


def test_the_same_field_of_another_scenario_twice_overlaps(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"] += [other_scenario_edit(), other_scenario_edit()]
    with pytest.raises(PatchError, match="overlaps another edit"):
        one(tmp_path, data, bbw)


def test_an_edit_of_another_scenario_cannot_be_an_accepted_location(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["edits"].append(other_scenario_edit())
    data["accepted_locations"] = [{"scenario_id": "TS-BRK-01", "object_id": "TS-BRK-01",
                                   "field": "risk_determination.risk_determination_rationale"}]
    with pytest.raises(PatchError, match="an edit of another scenario changes"):
        one(tmp_path, data, bbw)


def test_a_benign_patch_edits_no_other_scenario(bbw, tmp_path):
    data = fixture("benign-BRK-04-title")
    data["edits"].append(other_scenario_edit())
    with pytest.raises(PatchError, match="names another scenario of a defect patch"):
        one(tmp_path, data, bbw)


def test_an_unscored_field_cannot_be_the_location(bbw, tmp_path):
    data = fixture("U3-BRK-04-seed-retry")
    data["location"] = {"object_id": "TS-BRK-04",
                        "field": "risk_determination.unscored_current_limit_case"}
    with pytest.raises(PatchError, match="unscored_ fields"):
        one(tmp_path, data, bbw)
