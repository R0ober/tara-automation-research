"""A4: a dataset configuration writes every split of several systems at once."""

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from tara_verification.injection.__main__ import main, run_config
from tara_verification.injection.config import ConfigError, load_config
from tara_verification.injection.load import BASELINE_REV, REV_5ED3AE1
from tara_verification.injection.write import Case, DatasetError, Part, write_parts
from tara_verification.review.layout import context_dir
from tara_verification.review.llm.reviewer_a import load_split as llm_load_split
from tara_verification.review.rules.case import load_split as rules_load_split

V1 = Path(__file__).resolve().parents[1] / "configs" / "dataset-v1.json"

SMALL = {
    "name": "small",
    "seed": 295,
    "operators": ["C1b", "C4"],
    "systems": {"bbw": {"rev": BASELINE_REV}, "ota-adas": {"rev": BASELINE_REV}},
    "splits": {
        "dev": {"scenarios": {"bbw": ["TS-BRK-01"], "ota-adas": ["TS-OTA-02"]}},
        "test": {"scenarios": {"bbw": ["TS-BRK-03"]}, "operators": ["C4"], "seed": 7},
    },
}


def write_config(tmp_path, data, name="cfg.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), "utf-8")
    return path


@pytest.fixture(scope="module")
def small(tmp_path_factory, repo):
    tmp = tmp_path_factory.mktemp("cfg")
    config = load_config(write_config(tmp, SMALL))
    out = tmp / "ds"
    manifest = run_config(repo=repo, config=config, out=out)
    return out, manifest


# --- configuration -----------------------------------------------------------

def test_v1_config_follows_adr_0002():
    config = load_config(V1)
    assert {(p.split, p.system): p.scenarios for p in config.plans} == {
        ("dev", "bbw"): ("TS-BRK-01", "TS-BRK-04"),
        ("dev", "ota-adas"): ("TS-OTA-02",),
        ("test", "bbw"): ("TS-BRK-02", "TS-BRK-03"),
        ("test", "ota-adas"): ("TS-OTA-01", "TS-OTA-03"),
    }
    assert set(config.revs.values()) == {BASELINE_REV}


def _bad(tmp_path, change):
    data = copy.deepcopy(SMALL)
    change(data)
    with pytest.raises(ConfigError) as exc:
        load_config(write_config(tmp_path, data))
    return str(exc.value)


def test_scenario_in_two_splits(tmp_path):
    msg = _bad(tmp_path, lambda d: d["splits"]["test"]["scenarios"].update(bbw=["TS-BRK-01"]))
    assert "both dev and test" in msg


@pytest.mark.parametrize("change, message", [
    (lambda d: d["systems"]["bbw"].update(rev="05c511e"), "full 40-digit"),
    (lambda d: d.update(operators=["C9"]), "unknown operators"),
    (lambda d: d.update(extra=1), "unknown keys"),
    (lambda d: d["splits"].update(labels=d["splits"].pop("test")), "bad split name"),
    (lambda d: d["systems"].update(other={"rev": BASELINE_REV}), "not used by any split"),
    (lambda d: d["splits"]["dev"]["scenarios"].update(other=["TS-1"]), "not in systems"),
    (lambda d: d["splits"]["dev"]["scenarios"].update(bbw=[]), "non-empty list"),
    (lambda d: d.update(seed="295"), "integer"),
])
def test_invalid_config(tmp_path, change, message):
    assert message in _bad(tmp_path, change)


# --- the written dataset -------------------------------------------------------

def test_every_case_holds_its_own_context(small):
    out, _ = small
    assert not (out / "dev" / "context").exists()
    for split in ("dev", "test"):
        for case in (out / split / "cases").iterdir():
            names = {p.name for p in case.iterdir()}
            assert names == {"tara.json", "item-definition.json",
                             "functional-specification.txt"}, case
            assert context_dir(out / split, case.name) == case


def test_labels_and_manifest(small, bbw, baseline):
    out, manifest = small
    labels = [json.loads(p.read_text("utf-8")) for p in (out / "labels").glob("*.json")]
    by = {}
    for lab in labels:
        by.setdefault((lab["split"], lab["base"]["system"]), []).append(lab)
    assert set(by) == {("dev", "bbw"), ("dev", "ota-adas"), ("test", "bbw")}
    assert {lab["seed"] for lab in by[("test", "bbw")]} == {7}
    # Each case holds the item definition of its own system.
    for (split, system), labs in by.items():
        for lab in labs:
            item = (out / split / "cases" / lab["case_id"] / "item-definition.json").read_bytes()
            assert item == baseline[system].item_bytes
            assert lab["base"]["tag"] == BASELINE_REV
    clean = {(c["split"], c["system"]) for c in manifest["clean_cases"]}
    assert clean == set(by)
    assert manifest["total_cases"] == len(labels)
    assert manifest["config"]["name"] == "small" and manifest["config"]["content"] == SMALL
    assert manifest["splits"]["test"]["bbw"]["operators"] == ["C4"]
    assert manifest["splits"]["dev"]["bbw"]["counts"]["C1b"]["accepted"] > 0
    for system in ("bbw", "ota-adas"):
        rec = manifest["inputs"][system]
        assert rec["baseline_rev"] == BASELINE_REV and rec["known_violations"] == []


def test_same_config_gives_byte_identical_output(tmp_path, repo, small):
    out, _ = small
    again = tmp_path / "again"
    run_config(repo=repo, config=load_config(write_config(tmp_path, SMALL)), out=again)
    first = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}
    second = {p.relative_to(again): p.read_bytes() for p in again.rglob("*") if p.is_file()}
    assert first == second


def test_both_reviewers_read_a_mixed_split(small, baseline):
    out, _ = small
    split = out / "dev"
    cases = rules_load_split(split)
    items = {json.dumps(c.item, sort_keys=True) for c in cases}
    assert len(items) == 2  # bbw and ota-adas
    inputs = llm_load_split(split)
    assert len({ctx.item_text for ctx in inputs.contexts.values()}) == 2


def test_other_pinned_revision(tmp_path, repo):
    data = copy.deepcopy(SMALL)
    data["systems"]["bbw"]["rev"] = REV_5ED3AE1
    out = tmp_path / "old"
    manifest = run_config(repo=repo, config=load_config(write_config(tmp_path, data)), out=out)
    assert manifest["inputs"]["bbw"]["baseline_rev"] == REV_5ED3AE1
    assert manifest["inputs"]["bbw"]["known_violations"] == [
        ["R-REF", "AT-BRK-02-B2", "target_interface"]]


def test_rejected_rows_name_split_and_system(tmp_path, bbw):
    from tara_verification.injection.write import Rejected
    r = Rejected("C3", "TS-BRK-01", "AT-BRK-01-B3", "x", "validate", ("why",))
    out = tmp_path / "ds"
    out.mkdir()
    write_parts(out, [Part(bbw, "dev", 1, [], [r])], {})
    (row,) = [json.loads(x) for x in (out / "rejected.jsonl").read_text("utf-8").splitlines()]
    assert (row["split"], row["system"], row["operator"]) == ("dev", "bbw", "C3")


def test_case_id_collision_across_parts(tmp_path, bbw, baseline):
    case = Case("c-000000", "{}", None)
    out = tmp_path / "ds"
    out.mkdir()
    with pytest.raises(DatasetError, match="collision"):
        write_parts(out, [Part(bbw, "dev", 1, [case], []),
                          Part(baseline["ota-adas"], "test", 1, [case], [])], {})


# --- command line ---------------------------------------------------------------

def test_cli_config(tmp_path, repo):
    out = tmp_path / "ds"
    assert main(["--repo", str(repo), "--config", str(write_config(tmp_path, SMALL)),
                 "--out", str(out)]) == 0
    assert (out / "test" / "cases").is_dir()


@pytest.mark.parametrize("extra", [["--system", "bbw"], ["--seed", "1"], ["--rev", "HEAD"],
                                   ["--split", "dev"]])
def test_cli_config_refuses_single_system_flags(tmp_path, repo, extra, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--repo", str(repo), "--config", str(V1), "--out", str(tmp_path / "x"), *extra])
    assert exc.value.code == 2
    assert "--config sets" in capsys.readouterr().err


def test_cli_single_needs_its_flags(tmp_path, repo, capsys):
    with pytest.raises(SystemExit):
        main(["--repo", str(repo), "--system", "bbw", "--out", str(tmp_path / "x")])
    assert "are required" in capsys.readouterr().err


def test_cli_bad_config(tmp_path, repo, capsys):
    path = write_config(tmp_path, {"name": "x"})
    assert main(["--repo", str(repo), "--config", str(path), "--out", str(tmp_path / "x")]) == 2
    assert "error:" in capsys.readouterr().err


# --- consumers ------------------------------------------------------------------

def test_selfcheck_reads_config_manifest(small):
    from tara_verification.selfcheck import load_known
    out, _ = small
    assert load_known(out) == set()


def test_minerva_stages_a_config_dataset(tmp_path, small):
    out, _ = small
    path = Path(__file__).resolve().parents[1] / "experiments" / "minerva" / "stage.py"
    spec = importlib.util.spec_from_file_location("minerva_stage_a4", path)
    stage = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stage)
    bundle = tmp_path / "bundle"
    stage.stage(run_id="a4-1", cases=None, with_clean=False, clean_run_id=None, dataset=out,
                out=bundle, config=stage.DEFAULT_CONFIG, system="bbw")
    for case in (out / "dev" / "cases").iterdir():
        staged = bundle / "data" / "dev" / "cases" / case.name
        assert {p.name for p in staged.iterdir()} == {p.name for p in case.iterdir()}
    with pytest.raises(stage.StageError, match="clean case"):
        stage.stage(run_id="a4-2", cases=None, with_clean=True, clean_run_id=None,
                    dataset=out, out=tmp_path / "b2", config=stage.DEFAULT_CONFIG, system="bbw")


# --- review fixes ------------------------------------------------------------------

def test_duplicate_keys_are_refused(tmp_path):
    path = tmp_path / "dup.json"
    text = json.dumps(SMALL)
    dup = '"splits": {"dev": {"scenarios": {"bbw": ["TS-BRK-04"]}}, '
    path.write_text(text.replace('"splits": {', dup, 1), "utf-8")
    with pytest.raises(ConfigError, match="duplicate key 'dev'"):
        load_config(path)


def test_top_level_operators_are_checked_even_if_every_split_overrides(tmp_path):
    def change(d):
        d["operators"] = ["BOGUS"]
        for spec in d["splits"].values():
            spec["operators"] = ["C4"]
    assert "unknown operators" in _bad(tmp_path, change)


def test_a_failed_write_keeps_the_old_dataset(tmp_path, repo, monkeypatch, small):
    import tara_verification.injection.__main__ as cli
    out = tmp_path / "ds"
    config = load_config(write_config(tmp_path, SMALL))
    run_config(repo=repo, config=config, out=out)
    before = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}

    def broken(d, parts, manifest):
        (d / "labels").mkdir()
        raise OSError("disk full")
    monkeypatch.setattr(cli, "write_parts", broken)
    with pytest.raises(OSError):
        run_config(repo=repo, config=config, out=out, overwrite=True)
    after = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}
    assert after == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["cfg.json", "ds"]  # no temp dirs


def test_overwrite_replaces_a_dataset(tmp_path, repo):
    out = tmp_path / "ds"
    config = load_config(write_config(tmp_path, SMALL))
    run_config(repo=repo, config=config, out=out)
    (out / "dev" / "stale.txt").write_text("x", "utf-8")
    run_config(repo=repo, config=config, out=out, overwrite=True)
    assert not (out / "dev" / "stale.txt").exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["cfg.json", "ds"]


def test_evaluation_of_one_split_ignores_the_other_splits_labels(tmp_path, small):
    from tara_verification.evaluation.metrics import evaluate
    from tara_verification.review.rules.__main__ import main as rules_main
    out, _ = small
    run = tmp_path / "run"
    assert rules_main(["--split", str(out / "dev"), "--out", str(run)]) == 0
    from tara_verification.evaluation.issues import load_table
    metrics = evaluate(out / "labels", run, None, load_table())
    dev_cases = {p.name for p in (out / "dev" / "cases").iterdir()}
    assert {c["case_id"] for c in metrics["cases"]} == dev_cases
    assert metrics["totals"]["fn"] == 0 and metrics["totals"]["fp"] == 0
    assert metrics["warnings"] == []
