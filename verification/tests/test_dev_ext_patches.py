"""The dev-ext patches: they apply, stay on the dev scenarios, and the two
sides share no theme (docs/experiments/2026-12-26-dev-ext-decisions.md)."""

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from tara_verification.contract.types import Evidence
from tara_verification.injection.load import BASELINE_REV, load_inputs, pinned_hashes
from tara_verification.injection.patches import apply_all, load_patches
from tara_verification.injection.validate import _check_evidence
from tara_verification.injection.write import check_file_hashes

VERIFICATION = Path(__file__).resolve().parents[1]
PATCHES = VERIFICATION / "patches-dev-ext"
SIDES = ("tune", "holdout")
DEV = {"TS-BRK-01", "TS-BRK-04", "TS-OTA-02"}


def read(side):
    return {p.stem: json.loads(p.read_text("utf-8")) for p in (PATCHES / side).glob("*.json")}


@pytest.mark.parametrize("side", SIDES)
def test_patches_apply_and_differ_from_v1(side):
    v1 = {p.stem for p in (VERIFICATION / "datasets" / "v1" / "labels").iterdir()}
    patches = load_patches(PATCHES / side)
    for system in ("bbw", "ota-adas"):
        inputs = load_inputs(VERIFICATION.parent, system, rev=BASELINE_REV,
                             expected=pinned_hashes(BASELINE_REV, system))
        applied = apply_all([p for p in patches if p.system == system], inputs)
        assert applied and not v1 & {a.case.case_id for a in applied}


@pytest.mark.parametrize("side", SIDES)
def test_quotes_of_correct_steps_exist(side):
    """The injector does not read the comment key _evidence, so check it here."""
    benign = [p for p in read(side).values() if p["operator"] == "benign"]
    assert len(benign) == 5
    for p in benign:
        inputs = load_inputs(VERIFICATION.parent, p["system"], rev=BASELINE_REV,
                             expected=pinned_hashes(BASELINE_REV, p["system"]))
        for e in p["_evidence"]:
            assert e["document"] != "tara"
            assert _check_evidence(Evidence(**e), {}, inputs.item, inputs.spec_text) is None, (
                p["patch_id"], e["quote"])


def test_every_cve_has_a_source():
    for side in SIDES:
        for name, p in read(side).items():
            assert ("CVE-" in json.dumps(p["edits"])) == ("_cve_source" in p), name


@pytest.mark.parametrize("side", SIDES)
def test_patches_edit_only_dev_scenarios(side):
    for name, p in read(side).items():
        assert p["scenario_id"] in DEV, name
        assert p["operator"] in {"I4", "C8", "U2", "U3", "U5", "benign"}, name  # U4 is test-only
        assert all("scenario_id" not in e for e in p["edits"]), name


@pytest.mark.parametrize("side", SIDES)
def test_every_patch_quotes_a_document(side):
    for name, p in read(side).items():
        assert p["_side"] == side and p["_theme"] and p["_why"], name
        assert any(e["document"] != "tara" for e in p.get("evidence", p.get("_evidence"))), name


def test_the_sides_share_no_theme():
    tune, holdout = ({p["_theme"] for p in read(s).values() if p["operator"] != "benign"} for s in SIDES)
    assert not tune & holdout


def test_check_sheet_is_current():
    spec = importlib.util.spec_from_file_location(
        "dev_ext_sheet", VERIFICATION / "experiments" / "dev_ext_sheet.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.SHEET.read_text("utf-8") == module.sheet()


# Pin of the generated datasets (frozen on 2026-12-27). A manifest holds the
# hash of every case, label and patch, so its own hash pins all of them.
MANIFESTS = {
    "tune": "548e98cefd199d97d519a249c1feba498f4b614cc101a49a5cde85c435a67970",
    "holdout": "ea817558501697a5c77dd0a233618ea5d015b591c7726083192cf9cc89b33551",
}


@pytest.mark.parametrize("side", SIDES)
def test_the_dataset_is_frozen(side):
    dataset = VERIFICATION / "datasets" / "dev-ext" / side
    text = (dataset / "manifest.json").read_bytes()
    assert hashlib.sha256(text).hexdigest() == MANIFESTS[side]
    assert check_file_hashes(dataset) == []
    m = json.loads(text)
    assert m["code"]["dirty"] is False
    config = VERIFICATION / "configs" / m["config"]["file"]
    assert m["config"]["sha256"] == hashlib.sha256(config.read_bytes()).hexdigest()
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
             for p in (PATCHES / side).glob("*.json")}
    assert files == {f["file"]: f["sha256"] for f in m["patches"]["files"]}


def test_only_the_clean_cases_occur_twice():
    def ids(root):
        return {p.stem for p in (VERIFICATION / "datasets" / root / "labels").iterdir()}
    clean = {"c-22c335", "c-de5c78"}
    tune, holdout, v1 = ids("dev-ext/tune"), ids("dev-ext/holdout"), ids("v1")
    assert tune & holdout == tune & v1 == holdout & v1 == clean
