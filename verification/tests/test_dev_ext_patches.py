"""The dev-ext patches: they apply, stay on the dev scenarios, and the two
sides share no theme (docs/experiments/2026-12-26-dev-ext-decisions.md)."""

import importlib.util
import json
from pathlib import Path

import pytest

from tara_verification.injection.load import BASELINE_REV, load_inputs, pinned_hashes
from tara_verification.injection.patches import apply_all, load_patches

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
def test_patches_edit_only_dev_scenarios(side):
    for name, p in read(side).items():
        assert p["scenario_id"] in DEV, name
        assert p["operator"] in {"I4", "C8", "U2", "U3", "U5"}, name  # U4 is test-only
        assert all("scenario_id" not in e for e in p["edits"]), name


@pytest.mark.parametrize("side", SIDES)
def test_every_patch_quotes_a_document(side):
    for name, p in read(side).items():
        assert p["_side"] == side and p["_theme"] and p["_why"], name
        assert any(e["document"] != "tara" for e in p["evidence"]), name


def test_the_sides_share_no_theme():
    tune, holdout = ({p["_theme"] for p in read(s).values()} for s in SIDES)
    assert not tune & holdout


def test_check_sheet_is_current():
    spec = importlib.util.spec_from_file_location(
        "dev_ext_sheet", VERIFICATION / "experiments" / "dev_ext_sheet.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.SHEET.read_text("utf-8") == module.sheet()
