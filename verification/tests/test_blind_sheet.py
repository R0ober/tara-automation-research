"""The blind sheet of step 11 (experiments/blind/sheet.py), on copies of v1 dev cases."""

import csv
import hashlib
import json
import shutil
import sys
from pathlib import Path

import pytest

from tara_verification.review.llm.client import FakeClient

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "experiments/blind"), str(ROOT / "experiments/ablation")]

import run_a  # noqa: E402
import sheet  # noqa: E402
import stage_a  # noqa: E402

V1 = ROOT / "datasets/v1"
CASES = ["c-22c335", "c-de5c78", "c-f5314d"]


def finding(category, obj, field, claim, scenario="TS-BRK-01"):
    return {"category": category, "claim": claim,
            "location": {"scenario_id": scenario, "object_id": obj, "field": field},
            "evidence": [{"document": "tara", "object_id": obj, "field": field,
                          "quote": "the", "relation": "quote"}]}


TP = finding("infeasible", "AT-BRK-01-B4", "technical_detail", "No route to the header.")
KNOWN = finding("contradiction", "CSR-BRK-02.1", "description", "Wrong component.", "TS-BRK-02")
FP = finding("unsupported", "AT-BRK-01-B1", "technical_detail", "Not in the documents.")


@pytest.fixture
def runs(tmp_path):
    ds = tmp_path / "data"
    for cid in CASES:
        shutil.copytree(V1 / "dev/cases" / cid, ds / "dev/cases" / cid)
        (ds / "labels").mkdir(exist_ok=True)
        shutil.copy2(V1 / "labels" / f"{cid}.json", ds / "labels")
    for name, answers in (("run-x1", {"c-f5314d": {"findings": [TP, KNOWN]},
                                   "c-22c335": {"findings": [KNOWN]}}),
                          ("run-x2", {"c-f5314d": {"findings": [TP, FP]}})):
        run_a.review(ds / "dev", stage_a.CONFIG, tmp_path / name, client=FakeClient(answers))
    return [("X1", ds, "dev", tmp_path / "run-x1"), ("X2", ds, "dev", tmp_path / "run-x2")]


def read(path):
    return json.loads(path.read_text("utf-8"))


def test_equal_findings_are_one_item_and_no_source_is_shown(runs, tmp_path):
    out = tmp_path / "out"
    totals = sheet.build(runs, out)
    assert (totals["items"], totals["findings"]) == (3, 5)
    assert totals["by_type"] == {"TP": 1, "误报": 1, "已知问题": 1}
    text = (out / "sheet.md").read_text("utf-8")
    assert not any(w in text for w in ("X1", "X2", "Qwen", "qwen", str(runs[0][3])))
    key = {i["kind"]: i for i in read(out / "key.json")["items"]}
    assert [s["config"] for s in key["TP"]["sources"]] == ["X1", "X2"]
    assert len(key["已知问题"]["sources"]) == 2
    assert totals["sha256"]["key.json"] == hashlib.sha256((out / "key.json").read_bytes()).hexdigest()
    # The label is shown with a true positive, the note with a known issue.
    assert "Cabin access and physical access to the BPSU board" in text
    assert "target_component disagrees with the requirement text" in text
    with pytest.raises(sheet.SheetError, match="once"):
        sheet.build(runs, out)


def test_a_sheet_that_names_a_source_is_not_written(runs, tmp_path):
    path = tmp_path / "run-x2/cases/c-f5314d/findings.json"
    path.write_text(path.read_text().replace("Not in the documents.", "Says Qwen."))
    with pytest.raises(sheet.SheetError, match="name a source"):
        sheet.build(runs, tmp_path / "out")
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("delimiter", [",", ";"])
def test_check_reads_the_judgments_and_not_the_key(runs, tmp_path, delimiter):
    out = tmp_path / "out"
    sheet.build(runs, out)
    (out / "key.json").unlink()
    assert sheet.check(out) == (0, ["3 items are open"])
    with (out / "judgments.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    def write(answers):
        with (out / "judgments.csv").open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, sheet.COLUMNS, delimiter=delimiter)
            w.writeheader()
            # A spreadsheet can drop the leading zeros.
            w.writerows({**r, "编号": r["编号"].lstrip("0"), "判定": answers[r["类型"]]} for r in rows)

    write({"TP": "理由正确", "误报": "不是", "已知问题": "是真误报"})
    assert sheet.check(out) == (3, [])
    write({"TP": "是真误报", "误报": "不是", "已知问题": ""})
    judged, problems = sheet.check(out)
    assert judged == 1 and len(problems) == 2


def test_the_quote_is_looked_up_at_the_named_place():
    docs = {"tara": {}, "functional_specification": "a b\nc d", "item_definition": {
        "x": [{"component_id": "C1", "locked": False, "note": "false"},
              {"component_id": "C2", "locked": False}]}}
    e = {"document": "item_definition", "object_id": "C2", "field": "locked", "quote": "false"}
    assert "`x[1].locked`" in sheet.where(e, docs)
    assert "a b c d" in sheet.where({"document": "functional_specification", "quote": "b c"}, docs)
    assert "没有" in sheet.where({**e, "quote": "zzz"}, docs)
