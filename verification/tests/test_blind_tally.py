"""Counts by reason after the blind reading (experiments/blind/tally.py)."""

import csv

import pytest

from test_blind_sheet import runs, sheet  # noqa: F401  (runs is a fixture)

import tally  # noqa: E402  (test_blind_sheet adds the path)


def judge(out, answers):
    with (out / "judgments.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    with (out / "judgments.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, sheet.COLUMNS)
        w.writeheader()
        w.writerows({**r, "判定": answers[r["类型"]]} for r in rows)


def test_counts_by_reason_stand_next_to_those_of_the_evaluation(runs, tmp_path):  # noqa: F811
    out = tmp_path / "out"
    sheet.build(runs, out)
    judge(out, {"TP": "理由正确", "误报": "不是", "已知问题": "是真误报"})
    x1, x2 = tally.build(out).values()
    assert (x1["l_recall"]["all"]["evaluation"], x1["l_recall"]["all"]["by_reason"]) == (1, 1)
    assert x1["fp"] == [0, 2] and x1["known_issue"]["real_false_positives"] == 2
    assert x2["fp"] == [1, 0] and x2["fp_per_case"] == [0.333, 0.0]
    judge(out, {"TP": "理由错", "误报": "是真误报", "已知问题": "不是"})
    x1, x2 = tally.build(out).values()
    assert x1["l_recall"]["all"]["by_reason"] == 0 and x1["tp"] == [1, 0]
    assert x1["fp"] == [0, 0] and x2["fp"] == [1, 1]


def test_the_key_stays_closed_while_an_item_is_open(runs, tmp_path):  # noqa: F811
    out = tmp_path / "out"
    sheet.build(runs, out)
    (out / "key.json").unlink()  # reading it would be another error
    with pytest.raises(tally.TallyError, match="not complete"):
        tally.build(out)
