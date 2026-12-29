"""The facts next to the blind sheet (experiments/blind/facts.py), on v1 dev cases."""

import json

import pytest

from test_blind_sheet import finding, runs, sheet  # noqa: F401  (runs is a fixture)

import facts  # noqa: E402  (test_blind_sheet adds the path)


@pytest.fixture
def out(runs, tmp_path):  # noqa: F811
    out = tmp_path / "out"
    sheet.build(runs, out)
    return out


def test_one_section_per_item_and_the_key_is_not_read(out, tmp_path, capsys):
    (out / "key.json").write_text("not JSON")
    (out / "judgments.csv").unlink()
    assert facts.main(["--out", str(out), "--root", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["items"] == 3
    text = (out / "facts.md").read_text("utf-8")
    numbers = [x["number"] for x in facts.parse_sheet((out / "sheet.md").read_text("utf-8"))]
    assert [line[3:6] for line in text.splitlines() if line.startswith("## ")] == numbers
    assert text.count("### 5. ") == 3 and text.count("不是 TP 条目。") == 2
    assert not any(w in text for w in ("X1", "X2", "qwen", "run-x", "cases/c-"))
    # The quote of the label, with its place in the item definition.
    assert "physical_access.required_access`" in text


def test_a_sheet_that_cannot_be_parsed_is_an_error(out, tmp_path, capsys):
    path = out / "sheet.md"
    path.write_text(path.read_text("utf-8").replace("**对照**", "", 1), "utf-8")
    assert facts.main(["--out", str(out), "--root", str(tmp_path)]) == 2
    assert not (out / "facts.md").exists()
    assert "cannot be parsed" in capsys.readouterr().err


def test_evidence_with_line_breaks_and_without_a_quote():
    docs = {"tara": {}, "item_definition": {}, "functional_specification": "x"}
    lines = sheet.evidence_lines([
        {"document": "functional_specification", "quote": "a\nb"},
        {"document": "tara", "object_id": "A", "field": "f", "relation": "absent"},
        {"document": "tara", "object_id": "A", "field": "g", "quote": "c"}], docs)
    parsed = facts.parse_evidence("\n".join(lines), "001")
    assert [e["quote"] for e in parsed] == ["a\nb", None, "c"]
    assert parsed[2]["place"] == ["tara", "A", "g"]
    assert facts.parse_evidence("- （没有证据）", "001") == []


def test_paths_with_and_without_indices():
    doc = {"components": [{"component_id": "C1", "sw": [{"v": "1"}, {"v": "2"}], "p": {"q": 3}}]}
    assert facts.resolve(doc, "C1", "sw[1].v") == [("components[0].sw[1].v", "2")]
    assert facts.resolve(doc, "C1", "sw.0.v") == [("components[0].sw[0].v", "1")]
    assert len(facts.resolve(doc, "C1", "sw.v")) == 2
    assert facts.resolve(doc, "C1", "q") == []
    assert facts.resolve(doc, "C1", "q", deep=True) == [("components[0].p.q", 3)]
    row = {"traceability_and_risk_summary": [{"threat_scenario_id": "T", "risk": 4}]}
    assert facts.resolve(row, "T", "traceability_and_risk_summary.risk") == [
        ("traceability_and_risk_summary[0].risk", 4)]


def test_keywords_of_a_claim():
    words, digits = facts.keywords(
        "COMP-BPSU (CSR-BRK-02.1) runs v1.0.4 at 1 kHz with ID 0x080; CVE-2021-1234 and score 7, "
        "15 in total, says 'the driver's seat' and \"no lock\".")
    assert dict((w, k) for k, w in words) == {
        "CVE-2021-1234": "CVE", "COMP-BPSU": "ID", "CSR-BRK-02.1": "ID", "0x080": "数值",
        "1 kHz": "数值", "v1.0.4": "版本号", "15": "数值",
        "the driver's seat": "引号内短语", "no lock": "引号内短语"}
    assert digits == ["7"]


def test_words_have_a_sentence_of_context_or_are_not_found():
    texts = {"item_definition": facts.json_text({"a": {"rate": "1kHz"}, "b": "next"}),
             "functional_specification": facts.spec_text(
                 "One.\nTwo runs at\n1 kHz. Three.\n\n- Four")}
    lines = facts.word_facts("It runs at 1 kHz, 'rate', and 20 ms.", texts)
    text = "\n".join(lines)
    assert "命中（`a.rate`）：1kHz" in text and "后一句（`b`）：next" in text
    assert "前一句（第 1 行起）：One." in text and "后一句（第 1 行起）：Three." in text
    assert text.count("未找到") == 3  # 'rate' in the specification, 20 ms in both


def test_numbering_and_table_rows_of_the_specification():
    text = facts.spec_text("2.1. FUNC: Sensing\n-----\n1. Read: It reads. It\n   sends.\n\n"
                           "A | B\n---|---\nC | D\n")
    assert text.sentences == ["2.1. FUNC: Sensing", "1. Read: It reads.", "It sends.", "A | B", "C | D"]


def test_scores_that_differ_from_the_table_are_marked():
    node = {"node_id": "N", "attack_potential": {
        "elapsed_time": {"label": "<=1w", "score": 4}, "equipment": {"label": "Standard", "score": 0},
        "knowledge_of_item": {"label": "Other", "score": 1}}}
    tara = {"tara_metadata": {"methodology": {"attack_potential_parameters": {
        "elapsed_time": {"<=1w": 1}, "equipment": {"Standard": 0}, "knowledge_of_item": {}}}},
        "threat_scenarios_and_attack_trees": [{"threat_scenario_id": "T", "attack_tree": node}]}
    item = {"claim": "The elapsed time.", "object": "N", "field": "x", "scenario": "T",
            "evidence": [], "label": None}
    lines = facts.potential_facts(item, tara)
    assert "| N | elapsed_time | <=1w | 4 | 1 | **不一致** |" in lines
    assert "| N | equipment | Standard | 0 | 0 |  |" in lines
    assert "| N | knowledge_of_item | Other | 1 | （无） | 表中没有这个 label |" in lines
    assert facts.potential_facts({**item, "claim": "No."}, tara) == ["不涉及 attack_potential 或方法论表。"]


def test_a_quote_is_shown_at_its_place_or_elsewhere_or_not_found():
    docs = {"tara": {}, "item_definition": {"x": [
        {"component_id": "C1", "locked": False}, {"component_id": "C2", "locked": False}]}}
    texts = {k: facts.json_text(v) for k, v in docs.items()}

    def lines(quote, name="locked"):
        e = {"place": ["item_definition", "C2", name], "quote": quote}
        return "\n".join(facts.quote_facts([e], docs, texts, facts.Counter()))

    assert "- `x[1].locked`" in lines("false") and "- `x[0].locked`" not in lines("false")
    assert "其他位置" in lines("false", "other") and "- `x[0].locked`" in lines("false", "other")
    assert "跨多个值" in lines('"component_id": "C2", "locked": false')
    assert "未逐字找到" in lines("zzz")
