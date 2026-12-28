"""The blind reading of step 11: a sheet without sources, and its key.

    python verification/experiments/blind/sheet.py build --out DIR \
        --run CONFIG=DATASET=SPLIT=RUN [--run ...]
    python verification/experiments/blind/sheet.py check --out DIR

build reads the evaluated runs (hybrid runs, rules + LLM part) and takes every
L-tier true positive, every false positive and every known-issue finding.
Equal findings on equal objects become one item. DIR gets:

    sheet.md        what the author reads, in random order, without a source
    judgments.csv   what the author fills in
    documents/      the item definitions and specifications, by hash
    key.json        item -> configuration, set, case. Not to be opened before
                    all judgments are final; its SHA-256 is committed first.

Only totals are printed, never by configuration. check reads judgments.csv only.
The text of the sheet is Chinese, for the author; findings and documents are as
they are.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import secrets
import shutil
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFICATION = HERE.parents[1]
sys.path[:0] = [str(HERE.parent / "decomposed"), str(VERIFICATION / "src")]

from report_d import default_table_path, evaluate, load_table  # noqa: E402

from tara_verification.review.llm.units import walk  # noqa: E402

TYPES = {"tp": "TP", "fp": "误报", "known_issue": "已知问题"}
ANSWERS = {"TP": ("理由正确", "理由错"), "误报": ("是真误报", "不是"),
           "已知问题": ("是真误报", "不是")}
QUESTIONS = {
    "TP": "finding 的理由是否就是标注的缺陷？填「理由正确」或「理由错」。",
    "误报": "这条 finding 是不是真的误报？填「是真误报」，或「不是」（它说的问题成立）。",
    "已知问题": "finding 的理由是不是下面说明的已知问题？理由是该问题，填「不是」；理由不是该问题，"
                "填「是真误报」（如果它说的是另一个成立的问题，请写在备注里）。"}
COLUMNS = ("编号", "类型", "位置", "判定", "备注")
FORBIDDEN = ("gemma", "qwen", "reviewer", "llm_", "hybrid")


class SheetError(Exception):
    pass


def _json(path: Path):
    return json.loads(Path(path).read_text("utf-8"))


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def object_text(tara: dict, scenario_id: str | None, object_id: str) -> str:
    """The object a finding names, with what stands above it, as JSON."""
    def dump(x):
        return json.dumps(x, indent=2, ensure_ascii=False)

    if object_id == "tara_metadata":
        return dump(tara.get("tara_metadata"))
    for s in tara["threat_scenarios_and_attack_trees"]:
        if scenario_id and s["threat_scenario_id"] != scenario_id:
            continue
        for node, above in walk(s.get("attack_tree")):
            if node["node_id"] == object_id:
                path = [{k: n.get(k) for k in ("node_id", "title")} for n in above]
                own = {k: v for k, v in node.items() if k != "children"}
                kids = [{k: n.get(k) for k in ("node_id", "title")}
                        for n in node.get("children") or []]
                return dump({"above": path, "object": own, **({"children": kids} if kids else {})})
        treatment = s.get("proposed_risk_treatment") or {}
        goals = treatment.get("cybersecurity_goals") or []
        for r in treatment.get("cybersecurity_requirements") or []:
            if r["requirement_id"] == object_id:
                return dump({"goals_of_the_scenario": goals, "object": r})
        for g in goals:
            if g["goal_id"] == object_id:
                return dump({"object": g})
        if s["threat_scenario_id"] == object_id:
            return dump({k: v for k, v in s.items() if k != "attack_tree"})
    return "(该 ID 在 TARA 中不存在)"


def leaves(node, path: str = "", ids: frozenset = frozenset()):
    """(path, text, IDs of the objects around it) of every value."""
    if isinstance(node, dict):
        ids = ids | {v for k, v in node.items() if k.endswith("_id") and isinstance(v, str)}
        for k, v in node.items():
            yield from leaves(v, f"{path}.{k}" if path else k, ids)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from leaves(v, f"{path}[{i}]", ids)
    elif node is not None:
        yield path, str(node).lower() if isinstance(node, bool) else str(node), ids


def where(entry: dict, docs: dict) -> str:
    """The place of a quote in its document, the named object and field first. The
    same search for every finding: the results of the runs' own evidence checks
    would show the source."""
    quote, document = " ".join(entry["quote"].split()), entry["document"]
    if document not in docs:
        return "没有这个文件"
    if document == "functional_specification":
        text = " ".join(docs[document].split())
        i = text.find(quote)
        if i < 0:
            return "原文中没有逐字找到"
        return f"原文上下文：…{text[max(0, i - 200):i + len(quote) + 200]}…"
    hits = [(p, t, ids) for p, t, ids in leaves(docs[document]) if quote in " ".join(t.split())]
    if not hits:
        return "原文中没有逐字找到"
    field = entry.get("field") or ""
    path, text, ids = min(hits, key=lambda h: (entry.get("object_id") not in h[2],
                                               field not in h[0], len(h[1])))
    more = f"（共 {len(hits)} 处，只列一处）" if len(hits) > 1 else ""
    other = "" if field in path else "，和 finding 写的字段不同"
    return f"原文 `{path}`{more}{other}：{text if len(text) < 900 else text[:900] + '…'}"


def evidence_lines(evidence: list[dict], docs: dict) -> list[str]:
    out = []
    for e in evidence:
        place = " ".join(f"`{e[k]}`" for k in ("document", "object_id", "field") if e.get(k))
        if e.get("quote"):
            out += [f"- {place}：「{e['quote']}」", f"  - {where(e, docs)}"]
        else:
            out.append(f"- {place}：（{e.get('relation')}，没有引文）")
    return out or ["- （没有证据）"]


def documents(case_dir: Path) -> dict:
    return {"tara": _json(case_dir / "tara.json"),
            "item_definition": _json(case_dir / "item-definition.json"),
            "functional_specification":
                (case_dir / "functional-specification.txt").read_text("utf-8")}


def label_lines(defect: dict, docs: dict) -> list[str]:
    loc = defect["location"]
    return [f"标注的缺陷：**{defect['category']}**，位置 `{loc['object_id']}` `{loc['field']}`",
            "", *evidence_lines(defect["evidence"], docs)]


def collect(runs: list[tuple[str, Path, str, Path]]) -> dict[str, dict]:
    """Distinct items by content hash; each with its sources."""
    raw = _json(default_table_path())
    table, items = load_table(default_table_path()), {}
    issues = {base: entry for base, entry in raw.get("baselines", raw).items()
              if isinstance(entry, dict)}
    for config, dataset, split, run in runs:
        # The recorded split path is the one on Minerva for T2, so compare the cases.
        cases = [{d.name for d in (root / "cases").iterdir()} for root in (run, dataset / split)]
        if cases[0] != cases[1]:
            raise SheetError(f"{run} did not review {dataset / split}")
        for row in evaluate(dataset / "labels", run, None, table)["findings"]:
            if row["outcome"] not in TYPES:
                continue
            cid = row["case_id"]
            label = _json(dataset / "labels" / f"{cid}.json")
            defects = {d["defect_id"]: d for d in label["defects"]}
            if row["outcome"] == "tp" and defects[row["defect_id"]]["tier"] != "L":
                continue
            finding = _json(run / "cases" / cid / "findings.json")["findings"][row["index"]]
            if finding["claim"] != row["claim"]:
                raise SheetError("the evaluation and the run differ")
            case_dir = dataset / split / "cases" / cid
            docs, loc = documents(case_dir), finding["location"]
            kind = TYPES[row["outcome"]]
            context = []
            defect = defects.get(row["defect_id"] or row["location_only_defect"])
            if kind == "已知问题":
                notes = [d["note"] for d in issues[label["base"]["tara_sha256"]]["known_defects"]
                         if d["code"] == row["known_issue"] and loc["object_id"] in d["object_ids"]]
                context = [f"已知问题 {row['known_issue']}：{n}" for n in notes]
                if not context:
                    raise SheetError("a known issue without a note")
            elif defect:
                context = label_lines(defect, docs)
            elif kind == "误报":
                context = ["这个位置没有标注缺陷。"]
            obj = object_text(docs["tara"], loc.get("scenario_id"), loc["object_id"])
            names = [_sha(docs["functional_specification"])[:8],
                     _sha(json.dumps(docs["item_definition"], sort_keys=True))[:8]]
            body = {"kind": kind, "location": loc, "category": finding["category"],
                    "claim": finding["claim"], "evidence": finding["evidence"], "object": obj,
                    "context": context, "documents": names}
            item = items.setdefault(_sha(json.dumps(body, sort_keys=True)), {
                **body, "lines": evidence_lines(finding["evidence"], docs), "sources": [],
                "case_dirs": []})
            item["sources"].append({"config": config, "dataset": str(dataset), "split": split,
                                    "case_id": cid, "index": row["index"]})
            item["case_dirs"].append(case_dir)
    return items


def render(number: str, item: dict, case_dir: Path) -> str:
    loc = item["location"]
    spec, definition = item["documents"]
    return "\n".join([
        f"## {number} · {item['kind']}", "",
        f"**问题**：{QUESTIONS[item['kind']]}", "",
        f"**finding**：{item['category']}，`{loc.get('scenario_id')}` `{loc['object_id']}` "
        f"`{loc.get('field')}`", "", f"> {item['claim']}", "",
        "**finding 的证据**", "", *item["lines"], "",
        "**对照**", "", *item["context"], "",
        "**被审的 TARA 原文**", "", "```json", item["object"], "```", "",
        f"完整文件：`documents/specification-{spec}.txt`，`documents/item-{definition}.json`，"
        f"TARA `{case_dir / 'tara.json'}`", "", "---", ""])


def build(runs: list[tuple[str, Path, str, Path]], out: Path) -> dict:
    if out.exists():
        raise SheetError(f"{out} exists; a sheet is built once")
    items = list(collect(runs).values())
    seed = secrets.randbits(128)  # only in the key, so the order cannot be redone from here
    rng = random.Random(seed)
    items.sort(key=lambda i: json.dumps([i["claim"], i["object"], i["evidence"]]))
    rng.shuffle(items)
    key, parts, rows = [], [], []
    for n, item in enumerate(items, 1):
        number, case_dir = f"{n:03d}", rng.choice(item["case_dirs"])
        parts.append(render(number, item, case_dir))
        rows.append((number, item["kind"],
                     f"{item['location']['object_id']} {item['location'].get('field')}", "", ""))
        key.append({"item": number, "kind": item["kind"], "sources": item["sources"]})
    counts = Counter(i["kind"] for i in items)
    head = ["# 盲审核对表", "", f"共 {len(items)} 条：" + "，".join(
        f"{k} {counts[k]}" for k in ANSWERS), "",
        "判定写在 `judgments.csv` 里。全部判完之前请不要打开 `key.json`。", "", "---", ""]
    text = "\n".join(head) + "\n" + "\n".join(parts)
    own = text.lower()
    names = [w for w in (*FORBIDDEN, *(str(r[3].name).lower() for r in runs)) if w in own]
    if names:
        raise SheetError(f"the sheet would name a source ({len(names)} words)")
    (out / "documents").mkdir(parents=True)
    for item in items:
        spec, definition = item["documents"]
        shutil.copyfile(item["case_dirs"][0] / "functional-specification.txt",
                        out / "documents" / f"specification-{spec}.txt")
        shutil.copyfile(item["case_dirs"][0] / "item-definition.json",
                        out / "documents" / f"item-{definition}.json")
    (out / "sheet.md").write_text(text, "utf-8")
    with (out / "judgments.csv").open("w", encoding="utf-8-sig", newline="") as f:
        csv.writer(f).writerows([COLUMNS, *rows])
    (out / "key.json").write_text(json.dumps(
        {"seed": seed, "runs": [[c, str(d), s, str(r)] for c, d, s, r in runs], "items": key},
        indent=1, ensure_ascii=False) + "\n", "utf-8")
    return {"items": len(items), "by_type": {k: counts[k] for k in ANSWERS},
            "findings": sum(len(i["sources"]) for i in items),
            "characters": len(text),
            "sha256": {n: hashlib.sha256((out / n).read_bytes()).hexdigest()
                       for n in ("key.json", "sheet.md")}}


def check(out: Path) -> tuple[int, list[str]]:
    """(judged items, problems) of judgments.csv. The key is not read."""
    with (out / "judgments.csv").open(encoding="utf-8-sig", newline="") as f:
        first = f.readline()
        f.seek(0)
        rows = list(csv.DictReader(f, delimiter=";" if first.count(";") > first.count(",") else ","))
    numbers = [line[3:6] for line in (out / "sheet.md").read_text("utf-8").splitlines()
               if line.startswith("## ")]
    problems, judged = [], 0
    if [r["编号"].zfill(3) for r in rows] != numbers and \
            sorted(r["编号"].zfill(3) for r in rows) != numbers:
        problems.append("the items differ from the sheet")
    for r in rows:
        answer = r["判定"].strip()
        if not answer:
            continue
        if answer in ANSWERS.get(r["类型"], ()):
            judged += 1
        else:
            problems.append(f"{r['编号']}: {answer!r} is not one of {ANSWERS.get(r['类型'])}")
    return judged, problems + ([f"{len(rows) - judged} items are open"] if judged < len(rows) else [])


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", required=True, type=Path)
    b.add_argument("--run", required=True, action="append", metavar="CONFIG=DATASET=SPLIT=RUN")
    c = sub.add_parser("check")
    c.add_argument("--out", required=True, type=Path)
    a = p.parse_args(argv)
    try:
        if a.command == "build":
            runs = [(c, Path(d), s, Path(r)) for c, d, s, r in (x.split("=") for x in a.run)]
            print(json.dumps(build(runs, a.out), indent=1, ensure_ascii=False))
            return 0
        judged, problems = check(a.out)
    except Exception as exc:  # the message of another error could hold case content
        known = isinstance(exc, SheetError)
        print(f"error: {exc if known else type(exc).__name__}", file=sys.stderr)
        return 2
    print(f"{judged} judged")
    print("\n".join(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
