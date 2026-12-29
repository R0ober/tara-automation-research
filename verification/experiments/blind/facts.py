"""Facts about the items of the blind sheet, without any judgment.

    python verification/experiments/blind/facts.py --out DIR [--root VERIFICATION]

Reads DIR/sheet.md, DIR/documents/ and the TARA files that the sheet names, and
writes DIR/facts.md with one section per item. It never opens key.json or
judgments.csv. Lookups only: field values, scores next to the tables, and the
places of words and quotes in the documents. Only totals are printed.
The text is Chinese, for the author; findings and documents are as they are.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "src")]

from tara_verification.review.evidence import SUMMARY_KEY  # noqa: E402
from tara_verification.review.evidence_v2 import parse_path  # noqa: E402
from tara_verification.review.llm.units import FACTORS, walk  # noqa: E402

NAMES = {"tara": "TARA", "item_definition": "item definition",
         "functional_specification": "功能规格"}
MAX_PLACES = 20  # for a quote that is not at its named place
MAX_VALUE = 3000

HEAD = """# 盲审辅助：客观事实

共 {n} 条，编号和 `sheet.md` 一致。本文件由 `experiments/blind/facts.py` 生成，只做查找，不含判定。

查找规则：

- 字段：finding 的位置和证据按路径解析（含列表下标）。claim 中的字段名是含下划线、点或下标的词，或引号内的词，
  并且是 TARA 或 item definition 里存在的键；只在 finding 所指对象和 claim 提到 ID 的对象里解析。
- 关键词：自动从 claim 提取，不分大小写，按完整词匹配，可能有遗漏。没有单位的一位数不搜索，只列出。
  「未找到」只表示这个写法没有出现，文件可能用别的写法。
- 上下文：前后各一句。JSON 中一个值只有一句时，取相邻的值。
- 引文：先在所写的对象和字段里找；不在那里时列出其他位置（最多 {places} 处）。

---
"""


class FactsError(Exception):
    pass


# --- the sheet ---------------------------------------------------------------

SECTION = re.compile(
    r"## (?P<number>\d+) · (?P<kind>\S+)\n\n\*\*问题\*\*：[^\n]*\n\n"
    r"\*\*finding\*\*：(?P<category>[^\n，]*)，`(?P<scenario>[^`\n]*)` `(?P<object>[^`\n]*)` "
    r"`(?P<field>[^`\n]*)`\n\n> (?P<claim>.*?)\n\n\*\*finding 的证据\*\*\n\n(?P<evidence>.*?)"
    r"\n\n\*\*对照\*\*\n\n(?P<context>.*?)\n\n\*\*被审的 TARA 原文\*\*\n\n.*"
    r"\n完整文件：`documents/(?P<spec>[^`]+)`，`documents/(?P<item>[^`]+)`，"
    r"TARA `(?P<tara>[^`]+)`\n\n---\s*", re.S)
EVIDENCE = re.compile(
    r"- (?P<place>`[^`\n]*`(?: `[^`\n]*`)*)：(?:「(?P<quote>.*?)」\n  - .*?|（[^\n]*没有引文）)"
    r"(?:\n(?=- `)|\Z)", re.S)


def parse_evidence(text: str, number: str) -> list[dict]:
    if text.strip() == "- （没有证据）":
        return []
    out, end = [], 0
    while end < len(text):
        m = EVIDENCE.match(text, end)
        if not m:
            raise FactsError(f"item {number}: the evidence cannot be parsed")
        out.append({"place": re.findall(r"`([^`]*)`", m["place"]), "quote": m["quote"]})
        end = m.end()
    return out


def parse_sheet(text: str) -> list[dict]:
    items = []
    for part in re.split(r"(?m)^(?=## \d+ · )", text)[1:]:
        m = SECTION.fullmatch(part)
        if not m:
            raise FactsError(f"section {len(items) + 1} of the sheet cannot be parsed")
        item = m.groupdict()
        item["evidence"] = parse_evidence(item["evidence"], item["number"])
        item["label"] = None
        if item["kind"] == "TP":
            head, _, rest = item["context"].partition("\n\n")
            if not head.startswith("标注的缺陷："):
                raise FactsError(f"item {item['number']}: no label")
            item["label"] = {"head": head, "evidence": parse_evidence(rest, item["number"])}
        items.append(item)
    m = re.search(r"共 (\d+) 条", text)
    if not m or int(m[1]) != len(items) or len({i["number"] for i in items}) != len(items):
        raise FactsError("the number of sections is not the number of items")
    return items


# --- documents as a sequence of sentences ------------------------------------

SENTENCE = re.compile(r"(?<=[.!?;])\s+(?=[A-Z0-9\"'(\[])")
NUMBERING = re.compile(r"\d+(?:\.\d+)*\.")  # "2.1." of a heading or a list is no sentence
BLOCK = re.compile(r"\s*(?:[-*]\s|\d+\.\s|\d+\.\d+\.?\s|[\w &]+:\s{2,})")
RULE = re.compile(r"[=|\s-]{5,}")


def split_sentences(text: str) -> list[str]:
    first, *rest = SENTENCE.split(" ".join(text.split()))
    if rest and NUMBERING.fullmatch(first):
        return [f"{first} {rest[0]}", *rest[1:]]
    return [first, *rest]


@dataclass
class Text:
    """Sentences with their places, joined for the search. Matches cannot cross
    two values of a JSON document."""
    places: list[str] = field(default_factory=list)
    sentences: list[str] = field(default_factory=list)
    keys: list[tuple[str, int]] = field(default_factory=list)  # (JSON key, sentence)
    raw: str = ""
    joined: str = ""
    starts: list[int] = field(default_factory=list)

    def add(self, place: str, text: str, apart: bool) -> None:
        for s in split_sentences(text):
            self.joined += ("\0" if apart else " ") if self.sentences else ""
            apart = False
            self.starts.append(len(self.joined))
            self.joined += s
            self.places.append(place)
            self.sentences.append(s)

    def span(self, start: int, end: int) -> tuple[int, int]:
        return bisect_right(self.starts, start) - 1, bisect_right(self.starts, max(start, end - 1)) - 1

    def find(self, pattern: str, flags: int = 0) -> list[tuple[int, int]]:
        """Distinct (first, last) sentence of every match."""
        return list(dict.fromkeys(self.span(*m.span())
                                  for m in re.finditer(pattern, self.joined, flags)))

    def context(self, first: int, last: int) -> list[str]:
        out = []
        for i in range(max(0, first - 1), min(len(self.sentences), last + 2)):
            name = "命中" if first <= i <= last else "前一句" if i < first else "后一句"
            out.append(f"  - {name}（{self.places[i]}）：{self.sentences[i]}")
        return out


def spec_text(text: str) -> Text:
    out = Text(raw=" ".join(text.split()))
    block, start = [], 0

    def flush():
        if block:
            out.add(f"第 {start} 行起", " ".join(block), False)
            block.clear()

    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or RULE.fullmatch(line):
            flush()
            continue
        if BLOCK.match(line) or "|" in line:  # a table row is a block of its own
            flush()
        if not block:
            start = n
        block.append(line.strip())
    flush()
    return out


def value_text(value) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def own_id(x: dict) -> str | None:
    key = next((k for k in x if k.endswith("_id")), None)
    return x[key] if key and isinstance(x[key], str) else None


def json_text(doc) -> Text:
    out = Text(raw=" ".join(json.dumps(doc, ensure_ascii=False, indent=1).split()))
    pending: list[str] = []  # keys of containers: they stand before their first value

    def visit(x, path: str, owner: str | None):
        if isinstance(x, dict):
            owner = own_id(x) or owner
            for k, v in x.items():
                pending.append(k)
                visit(v, f"{path}.{k}" if path else k, owner)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                visit(v, f"{path}[{i}]", owner)
        else:
            out.keys += [(k, len(out.sentences)) for k in pending]
            pending.clear()
            out.add(f"`{path}`" + (f"，{owner}" if owner else ""), value_text(x), True)

    visit(doc, "", None)
    return out


# --- fields ------------------------------------------------------------------

def find_objects(doc, object_id: str):
    """(path, object) as in review/evidence.py, with the full path."""
    if isinstance(doc, dict) and object_id in doc:
        yield object_id, doc[object_id]

    def visit(x, path):
        if isinstance(x, dict):
            if own_id(x) == object_id:
                yield path, x
            for k, v in x.items():
                yield from visit(v, f"{path}.{k}" if path else k)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                yield from visit(v, f"{path}[{i}]")

    yield from visit(doc, "")


def step(node, path: list, at: str):
    """(full path, value) of every match of a parsed path below node."""
    if not path:
        yield at, node
    elif isinstance(node, list):
        if isinstance(path[0], int) or path[0].isdigit():
            if int(path[0]) < len(node):
                yield from step(node[int(path[0])], path[1:], f"{at}[{int(path[0])}]")
        else:
            for i, v in enumerate(node):
                yield from step(v, path, f"{at}[{i}]")
    elif isinstance(node, dict):
        for n in range(len(path), 0, -1):  # a key can contain a dot
            if all(isinstance(p, str) for p in path[:n]) and ".".join(path[:n]) in node:
                key = ".".join(path[:n])
                yield from step(node[key], path[n:], f"{at}.{key}" if at else key)
                return


def below(node, path: list, at: str):
    """Matches of path anywhere inside the object, not in the nodes under it."""
    hits = list(step(node, path, at)) if isinstance(node, dict) else []
    if hits:
        yield from hits
    elif isinstance(node, dict):
        for k, v in node.items():
            if k != "children":
                yield from below(v, path, f"{at}.{k}" if at else k)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from below(v, path, f"{at}[{i}]")


def resolve(doc, object_id: str | None, name: str | None, deep: bool = False):
    """(full path, value) of the field in the objects with this ID."""
    path = parse_path(name) if name else None
    if path and path[0] == SUMMARY_KEY and isinstance(doc, dict):
        rest, rows = path[1:], doc.get(SUMMARY_KEY) or []
        if rest and (isinstance(rest[0], int) or rest[0].isdigit()):
            return list(step(rows, rest, SUMMARY_KEY))
        return [h for i, r in enumerate(rows) if r.get("threat_scenario_id") == object_id
                for h in step(r, rest, f"{SUMMARY_KEY}[{i}]")]
    objects = list(find_objects(doc, object_id)) if object_id else []
    if name is None:
        return objects
    if path is None:
        return []
    return [h for at, x in objects for h in (below if deep else step)(x, path, at)]


def shown(value) -> str:
    text = value_text(value)
    return text if len(text) <= MAX_VALUE else f"{text[:MAX_VALUE]}…（截断，共 {len(text)} 字符）"


def all_keys(x) -> set[str]:
    if isinstance(x, dict):
        return set(x).union(*map(all_keys, x.values()))
    return set().union(*map(all_keys, x)) if isinstance(x, list) else set()


QUOTED = re.compile(r"`([^`\n]+)`|\"([^\"]+)\"|“([^”]+)”|‘([^’]+)’|「([^」]+)」"
                    r"|(?<!\w)'(.+?)'(?!\w)", re.S)
FIELD = re.compile(r"(?<![\w.\-])[A-Za-z_]\w*(?:\[\d+\]|\.\w+)*")
ID = re.compile(r"(?<![\w-])[A-Z][A-Z0-9]*(?:-[A-Z0-9]+(?:\.\d+)*)+(?![\w-])")


def quoted(claim: str) -> list[str]:
    return [next(g for g in m.groups() if g) for m in QUOTED.finditer(claim)]


def claim_fields(claim: str, keys: set[str]) -> list[str]:
    plain = {q.strip() for q in quoted(claim)}
    out = []
    for m in FIELD.finditer(claim):
        name = m[0]
        parts = [p for p in parse_path(name) or [] if isinstance(p, str) and not p.isdigit()]
        if parts and all(p in keys for p in parts) and \
                (re.search(r"[_.\[]", name) or name in plain):
            out.append(name)
    return list(dict.fromkeys(out))


def split_place(place: list[str], docs: dict) -> tuple[str, str | None, str | None]:
    """document, object_id, field; the sheet leaves out what a finding left out."""
    document, *rest = place
    if len(rest) == 1:
        known = document in docs and any(True for _ in find_objects(docs[document], rest[0]))
        rest = [rest[0], None] if known else [None, rest[0]]
    return document, *(rest or [None, None])


def field_facts(item: dict, docs: dict) -> list[str]:
    out, seen = [], set()

    def show(source: str, document: str, object_id, name, deep=False) -> bool:
        hits = resolve(docs[document], object_id, name, deep)
        for path, value in hits:
            if (document, path) not in seen:
                seen.add((document, path))
                out.append(f"- {source}，{NAMES[document]} `{path}`：{shown(value)}")
        return bool(hits)

    missing = "（路径无法解析到值）"
    place = (item["object"], None if item["field"] == "None" else item["field"])
    if not show("finding 的位置", "tara", *place):
        out.append(f"- finding 的位置，TARA `{place[0]}` `{place[1]}`{missing}")
    for e in item["evidence"]:
        document, object_id, name = split_place(e["place"], docs)
        if document in docs and not show("证据", document, object_id, name):
            out.append(f"- 证据，{NAMES[document]} `{object_id}` `{name}`{missing}")
    ids = list(dict.fromkeys([item["object"], *ID.findall(item["claim"])]))
    for name in claim_fields(item["claim"], all_keys(docs["tara"]) | all_keys(docs["item_definition"])):
        top = parse_path(name)[0]
        found = False
        for document in docs:
            if top in docs[document] and top != SUMMARY_KEY:  # a path from the top
                hits = list(step(docs[document], parse_path(name), ""))
                for path, value in hits:
                    if (document, path) not in seen:
                        seen.add((document, path))
                        out.append(f"- claim 提到 `{name}`，{NAMES[document]} `{path}`：{shown(value)}")
                found |= bool(hits)
            for object_id in ids:
                found |= show(f"claim 提到 `{name}`", document, object_id, name, True)
        if not found:
            out.append(f"- claim 提到 `{name}`：在 {'、'.join(ids)} 中没有这个字段")
    return out


# --- attack potential --------------------------------------------------------

POTENTIAL = re.compile("|".join([
    "attack[_ ]potential", "methodology", "feasibility_mapping", "risk_matrix", "total_score",
    "feasibility_rating", *(f.replace("_", "[_ ]") for f in FACTORS)]), re.I)


def potential_facts(item: dict, tara: dict) -> list[str]:
    parts = [item["claim"], item["object"], item["field"],
             *(" ".join([*e["place"], e["quote"] or ""]) for e in item["evidence"])]
    if item["label"]:
        parts += [item["label"]["head"],
                  *(" ".join([*e["place"], e["quote"] or ""]) for e in item["label"]["evidence"])]
    if not any(POTENTIAL.search(p) for p in parts):
        return ["不涉及 attack_potential 或方法论表。"]
    scenarios = tara["threat_scenarios_and_attack_trees"]
    chosen = [s for s in scenarios if s["threat_scenario_id"] == item["scenario"]] or \
        [s for s in scenarios if s["threat_scenario_id"] == item["object"]]
    out = [] if chosen else ["finding 没有写出存在的场景，下面列出全部场景。", ""]
    tables = ((tara.get("tara_metadata") or {}).get("methodology") or {}).get(
        "attack_potential_parameters") or {}

    def cell(v) -> str:
        return "（无）" if v is None else str(v).replace("|", "\\|")

    for s in chosen or scenarios:
        out += [f"场景 `{s['threat_scenario_id']}`：", "",
                "| 节点 | 因子 | label | score | 方法论表的分数 | 对照 |", "|---|---|---|---|---|---|"]
        for node, _ in walk(s.get("attack_tree")):
            potential = node.get("attack_potential")
            if not isinstance(potential, dict):
                out.append(f"| {node['node_id']} | （没有 attack_potential） | | | | |")
                continue
            for f in FACTORS:
                v = potential.get(f)
                label, score = (v.get("label"), v.get("score")) if isinstance(v, dict) else (None, v)
                table = (tables.get(f) or {}).get(label)
                note = ("无 label" if label is None else "表中没有这个 label" if table is None
                        else "" if score == table else "**不一致**")
                out.append(f"| {node['node_id']} | {f} | {cell(label)} | {cell(score)} "
                           f"| {cell(table)} | {note} |")
        out.append("")
    return out


# --- words of the claim ------------------------------------------------------

UNIT = (r"(?:%|percent|°C|km/h|m/s|[kKMG]?bps|[kKMG]bit/s|[kMG]?Hz|[KMG]i?B|bytes?|bits?|ms|µs|us"
        r"|seconds?|minutes?|min|hours?|h|days?|weeks?|months?|years?|mm|cm|km|meters?|kN|Nm|bar"
        r"|kV|mV|V|mA|A|kW|W|s|m|N|g|d|w)")
WORDS = [("CVE", re.compile(r"(?<![\w-])CVE-\d{4}-\d+(?!\w)", re.I)),
         ("ID", ID),
         ("数值", re.compile(r"(?<!\w)0x[0-9A-Fa-f]+(?!\w)")),
         ("数值", re.compile(rf"(?<![\w.\-])\d+(?:[.,]\d+)*[ -]?{UNIT}(?![\w/])")),
         ("版本号", re.compile(r"(?<![\w.\-])[vV]?\d+(?:\.\d+)+(?:-[\w.]*\w)?(?!\w)")),
         ("数值", re.compile(r"(?<![\w.\-])\d+(?:,\d{3})*(?![\w-])"))]


def keywords(claim: str) -> tuple[list[tuple[str, str]], list[str]]:
    """(type, word) to search, and the single digits that are not searched."""
    out, digits, rest = [], [], claim
    for kind, pattern in WORDS:
        for m in pattern.finditer(rest):
            (digits if len(m[0]) == 1 else out).append(m[0] if len(m[0]) == 1 else (kind, m[0]))
        rest = pattern.sub(lambda m: "\n" * len(m[0]), rest)
    for q in quoted(claim):
        for part in re.split(r"\.{3}|…", q):
            part = " ".join(part.split()).strip(" ,.;:")
            if len(part) > 1:
                out.append(("引号内短语", part))
    found = {}
    for kind, word in out:
        found.setdefault(word, kind)
    return [(k, w) for w, k in found.items()], list(dict.fromkeys(digits))


def word_pattern(kind: str, word: str) -> str:
    if kind == "数值" and (m := re.fullmatch(rf"([\d.,]+)[ -]?({UNIT})", word)):
        body = rf"{re.escape(m[1])}[ -]?{re.escape(m[2])}"
    elif kind == "版本号":
        body = "[vV]?" + re.escape(word.lstrip("vV"))
    else:
        body = re.escape(word)
    return rf"(?<![\w-])(?<!\d\.){body}(?![\w-]|\.\w)"


def word_facts(claim: str, texts: dict[str, Text]) -> list[str]:
    words, digits = keywords(claim)
    out = [] if words else ["claim 中没有提取到关键词。"]
    for kind, word in words:
        out += [f"**{kind}** `{word}`", ""]
        for name in ("item_definition", "functional_specification"):
            text = texts[name]
            hits = text.find(word_pattern(kind, word), re.I)
            hits += [(i, i) for k, i in text.keys if k.lower() == word.lower() and (i, i) not in hits]
            out.append(f"- {NAMES[name]}：" + (f"{len(hits)} 处" if hits else "未找到"))
            for n, hit in enumerate(sorted(hits), 1):
                out += [f"  - 第 {n} 处", *("  " + line for line in text.context(*hit))]
        out.append("")
    if digits:
        out.append(f"没有单位的一位数，未搜索：{'、'.join(digits)}")
    return out


# --- quotes ------------------------------------------------------------------

def quote_facts(evidence: list[dict], docs: dict, texts: dict[str, Text],
                count: Counter) -> list[str]:
    out = []
    for n, e in enumerate(evidence, 1):
        place = " ".join(f"`{p}`" for p in e["place"])
        if e["quote"] is None:
            out.append(f"{n}. {place}：没有引文")
            continue
        out += [f"{n}. {place}：「{e['quote']}」", ""]
        count["quotes"] += 1
        document, object_id, name = split_place(e["place"], docs)
        if document not in texts:
            out += ["- 没有这个文件", ""]
            continue
        text, quote = texts[document], " ".join(e["quote"].split())
        if not quote:
            out += ["- 引文为空", ""]
            continue
        hits = text.find(rf"(?<!\w){re.escape(quote)}(?!\w)")
        if not hits and (hits := text.find(re.escape(quote))):
            out.append("- 只作为更长的词的一部分出现")
        if hits and document in docs and object_id:
            paths = [p for p, _ in resolve(docs[document], object_id, name)]
            here = [h for h in hits if any(re.match(re.escape(f"`{p}") + r"[`.\[]",
                                                    text.places[h[0]]) for p in paths)]
            if here:
                hits = here
            else:
                out.append("- 不在所写的对象和字段里，其他位置：")
        for hit in hits[:MAX_PLACES]:
            out += [f"- {text.places[hit[0]]}", *text.context(*hit)]
        if len(hits) > MAX_PLACES:
            out.append(f"- 共 {len(hits)} 处，只列前 {MAX_PLACES} 处")
        if not hits:
            i = text.raw.find(quote)
            if i >= 0:
                out.append(f"- 跨多个值，文件文本：…{text.raw[max(0, i - 200):i + len(quote) + 200]}…")
            else:
                count["quotes_not_found"] += 1
                out.append("- 未逐字找到")
        out.append("")
    return out or ["没有证据。"]


# --- output ------------------------------------------------------------------

def section(item: dict, docs: dict, texts: dict[str, Text], count: Counter) -> str:
    out = [f"## {item['number']} · {item['kind']}", "",
           "### 1. 提到的字段的实际取值", "", *field_facts(item, docs), "",
           "### 2. 攻击潜力和方法论表", "", *potential_facts(item, docs["tara"]), "",
           "### 3. claim 中的关键词在文件中的位置", "", *word_facts(item["claim"], texts), "",
           "### 4. label 依据的原文", ""]
    out += [item["label"]["head"], "", *quote_facts(item["label"]["evidence"], docs, texts, count)] \
        if item["label"] else ["不是 TP 条目。"]
    out += ["", "### 5. finding 引用的原文", "",
            *quote_facts(item["evidence"], docs, texts, count), "", "---", ""]
    return "\n".join(out)


def build(out: Path, root: Path) -> dict:
    items, count, parts = parse_sheet((out / "sheet.md").read_text("utf-8")), Counter(), []
    for item in items:
        path = root / item["tara"]  # an absolute path stays as it is
        if path.name != "tara.json" or path.parent.parent.name != "cases":
            raise FactsError(f"item {item['number']}: not the TARA of a case")
        docs = {"tara": json.loads(path.read_text("utf-8")),
                "item_definition": json.loads((out / "documents" / item["item"]).read_text("utf-8"))}
        spec = (out / "documents" / item["spec"]).read_text("utf-8")
        texts = {**{k: json_text(v) for k, v in docs.items()},
                 "functional_specification": spec_text(spec)}
        parts.append(section(item, docs, texts, count))
    text = HEAD.format(n=len(items), places=MAX_PLACES) + "\n" + "\n".join(parts)
    (out / "facts.md").write_text(text, "utf-8")
    return {"items": len(items), "characters": len(text), "quotes": count["quotes"],
            "quotes_not_found": count["quotes_not_found"]}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--root", type=Path, default=HERE.parents[1],
                   help="where the relative TARA paths of the sheet start")
    a = p.parse_args(argv)
    try:
        print(json.dumps(build(a.out, a.root)))
    except Exception as exc:  # the message of another error could hold case content
        print(f"error: {exc if isinstance(exc, FactsError) else type(exc).__name__}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
