"""Model-free post-filter of an LLM reviewer run.

Reads a run directory of reviewer A (or any reviewer that writes the standard
run format) and the split it reviewed, drops the findings that a filter rule
matches, and writes a new run directory in the same format. Evaluation reads
it unchanged. The dropped findings and the rule that dropped each one go to
postfilter.json in the new run directory.

The filters read only the split directory (the TARA and item definition of a
case), never labels, manifests or the rule reviewer's output. They make no
model calls.

Definitions:
- A field path is normalized by removing all-digit segments, so
  "attack_tree.children.0.x" becomes "attack_tree.children.x".
- An evidence item is free text if its relation is "quote" and
  - its document is the functional specification, or
  - its document is the TARA and the last segment of its normalized field is
    one of TARA_PROSE_FIELDS or starts with "unscored_", or
  - its document is the item definition and the quote has at least
    ITEM_PROSE_WORDS words. This threshold is empirical: the item definition
    has no schema of prose fields, and its short values (IDs, booleans,
    "Not specified") have fewer words.

Rules (FILTER_VERSION 1):
- F1 null: the finding's (object_id, field) resolves in the TARA
  (evidence.field_values) to one or more values, all null. Any category. The
  prompt says that a null value left open on purpose is not a defect.
- F2 mechanical: category "contradiction", the normalized field matches one
  of MECHANICAL_FIELDS (fields the rule reviewer checks in full), and no
  evidence item is free text. Used only inside the hybrid reviewer.
- F3a factor table: category "contradiction", no free-text evidence, and the
  finding is located on
  - tara_metadata, field "methodology.attack_potential_parameters.<factor>"
    with an optional ".<label>": the nodes checked are all nodes of the
    scenario named by scenario_id (all nodes if it is "tara_metadata"); or
  - "attack_potential.<factor>.label" or ".score" of a node: the nodes checked
    are the node named by object_id, or all nodes of the scenario if object_id
    is a scenario ID.
  The finding is dropped if the factor is in the methodology table, at least
  one checked node rates that factor, and every checked node that rates it
  uses a label of the table with exactly the table's score.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..evidence import field_values
from ..run_record import code_state, utc_now, write_json
from .reviewer_a import ReviewerError, check_reviewer_path, load_split

FILTER_VERSION = "1"
FILTERS = ("F1", "F2", "F3a")

SUMMARY = "traceability_and_risk_summary"
META = "tara_metadata"
ITEM_PROSE_WORDS = 4
TARA_PROSE_FIELDS = frozenset({
    "title", "technical_detail", "vulnerability_reference", "scoring_basis",
    "justification", "description", "risk_determination_rationale",
    "threat_scenario_name", "primary_vulnerabilities_exploited", "residual_risk_status"})

# Fields that the rule reviewer (review/rules/) checks in full. A field it
# checks only in part (scoring_basis, justification, treatment_decision) or
# not at all (factor labels, descriptions, tara_metadata) is not listed.
MECHANICAL_FIELDS = tuple(re.compile(p) for p in (
    # references.check_references, check_asset_damage
    r"(^|\.)targeted_asset\.(asset_id|parent_component|associated_connections)$",
    r"(^|\.)associated_damage_scenario\.damage_id$",
    # references.check_references, check_interface_endpoints (I1)
    r"(^|\.)target_components?$",
    r"(^|\.)target_interface$",
    # references.check_internal_references (C2), summary.check_critical_path (C5)
    r"(^|\.)critical_attack_path$",
    # scoring.check_node_scores
    r"(^|\.)attack_potential\.[A-Za-z_]+\.score$",
    r"(^|\.)attack_potential\.(total_score|feasibility_rating)$",
    # scoring.check_aggregation
    r"(^|\.)aggregated_attack_(potential_score|feasibility)$",
    # scoring.check_risk_determination
    r"(^|\.)risk_determination\.(minimum_attack_potential_score|aggregated_attack_feasibility"
    r"|overall_impact_rating|inherent_risk_value|inherent_risk_level)$",
    # scoring.check_impacts
    r"(^|\.)impact_ratings\.(overall_impact_rating|(Safety|Financial|Operational|Privacy)"
    r"\.rating)$",
    # rationale.check_residual_risk (U6)
    r"(^|\.)proposed_risk_treatment\.target_residual_(feasibility|risk_value|risk_level)$",
    # summary.check_summary_rows, check_summary_values; references; rationale
    rf"^{SUMMARY}(\.(asset_id|damage_id|inherent_impact|inherent_feasibility|inherent_risk"
    r"|residual_feasibility|residual_risk))?$",
))

_TABLE_FIELD = re.compile(r"^methodology\.attack_potential_parameters\.([A-Za-z_]+)(\..+)?$")
_NODE_FACTOR = re.compile(r"(^|\.)attack_potential\.([A-Za-z_]+)\.(label|score)$")


class PostfilterError(Exception):
    pass


# ---------------------------------------------------------------- rules

def normalize_field(path: object) -> str:
    if not isinstance(path, str):
        return ""
    return ".".join(p for p in path.split(".") if not p.isdigit())


def is_free_text(e: Any) -> bool:
    if not isinstance(e, dict) or e.get("relation") != "quote":
        return False
    quote = e.get("quote")
    if not isinstance(quote, str):
        return False
    doc = e.get("document")
    if doc == "functional_specification":
        return True
    if doc == "tara":
        last = normalize_field(e.get("field")).split(".")[-1]
        return last in TARA_PROSE_FIELDS or last.startswith("unscored_")
    if doc == "item_definition":
        return len(quote.split()) >= ITEM_PROSE_WORDS
    return False


def has_free_text(finding: dict) -> bool:
    return any(is_free_text(e) for e in finding.get("evidence") or [])


def _location(finding: dict) -> tuple[str, str, str]:
    loc = finding.get("location") or {}
    return (str(loc.get("scenario_id") or ""), str(loc.get("object_id") or ""),
            normalize_field(loc.get("field")))


def rule_f1(finding: dict, tara: dict) -> str | None:
    _, object_id, path = _location(finding)
    if not object_id or not path:
        return None
    values = field_values(tara, object_id, path, tara=True)
    if values and all(v is None for v in values):
        return f"{object_id} {path} is null in the TARA"
    return None


def rule_f2(finding: dict, tara: dict) -> str | None:
    if finding.get("category") != "contradiction" or has_free_text(finding):
        return None
    _, _, path = _location(finding)
    if any(p.search(path) for p in MECHANICAL_FIELDS):
        return f"{path} is a field the rule reviewer checks, and no evidence is free text"
    return None


def _nodes(node: Any):
    if isinstance(node, dict):
        yield node
        for child in node.get("children") or []:
            yield from _nodes(child)


def _scenario_nodes(tara: dict, scenario_id: str) -> list[dict]:
    out = []
    for s in tara.get("threat_scenarios_and_attack_trees") or []:
        if isinstance(s, dict) and scenario_id in (s.get("threat_scenario_id"), META):
            out.extend(_nodes(s.get("attack_tree")))
    return out


def rule_f3a(finding: dict, tara: dict) -> str | None:
    if finding.get("category") != "contradiction" or has_free_text(finding):
        return None
    scenario_id, object_id, path = _location(finding)
    table_match = _TABLE_FIELD.match(path) if object_id == META else None
    node_match = None if table_match else _NODE_FACTOR.search(path)
    if table_match:
        factor = table_match.group(1)
        nodes = _scenario_nodes(tara, scenario_id)
    elif node_match:
        factor = node_match.group(2)
        nodes = [n for s in tara.get("threat_scenarios_and_attack_trees") or []
                 if isinstance(s, dict) for n in _nodes(s.get("attack_tree"))
                 if n.get("node_id") == object_id]
        if not nodes:
            nodes = _scenario_nodes(tara, object_id) if object_id != META else []
    else:
        return None
    methodology = ((tara.get(META) or {}).get("methodology") or {})
    table = (methodology.get("attack_potential_parameters") or {}).get(factor)
    if not isinstance(table, dict):
        return None
    rated = [n["attack_potential"][factor] for n in nodes
             if isinstance(n.get("attack_potential"), dict)
             and isinstance(n["attack_potential"].get(factor), dict)]
    if not rated:
        return None
    for entry in rated:
        label, score = entry.get("label"), entry.get("score")
        if not isinstance(label, str) or label not in table or score != table[label] \
                or isinstance(score, bool):
            return None
    return (f"{len(rated)} rated node(s) use a {factor} label of the methodology table "
            f"with its score")


RULES = {"F1": rule_f1, "F2": rule_f2, "F3a": rule_f3a}


def apply_rules(finding: dict, tara: dict, filters: tuple[str, ...]) -> dict[str, str]:
    """{rule: reason} for every selected rule that matches the finding."""
    out = {}
    for name in filters:
        reason = RULES[name](finding, tara)
        if reason:
            out[name] = reason
    return out


# ---------------------------------------------------------------- run

@dataclass
class FilterResult:
    run_dir: Path
    findings_in: int = 0
    findings_out: int = 0
    dropped: list[dict] = field(default_factory=list)


def parse_filters(text: str) -> tuple[str, ...]:
    names = tuple(x.strip() for x in text.split(",") if x.strip())
    unknown = [n for n in names if n not in RULES]
    if not names or unknown:
        raise PostfilterError(f"filters must be a comma-separated subset of {FILTERS}, "
                              f"got {text!r}")
    return tuple(n for n in FILTERS if n in names)


def _read(path: Path) -> Any:
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PostfilterError(f"cannot read {path}: {exc}") from exc


def run_postfilter(*, source: Path, split_dir: Path, filters: tuple[str, ...], run_id: str,
                   runs_dir: Path) -> FilterResult:
    source = Path(source)
    check_reviewer_path(source)
    config = _read(source / "config.json")
    if config.get("reviewer") == "annotator":
        raise PostfilterError(f"{source} is an annotator run, not a reviewer run")
    try:
        inputs = load_split(split_dir, case_ids=list(config["cases"]))
    except ReviewerError as exc:
        raise PostfilterError(str(exc)) from exc
    for key, digest in inputs.hashes.items():
        if key.endswith("tara.json") and config.get("input_hashes", {}).get(key) != digest:
            raise PostfilterError(f"{split_dir}: {key} differs from the input the source run "
                                  "reviewed")
    out = Path(runs_dir) / run_id
    if out.exists():
        raise PostfilterError(f"{out} exists; a post-filtered run needs a new run ID")
    result = FilterResult(out)
    out.mkdir(parents=True)
    if (source / "prompt").is_dir():
        shutil.copytree(source / "prompt", out / "prompt")
    for cid in config["cases"]:
        src, dst = source / "cases" / cid, out / "cases" / cid
        status = _read(src / "status.json")
        findings_doc = _read(src / "findings.json")
        evidence_doc = _read(src / "evidence.json")
        findings = findings_doc.get("findings") or []
        evidence = evidence_doc.get("findings") or []
        if len(findings) != len(evidence):
            raise PostfilterError(f"{src}: findings.json and evidence.json differ in length")
        tara = json.loads(inputs.cases[cid])
        kept_f, kept_e = [], []
        for i, (f, e) in enumerate(zip(findings, evidence)):
            hits = apply_rules(f, tara, filters)
            if hits:
                result.dropped.append({"case_id": cid, "index": i, "rules": sorted(hits),
                                       "reasons": hits, "finding": f})
            else:
                kept_f.append(f)
                kept_e.append(e)
        result.findings_in += len(findings)
        result.findings_out += len(kept_f)
        status = {**status, "n_findings": len(kept_f),
                  "n_postfiltered": len(findings) - len(kept_f)}
        write_json(dst / "status.json", status)
        write_json(dst / "findings.json", {**findings_doc, "findings": kept_f})
        write_json(dst / "evidence.json", {**evidence_doc, "findings": kept_e})
    by_rule = {name: sum(1 for d in result.dropped if name in d["rules"]) for name in filters}
    record = {"filters": list(filters), "filter_version": FILTER_VERSION,
              "source_run_id": config.get("run_id"), "source_dir": str(source),
              "split_dir": str(split_dir), "created": utc_now(), "code": code_state()}
    write_json(out / "config.json", {**config, "run_id": run_id,
                                     "reviewer": f"{config.get('reviewer')}+postfilter",
                                     "postfilter": record})
    summary = _read(source / "summary.json") if (source / "summary.json").is_file() else {}
    write_json(out / "summary.json", {**summary, "run_id": run_id,
                                      "findings": result.findings_out,
                                      "postfiltered_findings": len(result.dropped),
                                      "postfiltered_by_rule": by_rule,
                                      "source_run_id": config.get("run_id")})
    write_json(out / "postfilter.json", {**record, "run_id": run_id,
                                         "findings_in": result.findings_in,
                                         "findings_out": result.findings_out,
                                         "dropped_by_rule": by_rule,
                                         "dropped": result.dropped})
    return result


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.review.llm.postfilter",
        description="Drop findings of a reviewer run by model-free rules (F1 null, F2 "
                    "mechanical field, F3a factor table) and write a new run directory. "
                    "Reads only the run and the split directory; never labels.")
    p.add_argument("--run", required=True, type=Path, help="source run directory")
    p.add_argument("--split-dir", required=True, type=Path,
                   help="the split the source run reviewed, for example "
                        "verification/datasets/v1/dev")
    p.add_argument("--filters", required=True,
                   help=f"comma-separated subset of {','.join(FILTERS)}")
    p.add_argument("--run-id", required=True, help="run ID of the filtered run")
    p.add_argument("--runs-dir", required=True, type=Path,
                   help="parent directory of the filtered run")
    args = p.parse_args(argv)
    try:
        result = run_postfilter(source=args.run, split_dir=args.split_dir,
                                filters=parse_filters(args.filters), run_id=args.run_id,
                                runs_dir=args.runs_dir)
    except PostfilterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"run {result.run_dir}: {result.findings_in} findings in, {result.findings_out} "
          f"kept, {len(result.dropped)} dropped", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
