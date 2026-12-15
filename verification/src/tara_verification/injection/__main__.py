"""Command line: python -m tara_verification.injection --system bbw ..."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .. import __version__
from .known_issues import KNOWN_VIOLATIONS, known_issues
from .benign import BenignResult, benign_cases
from .benign import pick as pick_benign
from .config import DatasetConfig, load_config
from .load import (
    BASELINE_REV, InputError, Inputs, full_pinned_rev, input_paths, load_inputs, pinned_hashes,
    pinned_rev,
)
from .operators import Skip, apply, make_context
from .patches import CATEGORY as PATCH_OPERATORS
from .patches import Applied, apply_all, load_patches
from .templates import OPERATORS as TEMPLATE_OPERATORS
from .templates import template_patches
from .sample import sample, shortfalls
from .sites import OPERATORS, enumerate_sites
from .triple import make_triples
from .validate import check_case
from .write import (
    Case, DatasetError, Part, Rejected, assign_case_ids, check_case_ids, clean_case,
    rejected_from_skip, rejected_from_validation, write_atomically, write_dataset,
    write_parts,
)

COUNT_KEYS = ("sites", "generated", "skipped", "rejected", "duplicates", "accepted")


@dataclass(frozen=True)
class Generated:
    """The cases of one system in one split, and what was dropped."""
    cases: list[Case]  # injected cases, then the clean case
    clean: Case
    rejected: list[Rejected]
    skipped: list[Rejected]
    duplicates: list[Rejected]
    counts: dict[str, dict[str, int]]
    triples: dict[str, int] | None = None  # triple counts, if triples were requested


def load_system(repo: Path, system: str, rev: str | None,
                expected_sha256: dict[str, str] | None = None) -> tuple[Inputs, str | None]:
    """The inputs of a system, and the pinned baseline they are (by content),
    or None. A pinned revision checks its recorded hashes."""
    if expected_sha256 is None:
        expected_sha256 = pinned_hashes(rev, system)
    inputs = load_inputs(repo, system, rev=rev, expected=expected_sha256)
    return inputs, pinned_rev(system, inputs.tara_sha256, inputs.item_sha256,
                              inputs.spec_sha256)


@dataclass(frozen=True)
class Singles:
    """The accepted single cases of one system in one split, and what was dropped."""
    cases: list[Case]
    rejected: list[Rejected]
    skipped: list[Rejected]
    duplicates: list[Rejected]
    counts: dict[str, dict[str, int]]


def generate_singles(inputs: Inputs, scenarios: list[str], operators: list[str],
                     seed: int) -> Singles:
    """Generate and validate the single cases of one system in one split.
    I2 and I3 are not site operators: run_config adds their template cases."""
    operators = [op for op in operators if op not in TEMPLATE_OPERATORS]
    ctx = make_context(inputs.tara, inputs.item)
    sites = enumerate_sites(inputs.tara, scenarios, operators)

    counts = {op: dict.fromkeys(COUNT_KEYS, 0) for op in operators}
    candidates, rejected, skipped = [], [], []
    for site in sites:
        c = counts[site.operator]
        c["sites"] += 1
        result = apply(ctx, site, seed)
        if isinstance(result, Skip):
            c["skipped"] += 1
            skipped.append(rejected_from_skip(result))
            continue
        c["generated"] += 1
        problems = check_case(inputs.tara, result.mutant, inputs.item, [result.defect],
                              set(result.expected), inputs.spec_text)
        if problems:
            c["rejected"] += 1
            rejected.append(rejected_from_validation(result, problems))
            continue
        candidates.append(result)

    cases, duplicates = assign_case_ids(candidates)
    for d in duplicates:
        counts[d.operator]["duplicates"] += 1
    for case in cases:
        counts[case.candidate.site.operator]["accepted"] += 1
    return Singles(cases, rejected, skipped, duplicates, counts)


def finish(inputs: Inputs, s: Singles, singles: list[Case], pool: list[Case], triples: int,
           seed: int, split: str, benign: list[Case] = ()) -> Generated:
    """The cases of one system in one split: the given single cases, then up
    to `triples` triple cases built from `pool`, then the given benign
    cases, then the clean case."""
    cases = list(singles)
    rejected = list(s.rejected)
    t = make_triples(inputs, pool, triples, seed, split) if triples else None
    if t is not None:
        ids = {c.case_id for c in cases}
        for c in t.cases:
            if c.case_id in ids:
                raise DatasetError(f"case_id collision: {c.case_id} for a triple case; "
                                   f"increase CASE_ID_LENGTH")
        cases += t.cases
        rejected += t.rejected
    ids = {c.case_id for c in cases}
    for c in benign:
        if c.case_id in ids:
            raise DatasetError(f"case_id collision: {c.case_id} for a benign case; "
                               f"increase CASE_ID_LENGTH")
    cases += benign
    clean = clean_case(inputs, cases, split)
    return Generated([*cases, clean], clean, rejected, s.skipped, s.duplicates, s.counts,
                     t.counts if t is not None else None)


def generate(inputs: Inputs, scenarios: list[str], operators: list[str], seed: int,
             split: str, triples: int = 0) -> Generated:
    """Generate and validate the cases of one system in one split: single
    cases, then up to `triples` triple cases built from them, then the clean
    case."""
    s = generate_singles(inputs, scenarios, operators, seed)
    return finish(inputs, s, s.cases, s.cases, triples, seed, split)


def input_record(inputs: Inputs, rev: str | None, baseline: str | None) -> dict:
    """Revision, input hashes and known issues of one system, for the manifest.
    Known issues are recorded only for pinned baselines; null otherwise."""
    paths = input_paths(inputs.system)
    return {
        "rev": rev,
        "tag": inputs.tag,
        "files": {paths["tara"]: inputs.tara_sha256, paths["item"]: inputs.item_sha256,
                  paths["spec"]: inputs.spec_sha256},
        "baseline_rev": baseline,
        "known_issues": known_issues(inputs.system, baseline) if baseline else None,
        "known_violations": ([list(v) for v in
                              sorted(KNOWN_VIOLATIONS[(inputs.system, baseline)])]
                             if baseline else None),
    }


def clean_record(g: Generated, system: str) -> dict:
    return {"case_id": g.clean.case_id, "system": system,
            "canonical_sha256": hashlib.sha256(g.clean.text.encode()).hexdigest()}


def run(*, repo: Path, system: str, scenarios: list[str], operators: list[str], seed: int,
        out: Path, rev: str | None = BASELINE_REV, split: str = "dev", overwrite: bool = False,
        expected_sha256: dict[str, str] | None = None) -> dict:
    """Generate, validate and write one dataset of one system and one split.
    Return the manifest."""
    # An abbreviated pinned revision is recorded as its full ID, so the labels
    # of one baseline do not depend on how --rev was spelled.
    rev = full_pinned_rev(rev) or rev
    template_ops = [op for op in operators if op in TEMPLATE_OPERATORS]
    if template_ops:
        raise DatasetError(f"{template_ops} come from template entries; use --config")
    inputs, baseline = load_system(repo, system, rev, expected_sha256)
    g = generate(inputs, scenarios, operators, seed, split)
    rec = input_record(inputs, rev, baseline)
    manifest = {
        "generator": "tara_verification.injection",
        "version": __version__,
        "code": _code_state(),
        "inputs": {"system": system, "rev": rev, "files": rec["files"]},
        "seed": seed,
        "split": split,
        "scenarios": scenarios,
        "operators": operators,
        "counts": g.counts,
        "total_cases": len(g.cases),
        "clean_cases": [clean_record(g, system)],
        "baseline_rev": baseline,
        "known_issues": rec["known_issues"],
        "known_violations": rec["known_violations"],
        "skipped": [s.to_dict() for s in g.skipped],
        "duplicates": [d.to_dict() for d in g.duplicates],
    }
    write_atomically(out, overwrite, lambda d: write_dataset(
        d, inputs=inputs, split=split, seed=seed, cases=g.cases, rejected=g.rejected,
        manifest=manifest))
    return manifest


def check_tag(repo: Path, tag: str, rev: str) -> None:
    """A dataset that names a tag needs the tag to point at its pinned commit,
    so the labels can name the tag (ADR 0001)."""
    r = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet",
                        f"refs/tags/{tag}^{{commit}}"], capture_output=True, text=True)
    got = r.stdout.strip()
    if r.returncode != 0 or not got:
        raise DatasetError(f"tag {tag} does not exist in {repo}; fetch the tags "
                           "(git fetch --tags)")
    if got != rev:
        raise DatasetError(f"tag {tag} points at {got}, not at the configured rev {rev}")


def crosscheck_record(repo: Path, rel: str, expected: set[str] | None = None) -> dict:
    """The cross-check summary as the manifest records it. The summary
    belongs to the dataset build that was cross-checked: a case whose TARA
    changed has a new case ID in a later build, and a label-only change keeps
    the ID. With expected, the case IDs of the build's patch and template
    cases, the summary must cover exactly those cases."""
    path = Path(repo) / rel
    try:
        raw = path.read_bytes()
        summary = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise DatasetError(f"cannot read the cross-check summary {path}: {exc}") from exc
    if not isinstance(summary, dict) or "review" not in summary:
        raise DatasetError(f"{path} is not a cross-check summary.json")
    if not summary["review"].get("complete"):
        raise DatasetError(f"{path}: the cross-check has pending decisions: "
                           f"{summary['review'].get('pending')}")
    if expected is not None and set(summary.get("case_ids") or []) != expected:
        got = set(summary.get("case_ids") or [])
        raise DatasetError(f"{path} does not cover this build: missing "
                           f"{sorted(expected - got)}, not in the build {sorted(got - expected)}; "
                           "run a new cross-check round on this build")
    return {"file": rel, "sha256": hashlib.sha256(raw).hexdigest(), "summary": summary}


def run_config(*, repo: Path, config: DatasetConfig, out: Path,
               overwrite: bool = False) -> dict:
    """Generate, validate and write every split of a dataset configuration.
    Every case holds its own context, so a split can mix systems. Return the
    manifest."""
    for system, tag in config.tags.items():
        check_tag(repo, tag, config.revs[system])
    loaded = {system: load_system(repo, system, rev) for system, rev in config.revs.items()}
    for system, tag in config.tags.items():
        inputs, baseline = loaded[system]
        loaded[system] = (dataclasses.replace(inputs, tag=tag), baseline)
    patches = load_patches(repo / config.patches) if config.patches else []
    unknown = sorted({x.file for x in patches if x.system not in loaded})
    if unknown:
        raise DatasetError(f"patches of a system not in the configuration: {unknown}")
    # I2 and I3 entries (templates.py) of the operators some split asks for.
    wanted = sorted({op for p in config.plans for op in p.operators
                     if op in TEMPLATE_OPERATORS})
    templates = [t for system in loaded
                 for t in template_patches(loaded[system][0], wanted)]
    clash = sorted({x.patch_id for x in patches} & {t.patch_id for t in templates})
    if clash:
        raise DatasetError(f"patch files reuse template entry IDs: {clash}")
    # Every patch and entry is applied and validated, also one whose scenario
    # is in no split: a broken patch always stops the run.
    all_applied = {system: apply_all([x for x in (*patches, *templates) if x.system == system],
                                     loaded[system][0]) for system in loaded}
    where = {(p.system, ts): p.split for p in config.plans for ts in p.scenarios}
    # A patch whose scenario is in no split is listed with split null.
    patch_records = [{**x.record(), "split": where.get((x.system, x.scenario_id)),
                      "case_id": None, "selected": False} for x in patches]
    template_records = [{**x.record(), "split": where.get((x.system, x.scenario_id)),
                         "case_id": None, "selected": False} for x in templates]
    by_patch = {r["patch_id"]: r for r in (*patch_records, *template_records)}
    parts: list[Part] = []
    splits: dict[str, dict] = {}
    samples: dict[str, dict] = {}
    clean_cases, benign_records = [], []
    by_split: dict[str, list] = {}
    for plan in config.plans:
        by_split.setdefault(plan.split, []).append(plan)
    for split, plans in by_split.items():
        singles = {p.system: generate_singles(loaded[p.system][0], list(p.scenarios),
                                              list(p.operators), p.seed) for p in plans}
        # A template entry joins a split that asks for its operator.
        applied: dict[str, list[Applied]] = {
            p.system: [a for a in all_applied[p.system] if a.patch.scenario_id in p.scenarios
                       and (a.patch.operator not in TEMPLATE_OPERATORS
                            or a.patch.operator in p.operators)]
            for p in plans}
        for system, found in applied.items():
            ids = {c.case_id for c in singles[system].cases}
            for a in found:
                if a.case.case_id in ids:
                    raise DatasetError(f"case_id collision: {a.case.case_id} for patch "
                                       f"{a.patch.patch_id}")
                by_patch[a.patch.patch_id]["case_id"] = a.case.case_id
        hand = {p.system: [a.case for a in applied[p.system] if a.benign is None]
                for p in plans}
        hand_benign = {p.system: [a.benign for a in applied[p.system] if a.benign is not None]
                       for p in plans}
        keep = {p.system: [*singles[p.system].cases, *hand[p.system]] for p in plans}
        pools = {p.system: singles[p.system].cases for p in plans}
        benign = {p.system: BenignResult([], [], dict.fromkeys(
            ("generated", "rejected", "duplicates", "accepted"), 0)) for p in plans}
        chosen: dict[str, list[Case]] = {p.system: [] for p in plans}
        if plans[0].quota:
            # A split shares its quota, operators and seed over its systems.
            # Patch operators take their turn after the configured ones.
            first = plans[0]
            ops = [*first.operators, *(op for op in PATCH_OPERATORS
                                       if any(c.candidate.site.operator == op
                                              for p in plans for c in hand[p.system]))]
            picked = sample([(p.system, c) for p in plans for c in singles[p.system].cases],
                            dict(first.quota), ops, first.seed, split, clean=len(plans),
                            hand=[(p.system, c) for p in plans for c in hand[p.system]])
            samples[split] = picked.record
            for p in plans:
                ids = {c.case_id for system, c in picked.selected if system == p.system}
                keep[p.system] = [c for c in keep[p.system] if c.case_id in ids]
                pools[p.system] = [c for c in singles[p.system].cases if c.case_id not in ids]
            # Benign cases fill the clean-or-benign quota beyond the clean cases.
            benign = {p.system: benign_cases(loaded[p.system][0], list(p.scenarios))
                      for p in plans}
            generated = [b for p in plans for b in benign[p.system].cases]
            extra = [b for p in plans for b in hand_benign[p.system]]
            pool = [*generated, *extra]
            slots = dict(first.quota)["clean_or_benign"] - len(plans)
            taken, near = pick_benign(generated, slots, first.seed, split, hand=extra)
            for b in taken:
                chosen[b.system].append(b.case)
                benign_records.append(b.record(split))
            rec = picked.record
            rec["available"]["clean_or_benign"] = len(plans) + len(pool) - near
            rec["selected"]["clean_or_benign"] = len(plans) + len(taken)
            rec["benign"] = {"pool": len(pool), "near_duplicates": near,
                             "selected": len(taken)}
        else:
            # Without a quota every patch is kept; there are no generated benign cases.
            for p in plans:
                for b in hand_benign[p.system]:
                    chosen[p.system].append(b.case)
                    benign_records.append(b.record(split))
        selected = {c.case_id for p in plans for c in (*keep[p.system], *chosen[p.system])}
        for p in plans:
            for a in applied[p.system]:
                by_patch[a.patch.patch_id]["selected"] = a.case.case_id in selected
        for plan in plans:
            inputs, _ = loaded[plan.system]
            g = finish(inputs, singles[plan.system], keep[plan.system], pools[plan.system],
                       plan.triples, plan.seed, plan.split, chosen[plan.system])
            parts.append(Part(inputs, plan.split, plan.seed, g.cases,
                              [*g.rejected, *benign[plan.system].rejected]))
            splits.setdefault(plan.split, {})[plan.system] = {
                "scenarios": list(plan.scenarios),
                "operators": list(plan.operators),
                "seed": plan.seed,
                "counts": g.counts,
                "triples": g.triples or {"requested": 0, "generated": 0, "rejected": 0,
                                         "accepted": 0},
                "singles": len(keep[plan.system]),
                "benign": {**benign[plan.system].counts,
                           "selected": len(chosen[plan.system])},
                "cases": len(g.cases),
                "skipped": [s.to_dict() for s in g.skipped],
                "duplicates": [d.to_dict() for d in g.duplicates],
            }
            for key, mine in (("patches", config.patches),
                              ("templates", template_records)):
                if mine:
                    found = [a for a in applied[plan.system]
                             if (a.patch.operator in TEMPLATE_OPERATORS) == (key == "templates")]
                    splits[plan.split][plan.system][key] = {
                        "applied": len(found),
                        "selected": sum(1 for a in found
                                        if by_patch[a.patch.patch_id]["selected"])}
            clean_cases.append({**clean_record(g, plan.system), "split": plan.split})
    manifest = {
        "generator": "tara_verification.injection",
        "version": __version__,
        "code": _code_state(),
        "config": {"name": config.name, "file": config.file_name, "sha256": config.sha256,
                   "content": config.content},
        "inputs": {system: input_record(inputs, config.revs[system], baseline)
                   for system, (inputs, baseline) in loaded.items()},
        "splits": splits,
        "samples": samples,
        "total_cases": sum(len(p.cases) for p in parts),
        "clean_cases": clean_cases,
        "benign_cases": benign_records,
    }
    if config.patches:
        manifest["patches"] = {"dir": config.patches, "files": patch_records}
    if template_records:
        manifest["templates"] = {"module": "tara_verification.injection.templates",
                                 "entries": template_records}
    if config.crosscheck:
        expected = {r["case_id"] for r in [*patch_records, *template_records]
                    if r.get("selected") and r.get("case_id")}
        manifest["crosscheck"] = crosscheck_record(repo, config.crosscheck, expected)
    check_case_ids(parts)
    write_atomically(out, overwrite, lambda d: write_parts(d, parts, manifest))
    return manifest


def _code_state() -> dict:
    """Commit of this code, and whether the package source has local changes."""
    here = Path(__file__).resolve().parent
    src = here.parents[1]

    def git(*args):
        r = subprocess.run(["git", "-C", str(here), *args], capture_output=True, text=True,
                           check=False)
        return r.stdout.strip() if r.returncode == 0 else None

    commit = git("rev-parse", "HEAD")
    status = git("status", "--porcelain", "--", str(src))
    return {"commit": commit, "dirty": bool(status) if status is not None else None}


def _parse_sha(values: list[str]) -> dict[str, str] | None:
    if not values:
        return None
    out = {}
    for v in values:
        role, sep, digest = v.partition("=")
        if not sep:
            raise ValueError(f"--expect-sha256 needs ROLE=HASH, got {v!r}")
        out[role] = digest
    return out


def _csv(text: str) -> list[str]:
    return [x.strip() for x in text.split(",") if x.strip()]


SINGLE_ONLY = ("system", "scenarios", "operators", "seed", "rev", "split", "expect_sha256")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m tara_verification.injection",
        description="Inject defects into a reference TARA and write cases and labels. "
                    "No model is called; the same inputs and seed give byte-identical "
                    "output. Either --config (every split of several systems) or "
                    "--system with --scenarios, --operators and --seed (one system, "
                    "one split).")
    p.add_argument("--repo", type=Path, default=Path("."), help="repository root (default: .)")
    p.add_argument("--config", type=Path,
                   help="dataset configuration, for example verification/configs/dataset-v1.json")
    p.add_argument("--system", help="system directory name, for example bbw")
    p.add_argument("--scenarios", type=_csv, help="comma-separated threat scenario IDs")
    p.add_argument("--operators", type=_csv,
                   help=f"comma-separated operators from {', '.join(OPERATORS)}")
    p.add_argument("--seed", type=int)
    p.add_argument("--out", required=True, type=Path, help="output dataset directory")
    p.add_argument("--rev",
                   help=f"git revision of the inputs (default: {BASELINE_REV}); "
                        "use 'worktree' to read the working tree")
    p.add_argument("--split", help="split directory name (default: dev)")
    p.add_argument("--expect-sha256", action="append", metavar="ROLE=HASH",
                   help="expected input hash; ROLE is tara, item or spec. "
                        "The pinned hashes apply by default for a pinned revision")
    p.add_argument("--overwrite", action="store_true",
                   help="replace an existing dataset directory that has a manifest.json")
    args = p.parse_args(argv)
    if args.config is not None:
        given = [f"--{k.replace('_', '-')}" for k in SINGLE_ONLY if getattr(args, k) is not None]
        if given:
            p.error(f"--config sets systems, splits and seeds; drop {', '.join(given)}")
    else:
        missing = [f"--{k}" for k in ("system", "scenarios", "operators", "seed")
                   if getattr(args, k) is None]
        if missing:
            p.error(f"without --config, {', '.join(missing)} are required")
    try:
        if args.config is not None:
            manifest = run_config(repo=args.repo, config=load_config(args.config),
                                  out=args.out, overwrite=args.overwrite)
        else:
            rev = BASELINE_REV if args.rev is None else args.rev
            manifest = run(repo=args.repo, system=args.system, scenarios=args.scenarios,
                           operators=args.operators, seed=args.seed, out=args.out,
                           rev=None if rev == "worktree" else rev,
                           split="dev" if args.split is None else args.split, overwrite=args.overwrite,
                           expected_sha256=_parse_sha(args.expect_sha256 or []))
    except (InputError, DatasetError, ValueError) as exc:  # ConfigError, PatchError too
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {manifest['total_cases']} cases to {args.out}", file=sys.stderr)
    if args.config is not None:
        for split, systems in manifest["splits"].items():
            for system, part in systems.items():
                _print_counts(f"{split} {system}", part["counts"], part["skipped"])
                t = part["triples"]
                if t["requested"]:
                    print(f"    triples: " + ", ".join(f"{k} {t[k]}" for k in t), file=sys.stderr)
                if t["accepted"] < t["requested"]:
                    print(f"warning: {split} {system}: {t['accepted']} of {t['requested']} "
                          f"triples built; the single cases allow no more", file=sys.stderr)
        for split, rec in manifest["samples"].items():
            print(f"  {split} sample: " + ", ".join(
                f"{k} {rec['selected'][k]}/{rec['quota'][k]}" for k in rec["quota"])
                + f" (near-duplicates dropped {rec['near_duplicates']})", file=sys.stderr)
            for msg in shortfalls(rec):
                print(f"warning: {split} sample below quota, {msg}", file=sys.stderr)
        for r in [*manifest.get("patches", {}).get("files", []),
                  *manifest.get("templates", {}).get("entries", [])]:
            if r["split"] is None:
                print(f"warning: patch {r['patch_id']}: {r['system']} {r['scenario_id']} "
                      f"is in no split", file=sys.stderr)
            elif not r["selected"]:
                print(f"warning: patch {r['patch_id']} was not selected (quota full, or "
                      f"a near-duplicate)", file=sys.stderr)
    else:
        _print_counts(None, manifest["counts"], manifest["skipped"])
    return 0


def _print_counts(title: str | None, counts: dict, skipped: list[dict]) -> None:
    indent = "  "
    if title:
        print(f"  {title}:", file=sys.stderr)
        indent = "    "
    for op, c in counts.items():
        print(f"{indent}{op}: " + ", ".join(f"{k} {c[k]}" for k in COUNT_KEYS), file=sys.stderr)
    for s in skipped:
        print(f"{indent}skipped {s['operator']} {s['object_id']}:{s['field']}: "
              f"{s['reasons'][0]}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
