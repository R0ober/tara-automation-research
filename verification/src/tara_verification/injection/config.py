"""Dataset configuration: every system and split of one dataset in one file.

    {
      "name": "v1",
      "seed": 295,
      "operators": ["C1a", "C1b", "C3", "C4"],
      "systems": {"bbw": {"rev": "<full commit ID>", "tag": "<optional tag>"}, ...},
      "splits": {
        "dev": {"scenarios": {"bbw": ["TS-BRK-01"], "ota-adas": ["TS-OTA-02"]}},
        "test": {"scenarios": {...}, "operators": [...]}
      }
    }

The top-level "seed" and "operators" are required; a split may override
them. A split may also ask for triple cases per system, built from that
system's single cases in the split (triple.py):

    "dev": {"scenarios": {...}, "triples": {"bbw": 2, "ota-adas": 2}}

and a quota of single cases per defect category over all its systems
(sample.py, ADR 0002); then the triples use the singles the sample left out:

    "dev": {..., "quota": {"C": 16, "U": 12, "I": 12, "clean_or_benign": 8}}

An optional top-level "patches" names a repository-relative directory of
hand-written patches (patches.py). Each patch goes to the split that holds
its scenario and joins that split's sample.

An optional top-level "crosscheck" names a repository-relative summary.json
written by python -m tara_verification.crosscheck compare. The manifest
records it as it is, with its SHA-256.

Every system names its input revision explicitly, so the same file gives the same dataset after the
default baseline moves. Keys starting with "_" are comments.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .patches import TEMPLATE_CATEGORY
from .sample import QUOTA_KEYS
from .sites import OPERATORS as SITE_OPERATORS

# Site operators, and I2 and I3 from the entries of templates.py.
OPERATORS = (*SITE_OPERATORS, *TEMPLATE_CATEGORY)

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SYSTEM_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class ConfigError(ValueError):
    """The dataset configuration is invalid."""


@dataclass(frozen=True)
class SplitPlan:
    split: str
    system: str
    scenarios: tuple[str, ...]
    operators: tuple[str, ...]
    seed: int
    triples: int = 0  # triple cases to build from this system's single cases
    quota: tuple[tuple[str, int], ...] = ()  # the split's quota (sample.py); () for none


@dataclass(frozen=True)
class DatasetConfig:
    name: str
    file_name: str
    sha256: str  # of the config file bytes
    content: dict  # the parsed file, recorded in the manifest
    revs: dict[str, str]  # system -> rev
    plans: tuple[SplitPlan, ...]  # in file order: split, then system
    patches: str | None = None  # repository-relative patch directory
    crosscheck: str | None = None  # repository-relative cross-check summary.json
    tags: dict[str, str] = field(default_factory=dict)  # system -> tag of its rev


def _keys(d: dict) -> list[str]:
    return [k for k in d if not k.startswith("_")]


def _str_list(value, where: str) -> list[str]:
    if (not isinstance(value, list) or not value
            or not all(isinstance(v, str) and v for v in value)):
        raise ConfigError(f"{where} must be a non-empty list of strings")
    if len(set(value)) != len(value):
        raise ConfigError(f"{where} has duplicates")
    return value


def _seed(value, where: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ConfigError(f"{where} must be an integer")
    return value


def _quota(value, where: str) -> tuple[tuple[str, int], ...]:
    if not isinstance(value, dict) or set(_keys(value)) != set(QUOTA_KEYS):
        raise ConfigError(f"{where} must be an object with keys {list(QUOTA_KEYS)}")
    for k in QUOTA_KEYS:
        n = value[k]
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            raise ConfigError(f"{where}.{k} must be an integer >= 0")
    return tuple((k, value[k]) for k in QUOTA_KEYS)


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    """json object hook: a repeated key would silently drop a split or system."""
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ConfigError(f"duplicate key {key!r}")
        out[key] = value
    return out


def load_config(path: Path) -> DatasetConfig:
    """Read and check a dataset configuration file."""
    path = Path(path)
    try:
        raw = path.read_bytes()
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: the top level must be an object")
    unknown = set(_keys(data)) - {"name", "seed", "operators", "systems", "splits",
                               "patches", "crosscheck"}
    if unknown:
        raise ConfigError(f"unknown keys: {sorted(unknown)}")

    name = data.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ConfigError("name must match [a-z0-9][a-z0-9-]*")
    seed = _seed(data.get("seed"), "seed")
    operators = _str_list(data.get("operators"), "operators")
    bad = [op for op in operators if op not in OPERATORS]
    if bad:
        raise ConfigError(f"unknown operators {bad}")

    systems = data.get("systems")
    if not isinstance(systems, dict) or not _keys(systems):
        raise ConfigError("systems must be a non-empty object")
    revs: dict[str, str] = {}
    tags: dict[str, str] = {}
    for system in _keys(systems):
        spec = systems[system]
        if not SYSTEM_RE.match(system):
            raise ConfigError(f"bad system name {system!r}")
        if not isinstance(spec, dict) or not {"rev"} <= set(_keys(spec)) <= {"rev", "tag"}:
            raise ConfigError(f"systems.{system} must be {{\"rev\": ..., \"tag\": ...}} "
                              "(tag optional)")
        rev = spec["rev"]
        if not isinstance(rev, str) or not re.fullmatch(r"[0-9a-f]{40}", rev):
            raise ConfigError(f"systems.{system}.rev must be a full 40-digit commit ID")
        revs[system] = rev
        if "tag" in spec:
            tag = spec["tag"]
            if not isinstance(tag, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tag):
                raise ConfigError(f"systems.{system}.tag must be a tag name")
            tags[system] = tag

    splits = data.get("splits")
    if not isinstance(splits, dict) or not _keys(splits):
        raise ConfigError("splits must be a non-empty object")
    plans: list[SplitPlan] = []
    seen: dict[tuple[str, str], str] = {}  # (system, scenario) -> split
    for split in _keys(splits):
        spec = splits[split]
        if not NAME_RE.match(split) or split in ("labels", "context", "cases"):
            raise ConfigError(f"bad split name {split!r}")
        if not isinstance(spec, dict):
            raise ConfigError(f"splits.{split} must be an object")
        unknown = set(_keys(spec)) - {"scenarios", "operators", "seed", "triples", "quota"}
        if unknown:
            raise ConfigError(f"splits.{split}: unknown keys {sorted(unknown)}")
        split_ops = _str_list(spec.get("operators", operators), f"splits.{split}.operators")
        bad = [op for op in split_ops if op not in OPERATORS]
        if bad:
            raise ConfigError(f"splits.{split}: unknown operators {bad}")
        split_seed = _seed(spec.get("seed", seed), f"splits.{split}.seed")
        scenarios = spec.get("scenarios")
        if not isinstance(scenarios, dict) or not _keys(scenarios):
            raise ConfigError(f"splits.{split}.scenarios must be a non-empty object")
        triples = spec.get("triples", {})
        if not isinstance(triples, dict):
            raise ConfigError(f"splits.{split}.triples must be an object")
        for system in _keys(triples):
            if system not in _keys(scenarios):
                raise ConfigError(f"splits.{split}.triples: {system!r} has no scenarios here")
            n = triples[system]
            if not isinstance(n, int) or isinstance(n, bool) or n < 0:
                raise ConfigError(f"splits.{split}.triples.{system} must be an integer >= 0")
        quota = _quota(spec["quota"], f"splits.{split}.quota") if "quota" in spec else ()
        for system in _keys(scenarios):
            if system not in revs:
                raise ConfigError(f"splits.{split}: system {system!r} is not in systems")
            ids = _str_list(scenarios[system], f"splits.{split}.scenarios.{system}")
            for ts in ids:
                if (system, ts) in seen:
                    raise ConfigError(f"{system} {ts} is in both {seen[(system, ts)]} "
                                      f"and {split}")
                seen[(system, ts)] = split
            plans.append(SplitPlan(split, system, tuple(ids), tuple(split_ops), split_seed,
                                   triples.get(system, 0), quota))
    unused = sorted(set(revs) - {p.system for p in plans})
    if unused:
        raise ConfigError(f"systems not used by any split: {unused}")
    patches = _relative(data.get("patches"), "patches", "directory")
    crosscheck = _relative(data.get("crosscheck"), "crosscheck", "file")
    return DatasetConfig(name, path.name, hashlib.sha256(raw).hexdigest(), data, revs,
                         tuple(plans), patches, crosscheck, tags)


def _relative(value, key: str, kind: str) -> str | None:
    if value is not None and (not isinstance(value, str) or not value
                              or Path(value).is_absolute() or ".." in Path(value).parts):
        raise ConfigError(f"{key} must be a repository-relative {kind}")
    return value
