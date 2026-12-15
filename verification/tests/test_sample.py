"""A8: quota sampling of single cases per split (ADR 0002)."""

import copy
import json
from collections import Counter
from pathlib import Path

import pytest

from tara_verification.injection.__main__ import generate_singles, run_config
from tara_verification.injection.config import ConfigError, load_config
from tara_verification.injection.sample import QUOTA_KEYS, category, near_key, sample

V1 = Path(__file__).resolve().parents[1] / "configs" / "dataset-v1.json"
QUOTA = {"C": 6, "U": 4, "I": 4, "clean_or_benign": 3}


@pytest.fixture(scope="module")
def v1():
    return load_config(V1)


@pytest.fixture(scope="module")
def dev_pool(v1, baseline):
    pool = []
    for p in v1.plans:
        if p.split == "dev":
            s = generate_singles(baseline[p.system], list(p.scenarios), list(p.operators),
                                 p.seed)
            pool += [(p.system, c) for c in s.cases]
    return pool


@pytest.fixture(scope="module")
def built(tmp_path_factory, repo, v1):
    out = tmp_path_factory.mktemp("v1") / "ds"
    return out, run_config(repo=repo, config=v1, out=out)


def ops(v1):
    return list(next(p for p in v1.plans if p.split == "dev").operators)


# --- sample() ------------------------------------------------------------------

def test_same_inputs_same_sample(v1, dev_pool):
    a = sample(dev_pool, QUOTA, ops(v1), 295, "dev", clean=2)
    b = sample(list(reversed(dev_pool)), QUOTA, ops(v1), 295, "dev", clean=2)
    assert [c.case_id for _, c in a.selected] == [c.case_id for _, c in b.selected]
    assert a.record == b.record
    other = sample(dev_pool, QUOTA, ops(v1), 296, "dev", clean=2)
    assert {c.case_id for _, c in other.selected} != {c.case_id for _, c in a.selected}


def test_quota_and_no_near_duplicates(v1, dev_pool):
    s = sample(dev_pool, QUOTA, ops(v1), 295, "dev", clean=2)
    cats = Counter(category(c) for _, c in s.selected)
    for k in ("C", "U", "I"):
        assert cats[k] == min(QUOTA[k], s.record["available"][k]) == s.record["selected"][k]
    keys = [near_key(system, c) for system, c in s.selected]
    assert len(keys) == len(set(keys))
    assert s.record["selected"]["clean_or_benign"] == 2  # below the quota of 3
    assert set(s.record) == {"quota", "pool", "near_duplicates", "available", "selected",
                             "by_operator"}


def test_operators_take_turns(v1, dev_pool):
    """No operator gets two more cases than another of its category while that
    other still had cases left."""
    s = sample(dev_pool, QUOTA, ops(v1), 295, "dev", clean=2)
    distinct = {}
    for system, c in dev_pool:
        distinct.setdefault(c.candidate.site.operator, set()).add(near_key(system, c))
    got = s.record["by_operator"]
    for a in got:
        for b in got:
            same_cat = (a[0] == b[0])  # C1a, C2 ... / U1, U6 / I1
            if same_cat and got[a] >= got[b] + 2:
                assert got[b] == len(distinct.get(b, ())), (a, b, got)


def test_a_large_quota_takes_every_distinct_case(v1, dev_pool):
    big = dict.fromkeys(QUOTA_KEYS, 1000)
    s = sample(dev_pool, big, ops(v1), 295, "dev", clean=2)
    assert len(s.selected) == len({near_key(sys, c) for sys, c in dev_pool})
    assert s.record["near_duplicates"] == len(dev_pool) - len(s.selected)


# --- configuration -------------------------------------------------------------

def test_v1_uses_the_adr_0002_quota(v1):
    quota = {p.split: dict(p.quota) for p in v1.plans}
    assert quota == {"dev": {"C": 16, "U": 12, "I": 8, "clean_or_benign": 3},
                     "test": {"C": 32, "U": 24, "I": 8, "clean_or_benign": 2}}


@pytest.mark.parametrize("quota", [{"C": 1, "U": 1, "I": 1}, {**QUOTA, "C": -1},
                                   {**QUOTA, "U": True}, [1, 2, 3, 4]])
def test_bad_quota(tmp_path, quota):
    data = json.loads(V1.read_text())
    data.pop("crosscheck", None)  # it covers the real v1 build only
    data["splits"]["dev"]["quota"] = quota
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigError, match="quota"):
        load_config(path)


def test_without_a_quota_nothing_is_sampled(tmp_path, repo):
    data = json.loads(V1.read_text())
    data.pop("crosscheck", None)  # it covers the real v1 build only
    data.pop("patches", None)
    for split in data["splits"].values():
        split.pop("quota")
    data["operators"] = ["C4"]
    data["splits"]["test"]["operators"] = ["C4"]
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(data))
    m = run_config(repo=repo, config=load_config(path), out=tmp_path / "ds")
    assert m["samples"] == {}
    for systems in m["splits"].values():
        for part in systems.values():
            assert part["singles"] == part["counts"]["C4"]["accepted"]


# --- the v1 dataset --------------------------------------------------------------

def test_v1_manifest_records_the_sample(built):
    _, m = built
    assert set(m["samples"]) == {"dev", "test"}
    for split, rec in m["samples"].items():
        singles = sum(part["singles"] for part in m["splits"][split].values())
        assert singles == sum(rec["selected"][k] for k in ("C", "U", "I"))
        assert sum(rec["by_operator"].values()) == singles
        for k in QUOTA_KEYS:
            assert rec["selected"][k] <= rec["quota"][k]


def test_v1_triples_do_not_reuse_sampled_singles(built):
    out, m = built
    for split in ("dev", "test"):
        singles, in_triples = set(), []
        for f in sorted((out / "labels").glob("*.json")):
            label = json.loads(f.read_text())
            if label["split"] != split:
                continue
            keys = [(label["base"]["system"], d["location"]["object_id"],
                     d["location"]["field"], json.dumps(d["edits"], sort_keys=True))
                    for d in label["defects"]]
            if label["case_type"] == "single":
                singles.update(keys)
            elif label["case_type"] == "triple":
                in_triples += keys
        assert in_triples and not singles & set(in_triples)
        assert len(in_triples) == len(set(in_triples))
