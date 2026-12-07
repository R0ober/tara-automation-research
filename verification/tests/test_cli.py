import json
import subprocess
import sys
from pathlib import Path

from tara_verification.injection.__main__ import main
from tara_verification.injection.load import BASELINE_REV, REV_5ED3AE1

SRC = Path(__file__).resolve().parents[1] / "src"
ARGS = ["--system", "bbw", "--scenarios", "TS-BRK-01", "--operators", "C1a,C1b,C3,C4",
        "--seed", "295"]


def test_cli_writes_dataset(tmp_path, repo):
    out = tmp_path / "v0"
    assert main(["--repo", str(repo), *ARGS, "--out", str(out)]) == 0
    manifest = json.loads((out / "manifest.json").read_text("utf-8"))
    assert manifest["inputs"]["rev"] == BASELINE_REV
    assert manifest["baseline_rev"] == BASELINE_REV
    assert manifest["counts"]["C1b"] == {"sites": 4, "generated": 4, "skipped": 0,
                                         "rejected": 0, "duplicates": 0, "accepted": 4}
    assert manifest["skipped"] == [] and manifest["duplicates"] == []
    assert manifest["known_violations"] == []
    assert "B1" not in manifest["known_issues"] and "B9" in manifest["known_issues"]
    assert (out / "rejected.jsonl").read_text("utf-8") == ""
    assert manifest["total_cases"] == len(list((out / "dev" / "cases").iterdir()))


def test_cli_older_pinned_baseline(tmp_path, repo):
    """An abbreviated --rev of an older pinned baseline checks its hashes and
    records its known issues."""
    out = tmp_path / "old"
    assert main(["--repo", str(repo), *ARGS, "--out", str(out), "--rev", "5ed3ae1"]) == 0
    manifest = json.loads((out / "manifest.json").read_text("utf-8"))
    assert manifest["baseline_rev"] == manifest["inputs"]["rev"] == REV_5ED3AE1
    assert manifest["known_violations"] == [["R-REF", "AT-BRK-02-B2", "target_interface"]]
    assert {"B1", "B3", "B9"} <= set(manifest["known_issues"])


def test_cli_unpinned_inputs_have_no_known_issues(tmp_path, repo):
    """Inputs that match no pinned baseline record null known issues, not the
    issues of another baseline."""
    out = tmp_path / "unpinned"
    # ae596cd (PR 31) is on main between the two pinned baselines: its TARAs
    # differ from both, so it is no pinned baseline.
    assert main(["--repo", str(repo), *ARGS, "--out", str(out), "--rev", "ae596cd"]) == 0
    manifest = json.loads((out / "manifest.json").read_text("utf-8"))
    assert manifest["baseline_rev"] is None
    assert manifest["known_issues"] is None and manifest["known_violations"] is None


def test_cli_matches_a_pinned_baseline_by_content(tmp_path, repo):
    """05c511e~0 names the development baseline commit, but is not spelled as
    a pinned revision; its inputs match by content, so it gets that baseline's
    known issues."""
    out = tmp_path / "same"
    assert main(["--repo", str(repo), *ARGS, "--out", str(out), "--rev", "05c511e~0"]) == 0
    manifest = json.loads((out / "manifest.json").read_text("utf-8"))
    assert manifest["inputs"]["rev"] == "05c511e~0"
    assert manifest["baseline_rev"] == BASELINE_REV
    assert manifest["known_violations"] == []


def test_cli_expect_sha256_overrides_pinned_hashes(tmp_path, repo, capsys):
    out = tmp_path / "x"
    assert main(["--repo", str(repo), *ARGS, "--out", str(out),
                 "--expect-sha256", "tara=" + "0" * 64]) == 2
    assert "does not match expected" in capsys.readouterr().err


def test_cli_refuses_non_empty_out(tmp_path, repo, capsys):
    out = tmp_path / "v0"
    assert main(["--repo", str(repo), *ARGS, "--out", str(out)]) == 0
    assert main(["--repo", str(repo), *ARGS, "--out", str(out)]) == 2
    assert "not empty" in capsys.readouterr().err
    assert main(["--repo", str(repo), *ARGS, "--out", str(out), "--overwrite"]) == 0


def test_cli_wrong_hash_fails(tmp_path, repo, capsys):
    code = main(["--repo", str(repo), *ARGS, "--out", str(tmp_path / "x"),
                 "--expect-sha256", "tara=" + "0" * 64])
    assert code == 2 and "does not match expected" in capsys.readouterr().err


def test_cli_unknown_operator_fails(tmp_path, repo, capsys):
    args = ["--repo", str(repo), "--system", "bbw", "--scenarios", "TS-BRK-01",
            "--operators", "C9", "--seed", "1", "--out", str(tmp_path / "x")]
    assert main(args) == 2 and "unknown operators" in capsys.readouterr().err


def test_module_entry_point(tmp_path, repo):
    r = subprocess.run([sys.executable, "-m", "tara_verification.injection", "--help"],
                       capture_output=True, text=True, env={"PYTHONPATH": str(SRC)}, cwd=repo)
    assert r.returncode == 0 and "--seed" in r.stdout
