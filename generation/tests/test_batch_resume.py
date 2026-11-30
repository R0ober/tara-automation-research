import json
from unittest.mock import patch

from tara_generation.threat_scenarios.batch import run_batch

from helpers import write_stage2_inputs


def fake_asset_pass(visited: list[str], failing_asset: str | None):
    """A stand-in for run_asset_pass: records the asset, then fails or saves no scenarios."""

    def fake_pass(model, item_path, store, asset_id, **kwargs):
        visited.append(asset_id)
        if asset_id == failing_asset:
            raise TimeoutError("deadline")
        store.save_scenarios(asset_id, [])
        return 0

    return fake_pass


def test_only_the_failed_asset_runs_again_and_the_history_survives(tmp_path):
    item, inventory = write_stage2_inputs(tmp_path)
    checkpoint = None

    # Run 0 fails asset B. Run 1 resumes from run 0 and retries only B.
    # Run 2 resumes from run 1 and has nothing left to do.
    for run, expected_assets in enumerate((["A", "B"], ["B"], [])):
        output = tmp_path / str(run)
        output.mkdir()
        visited = []
        fake_pass = fake_asset_pass(visited, failing_asset="B" if run == 0 else None)

        with patch("tara_generation.threat_scenarios.batch.run_asset_pass", side_effect=fake_pass):
            complete = run_batch(None, item, inventory, output, tmp_path / "mitre.db", resume_from=checkpoint)

        assert visited == expected_assets
        assert complete == (run > 0)
        checkpoint = output / "scenarios.db"
        if run > 0:
            report = json.loads((output / "threat-scenarios.json").read_bytes())
            asset_b = report["assets"][1]
            assert [attempt["outcome"] for attempt in asset_b["attempts"]] == ["failed", "completed"]
