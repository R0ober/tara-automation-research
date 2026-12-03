"""Everything that reads or writes the Stage 2 database, ``scenarios.db``.

No other module runs SQL against this database. If you need a new query, add
a method here.

What the tables hold
--------------------
Copied from the inputs when the database is created (never changed later):

    run_inputs               the item ID and the SHA-256 of every input file
    assets                   one row per consolidated asset
    asset_requirements       the security property claims of each asset
    requirement_evidence     the citations behind each claim
    source_damage_scenarios  the damage scenarios written in the item

Written by the threat scenario passes:

    scenario_passes          one row per asset whose pass completed
    threat_scenarios         the scenarios of completed passes
    scenario_requirements    which claims each scenario affects
    scenario_damage          which damage scenarios each scenario leads to
    scenario_failures        the latest error of each asset that failed
    scenario_attempts        the history of every attempt, per asset

An asset's status follows from these tables:

    completed  it has a row in scenario_passes
    failed     it has a row in scenario_failures
    pending    neither

A pass writes its scenario_passes row and its scenarios in one transaction,
so a completed asset always has all of its scenarios.

Resuming: a new run starts from a copy of an earlier run's database (a
"checkpoint") and only runs the assets that are not completed.
"""

import json
import os
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from tara_generation import contracts, errors

SCHEMA = """
CREATE TABLE run_inputs (
    item_id TEXT PRIMARY KEY,
    input_sha256 TEXT NOT NULL,
    consolidated_inventory_sha256 TEXT NOT NULL,
    candidate_inventory_sha256 TEXT NOT NULL,
    review_status TEXT NOT NULL
);
CREATE TABLE assets (asset_id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE asset_requirements (
    source_candidate_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    function_id TEXT NOT NULL,
    security_property TEXT NOT NULL,
    rationale TEXT NOT NULL
);
CREATE TABLE requirement_evidence (
    source_candidate_id TEXT NOT NULL REFERENCES asset_requirements(source_candidate_id),
    position INTEGER NOT NULL,
    element_id TEXT NOT NULL,
    pointer TEXT NOT NULL,
    PRIMARY KEY (source_candidate_id, position)
);
CREATE TABLE source_damage_scenarios (
    damage_id TEXT NOT NULL,
    source_asset_id TEXT NOT NULL,
    description TEXT NOT NULL,
    pointer TEXT NOT NULL UNIQUE,
    PRIMARY KEY (source_asset_id, damage_id)
);
CREATE TABLE scenario_passes (asset_id TEXT PRIMARY KEY REFERENCES assets(asset_id));
CREATE TABLE threat_scenarios (
    threat_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES scenario_passes(asset_id),
    description TEXT NOT NULL,
    assumptions_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);
CREATE TABLE scenario_requirements (
    threat_id TEXT NOT NULL REFERENCES threat_scenarios(threat_id),
    source_candidate_id TEXT NOT NULL REFERENCES asset_requirements(source_candidate_id),
    PRIMARY KEY (threat_id, source_candidate_id)
);
CREATE TABLE scenario_damage (
    threat_id TEXT NOT NULL REFERENCES threat_scenarios(threat_id),
    pointer TEXT NOT NULL REFERENCES source_damage_scenarios(pointer),
    rationale TEXT NOT NULL,
    PRIMARY KEY (threat_id, pointer)
);
"""

# Attempt history. "IF NOT EXISTS" because older checkpoints were created
# without these tables; start_new_run() adds them.
HISTORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS scenario_failures (
    asset_id TEXT PRIMARY KEY REFERENCES assets(asset_id), error TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scenario_attempts (
    asset_id TEXT NOT NULL REFERENCES assets(asset_id), attempt INTEGER NOT NULL,
    outcome TEXT NOT NULL, error TEXT, PRIMARY KEY (asset_id, attempt)
);
"""


@dataclass(frozen=True)
class RunInputs:
    """The input files a database was built from, identified by SHA-256."""

    item_id: str
    input_sha256: str
    consolidated_inventory_sha256: str
    candidate_inventory_sha256: str
    review_status: str


@dataclass(frozen=True)
class DamageScenario:
    """A damage scenario written in the item, and its JSON Pointer there."""

    damage_id: str
    source_asset_id: str
    description: str
    pointer: str


@dataclass(frozen=True)
class AssetContext:
    """Everything a threat scenario pass needs to know about one asset.

    Each part is a list of plain dicts, ready to send to the model as JSON.
    """

    asset: dict[str, Any]
    requirements: list[dict[str, Any]]
    damage_scenarios: list[dict[str, Any]]

    def requirement_ids(self) -> set[str]:
        return {requirement["source_candidate_id"] for requirement in self.requirements}

    def damage_pointers(self) -> set[str]:
        return {damage["pointer"] for damage in self.damage_scenarios}


@dataclass(frozen=True)
class NewScenario:
    """A validated threat scenario, ready to save."""

    description: str
    requirement_ids: list[str]
    evidence: list[dict[str, str]]
    damage_links: list[tuple[str, str]]  # (damage pointer, rationale)
    assumptions: list[str]


class ScenarioStore:
    """An open ``scenarios.db``. Use it as a context manager so it is closed:

    with ScenarioStore.open(path) as store:
        store.unfinished_assets()
    """

    def __init__(self, connection: sqlite3.Connection):
        self.db = connection

    # --- Opening, creating and copying ---------------------------------------

    @classmethod
    def open(cls, path: Path) -> "ScenarioStore":
        """Opens an existing database for reading and writing."""
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return cls(connection)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "ScenarioStore":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    @staticmethod
    def create(
        path: Path,
        run_inputs: RunInputs,
        damage_scenarios: Iterable[DamageScenario],
        assets: Iterable[contracts.ConsolidatedAsset],
    ) -> None:
        """Creates a new database from already validated inputs.

        The database is built in a temporary folder and only appears at
        ``path`` once it is complete.

        Raises:
            FileExistsError: If ``path`` already exists.
            sqlite3.IntegrityError: If the inputs repeat an ID.
        """
        with TemporaryDirectory(dir=path.parent) as folder:
            staged = Path(folder) / "run.db"
            with closing(sqlite3.connect(staged)) as connection:
                with connection:  # Commits at the end. On error, the temporary file is thrown away.
                    connection.execute("PRAGMA foreign_keys = ON")
                    connection.executescript(SCHEMA + HISTORY_SCHEMA)
                    _insert_inputs(connection, run_inputs, damage_scenarios, assets)
            # link() fails if the target exists, so we never overwrite a database.
            path.hardlink_to(staged)

    @staticmethod
    def copy_checkpoint(source: Path, destination: Path, item_sha256: str, inventory_sha256: str) -> None:
        """Copies an earlier run's database so this run can continue from it.

        The original is opened read-only and left untouched, so the earlier
        run stays reproducible.

        Raises:
            InvalidInputError: If the checkpoint was built from different inputs.
            FileExistsError: If ``destination`` already exists.
        """
        with closing(_connect_read_only(source)) as checkpoint:
            hashes = checkpoint.execute("SELECT input_sha256, consolidated_inventory_sha256 FROM run_inputs").fetchone()
            if hashes != (item_sha256, inventory_sha256):
                raise errors.InvalidInputError("Checkpoint does not match the item and consolidated inventory.")
            destination.touch(exist_ok=False)
            try:
                with closing(sqlite3.connect(destination)) as copy:
                    checkpoint.backup(copy)
            except Exception:
                destination.unlink()
                raise

    @classmethod
    def export_completed_run(cls, source: Path, destination: Path, *, item_id: str, item_sha256: str) -> None:
        """Publishes a complete Stage 2 snapshot with its original evidence links.

        Raises:
            InvalidInputError: The item differs, an asset is unfinished, or the
                run contains no scenarios.
            FileExistsError: The destination already exists.
        """
        with TemporaryDirectory(dir=destination.parent) as directory:
            snapshot = Path(directory) / "scenarios.db"
            with closing(_connect_read_only(source)) as original, closing(sqlite3.connect(snapshot)) as copy:
                original.backup(copy)

            with cls.open(snapshot) as store:
                inputs = store.db.execute("SELECT item_id, input_sha256 FROM run_inputs").fetchall()
                if [tuple(row) for row in inputs] != [(item_id, item_sha256)]:
                    raise errors.InvalidInputError("Stage 2 item ID or SHA-256 does not match the reviewed item.")
                if not store.all_assets_completed():
                    raise errors.InvalidInputError("Stage 2 has unfinished assets.")
                if not store.db.execute("SELECT 1 FROM threat_scenarios LIMIT 1").fetchone():
                    raise errors.InvalidInputError("Stage 2 has no threat scenarios.")

            os.link(snapshot, destination)

    # --- Run bookkeeping -------------------------------------------------------

    def check_item_hash(self, item_sha256: str) -> None:
        """Raises InvalidInputError if the database was built from a different item."""
        inputs = self.db.execute("SELECT input_sha256 FROM run_inputs").fetchone()
        if not inputs or inputs["input_sha256"] != item_sha256:
            raise errors.InvalidInputError("Database does not match the supplied item.")

    def start_new_run(self) -> None:
        """Gets the database ready for a new run.

        Adds the history tables to older checkpoints, imports their outcomes,
        and marks attempts that were still "running" when a previous job
        stopped: "completed" if their pass was saved, otherwise "interrupted".
        """
        self.db.executescript(
            HISTORY_SCHEMA
            + """
            INSERT OR IGNORE INTO scenario_attempts
                SELECT asset_id, 1, 'completed', NULL FROM scenario_passes;
            INSERT OR IGNORE INTO scenario_attempts
                SELECT asset_id, 1, 'failed', error FROM scenario_failures;
            UPDATE scenario_attempts SET outcome='completed'
                WHERE outcome='running' AND asset_id IN (SELECT asset_id FROM scenario_passes);
            UPDATE scenario_attempts SET outcome='interrupted', error='Interrupted before commit'
                WHERE outcome='running';
            DELETE FROM scenario_failures WHERE asset_id IN (SELECT asset_id FROM scenario_passes);
            """
        )

    def unfinished_assets(self) -> list[tuple[str, str | None]]:
        """Returns ``(asset_id, last_error)`` for every asset without a completed pass."""
        rows = self.db.execute("""
            SELECT a.asset_id, f.error FROM assets a LEFT JOIN scenario_failures f USING(asset_id)
            WHERE a.asset_id NOT IN (SELECT asset_id FROM scenario_passes) ORDER BY a.asset_id
        """).fetchall()
        return [(row["asset_id"], row["error"]) for row in rows]

    def all_assets_completed(self) -> bool:
        return not self.db.execute("SELECT asset_id FROM assets EXCEPT SELECT asset_id FROM scenario_passes").fetchone()

    def start_attempt(self, asset_id: str) -> int:
        """Records a new "running" attempt for the asset and returns its number (1, 2, ...)."""
        with self.db:
            attempt = self.db.execute(
                "SELECT COALESCE(MAX(attempt), 0) + 1 FROM scenario_attempts WHERE asset_id=?", (asset_id,)
            ).fetchone()[0]
            self.db.execute("INSERT INTO scenario_attempts VALUES (?, ?, 'running', NULL)", (asset_id, attempt))
        return attempt

    def record_success(self, asset_id: str, attempt: int) -> None:
        with self.db:
            self.db.execute("DELETE FROM scenario_failures WHERE asset_id=?", (asset_id,))
            self.db.execute(
                "UPDATE scenario_attempts SET outcome='completed' WHERE asset_id=? AND attempt=?", (asset_id, attempt)
            )

    def record_failure(self, asset_id: str, attempt: int, error: str) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO scenario_failures VALUES (?, ?)", (asset_id, error))
            self.db.execute(
                "UPDATE scenario_attempts SET outcome='failed', error=? WHERE asset_id=? AND attempt=?",
                (error, asset_id, attempt),
            )

    # --- One asset's pass --------------------------------------------------------

    def load_asset_context(self, asset_id: str) -> AssetContext:
        """Loads the asset, its requirements with citations, and all damage scenarios.

        Raises:
            InvalidInputError: If the asset is unknown or already completed.
        """
        asset = self.db.execute("SELECT asset_id, name FROM assets WHERE asset_id = ?", (asset_id,)).fetchone()
        if asset is None:
            raise errors.InvalidInputError(f"Unknown asset: {asset_id}")
        if self.db.execute("SELECT 1 FROM scenario_passes WHERE asset_id = ?", (asset_id,)).fetchone():
            raise errors.InvalidInputError(f"Asset already completed: {asset_id}")

        requirements = []
        for row in self.db.execute(
            "SELECT source_candidate_id, asset_id, function_id, security_property, rationale "
            "FROM asset_requirements WHERE asset_id = ?",
            (asset_id,),
        ).fetchall():
            evidence = self.db.execute(
                "SELECT element_id, pointer FROM requirement_evidence WHERE source_candidate_id = ? ORDER BY position",
                (row["source_candidate_id"],),
            )
            requirements.append({**dict(row), "evidence": [dict(citation) for citation in evidence]})

        damage_scenarios = [
            dict(row)
            for row in self.db.execute(
                "SELECT damage_id, source_asset_id, description, pointer FROM source_damage_scenarios"
            )
        ]
        return AssetContext(asset=dict(asset), requirements=requirements, damage_scenarios=damage_scenarios)

    def save_scenarios(self, asset_id: str, scenarios: list[NewScenario]) -> None:
        """Marks the asset completed and saves its scenarios, all in one transaction.

        Scenario IDs are ``<asset_id>:scenario:<n>``, numbered from 1.
        """
        with self.db:
            self.db.execute("INSERT INTO scenario_passes VALUES (?)", (asset_id,))
            for number, scenario in enumerate(scenarios, start=1):
                scenario_id = f"{asset_id}:scenario:{number}"
                self.db.execute(
                    "INSERT INTO threat_scenarios VALUES (?, ?, ?, ?, ?)",
                    (
                        scenario_id,
                        asset_id,
                        scenario.description,
                        json.dumps(scenario.assumptions),
                        json.dumps(scenario.evidence),
                    ),
                )
                self.db.executemany(
                    "INSERT INTO scenario_requirements VALUES (?, ?)",
                    [(scenario_id, requirement_id) for requirement_id in scenario.requirement_ids],
                )
                self.db.executemany(
                    "INSERT INTO scenario_damage VALUES (?, ?, ?)",
                    [(scenario_id, pointer, rationale) for pointer, rationale in scenario.damage_links],
                )

    # --- Report ------------------------------------------------------------------

    def build_report(self) -> dict[str, Any]:
        """Builds threat-scenarios.json: the run inputs, then each asset with its
        status, attempt history and saved scenarios."""
        report = dict(self.db.execute("SELECT * FROM run_inputs").fetchone())
        report["assets"] = [
            self._asset_report(row)
            for row in self.db.execute("""
            SELECT a.*, CASE WHEN p.asset_id IS NOT NULL THEN 'completed'
                             WHEN f.asset_id IS NOT NULL THEN 'failed' ELSE 'pending' END AS status,
                   f.error
            FROM assets a LEFT JOIN scenario_passes p USING(asset_id)
            LEFT JOIN scenario_failures f USING(asset_id) ORDER BY a.asset_id
        """).fetchall()
        ]
        return report

    def _asset_report(self, row: sqlite3.Row) -> dict[str, Any]:
        asset = dict(row)
        asset["attempts"] = [
            dict(attempt)
            for attempt in self.db.execute(
                "SELECT attempt, outcome, error FROM scenario_attempts WHERE asset_id=? ORDER BY attempt",
                (row["asset_id"],),
            )
        ]
        asset["scenarios"] = [
            self._scenario_report(scenario)
            for scenario in self.db.execute(
                "SELECT * FROM threat_scenarios WHERE asset_id=? ORDER BY threat_id", (row["asset_id"],)
            ).fetchall()
        ]
        return asset

    def _scenario_report(self, row: sqlite3.Row) -> dict[str, Any]:
        scenario = dict(row)
        # Lists are stored as JSON text. Turn them back into lists for the report.
        for key in ("assumptions", "evidence"):
            scenario[key] = json.loads(scenario.pop(key + "_json"))
        scenario["requirements"] = [
            dict(requirement)
            for requirement in self.db.execute(
                """
                SELECT source_candidate_id, function_id, security_property
                FROM scenario_requirements JOIN asset_requirements USING(source_candidate_id)
                WHERE threat_id=? ORDER BY source_candidate_id
                """,
                (row["threat_id"],),
            )
        ]
        scenario["damage_links"] = [
            dict(link)
            for link in self.db.execute(
                """
                SELECT pointer, damage_id, source_asset_id, rationale
                FROM scenario_damage JOIN source_damage_scenarios USING(pointer)
                WHERE threat_id=? ORDER BY pointer
                """,
                (row["threat_id"],),
            )
        ]
        return scenario


def _connect_read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def _insert_inputs(
    connection: sqlite3.Connection,
    run_inputs: RunInputs,
    damage_scenarios: Iterable[DamageScenario],
    assets: Iterable[contracts.ConsolidatedAsset],
) -> None:
    connection.execute(
        "INSERT INTO run_inputs VALUES (?, ?, ?, ?, ?)",
        (
            run_inputs.item_id,
            run_inputs.input_sha256,
            run_inputs.consolidated_inventory_sha256,
            run_inputs.candidate_inventory_sha256,
            run_inputs.review_status,
        ),
    )
    for damage in damage_scenarios:
        connection.execute(
            "INSERT INTO source_damage_scenarios VALUES (?, ?, ?, ?)",
            (damage.damage_id, damage.source_asset_id, damage.description, damage.pointer),
        )
    for asset in assets:
        connection.execute("INSERT INTO assets VALUES (?, ?)", (asset.asset_id, asset.name))
        for requirement in asset.requirements:
            connection.execute(
                "INSERT INTO asset_requirements VALUES (?, ?, ?, ?, ?)",
                (
                    requirement.source_candidate_id,
                    asset.asset_id,
                    requirement.function_id,
                    requirement.security_property,
                    requirement.rationale,
                ),
            )
            for position, citation in enumerate(requirement.evidence):
                connection.execute(
                    "INSERT INTO requirement_evidence VALUES (?, ?, ?, ?)",
                    (requirement.source_candidate_id, position, citation.element_id, citation.pointer),
                )
