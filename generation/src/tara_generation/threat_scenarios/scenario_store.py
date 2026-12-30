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


# Stage 3 adds these to the finished Stage 2 database. One row per tree node;
# the parent key is deferred because the model may list a child before its parent.
ATTACK_TREE_SCHEMA = """
CREATE TABLE IF NOT EXISTS attack_tree_passes (
    threat_id TEXT PRIMARY KEY REFERENCES threat_scenarios(threat_id),
    status TEXT NOT NULL CHECK(status IN ('completed', 'failed')),
    error TEXT
);
CREATE TABLE IF NOT EXISTS attack_tree_nodes (
    threat_id TEXT NOT NULL REFERENCES attack_tree_passes(threat_id),
    node_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    parent_node_id TEXT,
    node_type TEXT NOT NULL CHECK(node_type IN ('ROOT', 'OR_GATE', 'AND_GATE', 'LEAF_EXPLOIT')),
    sequence_order INTEGER NOT NULL,
    description TEXT NOT NULL,
    component_id TEXT,
    entry_point TEXT,
    evidence_element_id TEXT,
    evidence_pointer TEXT,
    feasibility_rating TEXT CHECK(feasibility_rating IN ('High', 'Medium', 'Low', 'Very low')),
    feasibility_rationale TEXT,
    assumptions_json TEXT NOT NULL,
    PRIMARY KEY (threat_id, node_id),
    UNIQUE (threat_id, position),
    FOREIGN KEY (threat_id, parent_node_id) REFERENCES attack_tree_nodes(threat_id, node_id)
        DEFERRABLE INITIALLY DEFERRED,
    CHECK ((node_type = 'ROOT') = (parent_node_id IS NULL)),
    CHECK ((evidence_element_id IS NULL) = (evidence_pointer IS NULL)),
    CHECK ((feasibility_rating IS NULL) = (feasibility_rationale IS NULL)),
    CHECK (node_type != 'LEAF_EXPLOIT' OR feasibility_rating IS NOT NULL)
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
    def open(cls, path: Path, *, read_only: bool = False) -> "ScenarioStore":
        """Opens an existing database. Reviewers can request a read-only connection."""
        mode = "ro" if read_only else "rw"
        connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode={mode}", uri=True)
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

    def review_context(self, threat_id: str) -> dict[str, Any]:
        """Returns a saved scenario with its asset, claim evidence, and damage links."""
        row = self.db.execute("SELECT * FROM threat_scenarios WHERE threat_id=?", (threat_id,)).fetchone()
        if row is None:
            raise errors.InvalidInputError(f"Unknown threat ID {threat_id!r}.")
        context = self._scenario_report(row)
        context["asset_name"] = self.db.execute(
            "SELECT name FROM assets WHERE asset_id=?", (row["asset_id"],)
        ).fetchone()[0]
        for requirement in context["requirements"]:
            claim = requirement["source_candidate_id"]
            requirement["rationale"] = self.db.execute(
                "SELECT rationale FROM asset_requirements WHERE source_candidate_id=?", (claim,)
            ).fetchone()[0]
            requirement["evidence"] = [
                dict(entry)
                for entry in self.db.execute(
                    "SELECT element_id, pointer FROM requirement_evidence"
                    " WHERE source_candidate_id=? ORDER BY position",
                    (claim,),
                )
            ]
        for damage in context["damage_links"]:
            damage["description"] = self.db.execute(
                "SELECT description FROM source_damage_scenarios WHERE pointer=?", (damage["pointer"],)
            ).fetchone()[0]
        return context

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

    # --- Attack tree run bookkeeping ------------------------------------------

    def prepare_attack_trees(self) -> list[str]:
        """Creates the tree tables and returns the saved threat IDs."""
        self.db.executescript(ATTACK_TREE_SCHEMA)
        return [row[0] for row in self.db.execute("SELECT threat_id FROM threat_scenarios ORDER BY threat_id")]

    def attack_tree_completed(self, threat_id: str) -> bool:
        row = self.db.execute("SELECT status FROM attack_tree_passes WHERE threat_id=?", (threat_id,)).fetchone()
        return bool(row and row[0] == "completed")

    def save_attack_tree(self, threat_id: str, nodes: list[dict[str, Any]]) -> None:
        """Saves a complete validated tree in one transaction.

        Args:
            threat_id: The scenario the tree belongs to.
            nodes: Every node, as ``TreeNode.model_dump()`` returns it, in the model's order.
        """
        rows = []
        for position, node in enumerate(nodes):
            evidence = node["evidence"] or {}
            feasibility = node["feasibility"] or {}
            rows.append(
                (
                    threat_id,
                    node["node_id"],
                    position,
                    node["parent_node_id"],
                    node["node_type"],
                    node["sequence_order"],
                    node["description"],
                    node["component_id"],
                    node["entry_point"],
                    evidence.get("element_id"),
                    evidence.get("pointer"),
                    feasibility.get("feasibility_rating"),
                    feasibility.get("rationale"),
                    json.dumps(node["assumptions"]),
                )
            )
        with self.db:
            self.db.execute("DELETE FROM attack_tree_nodes WHERE threat_id=?", (threat_id,))
            self.db.execute("INSERT OR REPLACE INTO attack_tree_passes VALUES (?, 'completed', NULL)", (threat_id,))
            self.db.executemany(f"INSERT INTO attack_tree_nodes VALUES ({', '.join('?' * 14)})", rows)

    def record_attack_tree_failure(self, threat_id: str, error: str) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO attack_tree_passes VALUES (?, 'failed', ?)", (threat_id, error))

    def all_attack_trees_completed(self) -> bool:
        return not self.db.execute("""
            SELECT t.threat_id FROM threat_scenarios t
            LEFT JOIN attack_tree_passes p USING(threat_id)
            WHERE p.status IS NULL OR p.status != 'completed'
        """).fetchone()

    def load_attack_tree(self, threat_id: str) -> list[dict[str, Any]]:
        """Returns the saved nodes in the shape ``TreeNode`` reads, in the order they were saved."""
        nodes = []
        for row in self.db.execute("SELECT * FROM attack_tree_nodes WHERE threat_id=? ORDER BY position", (threat_id,)):
            evidence = None
            if row["evidence_element_id"] is not None:
                evidence = {"element_id": row["evidence_element_id"], "pointer": row["evidence_pointer"]}
            feasibility = None
            if row["feasibility_rating"] is not None:
                feasibility = {
                    "feasibility_rating": row["feasibility_rating"],
                    "rationale": row["feasibility_rationale"],
                }
            nodes.append(
                {
                    "node_id": row["node_id"],
                    "parent_node_id": row["parent_node_id"],
                    "node_type": row["node_type"],
                    "sequence_order": row["sequence_order"],
                    "description": row["description"],
                    "component_id": row["component_id"],
                    "entry_point": row["entry_point"],
                    "evidence": evidence,
                    "feasibility": feasibility,
                    "assumptions": json.loads(row["assumptions_json"]),
                }
            )
        return nodes

    def build_attack_tree_report(self) -> dict[str, Any]:
        """Exports saved trees with the Stage 2 context that supports them."""
        scenarios = []
        for row in self.db.execute("SELECT threat_id FROM threat_scenarios ORDER BY threat_id"):
            threat_id = row[0]
            context = self.review_context(threat_id)
            pass_row = self.db.execute(
                "SELECT status, error FROM attack_tree_passes WHERE threat_id=?", (threat_id,)
            ).fetchone()
            context["tree_status"] = pass_row["status"] if pass_row else "pending"
            context["tree_error"] = pass_row["error"] if pass_row else None
            nodes = self.load_attack_tree(threat_id)
            context["attack_tree"] = {"threat_id": threat_id, "nodes": nodes} if nodes else None
            scenarios.append(context)
        return {
            "item_id": self.db.execute("SELECT item_id FROM run_inputs").fetchone()[0],
            "threat_scenarios": scenarios,
        }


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
