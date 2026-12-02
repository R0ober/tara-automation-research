"""Generate and atomically validate ISO 21434 attack trees for one threat scenario."""

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from jsonpointer import EndOfList, resolve_pointer
from langchain.agents import create_agent
from langchain.agents.structured_output import ToolStrategy
from langchain_core.language_models import BaseChatModel
from pydantic import BaseModel, Field

from tara_generation.agents.stage_1.middleware import log_model_decision, log_tool_result
from tara_generation.agents.stage_3.tools import build_stage3_validation_tools
from tara_generation.inventory_schema import ArchitectureCitation, NonblankText
from tara_generation.tools.item_definition import inspect_item_element, parse_item_definition
from tara_generation.tools.path_validator import verify_attack_tree_node, verify_trust_zone_traversal


class NodeFeasibility(BaseModel):
    """ISO/SAE 21434 Clause 15.7 Feasibility Rating (required for LEAF_EXPLOIT nodes)."""
    feasibility_rating: NonblankText  # 'High', 'Medium', 'Low', 'Very low'
    rationale: NonblankText


class AttackTreeNodeModel(BaseModel):
    """A single node or gate within the hierarchical attack tree."""
    node_id: NonblankText
    parent_node_id: NonblankText | None = None  # None for ROOT
    node_type: NonblankText  # 'ROOT', 'OR_GATE', 'AND_GATE', 'LEAF_EXPLOIT'
    sequence_order: int = 0
    description: NonblankText
    
    # Architectural Grounding (Optional for gates, required/verified for exploits)
    component_id: NonblankText | None = None
    entry_point: NonblankText | None = None
    evidence: ArchitectureCitation | None = None
    
    # Feasibility (Mandatory if node_type == 'LEAF_EXPLOIT')
    feasibility: NodeFeasibility | None = None


class ThreatAttackTree(BaseModel):
    """Complete hierarchical attack tree breakdown for a single threat scenario."""
    nodes: list[AttackTreeNodeModel] = Field(min_length=1)


TASK_PROMPT = (
    "Construct a rigorous, top-down ISO/SAE 21434 attack tree for the assigned threat scenario. "
    "Deconstruct the threat into logical gates (OR_GATE, AND_GATE) and ultimate technical exploit steps (LEAF_EXPLOIT). "
    "Every leaf exploit step MUST be anchored to a valid component and interface/entry point from the architecture, "
    "and must include an ISO 21434 Clause 15.7 feasibility rating ('High', 'Medium', 'Low', 'Very low') with a clear rationale. "
    "Use your validation tools to check component interfaces before proposing nodes."
)


def run_tree_pass(
    model: BaseChatModel, item_path: Path, database: Path, threat_id: str,
    *, iso_db: Path | None = None
) -> int:
    """Generates an attack tree for one threat scenario and commits the validated pass atomically.

    Returns:
        The number of saved nodes in the attack tree.
    """
    raw = item_path.read_bytes()
    item = parse_item_definition(raw)

    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=rw", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        
        inputs = db.execute("SELECT input_sha256 FROM run_inputs").fetchone()
        if not inputs or inputs["input_sha256"] != hashlib.sha256(raw).hexdigest():
            raise ValueError("Database does not match the supplied item definition.")
        
        threat = db.execute("SELECT * FROM threat_scenarios WHERE threat_id = ?", (threat_id,)).fetchone()
        if threat is None:
            raise ValueError(f"Unknown threat scenario: {threat_id}")
        if db.execute("SELECT 1 FROM attack_tree_passes WHERE threat_id = ?", (threat_id,)).fetchone():
            raise ValueError(f"Attack tree already completed for threat: {threat_id}")

        tools = build_stage3_validation_tools(item)
        agent = create_agent(
            model,
            system_prompt=TASK_PROMPT,
            tools=tools,
            response_format=ToolStrategy(ThreatAttackTree),
            middleware=[log_model_decision, log_tool_result],
        )
        
        context = {"threat_scenario": dict(threat)}
        result = agent.invoke(
            {"messages": [{"role": "user", "content": json.dumps(context)}]},
            config={"recursion_limit": 40},
        )
        answer = result.get("structured_response")
        
        if not isinstance(answer, ThreatAttackTree):
            raise ValueError("Expected a structured AttackTree response.")

        # Deterministic Post-Validation of the Tree Structure and Architecture
        node_ids = {n.node_id for n in answer.nodes}
        root_count = 0

        for node in answer.nodes:
            # 1. Validate Parent References
            if node.parent_node_id is not None:
                if node.parent_node_id not in node_ids:
                    raise ValueError(f"Node {node.node_id} references unknown parent {node.parent_node_id}")
            else:
                root_count += 1

            if node.node_type == "ROOT" and node.parent_node_id is not None:
                raise ValueError(f"ROOT node {node.node_id} cannot have a parent.")

            # 2. Validate Architectural Grounding for Leaves/Exploits
            if node.component_id:
                val_res = verify_attack_tree_node(item, node.component_id, node.entry_point or "")
                if not val_res["valid"]:
                    raise ValueError(f"Deterministic validation failed for node {node.node_id}: {val_res['error']}")

            # 3. Validate Evidence JSON Pointers if provided
            if node.evidence:
                root = inspect_item_element(item, node.evidence.element_id)["pointer"]
                if node.evidence.pointer != root and not node.evidence.pointer.startswith(root + "/"):
                    raise ValueError(f"Evidence outside {node.evidence.element_id}: {node.evidence.pointer}")
                missing = object()
                value = resolve_pointer(item, node.evidence.pointer, default=missing)
                if value is missing or isinstance(value, EndOfList):
                    raise ValueError(f"Invalid evidence pointer: {node.evidence.pointer}")

            # 4. Validate ISO Feasibility Requirements for Leaf Exploits
            if node.node_type == "LEAF_EXPLOIT" and not node.feasibility:
                raise ValueError(f"Leaf exploit node {node.node_id} is missing an ISO 21434 feasibility rating.")

        if root_count != 1:
            raise ValueError(f"Attack tree must have exactly one ROOT node (found {root_count}).")
        
        if len(node_ids) != len(answer.nodes):
            raise ValueError("Attack tree contains duplicate node_id values.")

        # Verify every node reaches the single ROOT without cycles
        children_map: dict[str | None, list[str]] = {}
        for n in answer.nodes:
            children_map.setdefault(n.parent_node_id, []).append(n.node_id)

        root_id = children_map[None][0]
        visited = set()
        stack = [root_id]
        while stack:
            curr = stack.pop()
            if curr in visited:
                raise ValueError(f"Cycle detected in attack tree at node {curr}.")
            visited.add(curr)
            stack.extend(children_map.get(curr, []))

        if len(visited) != len(answer.nodes):
            unreachable = node_ids - visited
            raise ValueError(f"Disconnected nodes not reachable from ROOT: {sorted(unreachable)}")
        
        # Atomic Commit to SQLite
        with db:
            db.execute("INSERT INTO attack_tree_passes (threat_id, status) VALUES (?, 'completed')", (threat_id,))
            
            for node in answer.nodes:
                evidence_ptr = node.evidence.pointer if node.evidence else None
                db.execute(
                    """
                    INSERT INTO attack_tree_nodes (
                        node_id, threat_id, parent_node_id, node_type, sequence_order,
                        description, component_id, entry_point, evidence_pointer
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        node.node_id, threat_id, node.parent_node_id, node.node_type, node.sequence_order,
                        node.description, node.component_id, node.entry_point, evidence_ptr
                    ),
                )

                if node.feasibility:
                    db.execute(
                        """
                        INSERT INTO node_feasibility (threat_id, node_id, feasibility_rating, rationale)
                        VALUES (?, ?, ?, ?)
                        """,
                        (threat_id, node.node_id, node.feasibility.feasibility_rating, node.feasibility.rationale),
                    )
        
        return len(answer.nodes)
