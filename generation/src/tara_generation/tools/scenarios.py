import json
import sqlite3
from pathlib import Path

TARADB_PATH = Path(__file__).resolve().parents[3] / "databases" / "tara_scenarios.db"

schema = """
-- 1. Components and Attack Surfaces
CREATE TABLE components (
    component_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    trust_zone TEXT NOT NULL,
    asil_level TEXT,
    interfaces TEXT -- JSON list of interfaces (e.g., BLE, OBD-II, CAN)
);

-- 2. Assets and Damage Scenarios 
CREATE TABLE assets (
    asset_id TEXT PRIMARY KEY,
    component_id TEXT,
    name TEXT NOT NULL,
    cybersecurity_property TEXT CHECK(cybersecurity_property IN ('Confidentiality', 'Integrity', 'Availability')),
    damage_scenario TEXT NOT NULL,
    safety_impact TEXT CHECK(safety_impact IN ('Severe', 'Major', 'Moderate', 'Negligible')),
    operational_impact TEXT,
    FOREIGN KEY (component_id) REFERENCES components(component_id)
);

-- 3. Threat Scenarios 
CREATE TABLE threat_scenarios (
    threat_id TEXT PRIMARY KEY,
    asset_id TEXT,
    description TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id)
);

-- 4. Attack Tree Nodes & Paths 
CREATE TABLE attack_tree_nodes (
    node_id TEXT PRIMARY KEY,
    threat_id TEXT,
    parent_node_id TEXT, -- NULL for root threat scenario
    node_type TEXT CHECK(node_type IN ('ROOT', 'OR_GATE', 'AND_GATE', 'LEAF_EXPLOIT')),
    description TEXT NOT NULL,
    target_component_id TEXT,
    entry_point TEXT, -- e.g., 'Cellular Interface', 'OBD-II Port', 'Wheel-well Harness'
    FOREIGN KEY (threat_id) REFERENCES threat_scenarios(threat_id),
    FOREIGN KEY (parent_node_id) REFERENCES attack_tree_nodes(node_id),
    FOREIGN KEY (target_component_id) REFERENCES components(component_id)
);

-- 5. Attack Feasibility & Rating 
CREATE TABLE attack_feasibility (
    feasibility_id TEXT PRIMARY KEY,
    node_id TEXT,
    attack_vector TEXT CHECK(attack_vector IN ('Network', 'Adjacent', 'Local', 'Physical')),
    elapsed_time TEXT,
    specialist_expertise TEXT,
    knowledge_of_item TEXT,
    window_of_opportunity TEXT,
    equipment TEXT,
    feasibility_rating TEXT CHECK(feasibility_rating IN ('High', 'Medium', 'Low', 'Very low')),
    FOREIGN KEY (node_id) REFERENCES attack_tree_nodes(node_id)
);
"""

def create_database(path="./tara_scenarios.db"):
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript("BEGIN;\n" + schema + "\nCOMMIT;")
    finally:
        conn.close()
    print(f"Initialized scenario database at {path}.")

def get_taradb_connection(db_path=TARADB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def save_threat_scenario_to_db(
    component_id: str,
    component_name: str,
    trust_zone: str,
    asil_level: str,
    interfaces: list,
    asset_id: str,
    asset_name: str,
    cybersecurity_property: str,
    damage_scenario: str,
    safety_impact: str,
    operational_impact: str,
    threat_id: str,
    threat_description: str,
    root_cause: str,
    *,
    db_path=TARADB_PATH,
):
    """
    Generically saves any component, asset, damage scenario, and threat scenario 
    into the normalized ISO 21434 database schema, initializing a root attack tree node for Agent 2.
    """
    conn = get_taradb_connection(db_path)
    cursor = conn.cursor()
    
    try:
        # 1. Insert or Replace Component Profile
        cursor.execute("""
            INSERT OR REPLACE INTO components (component_id, name, trust_zone, asil_level, interfaces)
            VALUES (?, ?, ?, ?, ?)
        """, (component_id, component_name, trust_zone, asil_level, json.dumps(interfaces)))

        # 2. Insert or Replace Asset & Damage Scenario (Clause 15.3 & 15.5)
        cursor.execute("""
            INSERT OR REPLACE INTO assets (
                asset_id, component_id, name, cybersecurity_property, 
                damage_scenario, safety_impact, operational_impact
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            asset_id, component_id, asset_name, cybersecurity_property,
            damage_scenario, safety_impact, operational_impact
        ))

        # 3. Insert or Replace Threat Scenario (Clause 15.4)
        cursor.execute("""
            INSERT OR REPLACE INTO threat_scenarios (
                threat_id, asset_id, description, root_cause
            ) VALUES (?, ?, ?, ?)
        """, (
            threat_id, asset_id, threat_description, root_cause
        ))

        # 4. Initialize Root Attack Tree Node for Agent 2 (Clause 15.6)
        root_node_id = f"NODE-{threat_id}-ROOT"
        cursor.execute("""
            INSERT OR REPLACE INTO attack_tree_nodes (
                node_id, threat_id, parent_node_id, node_type, description, target_component_id, entry_point
            ) VALUES (?, ?, NULL, 'ROOT', ?, ?, ?)
        """, (
            root_node_id, threat_id, threat_description, component_id, "External Interface / Component Attack Surface"
        ))

        conn.commit()
        return {
            "status": "success", 
            "message": f"Threat scenario {threat_id} for asset {asset_id} successfully saved!"
        }
    except Exception as e:
        conn.rollback()
        return {"status": "error", "message": str(e)}
    finally:
        conn.close()
