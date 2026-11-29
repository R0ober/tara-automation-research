import sqlite3

MITRE_DB_PATH = "./databases/mitre_attack.db"


def get_db_connection():
    conn = sqlite3.connect(MITRE_DB_PATH)
    conn.row_factory = sqlite3.Row  
    return conn

# Callback 1: Standard SQL search over ICS + Enterprise MITRE ATT&CK
def search_mitre_attack(keyword: str, limit: int = 50):
    search_term = f"%{keyword.lower()}%"
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    query = """
        SELECT attack_id, domain, name, tactics, platforms, description
        FROM techniques
        WHERE LOWER(attack_id) LIKE ? OR LOWER(name) LIKE ? OR LOWER(description) LIKE ? OR LOWER(platforms) LIKE ?
        LIMIT ?
    """
    
    cursor.execute(query, (search_term, search_term, search_term, search_term, limit))
    rows = cursor.fetchall()
    conn.close()
    
    # Convert sqlite3.Row objects to standard dictionaries
    return [dict(row) for row in rows]
