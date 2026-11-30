import sqlite3
from pathlib import Path

MITRE_DB_PATH = "./databases/mitre_attack.db"


def get_db_connection(db_path=MITRE_DB_PATH):
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row  
    return conn

# Callback 1: Standard SQL search over ICS + Enterprise MITRE ATT&CK
def search_mitre_attack(keyword: str, limit: int = 50, *, db_path=MITRE_DB_PATH):
    ''' Searches the MITRE ATT&CK database for techniques matching the given keyword. Returns a list of matching techniques with their details.
    
    Args:
        keyword (str): The search term to look for in the MITRE ATT&CK database.
        limit (int): The maximum number of results to return. Default is 50.
        
    Returns:
        List[dict]: A list of dictionaries, each containing details of a matching technique.
    
    '''
    search_term = f"%{keyword.lower()}%"
    
    conn = get_db_connection(db_path)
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
