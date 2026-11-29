import json
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from tara_generation.tools.iso import search_local_iso_database
from tara_generation.tools.mitre import get_db_connection, search_mitre_attack


def check_component_cves(cpe_string: str, nvd_api_key: str = None):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Check local cache first
    cursor.execute("SELECT response_json FROM cve_cache WHERE cpe = ?", (cpe_string,))
    cached = cursor.fetchone()
    if cached:
        conn.close()
        return json.loads(cached["response_json"])
    
    
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={cpe_string}"
    headers = {"apiKey": nvd_api_key} if nvd_api_key else {}
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        data = response.json()
    except Exception as e:
        conn.close()
        print(f"Error fetching CVEs from NVD API: {e}")
        return []

    cves = []
    vulnerabilities = data.get("vulnerabilities", [])
    for v in vulnerabilities:
        cve_data = v.get("cve", {})
        descriptions = cve_data.get("descriptions", [])
        desc_value = descriptions[0].get("value") if descriptions else None
        
        metrics = cve_data.get("metrics", {})
        cvss_v31 = metrics.get("cvssMetricV31", [{}])
        cvss_data = cvss_v31[0].get("cvssData", {}) if cvss_v31 else {}
        
        cves.append({
            "cve_id": cve_data.get("id"),
            "description": desc_value,
            "cvss_score": cvss_data.get("baseScore"),
            "attack_vector": cvss_data.get("attackVector")
        })

    # Save to local SQLite cache
    cursor.execute(
        "INSERT OR REPLACE INTO cve_cache (cpe, response_json, updated_at) VALUES (?, ?, ?)",
        (cpe_string, json.dumps(cves), int(__import__('time').time() * 1000))
    )
    conn.commit()
    conn.close()

    return cves
