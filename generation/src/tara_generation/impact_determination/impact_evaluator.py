"""Standalone ISO/SAE 21434 impact evaluation logic."""

from tara_generation.item import lookup

def evaluate_threat_impact(item: lookup.JsonObject, threat_scenario: dict) -> dict:
    """Extracts and evaluates SFOP impacts and overall severity for a threat scenario."""
    damage_links = threat_scenario.get("damage_links", [])
    damage_id = damage_links[0]["damage_id"] if damage_links else None
    
    sfop_ratings = {}
    overall_impact = "Negligible"
    
    damage_record = None
    if damage_id:
        try:
            damage_element = lookup.inspect_item_element(item, damage_id)
            damage_record = damage_element.get("record", {})
        except Exception:
            # Fallback for mock structures where lookup might fail due to strict item schema rules
            for asset in item.get("assets", []):
                for ds in asset.get("damage_scenarios", []):
                    if ds.get("damage_id") == damage_id:
                        damage_record = ds
                        break
                if damage_record:
                    break

    if damage_record:
        sfop = damage_record.get("expected_sfop_impact", {})
        severity_order = {"Negligible": 0, "Moderate": 1, "Major": 2, "Severe": 3}
        max_score = -1
        
        for dim in ["Safety", "Financial", "Operational", "Privacy"]:
            dim_data = sfop.get(dim)
            if isinstance(dim_data, dict):
                rating = dim_data.get("rating", "Negligible")
                sfop_ratings[dim] = dim_data
            elif isinstance(dim_data, str):
                rating = dim_data
                sfop_ratings[dim] = {"rating": rating}
            else:
                rating = "Negligible"
                sfop_ratings[dim] = {"rating": "Negligible"}
            
            score = severity_order.get(rating, 0)
            if score > max_score:
                max_score = score
                overall_impact = rating
            
    sfop_ratings["overall_impact_rating"] = overall_impact
    return sfop_ratings