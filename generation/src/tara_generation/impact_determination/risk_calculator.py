"""Deterministic ISO/SAE 21434 Risk Determination Tool."""

def calculate_iso_risk(feasibility: str, impact_severity: str) -> dict:
    """Deterministically computes ISO 21434 Risk Value and Treatment Decision."""
    if not feasibility or not impact_severity:
        return {
            "risk_value": None,
            "treatment_decision": "Reduce",
            "treatment_rationale": "Feasibility or impact is unassessed; risk level remains open."
        }

    # ISO/SAE 21434 Reference Matrix Mapping
    matrix = {
        "Severe": {"High": "5 / 5", "Medium": "5 / 5", "Low": "4 / 5", "Very Low": "3 / 5"},
        "Major": {"High": "4 / 5", "Medium": "4 / 5", "Low": "3 / 5", "Very Low": "2 / 5"},
        "Moderate": {"High": "3 / 5", "Medium": "2 / 5", "Low": "2 / 5", "Very Low": "1 / 5"},
        "Negligible": {"High": "1 / 5", "Medium": "1 / 5", "Low": "1 / 5", "Very Low": "1 / 5"}
    }
    
    f_norm = feasibility.capitalize()
    if f_norm == "Very low":
        f_norm = "Very Low"

    risk_level = matrix.get(impact_severity, {}).get(f_norm, "Unassessed")
    
    return {
        "risk_value": risk_level,
        "treatment_decision": "Reduce",
        "treatment_rationale": f"Inherent risk assessed as {risk_level} based on {feasibility} feasibility and {impact_severity} impact."
    }