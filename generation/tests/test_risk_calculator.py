"""Tests for the deterministic ISO/SAE 21434 risk calculation logic."""

from tara_generation.impact_determination.risk_calculator import calculate_iso_risk

def test_calculate_iso_risk_severe_high():
    result = calculate_iso_risk("High", "Severe")
    assert result["risk_value"] == "5 / 5"
    assert result["treatment_decision"] == "Reduce"

def test_calculate_iso_risk_negligible_low():
    result = calculate_iso_risk("Low", "Negligible")
    assert result["risk_value"] == "1 / 5"
    assert result["treatment_decision"] == "Reduce"

def test_calculate_iso_risk_unassessed():
    result = calculate_iso_risk(None, "Severe")
    assert result["risk_value"] is None
    assert result["treatment_rationale"] == "Feasibility or impact is unassessed; risk level remains open."