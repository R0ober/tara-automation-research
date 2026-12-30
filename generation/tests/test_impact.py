"""Comprehensive tests for the standalone ISO/SAE 21434 impact evaluation logic."""

import pytest
from tara_generation.errors import ElementLookupError
from tara_generation.impact_determination.impact_evaluator import evaluate_threat_impact
from pathlib import Path
from tara_generation.item import lookup
def test_evaluate_threat_impact_severe_wins():
    """1. Verifies that 'Severe' correctly overrides lower severities as the overall impact."""
    mock_item = {
        "assets": [{
            "damage_scenarios": [{
                "damage_id": "DS-01",
                "expected_sfop_impact": {
                    "Safety": {"rating": "Severe"},
                    "Financial": {"rating": "Major"},
                    "Operational": {"rating": "Moderate"},
                    "Privacy": {"rating": "Negligible"}
                }
            }]
        }]
    }
    mock_threat = {"damage_links": [{"damage_id": "DS-01"}]}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Severe"
    assert result["Safety"]["rating"] == "Severe"

def test_evaluate_threat_impact_all_negligible():
    """2. Verifies that when all dimensions are Negligible, overall impact is Negligible."""
    mock_item = {
        "assets": [{
            "damage_scenarios": [{
                "damage_id": "DS-02",
                "expected_sfop_impact": {
                    "Safety": {"rating": "Negligible"},
                    "Financial": {"rating": "Negligible"},
                    "Operational": {"rating": "Negligible"},
                    "Privacy": {"rating": "Negligible"}
                }
            }]
        }]
    }
    mock_threat = {"damage_links": [{"damage_id": "DS-02"}]}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Negligible"

def test_evaluate_threat_impact_all_severe():
    """3. Verifies that when all dimensions are Severe, overall impact is Severe."""
    mock_item = {
        "assets": [{
            "damage_scenarios": [{
                "damage_id": "DS-03",
                "expected_sfop_impact": {
                    "Safety": {"rating": "Severe"},
                    "Financial": {"rating": "Severe"},
                    "Operational": {"rating": "Severe"},
                    "Privacy": {"rating": "Severe"}
                }
            }]
        }]
    }
    mock_threat = {"damage_links": [{"damage_id": "DS-03"}]}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Severe"

def test_evaluate_threat_impact_string_format_values():
    """4. Verifies handling when SFOP values are supplied as raw strings instead of dicts."""
    mock_item = {
        "assets": [{
            "damage_scenarios": [{
                "damage_id": "DS-04",
                "expected_sfop_impact": {
                    "Safety": "Major",
                    "Financial": "Moderate",
                    "Operational": "Negligible",
                    "Privacy": "Negligible"
                }
            }]
        }]
    }
    mock_threat = {"damage_links": [{"damage_id": "DS-04"}]}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Major"
    assert result["Safety"]["rating"] == "Major"

def test_evaluate_threat_impact_empty_damage_links():
    """5. Verifies graceful fallback when damage_links is an empty list."""
    mock_item = {"assets": []}
    mock_threat = {"damage_links": []}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Negligible"

def test_evaluate_threat_impact_missing_damage_links_key():
    """6. Verifies graceful fallback when damage_links key is completely absent."""
    mock_item = {"assets": []}
    mock_threat = {}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Negligible"

def test_evaluate_threat_impact_unknown_damage_id():
    """7. Verifies exception handling when the damage ID does not exist in the item definition."""
    mock_item = {"assets": [{"damage_scenarios": []}]}
    mock_threat = {"damage_links": [{"damage_id": "DS-UNKNOWN"}]}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Negligible"

def test_evaluate_threat_impact_moderate_highest():
    """8. Verifies that Moderate correctly wins when no Major or Severe ratings are present."""
    mock_item = {
        "assets": [{
            "damage_scenarios": [{
                "damage_id": "DS-05",
                "expected_sfop_impact": {
                    "Safety": {"rating": "Negligible"},
                    "Financial": {"rating": "Moderate"},
                    "Operational": {"rating": "Negligible"},
                    "Privacy": {"rating": "Negligible"}
                }
            }]
        }]
    }
    mock_threat = {"damage_links": [{"damage_id": "DS-05"}]}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Moderate"

def test_evaluate_threat_impact_missing_sfop_dictionary():
    """9. Verifies graceful handling when 'expected_sfop_impact' key is missing from the record."""
    mock_item = {
        "assets": [{
            "damage_scenarios": [{
                "damage_id": "DS-06"
                # missing expected_sfop_impact
            }]
        }]
    }
    mock_threat = {"damage_links": [{"damage_id": "DS-06"}]}
    
    result = evaluate_threat_impact(mock_item, mock_threat)
    assert result["overall_impact_rating"] == "Negligible"

"""Integration test verifying impact evaluation against real item definitions."""

from pathlib import Path
from tara_generation.item import lookup
from tara_generation.impact_determination.impact_evaluator import evaluate_threat_impact

def test_evaluate_real_ota_item_definition():
    """Loads the real ota-adas item definition and verifies DS-01 impact evaluation."""
    item_path = Path(__file__).parent.parent.parent / "shared" / "architecture" / "ota-adas" / "item-definition.json"
    if not item_path.exists():
        pytest.skip("Real item definition path not found in execution context.")
        
    item = lookup.load_item_definition(item_path)
    
    # Simulate a threat scenario linking to DS-01 from the ota-adas item
    threat_scenario = {
        "damage_links": [{"damage_id": "DS-01"}]
    }
    
    result = evaluate_threat_impact(item, threat_scenario)
    
    # DS-01 in ota-adas has Safety: Severe, Operational: Severe, Financial: Major, Privacy: Negligible
    assert result["overall_impact_rating"] == "Severe"
    assert result["Safety"]["rating"] == "Severe"
    assert result["Privacy"]["rating"] == "Negligible"