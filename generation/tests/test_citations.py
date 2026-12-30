import pytest

from tara_generation import contracts, errors
from tara_generation.item import citations

ITEM = {
    "item_definition": {"item_id": "DEMO", "functions": [{"function_id": "F1", "name": "Read"}]},
    "components": [
        {"component_id": "C1", "fields": [{"a/b~c": None}], "name": "ECU"},
        {"component_id": "C2", "name": "Gateway"},
    ],
}


def problem(element_id, pointer):
    return citations.find_citation_problem(ITEM, contracts.ArchitectureCitation(element_id=element_id, pointer=pointer))


@pytest.mark.parametrize(
    "pointer",
    [
        "/components/0",  # the record itself
        "/components/0/name",
        "/components/0/fields/0",
        "/components/0/fields/0/a~1b~0c",  # escaped "/" and "~"; the value is null but exists
    ],
)
def test_valid_citations(pointer):
    assert problem("C1", pointer) is None


@pytest.mark.parametrize(
    "pointer, expected",
    [
        ("/components/1/name", citations.CitationProblem.OUTSIDE_RECORD),  # another record
        ("/components/01", citations.CitationProblem.OUTSIDE_RECORD),  # not "/components/0" + "/..."
        ("/components/0/missing", citations.CitationProblem.FIELD_NOT_FOUND),
        ("/components/0/fields/1", citations.CitationProblem.FIELD_NOT_FOUND),
        ("/components/0/fields/-", citations.CitationProblem.FIELD_NOT_FOUND),  # "-" is past the end
        ("/components/0/name/0", citations.CitationProblem.FIELD_NOT_FOUND),  # cannot index a string
    ],
)
def test_invalid_citations(pointer, expected):
    assert problem("C1", pointer) is expected


def test_unknown_element_raises():
    with pytest.raises(errors.ElementLookupError, match="Unknown element ID"):
        problem("NOPE", "/components/0")


def test_is_same_or_below():
    assert citations.is_same_or_below("/components/1", "/components/1")
    assert citations.is_same_or_below("/components/1/name", "/components/1")
    assert not citations.is_same_or_below("/components/10", "/components/1")
