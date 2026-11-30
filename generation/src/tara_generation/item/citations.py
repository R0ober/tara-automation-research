"""The one rule every citation must follow.

The model backs each claim with a citation: an element ID and a JSON Pointer.
A citation is valid when the pointer is the element's record itself, or a
field inside that record that really exists. Every stage checks citations with
``find_citation_problem``. Each stage words its own error message, because
Stage 1 sends the message back to the model.
"""

from enum import Enum

from jsonpointer import EndOfList, JsonPointerException, resolve_pointer

from tara_generation.contracts import ArchitectureCitation
from tara_generation.item.lookup import JsonObject, inspect_item_element


class CitationProblem(Enum):
    OUTSIDE_RECORD = "The pointer is not inside the cited element's record."
    FIELD_NOT_FOUND = "The pointer does not lead to an existing value."


def find_citation_problem(item: JsonObject, citation: ArchitectureCitation) -> CitationProblem | None:
    """Checks one citation against the item.

    Returns:
        ``None`` if the citation is valid, otherwise what is wrong with it.

    Raises:
        ElementLookupError: If the cited element ID does not exist in ``item``.
    """
    record_pointer = inspect_item_element(item, citation.element_id)["pointer"]
    if not is_same_or_below(citation.pointer, record_pointer):
        return CitationProblem.OUTSIDE_RECORD
    if not pointer_exists(item, citation.pointer):
        return CitationProblem.FIELD_NOT_FOUND
    return None


def is_same_or_below(pointer: str, root: str) -> bool:
    """True if ``pointer`` is ``root`` or points somewhere inside it.

    ``/components/1`` is below ``/components/1`` but not below ``/components/10``.
    """
    return pointer == root or pointer.startswith(root + "/")


def pointer_exists(document: JsonObject, pointer: str) -> bool:
    """True if ``pointer`` leads to an existing value in ``document``."""
    try:
        value = resolve_pointer(document, pointer)
    except JsonPointerException:
        return False
    # The "-" array token means "after the last element", which holds no value.
    return not isinstance(value, EndOfList)
