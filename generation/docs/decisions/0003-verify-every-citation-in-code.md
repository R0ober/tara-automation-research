# 3. Verify every citation in code

Status: accepted

## Context

A TARA is reviewed by people, who need to trace every asset and threat back
to the architecture. Language models invent plausible field names and indices,
and prompts alone do not stop that.

## Decision

Every claim the model makes must cite an element ID and a JSON Pointer. Code
checks each citation (`item/citations.py`): the pointer must be the element's
record or an existing field inside it.

In Stage 1, the model must also have inspected the cited record with the
`inspect_item_element` tool in the same conversation. When a check fails, the
error is sent back in the same conversation, with fields of the same name in
that record as suggestions, and the model gets one more try. In Stage 2, a
failed citation fails the attempt, and the next attempt receives a similar
hint (`citation_correction`).

## Consequences

- Every saved claim can be traced to a real field in the item.
- Some correct answers are rejected for a wrong pointer and cost a retry.
- The retry messages are part of what the model sees, so changing their
  wording changes behaviour (see `tests/test_model_surface.py`).
