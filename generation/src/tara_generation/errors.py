"""Errors raised by the generation pipeline.

Every class here is a ``ValueError``, so code that catches ``ValueError``
also catches these. Use the most specific class that fits:

* ``InvalidInputError``: an input file is malformed, or two inputs do not
  belong together (for example, a SHA-256 mismatch).
* ``ElementLookupError``: an element ID or collection name is not in the item.
* ``InvalidCitationError``: a citation points outside its record, at a missing
  field, or at a record the model did not inspect.
* ``ModelAnswerError``: the model gave no structured answer, or its answer
  breaks a rule (for example, it refers to an unknown requirement).
"""


class TaraGenerationError(ValueError):
    """Base class for all errors in this package."""


class InvalidInputError(TaraGenerationError):
    """An input file is malformed or does not match the other inputs."""


class ElementLookupError(TaraGenerationError):
    """An element ID or collection name does not exist in the item."""


class InvalidCitationError(TaraGenerationError):
    """A citation does not point at an existing field of the cited record."""


class ModelAnswerError(TaraGenerationError):
    """The model's answer is missing or breaks a rule."""
