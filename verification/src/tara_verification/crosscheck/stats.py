"""Agreement between two annotators that each rate every case with one category.

The categories are fixed (CATEGORIES), so a category neither annotator used
still counts in Gwet's AC1.
"""

from __future__ import annotations

from collections import Counter

CATEGORIES = ("contradiction", "unsupported", "infeasible", "none")


def _check(pairs: list[tuple[str, str]]) -> None:
    for a, b in pairs:
        if a not in CATEGORIES or b not in CATEGORIES:
            raise ValueError(f"unknown category in {(a, b)}")


def raw_agreement(pairs: list[tuple[str, str]]) -> float | None:
    _check(pairs)
    return sum(a == b for a, b in pairs) / len(pairs) if pairs else None


def cohen_kappa(pairs: list[tuple[str, str]]) -> float | None:
    """(po - pe) / (1 - pe), pe from each annotator's own category shares.
    None without pairs, or when pe is 1 (both always give the same single
    category), where kappa is undefined."""
    _check(pairs)
    n = len(pairs)
    if not n:
        return None
    a, b = Counter(x for x, _ in pairs), Counter(y for _, y in pairs)
    po = raw_agreement(pairs)
    pe = sum(a[k] * b[k] for k in CATEGORIES) / n ** 2
    return None if pe == 1 else (po - pe) / (1 - pe)


def gwet_ac1(pairs: list[tuple[str, str]]) -> float | None:
    """Gwet's AC1 over the fixed categories: pe = sum(pi_k (1 - pi_k)) / (q - 1),
    pi_k the mean share of category k over both annotators. None without
    pairs. pe is at most 1 - 1/q, so AC1 is always defined."""
    _check(pairs)
    n = len(pairs)
    if not n:
        return None
    counts = Counter(x for pair in pairs for x in pair)
    q = len(CATEGORIES)
    pe = sum((counts[k] / (2 * n)) * (1 - counts[k] / (2 * n)) for k in CATEGORIES) / (q - 1)
    return (raw_agreement(pairs) - pe) / (1 - pe)
