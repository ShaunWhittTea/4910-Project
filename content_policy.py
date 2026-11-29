"""Catalog content policy: keep sponsor catalogs to PG-appropriate listings.

eBay listings have no G/PG rating, so this is our own conservative screen.
It reduces risk but cannot guarantee that every listing is appropriate.
Edit the lists below as the team reviews real search results.
"""

import re
from dataclasses import dataclass

# Compared against whole category names, normalized (case, punctuation).
BLOCKED_CATEGORY_NAMES = frozenset(
    {"sexual wellness", "mature audiences", "adult only"}
)

# Matched as whole words or phrases in the title and description.
BLOCKED_TERMS = (
    # Sexual and adult content
    "porn", "pornographic", "erotic", "nsfw", "nude", "fetish", "bdsm",
    "sex toy", "adult toy",
    # Weapons
    "firearm", "ammunition", "handgun", "switchblade", "brass knuckles",
    # Tobacco, vaping, drugs
    "cigarette", "e cigarette", "cigar", "tobacco", "vape", "vaping",
    "marijuana", "cannabis",
)


def _normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


_TERM_PATTERN = re.compile(
    r"(?<![a-z0-9])(?:"
    + "|".join(re.escape(_normalize(term)) for term in BLOCKED_TERMS)
    + r")s?(?![a-z0-9])"
)


@dataclass(frozen=True)
class PolicyResult:
    allowed: bool
    reason: str | None = None


def evaluate_product(product) -> PolicyResult:
    """Decide whether a provider product may appear in a sponsor catalog."""

    if getattr(product, "adult_only", False):
        return PolicyResult(False, "flagged adult-only by the provider")

    for name in getattr(product, "categories", ()):
        if _normalize(name) in BLOCKED_CATEGORY_NAMES:
            return PolicyResult(False, "restricted category")

    text = _normalize(f"{product.title or ''} {product.description or ''}")
    if _TERM_PATTERN.search(text):
        return PolicyResult(False, "restricted content terms")

    return PolicyResult(True)