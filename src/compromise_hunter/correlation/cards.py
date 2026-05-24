"""Loader for CVE cards from cve-zerolag (or any compatible catalog).

A CVE card is a Markdown file with a YAML frontmatter block followed by
free-text body. This module reads the frontmatter and exposes the fields
relevant to host-side correlation. The body is preserved for the analyzer
to embed in evidence.

Card schema (subset used here):

    cve_id:        CVE-YYYY-NNNNN
    cvss:          float | null
    severity:      critical | high | medium | low | unknown
    vendor:        string
    product:       string
    affected_versions:
      - string
      - string
    kev:           bool
    sources:       list of urls
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class CveCard(BaseModel):
    cve_id: str
    cvss: float | None = None
    severity: str = "unknown"
    vendor: str = ""
    product: str = ""
    affected_versions: list[str] = Field(default_factory=list)
    kev: bool = False
    sources: list[str] = Field(default_factory=list)
    body: str = ""

    def product_keywords(self) -> list[str]:
        """Lowercased keywords to match against snapshot strings."""
        out: set[str] = set()
        if self.product:
            out.add(self.product.lower())
            for token in self.product.lower().split():
                if len(token) >= 4:
                    out.add(token)
        if self.vendor:
            out.add(self.vendor.lower())
        return sorted(out)


def load_cards(cards_dir: Path) -> list[CveCard]:
    """Load every `cve-*.md` card under `cards_dir`.

    Cards without a frontmatter block, or with malformed YAML, are skipped
    silently rather than aborting the run. Empty list is returned if the
    directory does not exist.
    """
    if not cards_dir.is_dir():
        return []
    cards: list[CveCard] = []
    for entry in sorted(cards_dir.glob("cve-*.md")):
        try:
            text = entry.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        front, body = _split_frontmatter(text)
        if front is None:
            continue
        try:
            data: Any = yaml.safe_load(front)
        except yaml.YAMLError:
            continue
        if not isinstance(data, dict):
            continue
        try:
            card = CveCard(**{**data, "body": body})
        except Exception:
            continue
        cards.append(card)
    return cards


def _split_frontmatter(text: str) -> tuple[str | None, str]:
    if not text.startswith("---"):
        return None, text
    rest = text[3:]
    end = rest.find("\n---")
    if end == -1:
        return None, text
    front = rest[:end].lstrip("\n")
    body = rest[end + 4 :].lstrip("\n")
    return front, body
