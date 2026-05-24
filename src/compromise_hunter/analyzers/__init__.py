"""Snapshot analyzers."""
from __future__ import annotations

from pathlib import Path

from compromise_hunter.analyzers.base import Analyzer
from compromise_hunter.analyzers.cve_correlation import CveCorrelationAnalyzer
from compromise_hunter.analyzers.heuristic import HeuristicAnalyzer


def build_analyzer(
    name: str,
    cards_dir: Path | None = None,
    allow_cloud_pii: bool = False,
) -> Analyzer:
    if name == "heuristic":
        return HeuristicAnalyzer()
    if name == "anthropic":
        from compromise_hunter.analyzers.anthropic import AnthropicAnalyzer

        return AnthropicAnalyzer(allow_cloud_pii=allow_cloud_pii)
    if name == "cve-correlation":
        return CveCorrelationAnalyzer(cards_dir=cards_dir)
    raise ValueError(
        f"Unknown analyzer: {name}. Available: heuristic, anthropic, cve-correlation."
    )


__all__ = ["Analyzer", "CveCorrelationAnalyzer", "HeuristicAnalyzer", "build_analyzer"]
