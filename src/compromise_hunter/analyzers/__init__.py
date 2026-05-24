"""Snapshot analyzers."""
from __future__ import annotations

from compromise_hunter.analyzers.base import Analyzer
from compromise_hunter.analyzers.heuristic import HeuristicAnalyzer


def build_analyzer(name: str) -> Analyzer:
    if name == "heuristic":
        return HeuristicAnalyzer()
    if name == "anthropic":
        from compromise_hunter.analyzers.anthropic import AnthropicAnalyzer

        return AnthropicAnalyzer()
    raise ValueError(f"Unknown analyzer: {name}. Available: heuristic, anthropic.")


__all__ = ["Analyzer", "HeuristicAnalyzer", "build_analyzer"]
