"""Analyzer base."""
from __future__ import annotations

from abc import ABC, abstractmethod

from compromise_hunter.models import AnalysisResult, HostSnapshot


class Analyzer(ABC):
    name: str = ""

    @abstractmethod
    def analyze(self, snapshot: HostSnapshot) -> AnalysisResult:
        """Produce a structured analysis from a host snapshot."""
        raise NotImplementedError
