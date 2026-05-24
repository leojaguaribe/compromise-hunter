"""Collector base class."""
from __future__ import annotations

from abc import ABC, abstractmethod

from compromise_hunter.models import HostSnapshot


class Collector(ABC):
    name: str = ""

    @abstractmethod
    def collect(self, authorized_reason: str) -> HostSnapshot:
        """Collect a host snapshot. Read-only."""
        raise NotImplementedError
