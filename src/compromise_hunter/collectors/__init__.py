"""Host snapshot collectors."""
from compromise_hunter.collectors.base import Collector
from compromise_hunter.collectors.linux import LinuxCollector

__all__ = ["Collector", "LinuxCollector"]
