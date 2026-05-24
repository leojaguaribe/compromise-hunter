"""Host snapshot collectors."""
from __future__ import annotations

import sys

from compromise_hunter.collectors.base import Collector
from compromise_hunter.collectors.linux import LinuxCollector
from compromise_hunter.collectors.windows import WindowsCollector


def detect_collector(platform_override: str | None = None) -> Collector:
    """Return the right collector for the current platform.

    The override accepts the values produced by `sys.platform` ('linux',
    'linux2', 'win32') and the friendlier aliases 'windows' and 'linux'.
    """
    platform_name = (platform_override or sys.platform).lower()
    if platform_name in {"linux", "linux2"}:
        return LinuxCollector()
    if platform_name in {"win32", "windows"}:
        return WindowsCollector()
    raise RuntimeError(
        f"No collector available for platform '{platform_name}'. "
        f"Supported: linux, win32 / windows."
    )


__all__ = ["Collector", "LinuxCollector", "WindowsCollector", "detect_collector"]
