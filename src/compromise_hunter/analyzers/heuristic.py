"""Heuristic offline analyzer. Deterministic, no external calls."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from compromise_hunter.analyzers.base import Analyzer
from compromise_hunter.models import AnalysisResult, Finding, HostSnapshot

SUSPICIOUS_PATHS = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "\\Temp\\",
    "\\AppData\\Local\\Temp\\",
    "\\Users\\Public\\",
    "C:\\Temp\\",
)

# Service paths considered standard on Windows. Anything outside these starts
# the conversation, but does not by itself imply compromise.
WINDOWS_STANDARD_SERVICE_DIRS = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)


def _is_suspicious_path(text: str) -> bool:
    if not text:
        return False
    normalized = text.lower()
    return any(token.lower() in normalized for token in SUSPICIOUS_PATHS)


def _service_path_is_nonstandard(path: str) -> bool:
    if not path:
        return False
    normalized = path.lower().lstrip("\"' ")
    return not any(normalized.startswith(prefix) for prefix in WINDOWS_STANDARD_SERVICE_DIRS)


class HeuristicAnalyzer(Analyzer):
    name = "heuristic"

    def analyze(self, snapshot: HostSnapshot) -> AnalysisResult:
        findings: list[Finding] = []
        findings.extend(self._processes_from_tmp(snapshot))
        findings.extend(self._recent_persistence(snapshot))
        findings.extend(self._suspicious_filesystem(snapshot))
        findings.extend(self._suspicious_services(snapshot))
        summary = (
            f"Heuristic analysis of {snapshot.hostname or 'unknown host'} produced "
            f"{len(findings)} findings."
        )
        return AnalysisResult(
            snapshot_hostname=snapshot.hostname,
            analyzed_by=self.name,
            findings=findings,
            summary=summary,
        )

    def _processes_from_tmp(self, snap: HostSnapshot) -> list[Finding]:
        out: list[Finding] = []
        for p in snap.processes:
            if _is_suspicious_path(p.cmd):
                out.append(
                    Finding(
                        category="processes",
                        severity="high",
                        title=f"Process executing from temporary path (PID {p.pid})",
                        evidence=f"{p.user}\t{p.cmd}",
                        recommended_action=(
                            "Verify binary hash, capture memory, check parent process tree."
                        ),
                    )
                )
        return out

    def _recent_persistence(self, snap: HostSnapshot) -> list[Finding]:
        out: list[Finding] = []
        cutoff = datetime.now(UTC) - timedelta(days=7)
        for entry in snap.persistence:
            if entry.mtime is None:
                continue
            if entry.mtime >= cutoff:
                out.append(
                    Finding(
                        category="persistence",
                        severity="medium",
                        title=f"Recently modified persistence entry: {entry.path}",
                        evidence=f"mtime={entry.mtime.isoformat()}, kind={entry.kind}",
                        recommended_action=(
                            "Validate change against change management records; "
                            "rollback if unauthorized."
                        ),
                    )
                )
        return out

    def _suspicious_filesystem(self, snap: HostSnapshot) -> list[Finding]:
        out: list[Finding] = []
        cutoff = datetime.now(UTC) - timedelta(days=7)
        for entry in snap.filesystem:
            if entry.mtime is None or entry.mtime < cutoff:
                continue
            if entry.size_bytes > 1024 * 1024:
                out.append(
                    Finding(
                        category="filesystem",
                        severity="low",
                        title=f"Recent large file in temporary path: {entry.path}",
                        evidence=(
                            f"size={entry.size_bytes} bytes, mtime={entry.mtime.isoformat()}"
                        ),
                        recommended_action=(
                            "Compute hash, check against known-bad databases, "
                            "preserve for forensic analysis if anomalous."
                        ),
                    )
                )
        return out

    def _suspicious_services(self, snap: HostSnapshot) -> list[Finding]:
        out: list[Finding] = []
        for entry in snap.persistence:
            if entry.kind != "service":
                continue
            # WindowsCollector formats `path` as "ServiceName: <PathName>".
            _, _, path_value = entry.path.partition(":")
            path_value = path_value.strip()
            if path_value and _service_path_is_nonstandard(path_value):
                out.append(
                    Finding(
                        category="persistence",
                        severity="medium",
                        title=f"Service with non-standard binary path: {entry.path}",
                        evidence=f"owner={entry.owner}; {entry.content_preview}",
                        recommended_action=(
                            "Confirm the service is approved; verify binary signature; "
                            "compare against change management records."
                        ),
                    )
                )
        return out
