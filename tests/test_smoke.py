"""Smoke tests for v0.2.0.

Subprocess calls in the Linux and Windows collectors are not exercised here so
the suite runs on any platform. We test models, the heuristic analyzer (with
Linux and Windows rules), the Markdown reporter, the CLI scope gate, and the
collector factory `detect_collector`.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from click.testing import CliRunner

from compromise_hunter import __version__
from compromise_hunter.analyzers import build_analyzer
from compromise_hunter.analyzers.heuristic import HeuristicAnalyzer
from compromise_hunter.cli import main
from compromise_hunter.collectors import LinuxCollector, WindowsCollector, detect_collector
from compromise_hunter.models import (
    AnalysisResult,
    FilesystemRow,
    Finding,
    HostSnapshot,
    PersistenceRow,
    ProcessRow,
)
from compromise_hunter.reporters.markdown import MarkdownReporter


def test_version() -> None:
    assert __version__ == "0.3.1"


def test_build_analyzer_heuristic() -> None:
    analyzer = build_analyzer("heuristic")
    assert analyzer.name == "heuristic"


def test_build_analyzer_unknown_raises() -> None:
    with pytest.raises(ValueError, match="Unknown analyzer"):
        build_analyzer("not-a-real-analyzer")


def test_heuristic_flags_process_from_tmp() -> None:
    snap = HostSnapshot(
        hostname="lab01",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        processes=[
            ProcessRow(pid=1234, ppid=1, user="root", etime="00:01", cmd="/tmp/malicious"),
        ],
    )
    result = HeuristicAnalyzer().analyze(snap)
    assert any(f.category == "processes" and f.severity == "high" for f in result.findings)


def test_heuristic_flags_recent_persistence() -> None:
    snap = HostSnapshot(
        hostname="lab01",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        persistence=[
            PersistenceRow(
                kind="cron",
                owner="root",
                path="/etc/cron.d/freshly-added",
                mtime=datetime.now(UTC) - timedelta(days=1),
            )
        ],
    )
    result = HeuristicAnalyzer().analyze(snap)
    assert any(f.category == "persistence" for f in result.findings)


def test_heuristic_flags_recent_large_temp_file() -> None:
    snap = HostSnapshot(
        hostname="lab01",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        filesystem=[
            FilesystemRow(
                path="/tmp/big.bin",
                size_bytes=5 * 1024 * 1024,
                mtime=datetime.now(UTC) - timedelta(hours=2),
            )
        ],
    )
    result = HeuristicAnalyzer().analyze(snap)
    assert any(f.category == "filesystem" for f in result.findings)


def test_markdown_reporter_renders_sections() -> None:
    snap = HostSnapshot(
        hostname="lab01",
        kernel="6.6.0",
        collected_at=datetime.now(UTC),
        authorized_reason="lab",
    )
    findings = [
        Finding(
            category="processes",
            severity="high",
            title="Process from /tmp",
            evidence="root\t/tmp/x",
            recommended_action="Investigate.",
        )
    ]
    analysis = AnalysisResult(
        snapshot_hostname=snap.hostname,
        analyzed_by="heuristic",
        findings=findings,
        summary="One process from /tmp.",
    )
    rendered = MarkdownReporter().render(snap, analysis)
    assert "# Compromise Triage Report" in rendered
    assert "## Executive summary" in rendered
    assert "## Findings" in rendered
    assert "## Snapshot appendix" in rendered


def test_cli_collect_requires_authorized_option() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["collect"])
    assert result.exit_code != 0
    assert "missing option" in result.output.lower() or "--authorized" in result.output.lower()


def test_cli_collect_rejects_blank_authorized() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["collect", "--authorized", "   "])
    assert result.exit_code != 0
    assert "non-empty" in result.output.lower()


def test_detect_collector_linux_override() -> None:
    collector = detect_collector("linux")
    assert isinstance(collector, LinuxCollector)


def test_detect_collector_windows_override() -> None:
    collector = detect_collector("windows")
    assert isinstance(collector, WindowsCollector)


def test_detect_collector_win32_override() -> None:
    collector = detect_collector("win32")
    assert isinstance(collector, WindowsCollector)


def test_detect_collector_unknown_platform_raises() -> None:
    with pytest.raises(RuntimeError, match="No collector available"):
        detect_collector("plan9")


def test_persistence_row_accepts_windows_kinds() -> None:
    PersistenceRow(kind="scheduled-task", owner="system", path="\\Microsoft\\Test")
    PersistenceRow(kind="registry-run", owner="HKLM", path="HKLM:\\...\\Run\\Updater")
    PersistenceRow(kind="service", owner="LocalSystem", path="MyService: C:\\bin\\srv.exe")


def test_heuristic_flags_process_from_windows_temp() -> None:
    snap = HostSnapshot(
        hostname="lab-win",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        processes=[
            ProcessRow(
                pid=4242,
                ppid=1,
                user="",
                etime="",
                cmd="C:\\Users\\alice\\AppData\\Local\\Temp\\beacon.exe",
            ),
        ],
    )
    result = HeuristicAnalyzer().analyze(snap)
    assert any(f.category == "processes" and f.severity == "high" for f in result.findings)


def test_heuristic_flags_service_with_nonstandard_path() -> None:
    snap = HostSnapshot(
        hostname="lab-win",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        persistence=[
            PersistenceRow(
                kind="service",
                owner="LocalSystem",
                path="ShadyService: C:\\Users\\Public\\srv.exe",
                content_preview="state=Running, start=Auto",
            )
        ],
    )
    result = HeuristicAnalyzer().analyze(snap)
    assert any(
        f.category == "persistence" and "non-standard" in f.title
        for f in result.findings
    )


def test_heuristic_does_not_flag_service_in_system32() -> None:
    snap = HostSnapshot(
        hostname="lab-win",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        persistence=[
            PersistenceRow(
                kind="service",
                owner="LocalSystem",
                path='LegitService: "C:\\Windows\\System32\\svchost.exe -k netsvcs"',
                content_preview="state=Running, start=Auto",
            )
        ],
    )
    result = HeuristicAnalyzer().analyze(snap)
    assert not any(
        f.category == "persistence" and "non-standard" in f.title
        for f in result.findings
    )


def test_cve_correlation_analyzer_without_dir_returns_empty() -> None:
    analyzer = build_analyzer("cve-correlation")
    snap = HostSnapshot(
        hostname="lab",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
    )
    result = analyzer.analyze(snap)
    assert result.analyzed_by == "cve-correlation"
    assert result.findings == []
    assert "skipped" in result.summary.lower()


def test_sanitizer_masks_credentials_in_process_cmd() -> None:
    from compromise_hunter.analyzers.sanitizer import sanitize_snapshot

    snap = HostSnapshot(
        hostname="lab",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        processes=[
            ProcessRow(
                pid=1,
                ppid=0,
                user="root",
                etime="00:01",
                cmd="/usr/bin/mysql --password=hunter2 -h db.example.com",
            )
        ],
    )
    sanitized = sanitize_snapshot(snap)
    assert "hunter2" not in sanitized.processes[0].cmd
    assert "REDACTED" in sanitized.processes[0].cmd
    assert "hunter2" in snap.processes[0].cmd


def test_sanitizer_masks_user_paths() -> None:
    from compromise_hunter.analyzers.sanitizer import sanitize_snapshot

    snap = HostSnapshot(
        hostname="my-laptop",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        processes=[
            ProcessRow(
                pid=1,
                ppid=0,
                user="alice",
                etime="00:01",
                cmd="C:\\Users\\alice\\AppData\\Local\\Temp\\foo.exe",
            ),
            ProcessRow(
                pid=2,
                ppid=0,
                user="bob",
                etime="00:01",
                cmd="/home/bob/scripts/launch.sh",
            ),
        ],
    )
    sanitized = sanitize_snapshot(snap)
    assert sanitized.hostname == "<REDACTED_HOSTNAME>"
    assert "alice" not in sanitized.processes[0].cmd
    assert "<USER>" in sanitized.processes[0].cmd
    assert "bob" not in sanitized.processes[1].cmd
    assert "<USER>" in sanitized.processes[1].cmd
    # Original untouched.
    assert "alice" in snap.processes[0].cmd


def test_sanitizer_masks_anthropic_api_key() -> None:
    from compromise_hunter.analyzers.sanitizer import sanitize_text

    raw = "ANTHROPIC_API_KEY=sk-ant-AAAA1111BBBB2222CCCC3333DDDD"
    out = sanitize_text(raw)
    assert "sk-ant-AAAA" not in out
    assert "REDACTED" in out


def test_cve_correlation_analyzer_with_synthetic_cards(tmp_path: object) -> None:
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    cards_dir = tmp_path / "cards"
    cards_dir.mkdir()
    card_text = (
        "---\n"
        "cve_id: CVE-2099-9999\n"
        "cvss: 9.8\n"
        "severity: critical\n"
        "vendor: Acme\n"
        "product: acme-server\n"
        "affected_versions:\n"
        "  - 1.0.0\n"
        "kev: false\n"
        "sources:\n"
        "  - https://example.com/cve-2099-9999\n"
        "---\n\n"
        "# Summary\n\nTest card.\n"
    )
    (cards_dir / "cve-2099-9999.md").write_text(card_text, encoding="utf-8")

    snap = HostSnapshot(
        hostname="lab",
        collected_at=datetime.now(UTC),
        authorized_reason="test",
        processes=[
            ProcessRow(
                pid=1,
                ppid=0,
                user="root",
                etime="00:01",
                cmd="/usr/local/bin/acme-server --port 9000",
            )
        ],
    )
    analyzer = build_analyzer("cve-correlation", cards_dir=cards_dir)
    result = analyzer.analyze(snap)
    assert any(f.category == "cve-correlation" for f in result.findings)
    assert any("CVE-2099-9999" in f.title for f in result.findings)
