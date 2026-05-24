"""Smoke tests for v0.1.0.

Subprocess calls in the Linux collector are not exercised here so the suite
runs on any platform. We test models, the heuristic analyzer, the Markdown
reporter, and the CLI scope gate.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from click.testing import CliRunner

from compromise_hunter import __version__
from compromise_hunter.analyzers import build_analyzer
from compromise_hunter.analyzers.heuristic import HeuristicAnalyzer
from compromise_hunter.cli import main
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
    assert __version__ == "0.1.0"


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
