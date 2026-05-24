"""comp-hunter CLI entrypoint."""
from __future__ import annotations

import json
from pathlib import Path

import click

from compromise_hunter.analyzers import build_analyzer
from compromise_hunter.collectors import detect_collector
from compromise_hunter.models import AnalysisResult, HostSnapshot
from compromise_hunter.reporters.markdown import MarkdownReporter

PLATFORM_CHOICES = ["auto", "linux", "windows"]


def _platform_override(platform: str) -> str | None:
    return None if platform == "auto" else platform


@click.group()
@click.version_option()
def main() -> None:
    """compromise-hunter, authorized host triage assistant."""


@main.command()
@click.option(
    "--authorized",
    "authorized_reason",
    required=True,
    help='Short authorization reason (e.g., "lab VM, ROE ref. 2026-05-24").',
)
@click.option(
    "--platform",
    "platform_flag",
    type=click.Choice(PLATFORM_CHOICES),
    default="auto",
    help='Platform to collect from. Defaults to "auto" (uses the host platform).',
)
@click.option(
    "--output",
    "output_file",
    type=click.Path(path_type=Path),
    default=None,
    help="Output JSON file; stdout if omitted.",
)
def collect(authorized_reason: str, platform_flag: str, output_file: Path | None) -> None:
    """Collect a host snapshot. Stops without --authorized."""
    if not authorized_reason.strip():
        raise click.UsageError("--authorized must include a non-empty reason string.")
    collector = detect_collector(_platform_override(platform_flag))
    snapshot = collector.collect(authorized_reason=authorized_reason)
    text = json.dumps(snapshot.model_dump(mode="json"), indent=2, default=str)
    if output_file:
        output_file.write_text(text, encoding="utf-8")
        click.echo(f"snapshot written to {output_file}")
    else:
        click.echo(text)


@main.command()
@click.option(
    "--input",
    "input_file",
    type=click.Path(path_type=Path, exists=True),
    required=True,
)
@click.option(
    "--analyzer",
    default="heuristic",
    type=click.Choice(["heuristic", "anthropic", "cve-correlation"]),
)
@click.option(
    "--cards-dir",
    "cards_dir",
    type=click.Path(path_type=Path, exists=False),
    default=None,
    help="Directory of CVE cards for the cve-correlation analyzer.",
)
@click.option(
    "--allow-cloud-pii",
    is_flag=True,
    help=(
        "Disable snapshot sanitization before sending to the Anthropic API. "
        "By default credentials, user paths, and hostname are masked. "
        "Use only if you have explicit data-sharing authorization."
    ),
)
def analyze(
    input_file: Path,
    analyzer: str,
    cards_dir: Path | None,
    allow_cloud_pii: bool,
) -> None:
    """Analyze an existing snapshot JSON file; emit analysis JSON."""
    data = json.loads(input_file.read_text(encoding="utf-8"))
    snapshot = HostSnapshot(**data)
    result = build_analyzer(
        analyzer, cards_dir=cards_dir, allow_cloud_pii=allow_cloud_pii
    ).analyze(snapshot)
    click.echo(json.dumps(result.model_dump(mode="json"), indent=2, default=str))


@main.command()
@click.option(
    "--snapshot",
    "snapshot_file",
    type=click.Path(path_type=Path, exists=True),
    required=True,
)
@click.option(
    "--analysis",
    "analysis_file",
    type=click.Path(path_type=Path, exists=True),
    required=True,
)
@click.option("--output", "output_file", type=click.Path(path_type=Path), default=None)
def report(snapshot_file: Path, analysis_file: Path, output_file: Path | None) -> None:
    """Render a Markdown report from snapshot and analysis JSON files."""
    snap = HostSnapshot(**json.loads(snapshot_file.read_text(encoding="utf-8")))
    ana = AnalysisResult(**json.loads(analysis_file.read_text(encoding="utf-8")))
    rendered = MarkdownReporter().render(snap, ana)
    if output_file:
        output_file.write_text(rendered, encoding="utf-8")
        click.echo(f"report written to {output_file}")
    else:
        click.echo(rendered)


@main.command(name="run-all")
@click.option(
    "--authorized",
    "authorized_reason",
    required=True,
    help='Short authorization reason (e.g., "lab VM").',
)
@click.option(
    "--platform",
    "platform_flag",
    type=click.Choice(PLATFORM_CHOICES),
    default="auto",
    help='Platform to collect from. Defaults to "auto".',
)
@click.option(
    "--analyzer",
    default="heuristic",
    type=click.Choice(["heuristic", "anthropic", "cve-correlation"]),
)
@click.option(
    "--cards-dir",
    "cards_dir",
    type=click.Path(path_type=Path, exists=False),
    default=None,
    help="Directory of CVE cards for the cve-correlation analyzer.",
)
@click.option(
    "--allow-cloud-pii",
    is_flag=True,
    help=(
        "Disable snapshot sanitization before sending to the Anthropic API. "
        "Default is to mask credentials, user paths, and hostname."
    ),
)
@click.option("--output", "output_file", type=click.Path(path_type=Path), default=None)
def run_all(
    authorized_reason: str,
    platform_flag: str,
    analyzer: str,
    cards_dir: Path | None,
    allow_cloud_pii: bool,
    output_file: Path | None,
) -> None:
    """End-to-end: collect, analyze, render Markdown report."""
    if not authorized_reason.strip():
        raise click.UsageError("--authorized must include a non-empty reason string.")
    collector = detect_collector(_platform_override(platform_flag))
    snapshot = collector.collect(authorized_reason=authorized_reason)
    analysis = build_analyzer(
        analyzer, cards_dir=cards_dir, allow_cloud_pii=allow_cloud_pii
    ).analyze(snapshot)
    rendered = MarkdownReporter().render(snapshot, analysis)
    if output_file:
        output_file.write_text(rendered, encoding="utf-8")
        click.echo(f"report written to {output_file}")
    else:
        click.echo(rendered)


if __name__ == "__main__":
    main()
