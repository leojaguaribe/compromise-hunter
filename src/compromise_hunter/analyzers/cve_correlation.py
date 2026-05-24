"""CVE correlation analyzer (cross-references snapshot against a card catalog)."""
from __future__ import annotations

from pathlib import Path

from compromise_hunter.analyzers.base import Analyzer
from compromise_hunter.correlation import correlate, load_cards
from compromise_hunter.models import AnalysisResult, HostSnapshot


class CveCorrelationAnalyzer(Analyzer):
    """Substring correlation between a host snapshot and a CVE card catalog.

    The analyzer expects `cards_dir` to point at the `cards/` directory of a
    cve-zerolag checkout (or any compatible catalog using the same YAML
    frontmatter schema). Without a directory, the analyzer produces an
    empty result.
    """

    name = "cve-correlation"

    def __init__(self, cards_dir: Path | None = None) -> None:
        self.cards_dir = cards_dir

    def analyze(self, snapshot: HostSnapshot) -> AnalysisResult:
        if self.cards_dir is None or not self.cards_dir.is_dir():
            return AnalysisResult(
                snapshot_hostname=snapshot.hostname,
                analyzed_by=self.name,
                findings=[],
                summary=(
                    "CVE correlation skipped: no cards directory provided "
                    "(pass --cards-dir on the CLI)."
                ),
            )
        cards = load_cards(self.cards_dir)
        findings = correlate(snapshot, cards)
        summary = (
            f"CVE correlation against {len(cards)} cards produced "
            f"{len(findings)} candidate findings. Substring-based; verify "
            f"exact versions before treating as confirmed exposure."
        )
        return AnalysisResult(
            snapshot_hostname=snapshot.hostname,
            analyzed_by=self.name,
            findings=findings,
            summary=summary,
        )
