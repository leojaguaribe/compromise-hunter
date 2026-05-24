"""Markdown reporter."""
from __future__ import annotations

from compromise_hunter.models import AnalysisResult, HostSnapshot


class MarkdownReporter:
    name = "markdown"

    def render(self, snapshot: HostSnapshot, analysis: AnalysisResult) -> str:
        sections = [
            self._header(snapshot, analysis),
            self._summary(analysis),
            self._findings(analysis),
            self._evidence(snapshot),
        ]
        return "\n\n".join(sections) + "\n"

    def _header(self, snap: HostSnapshot, ana: AnalysisResult) -> str:
        return (
            f"# Compromise Triage Report\n\n"
            f"- Host: `{snap.hostname or 'unknown'}`\n"
            f"- Kernel: `{snap.kernel or 'n/a'}`\n"
            f"- Collected at: `{snap.collected_at.isoformat()}`\n"
            f"- Authorized reason: `{snap.authorized_reason}`\n"
            f"- Analyzer: `{ana.analyzed_by}`"
        )

    def _summary(self, ana: AnalysisResult) -> str:
        return f"## Executive summary\n\n{ana.summary or 'No summary available.'}"

    def _findings(self, ana: AnalysisResult) -> str:
        if not ana.findings:
            return "## Findings\n\nNo findings generated."
        lines: list[str] = [
            "## Findings",
            "",
            "| Severity | Category | Title | Recommendation |",
            "|---|---|---|---|",
        ]
        for f in ana.findings:
            title = f.title.replace("|", "\\|")
            rec = f.recommended_action.replace("|", "\\|")
            lines.append(f"| {f.severity} | {f.category} | {title} | {rec} |")
        lines.append("")
        lines.append("### Evidence per finding")
        for idx, f in enumerate(ana.findings, start=1):
            lines.append("")
            lines.append(f"**Finding {idx}**: {f.title}")
            lines.append("")
            lines.append("```")
            lines.append(f.evidence or "(no evidence captured)")
            lines.append("```")
        return "\n".join(lines)

    def _evidence(self, snap: HostSnapshot) -> str:
        lines: list[str] = ["## Snapshot appendix", ""]
        lines.append(f"### Processes ({len(snap.processes)})")
        for p in snap.processes[:20]:
            lines.append(f"- PID {p.pid} ({p.user}): `{p.cmd}`")
        lines.append("")
        lines.append(f"### Network sockets ({len(snap.network)})")
        for n in snap.network[:20]:
            lines.append(f"- {n.proto} {n.state} {n.local} -> {n.remote}")
        lines.append("")
        lines.append(f"### Users ({len(snap.users)})")
        for u in snap.users:
            lines.append(f"- {u.name} on {u.tty}")
        lines.append("")
        lines.append(f"### Persistence entries ({len(snap.persistence)})")
        for e in snap.persistence:
            lines.append(f"- {e.kind} {e.path}")
        lines.append("")
        lines.append(f"### Recent filesystem ({len(snap.filesystem)})")
        for f in snap.filesystem[:20]:
            lines.append(f"- {f.path} ({f.size_bytes} bytes)")
        return "\n".join(lines)
