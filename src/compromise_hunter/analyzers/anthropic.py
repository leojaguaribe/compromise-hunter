"""Anthropic Claude analyzer (opt-in)."""
from __future__ import annotations

import json
import os
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from compromise_hunter.analyzers.base import Analyzer
from compromise_hunter.analyzers.sanitizer import sanitize_snapshot
from compromise_hunter.models import AnalysisResult, Finding, HostSnapshot, Severity

SYSTEM_PROMPT = """You are an incident response analyst.
Given a host snapshot (processes, network, users, persistence, filesystem),
output strict JSON with two top-level fields:
  summary: 2 to 4 sentences narrative of what the host state suggests.
  findings: list of objects, each with fields:
    category: one of "processes", "network", "users", "persistence", "filesystem"
    severity: one of "info", "low", "medium", "high", "critical"
    title: short title
    evidence: cite specific rows from the snapshot, do not invent
    recommended_action: 1 sentence actionable next step
Cite only fields present in the input. Do not invent processes, ports, or users.
Do not wrap your response in code fences."""


class _FindingJSON(BaseModel):
    category: str = ""
    severity: str = "info"
    title: str = ""
    evidence: str = ""
    recommended_action: str = ""


class _AnalysisJSON(BaseModel):
    summary: str = ""
    findings: list[_FindingJSON] = Field(default_factory=list)


_VALID_SEVERITIES: set[Severity] = {"info", "low", "medium", "high", "critical"}


class AnthropicAnalyzer(Analyzer):
    name = "anthropic"

    def __init__(self, model: str = "claude-haiku-4-5", allow_cloud_pii: bool = False) -> None:
        try:
            from anthropic import Anthropic  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "anthropic extra not installed: pip install 'compromise-hunter[anthropic]'"
            ) from exc
        api_key = os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY environment variable is not set")
        self._client: Any = Anthropic(api_key=api_key)
        self.model = model
        self.allow_cloud_pii = allow_cloud_pii

    def analyze(self, snapshot: HostSnapshot) -> AnalysisResult:
        if self.allow_cloud_pii:
            sent_snapshot = snapshot
            pii_note = (
                "WARNING: snapshot was sent to the Anthropic API without "
                "sanitization (operator passed --allow-cloud-pii). The "
                "snapshot may have contained credentials and PII."
            )
        else:
            sent_snapshot = sanitize_snapshot(snapshot)
            pii_note = (
                "Snapshot was sanitized before being sent to the Anthropic API "
                "(credentials masked, user paths replaced with <USER>, hostname "
                "replaced with <REDACTED_HOSTNAME>)."
            )

        payload = sent_snapshot.model_dump(mode="json")
        message = self._client.messages.create(
            model=self.model,
            max_tokens=1024,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": json.dumps(payload, default=str)}],
        )
        text = _join_text(message)
        parsed = _safe_parse(text)
        findings: list[Finding] = []
        for f in parsed.findings:
            findings.append(
                Finding(
                    category=f.category or "unknown",
                    severity=_coerce_severity(f.severity),
                    title=f.title or "Untitled finding",
                    evidence=f.evidence,
                    recommended_action=f.recommended_action,
                )
            )
        summary = (
            f"{parsed.summary}\n\n[Privacy] {pii_note}"
            if parsed.summary
            else f"[Privacy] {pii_note}"
        )
        return AnalysisResult(
            snapshot_hostname=snapshot.hostname,
            analyzed_by=self.name,
            findings=findings,
            summary=summary,
        )


def _join_text(message: Any) -> str:
    blocks = getattr(message, "content", [])
    pieces: list[str] = []
    for block in blocks:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            pieces.append(text)
    return "".join(pieces).strip()


def _safe_parse(text: str) -> _AnalysisJSON:
    cleaned = text
    if cleaned.startswith("```"):
        cleaned = "\n".join(
            line for line in cleaned.splitlines() if not line.startswith("```")
        )
    try:
        return _AnalysisJSON.model_validate_json(cleaned)
    except ValidationError:
        return _AnalysisJSON()


def _coerce_severity(value: str) -> Severity:
    if value in _VALID_SEVERITIES:
        result: Severity = value
        return result
    return "info"
