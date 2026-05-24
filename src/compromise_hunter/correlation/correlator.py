"""Substring correlation between a host snapshot and a CVE card catalog.

This is a starting-point heuristic, not a CPE-based vulnerability scanner.
A match means "the observed string mentions this product or vendor"; it
does not by itself prove the host is exploitable. The analyzer marks the
finding accordingly so the responder knows to verify.
"""
from __future__ import annotations

from compromise_hunter.correlation.cards import CveCard
from compromise_hunter.models import Finding, HostSnapshot


def correlate(snapshot: HostSnapshot, cards: list[CveCard]) -> list[Finding]:
    """Return a list of correlation Findings.

    A Finding is generated when any snapshot string (process command,
    service path, persistence path) contains a product or vendor keyword
    declared in a card.
    """
    findings: list[Finding] = []
    if not cards:
        return findings

    haystacks = _collect_haystacks(snapshot)
    if not haystacks:
        return findings

    for card in cards:
        keywords = card.product_keywords()
        if not keywords:
            continue
        for source_label, source_text in haystacks:
            lowered = source_text.lower()
            for keyword in keywords:
                if keyword in lowered:
                    findings.append(_finding_from_match(card, source_label, source_text, keyword))
                    break
    return findings


def _collect_haystacks(snapshot: HostSnapshot) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for process in snapshot.processes:
        items.append((f"process pid={process.pid}", process.cmd))
    for entry in snapshot.persistence:
        items.append((f"persistence {entry.kind}", entry.path))
        if entry.content_preview:
            items.append((f"persistence content {entry.kind}", entry.content_preview))
    return items


def _finding_from_match(
    card: CveCard,
    source_label: str,
    source_text: str,
    keyword: str,
) -> Finding:
    severity_map = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
    }
    severity_value = severity_map.get(card.severity.lower(), "medium")
    title = f"{card.cve_id} candidate: {source_label} mentions '{keyword}'"
    evidence = (
        f"CVE: {card.cve_id} ({card.severity}, CVSS {card.cvss})\n"
        f"Vendor: {card.vendor or 'n/a'} / Product: {card.product or 'n/a'}\n"
        f"Matched keyword: '{keyword}'\n"
        f"Source ({source_label}): {source_text[:280]}"
    )
    recommended = (
        "Confirm the exact version of the running component, compare against "
        "the card's affected_versions, and refer to the linked sources. This "
        "match is substring-based and may produce false positives."
    )
    return Finding(
        category="cve-correlation",
        severity=severity_value,  # type: ignore[arg-type]
        title=title,
        evidence=evidence,
        recommended_action=recommended,
    )
