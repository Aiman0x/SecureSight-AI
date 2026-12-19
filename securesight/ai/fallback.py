"""Rule-based assessment used when the LLM is unavailable or its output is rejected."""
from __future__ import annotations

from models import Assessment, ScanResult
from ai.prioritizer import (
    build_context,
    compute_rating,
    rank_findings,
    severity_counts,
    to_priorities,
)

FALLBACK_NOTE = "AI analysis unavailable - rule-based assessment shown."
PASSIVE_NOTE = (
    "This is a passive assessment and not a penetration test, so it cannot show "
    "that other issues are absent."
)


def template_summary(scan: ScanResult, rating: str, top_title: str | None) -> str:
    findings = scan.findings
    if not findings:
        return (
            f"The passive scan of {scan.config.target_url} reviewed {len(scan.pages)} page(s) "
            f"and recorded no findings. {PASSIVE_NOTE}"
        )
    counts = severity_counts(findings)
    parts = ", ".join(f"{n} {name.lower()}" for name, n in counts.items() if n)
    text = (
        f"The passive scan of {scan.config.target_url} reviewed {len(scan.pages)} page(s) and "
        f"recorded {len(findings)} finding(s): {parts}. Overall rating: {rating}."
    )
    if top_title:
        text += f" The highest-priority item is: {top_title}."
    return f"{text} {PASSIVE_NOTE}"


def build_fallback_assessment(scan: ScanResult, note: str = FALLBACK_NOTE) -> Assessment:
    """Deterministic assessment. Never raises for a well-formed ScanResult.

    The shared ``Assessment`` model has no ``note`` field, so the note is the first sentence of
    ``summary`` and ``mode`` is "fallback".
    """
    context = build_context(scan)
    ranked = rank_findings(scan.findings, context)
    rating = compute_rating(scan.findings)
    top_title = ranked[0].finding.title if ranked else None
    return Assessment(
        mode="fallback",
        overall_rating=rating,
        summary=f"{note} {template_summary(scan, rating, top_title)}",
        priorities=to_priorities(ranked),
        tool_trace=[],
    )
