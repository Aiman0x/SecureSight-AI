"""Deterministic risk prioritization (FR-7).

The score is computed by code from severity, confidence, verification and
context boosts. The LLM never sets the ranking; it only writes the reason and
the recommended action for the ranking that this module produces.
"""
from __future__ import annotations

import re
from typing import Any

from models import (
    Confidence,
    Finding,
    Priority,
    ScanResult,
    Severity,
    Verification,
)

SEVERITY_POINTS = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 75,
    Severity.MEDIUM: 50,
    Severity.LOW: 25,
    Severity.INFORMATIONAL: 5,
}
CONFIDENCE_FACTOR = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.7, Confidence.LOW: 0.4}
VERIFICATION_FACTOR = {
    Verification.CONFIRMED: 1.0,
    Verification.POTENTIAL: 0.85,
    Verification.NEEDS_MANUAL: 0.6,
}

SESSION_NAME_RE = re.compile(r"sess|sid|token|auth|jwt|login", re.IGNORECASE)
MAX_PRIORITIES = 10


# ----- context -----

def build_context(scan: ScanResult) -> dict[str, Any]:
    has_login_form = any(form.has_password for page in scan.pages for form in page.forms)
    is_https = scan.config.target_url.lower().startswith("https://") or any(
        (page.final_url or page.url).lower().startswith("https://") for page in scan.pages
    )
    return {
        "has_login_form": has_login_form,
        "is_https": is_https,
        "check_ids": {f.check_id for f in scan.findings},
    }


# ----- text templates (deterministic, no LLM) -----

def _clip(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _kb(check_id: str) -> dict:
    try:
        from scanner import knowledge_base

        return knowledge_base.get(check_id) or {}
    except Exception:  # the knowledge base must never break prioritization
        return {}


def finding_reason(finding: Finding) -> str:
    text = str(_kb(finding.check_id).get("impact", "")).strip() or (finding.impact or "").strip()
    if not text:
        text = f"{finding.title} was observed on {finding.url}."
    return _clip(text, 400)


def finding_action(finding: Finding) -> str:
    text = str(_kb(finding.check_id).get("remediation", "")).strip() or (finding.remediation or "").strip()
    if not text:
        text = "Review this finding and apply the recommended secure configuration."
    return _clip(text, 400)


# ----- scoring -----

def score_finding(finding: Finding, context: dict[str, Any]) -> tuple[float, list[str]]:
    base = SEVERITY_POINTS[finding.severity]
    base *= CONFIDENCE_FACTOR[finding.confidence] * VERIFICATION_FACTOR[finding.verification]
    score = float(base)
    factors: list[str] = []

    check_id = finding.check_id
    check_ids: set[str] = context.get("check_ids", set())
    has_login_form = bool(context.get("has_login_form"))

    if check_id.startswith("COOKIE_") and has_login_form and SESSION_NAME_RE.search(finding.evidence or ""):
        score += 15
        factors.append("session-like cookie on a site with a login form (+15)")
    if check_id == "FORM_PASSWORD_OVER_HTTP":
        score += 20
        factors.append("password form sent over HTTP (+20)")
    if check_id == "TLS_NOT_USED" and has_login_form:
        score += 15
        factors.append("site has a login form but does not use HTTPS (+15)")

    pages = len({finding.url, *finding.affected_urls})
    if pages > 1:
        boost = min(10, 2 * (pages - 1))
        score += boost
        factors.append(f"observed on {pages} pages (+{boost})")

    if check_id in {"HDR_CSP_MISSING", "HDR_CSP_WEAK"} and "MIXED_ACTIVE" in check_ids:
        score += 10
        factors.append("weak or missing CSP combined with active mixed content (+10)")
    if check_id == "MIXED_ACTIVE" and check_ids & {"HDR_CSP_MISSING", "HDR_CSP_WEAK"}:
        score += 10
        factors.append("active mixed content combined with weak or missing CSP (+10)")

    return round(score, 1), factors


def prioritize(findings: list[Finding], context: dict[str, Any], limit: int = MAX_PRIORITIES) -> list[Priority]:
    scored = []
    for finding in findings:
        score, factors = score_finding(finding, context)
        scored.append((score, SEVERITY_POINTS[finding.severity], finding, factors))
    scored.sort(key=lambda item: (-item[0], -item[1], item[2].id))

    priorities: list[Priority] = []
    for rank, (score, _sev, finding, factors) in enumerate(scored[:limit], start=1):
        priorities.append(
            Priority(
                rank=rank,
                finding_id=finding.id,
                title=finding.title,
                severity=finding.severity,
                score=score,
                reason=finding_reason(finding),
                recommended_action=finding_action(finding),
                factors=factors,
            )
        )
    return priorities


# ----- overall rating -----

def compute_rating(findings: list[Finding]) -> str:
    """Deterministic overall rating. The wording never says the site is secure."""
    severities = {f.severity for f in findings}
    if Severity.CRITICAL in severities:
        return "Critical Concern"
    if Severity.HIGH in severities:
        return "High Concern"
    if Severity.MEDIUM in severities:
        return "Moderate Concern"
    if Severity.LOW in severities:
        return "Low Concern"
    return "No Significant Issues Observed"


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts
