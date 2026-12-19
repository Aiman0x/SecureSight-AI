from __future__ import annotations

import time
from typing import Callable, Optional

from models import (
    Assessment,
    Confidence,
    Finding,
    Priority,
    ScanConfig,
    ScanResult,
    Severity,
    Verification,
)


def get_mock_scan(fallback: bool = False) -> tuple[ScanResult, Assessment]:
    findings = [
        Finding(
            id="f-csp-1",
            check_id="HDR_CSP_MISSING",
            title="Missing Content-Security-Policy (CSP) Header",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            url="https://example.com/",
            category="Security Headers",
            evidence="HTTP/1.1 200 OK\nServer: nginx\n# No Content-Security-Policy header present",
            explanation="The response does not define a CSP header to restrict script and resource origins.",
            impact="Increases exposure to cross-site scripting (XSS) impact and unauthorized script execution.",
            remediation="Add a strict Content-Security-Policy header starting with default-src 'self'.",
            verification=Verification.CONFIRMED,
            affected_urls=["https://example.com/", "https://example.com/login"],
        ),
        Finding(
            id="f-cookie-2",
            check_id="COOKIE_HTTPONLY_MISSING",
            title="Session Cookie Missing HttpOnly Flag",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            url="https://example.com/login",
            category="Cookies",
            evidence="Set-Cookie: session_id=***MASKED***; Secure; SameSite=Lax",
            explanation="Cookie appears to lack HttpOnly protection in observed response context.",
            impact="If XSS occurs elsewhere, session tokens could be read by client-side scripts.",
            remediation="Set HttpOnly, Secure, and appropriate SameSite attributes on session cookies.",
            verification=Verification.CONFIRMED,
            affected_urls=["https://example.com/login"],
        ),
        Finding(
            id="f-hsts-3",
            check_id="HDR_HSTS_MISSING",
            title="Missing Strict-Transport-Security (HSTS)",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            url="https://example.com/",
            category="Transport",
            evidence="Strict-Transport-Security: <missing>",
            explanation="Browsers are not instructed to enforce HTTPS exclusively on future visits.",
            impact="First-visit or downgrade scenarios may expose traffic before HTTPS redirect.",
            remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            verification=Verification.CONFIRMED,
            affected_urls=["https://example.com/"],
        ),
        Finding(
            id="f-frame-4",
            check_id="HDR_XFO_MISSING",
            title="Missing X-Frame-Options Header",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            url="https://example.com/settings",
            category="Security Headers",
            evidence="X-Frame-Options: <missing>\nContent-Security-Policy: <missing>",
            explanation="Framing restrictions were not explicitly detected in headers.",
            impact="Pages could potentially be embedded in iframes for clickjacking attempts.",
            remediation="Configure frame-ancestors 'none' in CSP and/or X-Frame-Options: DENY.",
            verification=Verification.POTENTIAL,
            affected_urls=["https://example.com/settings"],
        ),
        Finding(
            id="f-server-5",
            check_id="INFO_SERVER_BANNER",
            title="Server Version Disclosure",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            url="https://example.com/",
            category="Information Disclosure",
            evidence="Server: nginx/1.24.0 (Ubuntu)",
            explanation="Exact web server software version is exposed in response headers.",
            impact="Helps attackers narrow down known software versions during reconnaissance.",
            remediation="Disable server tokens / version banners in web server configuration.",
            verification=Verification.CONFIRMED,
            affected_urls=["https://example.com/"],
        ),
        Finding(
            id="f-mixed-6",
            check_id="CNT_MIXED_CONTENT",
            title="Mixed Content Script Reference Detected",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            url="https://example.com/assets",
            category="Content",
            evidence='<script src="http://cdn.example.net/widget.js"></script>',
            explanation="An HTTPS page references a script over plain HTTP.",
            impact="Active mixed content may be blocked by browsers or tampered with on insecure paths.",
            remediation="Serve the script over HTTPS or remove unused third-party widgets.",
            verification=Verification.MANUAL,
            affected_urls=["https://example.com/assets"],
        ),
        Finding(
            id="f-nosniff-7",
            check_id="HDR_NOSNIFF_MISSING",
            title="Missing X-Content-Type-Options",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            url="https://example.com/",
            category="Security Headers",
            evidence="X-Content-Type-Options: <missing>",
            explanation="MIME-sniffing protection header is absent.",
            impact="Browsers may attempt to guess MIME types for ambiguous responses.",
            remediation="Set X-Content-Type-Options: nosniff on responses.",
            verification=Verification.CONFIRMED,
            affected_urls=["https://example.com/"],
        ),
        Finding(
            id="f-ref-8",
            check_id="HDR_REFERRER_MISSING",
            title="Referrer-Policy Not Explicitly Set",
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            url="https://example.com/about",
            category="Security Headers",
            evidence="Referrer-Policy: <missing>",
            explanation="No explicit referrer policy was observed; browser defaults apply.",
            impact="URL paths may leak in Referer headers to external links.",
            remediation="Set Referrer-Policy: strict-origin-when-cross-origin.",
            verification=Verification.MANUAL,
            affected_urls=["https://example.com/about"],
        ),
    ]

    scan = ScanResult(
        config=ScanConfig(target_url="https://example.com", max_pages=10, authorized=True),
        status="completed",
        pages=[],
        findings=findings,
        limitations=[
            "Authenticated pages behind login were not crawled.",
            "Dynamic client-side routes requiring JS execution may be partial.",
        ],
    )

    mode = "fallback" if fallback else "ai"
    summary = (
        "Rule-based fallback assessment generated because LLM mode is disabled or unavailable."
        if fallback
        else "Passive scan identified 8 findings, led by cookie hardening and CSP gaps. No active exploitation was performed."
    )

    assessment = Assessment(
        mode=mode,
        overall_rating="Needs Attention" if not fallback else "Needs Review (Fallback)",
        summary=summary,
        priorities=[
            Priority(
                rank=1,
                finding_id="f-cookie-2",
                reason="Session handling risks carry high impact if combined with XSS.",
                recommended_action="Enforce HttpOnly, Secure, and SameSite attributes.",
            ),
            Priority(
                rank=2,
                finding_id="f-csp-1",
                reason="Broadly reduces script injection blast radius across pages.",
                recommended_action="Deploy a staged CSP in report-only mode first.",
            ),
            Priority(
                rank=3,
                finding_id="f-mixed-6",
                reason="Active script over HTTP undermines transport integrity.",
                recommended_action="Migrate asset URL to HTTPS and verify integrity.",
            ),
        ],
        tool_trace=[
            {"tool": "analyze_security_findings", "status": "ok", "count": len(findings)},
            {"tool": "prioritize_security_risks", "status": "ok", "top_n": 3},
            {"tool": "generate_security_summary", "status": "ok", "mode": mode},
        ],
    )
    return scan, assessment


DEFAULT_SUGGESTED_QUESTIONS = [
    "What is the most serious issue on my website?",
    "Why is a Content-Security-Policy header important?",
    "Which issue should I fix first and why?",
    "Show me a secure Nginx header configuration example.",
]


def fallback_ask(
    question: str,
    scan: Optional[ScanResult],
    assessment: Optional[Assessment],
    history: list[dict[str, str]],
) -> str:
    if not scan:
        return "No scan is loaded yet. Run a scan first."
    q = question.lower()
    if "serious" in q or "first" in q or "priority" in q:
        top = scan.findings[0] if scan.findings else None
        if not top:
            return "No findings were recorded in this scan."
        return (
            f"**Observed fact:** Top recorded item is **{top.title}** ({top.severity.value}).\n\n"
            f"**General advice:** Address session cookie flags and transport headers first, "
            f"then verify fixes with a re-scan. This is not a penetration test."
        )
    if "nginx" in q or "config" in q or "example" in q:
        return (
            "```nginx\n"
            'add_header X-Content-Type-Options "nosniff" always;\n'
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
            "```"
        )
    return (
        f"Based on **{scan.config.target_url}** ({len(scan.findings)} findings), "
        f"focus on verified evidence first. General guidance: confirm fixes in staging."
    )


def run_mock_scan(
    url: str,
    max_pages: int,
    progress_cb: Optional[Callable[[str, int], None]] = None,
) -> tuple[ScanResult, Assessment]:
    stages = [
        ("Validating", 15),
        ("Crawling", 45),
        ("Scanning", 75),
        ("AI Analysis", 92),
        ("Done", 100),
    ]
    for stage, pct in stages:
        if progress_cb:
            progress_cb(stage, pct)
        time.sleep(0.15)

    scan, assessment = get_mock_scan(fallback=False)
    scan.config.target_url = url
    scan.config.max_pages = max_pages
    return scan, assessment