from __future__ import annotations

from datetime import datetime, timezone
import html

FIXED_LIMITATIONS = [
    "Passive checks only; no active exploitation or payloads were sent.",
    "Results reflect only crawled pages at the time of the scan.",
    "Not a complete penetration test and not a guarantee of security.",
]


def _enum_str(val) -> str:
    return getattr(val, "value", str(val))


def _finding_urls(finding) -> list[str]:
    if getattr(finding, "affected_urls", None):
        return list(finding.affected_urls)
    url = getattr(finding, "url", None)
    return [url] if url else []


def build_report(scan, assessment) -> tuple[str, str]:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    findings = list(getattr(scan, "findings", []) or [])
    findings_by_id = {f.id: f for f in findings}
    priorities = list(getattr(assessment, "priorities", []) or [])
    scan_limitations = list(getattr(scan, "limitations", []) or [])
    all_limitations = scan_limitations + FIXED_LIMITATIONS

    target_url = scan.config.target_url
    pages_scanned = len(scan.pages) if getattr(scan, "pages", None) else scan.config.max_pages
    status_label = str(getattr(scan, "status", "unknown")).capitalize()

    severities = ["Critical", "High", "Medium", "Low", "Informational"]
    by_sev = {
        s: [f for f in findings if _enum_str(f.severity).title() == s]
        for s in severities
    }

    # --- Markdown ---
    md_lines = [
        "# SecureSight AI — Security Assessment Report",
        "",
        "> This is a passive security assessment and not a complete penetration test.",
        "",
        "## 1. Executive Summary",
        getattr(assessment, "summary", "") or "Summary unavailable.",
        "",
        "## 2. Website Scan Information",
        f"- **Target URL:** {target_url}",
        f"- **Status:** {status_label}",
        f"- **Pages Scanned:** {pages_scanned}",
        f"- **Generated:** {now_str}",
        f"- **Assessment Mode:** {getattr(assessment, 'mode', 'unknown')}",
        "",
        "## 3. Overall Security Assessment",
        f"**Overall Rating:** {getattr(assessment, 'overall_rating', 'N/A')}",
        "",
        "## 4. Findings by Severity",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for s in severities:
        md_lines.append(f"| {s} | {len(by_sev[s])} |")

    md_lines += ["", "## 5. Evidence for Each Finding"]
    for f in findings:
        sev_str = _enum_str(f.severity)
        conf_str = _enum_str(f.confidence)
        ver_str = _enum_str(f.verification)
        urls = _finding_urls(f)
        md_lines += [
            f"### {f.id}: {f.title} ({sev_str})",
            f"- **Category:** {f.category} | **Confidence:** {conf_str} | **Status:** {ver_str}",
            f"- **Affected URLs:** {', '.join(urls) if urls else 'N/A'}",
            "```text",
            f.evidence or "",
            "```",
        ]

    md_lines += ["", "## 6. Potential Security Impact"]
    for f in findings:
        md_lines.append(f"- **{f.title}:** {f.impact}")

    md_lines += ["", "## 7. Recommended Remediation"]
    for f in findings:
        md_lines.append(f"- **{f.title}:** {f.remediation}")

    md_lines += ["", "## 8. AI-Generated Risk Priorities"]
    if priorities:
        for p in priorities:
            linked = findings_by_id.get(p.finding_id)
            title = linked.title if linked else p.finding_id
            sev_str = _enum_str(linked.severity) if linked else "Info"
            md_lines.append(
                f"{p.rank}. **{title}** ({sev_str}) — {p.reason} Action: {p.recommended_action}"
            )
    else:
        md_lines.append("No prioritized items recorded.")

    md_lines += ["", "## 9. Limitations and Disclaimer"]
    for lim in all_limitations:
        md_lines.append(f"- {lim}")

    markdown_out = "\n".join(md_lines)

    # --- HTML (escaped) ---
    esc = html.escape
    sev_rows = "".join(
        f"<tr><td>{esc(s)}</td><td>{len(by_sev[s])}</td></tr>" for s in severities
    )
    evidence_blocks = []
    for f in findings:
        sev_str = _enum_str(f.severity)
        ver_str = _enum_str(f.verification)
        urls = esc(", ".join(_finding_urls(f)))
        evidence_blocks.append(
            f"<div class='card'><h3>{esc(f.id)}: {esc(f.title)} "
            f"<span class='badge'>{esc(sev_str)}</span></h3>"
            f"<p><strong>URLs:</strong> {urls} | <strong>Status:</strong> {esc(ver_str)}</p>"
            f"<pre>{esc(f.evidence or '')}</pre>"
            f"<p><strong>Impact:</strong> {esc(f.impact)}</p>"
            f"<p><strong>Remediation:</strong> {esc(f.remediation)}</p></div>"
        )

    prio_items = "".join(
        f"<li><strong>#{p.rank} {esc(findings_by_id[p.finding_id].title if p.finding_id in findings_by_id else p.finding_id)}</strong> "
        f"({esc(_enum_str(findings_by_id[p.finding_id].severity) if p.finding_id in findings_by_id else 'Info')}): "
        f"{esc(p.reason)} — <em>{esc(p.recommended_action)}</em></li>"
        for p in priorities
    ) or "<li>No priorities recorded.</li>"

    lim_items = "".join(f"<li>{esc(x)}</li>" for x in all_limitations)

    html_out = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SecureSight AI Report — {esc(target_url)}</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 28px; color: #111827; line-height: 1.5; }}
  .notice {{ background: #FEF3C7; border-left: 4px solid #D97706; padding: 10px 14px; margin-bottom: 20px; }}
  table {{ border-collapse: collapse; width: 320px; margin: 10px 0; }}
  th, td {{ border: 1px solid #D1D5DB; padding: 6px 10px; text-align: left; }}
  .card {{ border: 1px solid #E5E7EB; border-radius: 6px; padding: 12px 16px; margin: 12px 0; }}
  .badge {{ background: #1F2937; color: #FFF; padding: 2px 8px; border-radius: 4px; font-size: 12px; }}
  pre {{ background: #111827; color: #F9FAFB; padding: 10px; border-radius: 4px; overflow-x: auto; }}
</style>
</head>
<body>
  <h1>SecureSight AI — Security Assessment Report</h1>
  <div class="notice"><strong>Disclaimer:</strong> This is a passive security assessment and not a complete penetration test.</div>

  <h2>1. Executive Summary</h2>
  <p>{esc(getattr(assessment, "summary", ""))}</p>

  <h2>2. Website Scan Information</h2>
  <p><strong>Target:</strong> {esc(target_url)} | <strong>Status:</strong> {esc(status_label)} | <strong>Pages:</strong> {pages_scanned} | <strong>Generated:</strong> {esc(now_str)}</p>

  <h2>3. Overall Security Assessment</h2>
  <p><strong>Rating:</strong> {esc(getattr(assessment, "overall_rating", "N/A"))}</p>

  <h2>4. Findings by Severity</h2>
  <table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>{sev_rows}</tbody></table>

  <h2>5. Evidence, Impact & Remediation</h2>
  {''.join(evidence_blocks)}

  <h2>8. AI-Generated Risk Priorities</h2>
  <ol>{prio_items}</ol>

  <h2>9. Limitations and Disclaimer</h2>
  <ul>{lim_items}</ul>
</body>
</html>"""

    return html_out, markdown_out