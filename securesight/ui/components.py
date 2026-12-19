from __future__ import annotations

import html
import streamlit as st

SEVERITY_COLORS: dict[str, str] = {
    "Critical": "#D32F2F",
    "High": "#F57C00",
    "Medium": "#FBC02D",
    "Low": "#1976D2",
    "Informational": "#757575",
}


def _enum_str(val) -> str:
    return getattr(val, "value", str(val))


def severity_color(severity) -> str:
    return SEVERITY_COLORS.get(_enum_str(severity).title(), "#757575")


def severity_badge(severity) -> str:
    label = _enum_str(severity).title()
    color = severity_color(label)
    text_color = "#111111" if label == "Medium" else "#FFFFFF"
    safe = html.escape(label)
    return (
        f"<span style='background:{color};color:{text_color};padding:2px 8px;"
        f"border-radius:4px;font-size:0.8rem;font-weight:600;'>{safe}</span>"
    )


def confidence_badge(confidence) -> str:
    safe = html.escape(_enum_str(confidence).title())
    return (
        f"<span style='border:1px solid #4B5563;color:#E5E7EB;padding:2px 8px;"
        f"border-radius:4px;font-size:0.8rem;'>Confidence: {safe}</span>"
    )


def metric_card(label: str, value: str) -> None:
    st.markdown(
        f"""
        <div style="background:#1A1F2B;border:1px solid #2D3548;border-radius:8px;padding:14px 16px;">
            <div style="color:#9CA3AF;font-size:0.8rem;margin-bottom:4px;">{html.escape(label)}</div>
            <div style="color:#FAFAFA;font-size:1.25rem;font-weight:700;word-break:break-word;">{html.escape(value)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def priority_card(priority, finding=None) -> None:
    title = finding.title if finding else priority.finding_id
    sev = finding.severity if finding else "Informational"
    color = severity_color(sev)
    urls = (finding.affected_urls or ([finding.url] if finding.url else [])) if finding else []
    urls_line = (
        f"<div style='color:#9CA3AF;font-size:0.8rem;margin-top:6px;'>Affected: {html.escape(', '.join(urls))}</div>"
        if urls
        else ""
    )

    st.markdown(
        f"""
        <div style="background:#1A1F2B;border-left:4px solid {color};border-radius:6px;padding:12px 16px;margin-bottom:10px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                <strong>#{priority.rank} — {html.escape(title)}</strong>
                {severity_badge(sev)}
            </div>
            <div style="color:#D1D5DB;font-size:0.9rem;margin-top:6px;"><strong>Why:</strong> {html.escape(priority.reason)}</div>
            <div style="color:#00C2A8;font-size:0.9rem;margin-top:4px;"><strong>Action:</strong> {html.escape(priority.recommended_action)}</div>
            {urls_line}
        </div>
        """,
        unsafe_allow_html=True,
    )


def finding_expander(finding) -> None:
    sev_str = _enum_str(finding.severity)
    conf_str = _enum_str(finding.confidence)
    ver_str = _enum_str(finding.verification)
    title = f"[{sev_str.upper()}] {finding.title}"
    with st.expander(title, expanded=False):
        st.markdown(
            f"{severity_badge(sev_str)}   {confidence_badge(conf_str)}",
            unsafe_allow_html=True,
        )
        st.write(f"**Category:** {finding.category}")
        st.write(f"**Verification status:** {ver_str}")
        urls = finding.affected_urls or ([finding.url] if finding.url else [])
        if urls:
            st.write("**Affected URL(s):**")
            for u in urls:
                st.markdown(f"- `{u}`")

        st.markdown("**Evidence**")
        st.code(finding.evidence or "No evidence recorded.", language="text")

        st.write(f"**Explanation:** {finding.explanation}")
        st.write(f"**Potential impact:** {finding.impact}")
        st.write(f"**Recommended remediation:** {finding.remediation}")