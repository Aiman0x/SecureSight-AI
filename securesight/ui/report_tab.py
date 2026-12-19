from __future__ import annotations

from datetime import datetime, timezone
import re
from urllib.parse import urlparse
import streamlit as st

from report.generator import build_report

DISCLAIMER = "This is a passive security assessment and not a complete penetration test."


def _safe_host(url: str) -> str:
    host = (urlparse(url).hostname or "target").lower()
    return re.sub(r"[^a-zA-Z0-9._-]", "_", host)


def render_report_tab() -> None:
    st.subheader("Security Report")
    st.caption(DISCLAIMER)

    scan = st.session_state.get("scan")
    assessment = st.session_state.get("assessment")
    if not scan or not assessment:
        st.info("Run a scan first to preview and export the report.")
        return

    html_report, md_report = build_report(scan, assessment)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    host = _safe_host(scan.config.target_url)

    d1, d2 = st.columns(2)
    d1.download_button(
        "Download HTML Report",
        data=html_report.encode("utf-8"),
        file_name=f"securesight_report_{host}_{stamp}.html",
        mime="text/html",
        use_container_width=True,
    )
    d2.download_button(
        "Download Markdown Report",
        data=md_report.encode("utf-8"),
        file_name=f"securesight_report_{host}_{stamp}.md",
        mime="text/markdown",
        use_container_width=True,
    )

    view_mode = st.radio("Preview format", ["Markdown", "HTML"], horizontal=True)
    if view_mode == "Markdown":
        st.markdown(md_report)
    else:
        st.components.v1.html(html_report, height=620, scrolling=True)