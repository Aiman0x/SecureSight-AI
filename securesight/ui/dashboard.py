from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

from ui.components import SEVERITY_COLORS, finding_expander, metric_card, priority_card


def _sev_value(finding) -> str:
    return getattr(finding.severity, "value", str(finding.severity)).title()


def render_dashboard() -> None:
    scan = st.session_state.get("scan")
    assessment = st.session_state.get("assessment")

    if not scan or not assessment:
        st.info("Run a scan to see results.")
        return

    if getattr(assessment, "mode", "ai") == "fallback":
        st.warning("Fallback Mode: rule-based analysis was used because AI was unavailable.")

    target_url = scan.config.target_url
    pages_scanned = len(scan.pages) if scan.pages else scan.config.max_pages
    status_label = str(scan.status).capitalize()

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        metric_card("Website URL", target_url)
    with c2:
        metric_card("Scan Status", status_label)
    with c3:
        metric_card("Pages Scanned", str(pages_scanned))
    with c4:
        metric_card("Total Findings", str(len(scan.findings)))

    st.divider()

    left, right = st.columns([1.15, 1])
    severities = ["Critical", "High", "Medium", "Low", "Informational"]
    counts = [sum(1 for f in scan.findings if _sev_value(f) == s) for s in severities]

    with left:
        st.subheader("Findings by Severity")
        fig = go.Figure(
            data=[
                go.Bar(
                    x=severities,
                    y=counts,
                    marker_color=[SEVERITY_COLORS[s] for s in severities],
                )
            ]
        )
        fig.update_layout(
            paper_bgcolor="#0E1117",
            plot_bgcolor="#1A1F2B",
            font_color="#FAFAFA",
            margin=dict(l=20, r=20, t=30, b=20),
            height=300,
        )
        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Security Assessment Summary")
        st.markdown(f"**Overall Rating:** `{assessment.overall_rating}`")
        st.write(assessment.summary)

    st.subheader("Highest-Priority Issues")
    findings_by_id = {f.id: f for f in scan.findings}
    top_priorities = (assessment.priorities or [])[:5]
    if not top_priorities:
        st.caption("No prioritized items available.")
    else:
        for p in top_priorities:
            priority_card(p, findings_by_id.get(p.finding_id))

    st.subheader("Findings")
    f1, f2, f3 = st.columns([2, 1.5, 1.5])
    with f1:
        query = st.text_input("Search findings", placeholder="Title, category, or URL...")
    with f2:
        selected_sev = st.multiselect("Severity", severities, default=severities)
    categories = sorted({f.category for f in scan.findings})
    with f3:
        selected_cat = st.selectbox("Category", ["All"] + categories)

    filtered = []
    q = query.strip().lower()
    for f in scan.findings:
        if _sev_value(f) not in selected_sev:
            continue
        if selected_cat != "All" and f.category != selected_cat:
            continue
        urls = f.affected_urls or ([f.url] if f.url else [])
        haystack = f"{f.title} {f.category} {f.explanation} {' '.join(urls)}".lower()
        if q and q not in haystack:
            continue
        filtered.append(f)

    if not filtered:
        st.caption("No findings match the current filters.")
    else:
        for f in filtered:
            finding_expander(f)

    with st.expander("Agent activity", expanded=False):
        trace = getattr(assessment, "tool_trace", None) or []
        if trace:
            st.json(trace)
        else:
            st.caption("No tool trace recorded.")