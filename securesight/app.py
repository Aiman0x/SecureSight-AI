from __future__ import annotations

import streamlit as st
import os
for _k, _v in st.secrets.items():
    os.environ.setdefault(_k, str(_v))

from ui.copilot_tab import render_copilot_tab
from ui.dashboard import render_dashboard
from ui.mock_data import get_mock_scan
from ui.report_tab import render_report_tab
from ui.scan_tab import render_scan_tab

st.set_page_config(page_title="SecureSight AI", page_icon="🛡️", layout="wide")


def _try_import_backend():
    run_full_scan_fn = None
    ask_fn = None
    suggested_questions = None
    try:
        from core.pipeline import run_full_scan as run_full_scan_fn  # type: ignore
    except Exception:
        pass
    try:
        from ai.copilot import SUGGESTED_QUESTIONS as suggested_questions, ask as ask_fn  # type: ignore
    except Exception:
        pass
    return run_full_scan_fn, ask_fn, suggested_questions


run_full_scan_fn, ask_fn, suggested_questions = _try_import_backend()

st.title("🛡️ SecureSight AI")
st.caption("*Detect with evidence. Understand with AI. Secure with confidence.*")

st.session_state.setdefault("scan_status", "Idle")
st.session_state.setdefault("scan", None)
st.session_state.setdefault("assessment", None)

with st.sidebar:
    st.header("Session Status")
    scan = st.session_state.get("scan")
    assessment = st.session_state.get("assessment")
    status = str(scan.status).capitalize() if scan else st.session_state.get("scan_status", "Idle")
    target_url = scan.config.target_url if scan else "—"
    st.markdown(f"**Scan Status:** `{status}`")
    st.markdown(f"**Target URL:** `{target_url}`")
    mode = getattr(assessment, "mode", None) if assessment else None
    mode_badge = (
        "Fallback Mode (rule-based)"
        if mode == "fallback"
        else ("AI Active" if mode == "ai" else "Idle")
    )
    st.markdown(f"**AI Mode:** `{mode_badge}`")

    st.divider()
    st.caption("Scan only websites you own or have permission to test.")

    with st.expander("Developer / Demo Controls", expanded=False):
        if st.button("Load demo data (AI)", use_container_width=True):
            s, a = get_mock_scan(fallback=False)
            st.session_state["scan"] = s
            st.session_state["assessment"] = a
            st.session_state["scan_status"] = str(s.status).capitalize()
            st.rerun()
        if st.button("Load demo data (Fallback)", use_container_width=True):
            s, a = get_mock_scan(fallback=True)
            st.session_state["scan"] = s
            st.session_state["assessment"] = a
            st.session_state["scan_status"] = str(s.status).capitalize()
            st.rerun()

tab_scan, tab_dash, tab_copilot, tab_report = st.tabs(
    ["Scan Website", "Security Dashboard", "AI Security Copilot", "Security Report"]
)

with tab_scan:
    render_scan_tab(run_full_scan_fn=run_full_scan_fn)

with tab_dash:
    render_dashboard()

with tab_copilot:
    render_copilot_tab(ask_fn=ask_fn, suggested_questions=suggested_questions)

with tab_report:
    render_report_tab()