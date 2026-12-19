from __future__ import annotations

import streamlit as st

from ui.mock_data import DEFAULT_SUGGESTED_QUESTIONS, fallback_ask


def render_copilot_tab(ask_fn=None, suggested_questions=None) -> None:
    st.subheader("AI Security Copilot")

    scan = st.session_state.get("scan")
    assessment = st.session_state.get("assessment")
    if not scan:
        st.warning("Run a scan first.")
        return

    st.session_state.setdefault("chat", [])
    questions = suggested_questions or DEFAULT_SUGGESTED_QUESTIONS

    st.caption("Suggested questions:")
    cols = st.columns(2)
    picked_question = None
    for idx, q in enumerate(questions[:4]):
        if cols[idx % 2].button(q, key=f"suggested_q_{idx}", use_container_width=True):
            picked_question = q

    for msg in st.session_state["chat"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    prompt = st.chat_input("Ask about your scan findings, headers, or remediation...") or picked_question
    if not prompt:
        return

    st.session_state["chat"].append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    with st.chat_message("assistant"):
        with st.spinner("Analyzing scan evidence..."):
            try:
                if ask_fn is not None:
                    answer = ask_fn(prompt, scan, assessment, st.session_state["chat"])
                else:
                    answer = fallback_ask(prompt, scan, assessment, st.session_state["chat"])
            except Exception as exc:
                answer = f"Sorry, I could not process that question right now ({exc})."
            st.markdown(answer)

    st.session_state["chat"].append({"role": "assistant", "content": answer})