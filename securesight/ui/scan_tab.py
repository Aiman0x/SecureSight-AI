from __future__ import annotations
import os
from urllib.parse import urlparse
import streamlit as st

from models import ScanConfig
from ui.mock_data import run_mock_scan


def _lab_mode() -> bool:
    return os.getenv("ALLOW_LOCAL_LAB", "false").strip().lower() in {"1", "true", "yes"}


def _validate_url(raw: str) -> tuple[bool, str]:
    url = raw.strip()
    if not url:
        return False, "Please enter a valid HTTP or HTTPS URL."
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, "Only HTTP and HTTPS URLs with a valid hostname are allowed."
    host = parsed.hostname or ""
    private = (
        host in ("localhost", "127.0.0.1", "0.0.0.0")
        or host.startswith(("10.", "192.168.", "169.254."))
    )
    if private and not _lab_mode():
        return False, "Blocked: private, loopback, or link-local targets are out of scope for public scanning."
    return True, ""


def render_scan_tab(run_full_scan_fn=None) -> None:
    st.subheader("Scan Website")
    st.caption("Passive, non-destructive checks within your authorized scope.")

    url = st.text_input("Target Website URL", placeholder="https://example.com", key="scan_url_input")
    max_pages = st.slider("Max pages to crawl", min_value=1, max_value=20, value=10, key="scan_max_pages")
    authorized = st.checkbox(
        "I confirm I own this website or have explicit permission to test it",
        value=False,
        key="scan_auth_checkbox",
    )

    can_scan = bool(url.strip()) and authorized
    start_clicked = st.button("Start Scan", type="primary", disabled=not can_scan)

    if not can_scan:
        st.info("Enter a URL and tick the authorization checkbox to enable scanning.")

    if start_clicked:
        ok, err = _validate_url(url)
        if not ok:
            st.session_state["scan_status"] = "Blocked"
            st.error(err)
            return

        st.session_state["scan_status"] = "Running"
        progress_bar = st.progress(0)

        with st.status("Running passive security scan...", expanded=True) as status_box:
            def progress_cb(stage: str, pct: int) -> None:
                clamped = max(0, min(100, int(pct)))
                progress_bar.progress(clamped)
                status_box.write(f"Stage: **{stage}** ({clamped}%)")

            try:
                config = ScanConfig(
                    target_url=url.strip(),
                    max_pages=max_pages,
                    authorized=True,
                )
                if run_full_scan_fn is not None:
                    try:
                        scan, assessment = run_full_scan_fn(config, progress_cb)
                    except TypeError:
                        scan, assessment = run_full_scan_fn(
                            {"url": url.strip(), "max_pages": max_pages, "authorized": True},
                            progress_cb,
                        )
                else:
                    scan, assessment = run_mock_scan(url.strip(), max_pages, progress_cb)

                st.session_state["scan"] = scan
                st.session_state["assessment"] = assessment
                st.session_state["scan_status"] = getattr(scan, "status", "completed").capitalize()
                status_box.update(label="Scan completed", state="complete", expanded=False)
                st.success("Scan finished. Check the Security Dashboard and Security Report tabs.")
            except Exception as exc:
                st.session_state["scan_status"] = "Failed"
                status_box.update(label="Scan failed", state="error", expanded=False)
                st.error(f"Scan could not complete: {exc}")