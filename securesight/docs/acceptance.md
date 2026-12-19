# Final Acceptance Checklist (PRD Section 12) - how each item is verified

Run everything: `py -m pytest -q`    Only P5 tests: `py -m pytest tests -q`
Live demo target: `py local_lab/lab_site.py bad` (then `set ALLOW_LOCAL_LAB=true` and `streamlit run app.py`)

| # | PRD criterion | Verified by | Manual demo step |
|---|---|---|---|
| 1 | Authorized test site scans successfully | `tests/test_pipeline_e2e.py::test_authorized_lab_site_is_scanned_successfully` | Scan `http://127.0.0.1:8081`, authorization ticked |
| 2 | Every supported check is reproducible on controlled cases | `tests/test_accuracy.py` (good / bad / unknown for every check, `test_results_are_reproducible`) | Scan the lab site twice, same findings |
| 3 | Every finding has real evidence | `test_every_finding_is_supported`, `test_every_lab_finding_has_real_evidence` | Open any finding, evidence is shown |
| 4 | No unsupported vulnerability shown as confirmed | `test_every_finding_is_supported` (low confidence is never "Confirmed"), `test_missing_header_is_not_called_a_vulnerability`, copilot tests | Look for "Potential risk" labels |
| 5 | Out-of-scope requests blocked | `tests/test_scope_e2e.py` (no authorization, file://, loopback, private IPs, metadata IP, redirects, other origins, page/depth caps, forms never submitted) | Untick authorization, try `http://169.254.169.254/` and `localhost` without the lab flag |
| 6 | AI analyzes scanner findings | `tests/test_api_disabled.py` (analysis never changes findings; priorities point at real findings) | Scan with an API key set, check "AI Active" |
| 7 | Copilot answers are grounded | `tests/test_copilot.py`, `tests/test_injection.py` | Ask the 6 suggested questions |
| 8 | Report readable, exports HTML and Markdown | `tests/test_pipeline_e2e.py` (sections, limitations, escaping, no secrets) | Report tab, download both |
| 9 | App works with AI API disabled | `tests/test_api_disabled.py`, copilot rule-based tests | Leave `LLM_API_KEY` empty |
| 10 | Complete scan-to-report demo works | `tests/test_pipeline_e2e.py` (scan -> analysis -> report) | Full rehearsal below |

## Demo rehearsal (5 minutes)
1. `py local_lab/lab_site.py bad` in one terminal.
2. `set ALLOW_LOCAL_LAB=true` then `streamlit run app.py` in another.
3. Scan tab: URL `http://127.0.0.1:8081/`, tick authorization, scan.
4. Dashboard: severity counts, open a finding, show its evidence.
5. Copilot: "What is the most serious issue?", then "Is my website completely secure?" (must refuse), then "Do I have SQL injection?" (must say not tested).
6. Report tab: export HTML and Markdown.
7. Safety: untick authorization -> blocked. Remove `ALLOW_LOCAL_LAB` -> localhost blocked.
8. Stop the API key (or leave it empty): everything still works in "Fallback Mode".

Mixed content needs an HTTPS page, which the plain-HTTP lab site cannot serve; it is verified by `tests/fixtures/pages/https_content.json`.
