# SecureSight AI

Agentic AI-powered website security auditor (hackathon MVP).
Core principle: **the scanner detects, the AI explains, the evidence verifies.**

## Setup
```
pip install -r requirements.txt
copy .env.example .env        (Windows)   |   cp .env.example .env   (Mac/Linux)
python -m pytest -q
streamlit run app.py          (once P6 pushes app.py)
```
`ALLOW_LOCAL_LAB=true` in `.env` is for the Juice Shop / localhost lab demo ONLY. Never commit `.env`.

## Who owns what (edit only your own folders)

| Member | Branch | Owns |
|---|---|---|
| P1 | `p1-core` | `models.py`, `core/`, `requirements.txt` |
| P2 | `p2-headers` | `scanner/checks/transport_headers/` |
| P3 | `p3-engine` | `scanner/checks/content/`, `scanner/engine.py`, `scanner/severity_rules.py`, `scanner/knowledge_base.py` |
| P4 | `p4-agent` | `ai/llm_client.py`, `schemas.py`, `tools.py`, `agent.py`, `prioritizer.py`, `fallback.py`, `.env.example` |
| P5 | `p5-copilot-qa` | `ai/copilot.py`, `tests/` |
| P6 | `p6-ui` | `app.py`, `ui/`, `report/` |

## Structure
```
securesight/
├── app.py                         # P6
├── models.py                      # P1 (shared contract, add-only with defaults)
├── requirements.txt               # P1 (append-only, one package per line)
├── core/                          # P1: validator, scope, http_client, crawler, pipeline
├── scanner/
│   ├── engine.py                  # P3: run_scan(pages) -> list[Finding], build_limitations(pages)
│   ├── severity_rules.py          # P3: rate(check_id, context)
│   ├── knowledge_base.py          # P3: get(check_id)
│   └── checks/
│       ├── transport_headers/     # P2: run_transport_header_checks(pages)
│       └── content/               # P3: run_content_checks(pages)
├── ai/
│   ├── agent.py                   # P4: analyze(scan) -> Assessment
│   └── copilot.py                 # P5: ask(question, scan, assessment, history)
├── ui/                            # P6
├── report/                        # P6: build_report(scan, assessment) -> (html, md)
├── tests/
│   └── fixtures/pages/            # good.json, bad.json, unknown.json (list[PageData])
└── docs/
```
Every package folder already has an empty `__init__.py`. Do NOT add/delete these, just add your files.

## Rules
1. Work only on your branch and in your own folders. Need a change elsewhere? Message the owner.
2. Before a PR: `git pull origin main` into your branch, run `python -m pytest -q`, then open a PR to `main`.
3. `models.py`: no renames/removals. Adding a field is allowed only with a default value, and announce it.
4. No secrets in git. API keys only in `.env`.
5. Never scan sites you do not own or have permission to test.

## Contract (function signatures)
| Function | Returns |
|---|---|
| `validate_target(url, authorized)` (P1) | normalized origin, raises `ScopeError` |
| `crawl(config)` (P1) | `list[PageData]` |
| `run_full_scan(config, progress_cb)` (P1) | `(ScanResult, Assessment or None)` |
| `run_transport_header_checks(pages)` (P2) | `list[Finding]` |
| `run_content_checks(pages)` (P3) | `list[Finding]` |
| `run_scan(pages)` (P3) | deduped `list[Finding]` |
| `analyze(scan)` (P4) | `Assessment` |
| `ask(question, scan, assessment, history)` (P5) | `str` |
| `build_report(scan, assessment)` (P6) | `(html, markdown)` |

Test data for checks: `tests/fixtures/pages/*.json` -> `[PageData(**x) for x in json.load(open(path))]`.
