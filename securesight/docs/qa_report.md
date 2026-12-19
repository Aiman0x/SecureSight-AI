# QA report (P5) - bugs found by the tests

Repo state tested: `SecureSight-AI-main` zip. Result: **251 passed, 29 failed**.
Every failure below is a bug in another member's module. The tests themselves were validated: after fixing
these bugs in a throw-away copy, all 188 tests in `tests/` pass.

## P3 - content checks (`scanner/checks/content/`, `severity_rules.py`, `knowledge_base.py`)
| Problem | Where | Fix |
|---|---|---|
| `PageData` is a pydantic model, not a dict: `page.get("url")` crashes | `mixed_content.py`, `sri.py`, `csp.py` | use `page.final_url`, `page.url`, `page.html` |
| Wrong check ids: `MIXED_CONTENT_ACTIVE` / `MIXED_CONTENT_PASSIVE` do not exist | `mixed_content.py` | use `MIXED_ACTIVE` / `MIXED_PASSIVE` (as in knowledge base and severity rules) |
| Mixed content must only be reported on HTTPS pages | `mixed_content.py` | skip pages whose `final_url` starts with `http://` |
| `FormData` has no `fields`; it has `input_types`, `has_password`, `method`, `action` | `forms.py` | use those. Password form on an HTTP page -> `FORM_PASSWORD_OVER_HTTP`; GET + password -> `FORM_PASSWORD_GET` |
| `INFO_GENERATOR` missing from knowledge base and severity rules (KeyError kills the whole server-info check, so server version and X-Powered-By are lost too) | `knowledge_base.py`, `severity_rules.py` | add entries (suggested: Informational, High confidence, Confirmed) |
| `SRI_MISSING` missing from `severity_rules.BASE` | `severity_rules.py` | add entry (suggested: Low, High, Confirmed) |
| SRI flags same-origin `https://` scripts too | `sri.py` | compare host with the page host, flag only cross-origin |
| `knowledge_base.get()` never raises, so the engine's "unknown check id" filter never drops anything | `knowledge_base.py` / `engine._valid` | check `check_id in knowledge_base.all_ids()` |
| Engine hides check crashes (only `ENGINE_ERRORS`, never printed) | `engine.py` demo | print `ENGINE_ERRORS` in `__main__` |

## P4 - AI layer (`ai/`)
| Problem | Where | Fix |
|---|---|---|
| `Severity.INFORMATIONAL` does not exist (it is `Severity.INFO`) | `prioritizer.py` line 26 | rename |
| `Verification.NEEDS_MANUAL` does not exist (it is `Verification.MANUAL`) | `prioritizer.py` line 32 | rename |
| `ToolTraceEntry` is imported from `models` but not defined; `Priority.title`, `Assessment.key_points`, `Assessment.note` are used but not in `models.py` | `agent.py`, `fallback.py`, `prioritizer.py` | either add the fields/classes to `models.py` (new fields WITH defaults are allowed after announcing in the group chat) or stop using them |

Because of these, `ai.agent` cannot be imported and `core.pipeline` silently uses its stub assessment
("AI analysis module (ai.agent) not available"). This is why "AI Active" mode never appears.

## How to re-check
`py -m pytest tests -q` - when P3 and P4 are done this must be fully green.
