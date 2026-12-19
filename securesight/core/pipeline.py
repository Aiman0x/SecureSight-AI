"""Orchestration (Integration Guide section 2): validate -> crawl -> scan (P3) -> analyze (P4).

run_full_scan never raises: problems are reported through ScanResult.status/errors
("blocked" for scope/authorization problems, "failed" for crawl/scan crashes).
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Callable, Optional

from models import Assessment, ScanConfig, ScanResult, ScopeError
from core.crawler import crawl
from core.scope import resolve_and_check
from core.validator import normalize_url, parse_url, validate_target

log = logging.getLogger("securesight.pipeline")

ProgressCb = Callable[[str, int], None]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dedupe(items) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))


# --- P3 / P4 plug-in points: real modules if present, safe stubs otherwise ---
def _load_scan():
    try:
        from scanner.engine import build_limitations, run_scan
        return run_scan, build_limitations, True
    except ImportError:
        return (lambda pages: []), (lambda pages: []), False


def _load_analyze():
    try:
        from ai.agent import analyze
        return analyze, True
    except ImportError:
        return None, False


def _stub_assessment(scan: ScanResult, note: str) -> Assessment:
    return Assessment(
        mode="fallback",
        overall_rating="Not assessed",
        summary=f"{note} {len(scan.findings)} finding(s) were reported by the scanner.",
    )


def run_full_scan(
    config: ScanConfig,
    progress_cb: Optional[ProgressCb] = None,
    scan_fn: Optional[Callable] = None,
    analyze_fn: Optional[Callable] = None,
    limitations_fn: Optional[Callable] = None,
) -> tuple[ScanResult, Optional[Assessment]]:
    def cb(stage: str, pct: int) -> None:
        if progress_cb:
            try:
                progress_cb(stage, pct)
            except Exception:  # a UI callback must never break the scan
                log.exception("progress callback failed")

    config = config.model_copy()
    result = ScanResult(config=config, status="running", started_at=_now())

    def finish(status: str) -> ScanResult:
        result.status = status
        result.finished_at = _now()
        return result

    # 1. Validate (P1) -- also resolves DNS so private/loopback/metadata targets are blocked early
    cb("Validating", 5)
    try:
        origin = validate_target(config.target_url, config.authorized)
        full_url = normalize_url(config.target_url)
        resolve_and_check(parse_url(origin)[1])
        config.target_url = full_url  # normalized, start path preserved
    except ScopeError as e:
        result.errors.append(str(e))
        return finish("blocked"), None
    except Exception as e:
        result.errors.append(f"Validation failed: {e}")
        return finish("blocked"), None

    # 2. Crawl (P1)
    cb("Crawling", 20)
    try:
        result.pages = crawl(config)
    except ScopeError as e:
        result.errors.append(str(e))
        return finish("blocked"), None
    except Exception as e:
        log.exception("crawl failed")
        result.errors.append(f"Crawl failed: {e}")
        return finish("failed"), None
    crawler_limits = [l for p in result.pages for l in p.limitations]

    # 3. Scan (P3 engine, which internally calls P2 + P3 checks)
    cb("Scanning", 50)
    real_scan, real_limits, scanner_present = _load_scan()
    run_scan = scan_fn or real_scan
    build_limits = limitations_fn or real_limits
    try:
        result.findings = run_scan(result.pages)
        result.limitations = _dedupe(crawler_limits + list(build_limits(result.pages)))
    except Exception as e:
        log.exception("scan failed")
        result.errors.append(f"Scan failed: {e}")
        result.limitations = _dedupe(crawler_limits)
        return finish("failed"), None
    if scan_fn is None and not scanner_present:
        result.limitations.append("Scanner module (scanner.engine) not available; no checks were run")

    # 4. AI analysis (P4 never raises, but guard anyway so the scan is never lost)
    cb("AI Analysis", 80)
    real_analyze, analyzer_present = _load_analyze()
    analyze = analyze_fn or real_analyze
    if analyze is None:
        assessment = _stub_assessment(result, "AI analysis module (ai.agent) not available.")
    else:
        try:
            assessment = analyze(result)
        except Exception as e:
            log.exception("analyze failed")
            result.limitations.append("AI analysis failed; deterministic fallback summary shown")
            assessment = _stub_assessment(result, f"AI analysis failed ({type(e).__name__}).")

    finish("completed")
    cb("Done", 100)
    return result, assessment
