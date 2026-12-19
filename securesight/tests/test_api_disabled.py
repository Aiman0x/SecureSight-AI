"""The app must stay fully usable when the AI API is unavailable (PRD FR-5, Section 12 item 9). Owner: P5."""
import pytest

from ai import llm_client
from models import Assessment
from tests.helpers import make_scan, sample_scan


@pytest.fixture(autouse=True)
def api_off(monkeypatch):
    monkeypatch.delenv("LLM_API_KEY", raising=False)


class Boom:
    """An LLM that always fails the way a real API does (timeout / quota)."""
    def complete_json(self, *a, **k):
        raise llm_client.LLMUnavailable("timeout")

    complete_text = complete_json


class Garbage:
    """An LLM that answers, but with invalid JSON for the schema."""
    def complete_json(self, *a, **k):
        raise llm_client.LLMInvalidOutput("not json")


def test_llm_client_reports_not_configured():
    assert llm_client.is_configured() is False
    with pytest.raises(llm_client.LLMUnavailable):
        llm_client.complete_text("s", "u")


def test_fallback_module_imports():
    import ai.fallback  # noqa: F401  (P4: must import cleanly)


def test_analyze_without_api_key_returns_fallback_assessment():
    from ai.agent import analyze
    result = analyze(sample_scan())
    assert isinstance(result, Assessment)
    assert result.mode == "fallback"
    assert result.summary and result.overall_rating


@pytest.mark.parametrize("llm", [Boom(), Garbage()], ids=["timeout", "invalid_json"])
def test_analyze_survives_a_broken_llm(llm):
    from ai.agent import analyze
    result = analyze(sample_scan(), llm=llm)
    assert result.mode == "fallback"


def test_analyze_never_raises_on_an_empty_scan():
    from ai.agent import analyze
    assert analyze(make_scan([])).mode == "fallback"


def test_fallback_priorities_point_at_real_findings():
    from ai.agent import analyze
    scan = sample_scan()
    result = analyze(scan)
    ids = {f.id for f in scan.findings}
    assert result.priorities and all(p.finding_id in ids for p in result.priorities)
    assert [p.rank for p in result.priorities] == sorted(p.rank for p in result.priorities)


def test_fallback_assessment_does_not_change_severity():
    """Severity comes from scanner rules only; analysis must not alter findings."""
    from ai.agent import analyze
    scan = sample_scan()
    before = [(f.id, f.severity, f.confidence, f.evidence) for f in scan.findings]
    analyze(scan)
    assert before == [(f.id, f.severity, f.confidence, f.evidence) for f in scan.findings]


def test_pipeline_uses_the_real_analyzer_not_the_stub(monkeypatch, lab_site):
    from core import pipeline
    from models import ScanConfig
    monkeypatch.setenv("ALLOW_LOCAL_LAB", "true")
    scan, assessment = pipeline.run_full_scan(ScanConfig(target_url=lab_site("good"), authorized=True))
    assert "not available" not in assessment.summary, "ai.agent could not be imported, so a stub was used"
    assert assessment.mode == "fallback"


def test_copilot_exposes_what_app_py_imports():
    from ai.copilot import SUGGESTED_QUESTIONS, ask
    assert callable(ask) and len(SUGGESTED_QUESTIONS) >= 4
