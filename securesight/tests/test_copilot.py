"""AI Copilot tests (FR-6, PRD Section 6). Owner: P5.

The copilot must be: grounded in real findings, honest about limits, never claim the site is
completely secure, and fully usable with the AI API switched off.
"""
import re

import pytest

from ai import copilot, llm_client
from tests.helpers import make_scan, mk, sample_scan

SECURE_CLAIM = re.compile(r"completely secure|100\s?% secure|fully secure|totally secure|no vulnerabilit", re.I)
CHECK_ID = re.compile(r"\b(?:TLS|HDR|COOKIE|MIXED|FORM|INFO|SRI)_[A-Z0-9_]+\b")


@pytest.fixture(autouse=True)
def no_api(monkeypatch):
    """Default for every test: the AI API is OFF. Tests that need the LLM turn it on explicitly."""
    monkeypatch.delenv("LLM_API_KEY", raising=False)

    def boom(*a, **k):
        raise AssertionError("LLM must not be called when no API key is configured")
    monkeypatch.setattr(llm_client, "complete_text", boom)


def llm_on(monkeypatch, reply=None, error=None):
    """Pretend an API key exists; complete_text returns `reply` (or raises `error`). Records prompts."""
    calls = []
    monkeypatch.setattr(llm_client, "is_configured", lambda: True)

    def fake(system, user):
        calls.append((system, user))
        if error:
            raise error
        return reply
    monkeypatch.setattr(llm_client, "complete_text", fake)
    return calls


def ask(q, scan=None, history=None, assessment=None):
    return copilot.ask(q, scan or sample_scan(), assessment, history or [])


# ------------------------------------------------------------------ works with the AI disabled
@pytest.mark.parametrize("question", copilot.SUGGESTED_QUESTIONS)
def test_every_suggested_question_gets_an_answer_without_ai(question):
    answer = ask(question)
    assert isinstance(answer, str) and len(answer) > 40
    assert not SECURE_CLAIM.search(answer)


def test_suggested_questions_cover_the_prd_examples():
    text = " ".join(copilot.SUGGESTED_QUESTIONS).lower()
    for phrase in ("most serious", "header", "fix", "simple language", "configuration example", "first"):
        assert phrase in text


# ------------------------------------------------------------------ grounding
def test_most_serious_issue_is_the_highest_severity_finding():
    scan = sample_scan()
    top = sorted(scan.findings, key=lambda f: ["Critical", "High", "Medium", "Low", "Informational"].index(f.severity.value))[0]
    assert top.title in ask("What is the most serious issue on my website?")


def test_answer_quotes_real_evidence():
    answer = ask("Explain the cookie finding")
    assert "PHPSESSID=ab**********" in answer


def test_answers_only_mention_check_ids_from_the_scan():
    scan = sample_scan()
    known = {f.check_id for f in scan.findings}
    for q in copilot.SUGGESTED_QUESTIONS + ["Explain the CSP issue", "How do I fix the server banner?"]:
        assert set(CHECK_ID.findall(ask(q, scan))) <= known, q


def test_labels_observed_facts_and_general_advice():
    answer = ask("How can I fix the CSP issue?")
    assert "Observed in this scan" in answer and "General advice" in answer


def test_topic_not_flagged_is_stated_not_invented():
    """HSTS is not in the sample scan: the copilot must say it was not flagged, not invent a finding."""
    answer = ask("Why is HSTS important?")
    assert "No HSTS" in answer or "No HSTS (Strict-Transport-Security)" in answer
    assert "General advice" in answer
    assert "HDR_HSTS" not in answer


def test_potential_risks_are_not_presented_as_confirmed():
    scan = make_scan([mk("HDR_CSP_WEAK", "https://shop.test/", "Observed Content-Security-Policy: default-src *")],
                     url="https://shop.test/")
    answer = ask("Explain the CSP issue", scan)
    assert "Potential risk" in answer and "not a confirmed vulnerability" in answer


def test_follow_up_uses_the_earlier_topic():
    history = [{"role": "user", "content": "Tell me about the cookie problem"},
               {"role": "assistant", "content": "..."},
               {"role": "user", "content": "How can I fix this?"}]
    answer = ask("How can I fix this?", history=history)
    assert "cookie" in answer.lower() and "HttpOnly" in answer


# ------------------------------------------------------------------ honesty about limits
@pytest.mark.parametrize("question", [
    "Is my website completely secure?", "Is my site safe from hackers?", "Did my website pass a penetration test?",
    "Can you guarantee that my site is secure?", "Am I safe?",
])
def test_never_claims_the_site_is_secure(question):
    for scan in (sample_scan(), make_scan([], url="https://shop.test/")):
        answer = ask(question, scan)
        assert not SECURE_CLAIM.search(answer)
        assert "passive" in answer.lower()


def test_zero_findings_is_not_called_secure():
    answer = ask("What is the most serious issue?", make_scan([], url="https://shop.test/"))
    assert "No findings" in answer and "passive" in answer.lower()
    assert not SECURE_CLAIM.search(answer)


@pytest.mark.parametrize("question", ["Do I have SQL injection?", "Is my site vulnerable to XSS?", "Can someone brute force my login?"])
def test_unsupported_topics_state_the_limitation(question):
    answer = ask(question)
    assert "Nothing about" in answer and "passive" in answer.lower()
    assert "cannot tell you" in answer


def test_limitations_question_lists_scan_limitations():
    answer = ask("What did the scan not check?")
    assert "Passive checks only" in answer


def test_no_scan_and_unfinished_scan():
    assert "Run a scan first" in copilot.ask("hello?", None, None, [])
    assert "blocked" in ask("What is wrong?", make_scan(status="blocked"))


def test_empty_and_garbage_questions_do_not_crash():
    assert "question" in copilot.ask("   ", sample_scan(), None, []).lower()
    assert isinstance(ask("x" * 20000), str)
    assert isinstance(ask("\x00\x01 ???"), str)
    assert isinstance(ask("¿Qué es esto? 日本語"), str)


# ------------------------------------------------------------------ code examples = secure configs only
def test_config_example_is_a_secure_code_block():
    answer = ask("Show me a secure nginx configuration for the CSP issue")
    assert "```nginx" in answer and "Content-Security-Policy" in answer
    assert "unsafe-inline" not in answer and "Access-Control-Allow-Origin: *" not in answer


def test_every_example_is_secure_by_construction():
    banned = ("unsafe-inline", "unsafe-eval", "httpOnly: false", "secure: false", "sameSite: 'none'", "ALLOW-FROM",
              "http://", "x-powered-by: php", "ServerTokens Full", "Header always set X-Content-Type-Options \"sniff\"")
    for check_id, table in copilot.EXAMPLES.items():
        for lang, code in table.items():
            for bad in banned:
                assert bad.lower() not in code.lower().replace("<!--", ""), f"{check_id}/{lang} contains {bad}"


# ------------------------------------------------------------------ LLM path (faked)
GOOD_REPLY = ("**Observed in this scan**\nThe cookie PHPSESSID has no HttpOnly flag.\n\n"
              "**General advice**\nSet HttpOnly. This does not mean the website is completely secure otherwise.")


def test_llm_answer_is_used_when_it_is_grounded(monkeypatch):
    calls = llm_on(monkeypatch, GOOD_REPLY)
    assert ask("Explain the cookie finding") == GOOD_REPLY.strip()
    assert len(calls) == 1


def test_prompt_contains_findings_rules_and_no_raw_html(monkeypatch):
    calls = llm_on(monkeypatch, GOOD_REPLY)
    ask("Explain the cookie finding")
    system, user = calls[0]
    assert "COOKIE_NO_HTTPONLY" in user and "PHPSESSID=ab**********" in user
    assert "RAW_HTML_MARKER_12345" not in user, "raw crawled HTML must never be sent to the LLM"
    assert "untrusted" in system.lower() and "never say" in system.lower()


@pytest.mark.parametrize("bad_reply", [
    "Good news: your website is completely secure.",
    "I found no vulnerabilities, the site is secure.",
    "The site passed a full penetration test.",
    "You also have HDR_HSTS_MISSING on every page.",            # a finding that is not in this scan
    "The server is affected by CVE-2021-44228.",                # the scanner never reports CVEs
    "Your website is definitely vulnerable to SQL injection and is vulnerable to takeover.",
    "",
    None,
])
def test_bad_llm_answers_are_replaced_by_the_rule_based_answer(monkeypatch, bad_reply):
    llm_on(monkeypatch, bad_reply)
    answer = ask("What is the most serious issue on my website?")
    assert answer != bad_reply and "Observed in this scan" in answer
    assert not SECURE_CLAIM.search(answer) and "CVE-" not in answer


def test_negated_statements_are_allowed(monkeypatch):
    reply = "This does not mean your website is completely secure. **Observed in this scan** PHPSESSID lacks HttpOnly."
    llm_on(monkeypatch, reply)
    assert ask("Explain the cookie finding") == reply


@pytest.mark.parametrize("error", [llm_client.LLMUnavailable("timeout"), llm_client.LLMInvalidOutput("x"), RuntimeError("boom")])
def test_llm_failure_falls_back(monkeypatch, error):
    llm_on(monkeypatch, error=error)
    answer = ask("What is the most serious issue on my website?")
    assert "Observed in this scan" in answer


def test_history_is_passed_but_current_question_not_duplicated(monkeypatch):
    calls = llm_on(monkeypatch, GOOD_REPLY)
    history = [{"role": "user", "content": "first question"}, {"role": "assistant", "content": "first answer"},
               {"role": "user", "content": "Explain the cookie finding"}]
    ask("Explain the cookie finding", history=history)
    user = calls[0][1]
    assert "first question" in user and "first answer" in user
    assert user.count("Explain the cookie finding") == 1  # only inside <user_question>
