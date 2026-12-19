"""The agentic workflow: the LLM chooses tools, the code validates and executes them.

    analyze(scan) -> Assessment

Flow (PRD FR-5):
  1. Build a compact scan summary.
  2. Ask the LLM for an AnalysisPlan (which tools, on which finding ids, why).
  3. Validate the plan in code (known tools, real finding ids, step cap).
  4. Execute only the validated steps; record every step in ``tool_trace``.
  5. Assemble the final Assessment (mode="ai").
  6. On ANY failure, return the rule-based fallback assessment (mode="fallback").

The LLM can explain and prioritize, but it can never create, change or delete findings:
the scan result is deep-copied and the ranking and rating are computed by code.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from models import Assessment, ScanResult, ToolTraceEntry
from ai.fallback import FALLBACK_NOTE, build_fallback_assessment, template_summary
from ai.prioritizer import compute_rating, finding_action, finding_reason
from ai.llm_client import LLMError
from ai.schemas import MAX_PLAN_STEPS, AnalysisPlan
from ai.tools import (
    PER_FINDING_TOOLS,
    SYSTEM_PROMPT,
    TOOLS,
    findings_block,
    make_context,
    sanitize,
    scan_summary,
)

log = logging.getLogger(__name__)

MAX_TOOL_CALLS = 16  # hard cap on LLM calls made while executing a plan

PLAN_INSTRUCTIONS = (
    "Plan the analysis of these scan results. Choose which tools to run and on which finding ids. "
    "Available tools: analyze_security_findings (group and relate findings; empty finding_ids = all), "
    "prioritize_security_risks (write reasons and actions for the ranking; empty finding_ids = all), "
    f"explain_security_issue (exactly one finding id per step), generate_remediation (exactly one finding id "
    f"per step), generate_security_summary (empty finding_ids = all). Use at most {MAX_PLAN_STEPS} steps and "
    "only finding ids that appear in <findings>."
)


class PlanError(ValueError):
    """The LLM produced a plan that failed validation."""


def validate_plan(plan: AnalysisPlan, valid_ids: set[str]) -> None:
    if not plan.steps:
        raise PlanError("empty plan")
    if len(plan.steps) > MAX_PLAN_STEPS:
        raise PlanError(f"plan has more than {MAX_PLAN_STEPS} steps")
    for step in plan.steps:
        if step.tool not in TOOLS:
            raise PlanError(f"unknown tool {step.tool}")
        unknown = [i for i in step.finding_ids if i not in valid_ids]
        if unknown:
            raise PlanError("plan references a finding id that does not exist")
        if step.tool in PER_FINDING_TOOLS and not step.finding_ids:
            raise PlanError(f"{step.tool} needs at least one finding id")


def _default_llm() -> Any:
    from ai import llm_client

    return llm_client


def analyze(scan: ScanResult, llm: Any = None) -> Assessment:
    """Never raises. ``llm`` is injectable for tests (needs ``complete_json``)."""
    try:
        return _run_agent(scan, llm if llm is not None else _default_llm())
    except Exception as exc:  # any failure -> deterministic fallback
        log.warning("AI analysis unavailable (%s: %s)", type(exc).__name__, str(exc)[:200])
        try:
            return build_fallback_assessment(scan)
        except Exception as inner:  # last resort: the app must still show something
            log.error("Fallback failed (%s)", type(inner).__name__)
            return Assessment(mode="fallback", overall_rating="Unavailable", note=FALLBACK_NOTE)


def _run_agent(scan: ScanResult, llm: Any) -> Assessment:
    if not scan.findings:
        return build_fallback_assessment(
            scan, note="No findings were reported, so AI analysis was not needed."
        )

    ctx = make_context(scan, llm)

    # 2. plan
    plan_prompt = (
        f"{PLAN_INSTRUCTIONS}\n\n{scan_summary(ctx)}\n\n{findings_block(ctx)}\n\n"
        f"Return JSON matching this schema:\n{json.dumps(AnalysisPlan.model_json_schema())}"
    )
    # 3. validate in code; an invalid plan is retried once with the reason, then rejected
    plan = None
    problem = ""
    for attempt in range(2):
        prompt = plan_prompt
        if attempt:
            prompt += (
                f"\n\nYour previous plan was rejected ({sanitize(problem, 150)}). Return a corrected plan that "
                "uses only the listed tools and finding ids."
            )
        try:
            candidate = llm.complete_json(SYSTEM_PROMPT, prompt, AnalysisPlan)
            validate_plan(candidate, set(ctx.findings))
        except LLMError:
            raise  # unavailable or invalid JSON (already retried in the client)
        except ValueError as exc:  # PlanError or schema ValidationError
            problem = f"{type(exc).__name__}: {exc}"
            continue
        plan = candidate
        break
    if plan is None:
        raise PlanError(f"plan rejected after retry ({problem[:150]})")

    # 4. execute only validated steps
    trace: list[ToolTraceEntry] = []
    themes: list[dict] = []
    notes: dict[str, dict[str, str]] = {}
    priority_text: dict[str, tuple[str, str]] = {}
    summary_out = None
    calls = 0
    succeeded = 0
    done: set[tuple[str, tuple[str, ...]]] = set()

    for step in plan.steps:
        key = (step.tool, tuple(sorted(step.finding_ids)))
        reason = sanitize(step.reason, 200)
        if key in done:
            trace.append(ToolTraceEntry(tool=step.tool, finding_ids=step.finding_ids, status="skipped",
                                        detail="duplicate step"))
            continue
        done.add(key)

        targets = [[i] for i in step.finding_ids] if step.tool in PER_FINDING_TOOLS else [step.finding_ids]
        ok = failed = 0
        last_error = ""
        for ids in targets:
            if calls >= MAX_TOOL_CALLS:
                failed += 1
                last_error = "tool call limit reached"
                continue
            calls += 1
            try:
                result = TOOLS[step.tool](ctx, ids)
            except Exception as exc:  # one failing tool must not stop the agent
                failed += 1
                last_error = f"{type(exc).__name__}: {str(exc)[:150]}"
                continue
            ok += 1
            if step.tool == "analyze_security_findings":
                themes = [t.model_dump() for t in result.themes]
            elif step.tool == "prioritize_security_risks":
                for item in result.items:
                    priority_text[item.finding_id] = (item.reason, item.recommended_action)
            elif step.tool == "explain_security_issue":
                notes.setdefault(result.finding_id, {})["explanation"] = result.explanation
            elif step.tool == "generate_remediation":
                entry = notes.setdefault(result.finding_id, {})
                entry["remediation"] = result.remediation
                if result.config_example:
                    entry["config_example"] = result.config_example
            elif step.tool == "generate_security_summary":
                summary_out = result

        succeeded += ok
        status = "ok" if failed == 0 else ("partial" if ok else "failed")
        detail = reason if status == "ok" else f"{last_error} | {reason}".strip(" |")
        trace.append(ToolTraceEntry(tool=step.tool, finding_ids=step.finding_ids, status=status, detail=detail))

    if succeeded == 0:
        raise RuntimeError("no tool step succeeded")

    # 5. assemble: ranking and rating are deterministic; the LLM supplies text only
    priorities = []
    for p in ctx.priorities:
        if p.finding_id in priority_text:
            reason, action = priority_text[p.finding_id]
            p = p.model_copy(update={"reason": reason, "recommended_action": action})
        priorities.append(p)

    rating = compute_rating(list(ctx.findings.values()))
    top_title = priorities[0].title if priorities else None
    summary = summary_out.summary if summary_out else template_summary(ctx.scan, rating, top_title)
    key_points = summary_out.key_points if summary_out and summary_out.key_points else [
        f"{p.rank}. {p.title}" for p in priorities[:3]
    ]
    return Assessment(
        mode="ai",
        overall_rating=rating,
        summary=summary,
        key_points=key_points,
        priorities=priorities,
        tool_trace=trace,
        themes=themes,
        finding_notes=notes,
        note="",
    )


if __name__ == "__main__":  # python -m ai.agent path/to/scan.json  (runs analyze on a saved ScanResult)
    import sys

    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m ai.agent path/to/scan.json")
    with open(sys.argv[1], encoding="utf-8") as handle:
        _scan = ScanResult.model_validate(json.load(handle))
    _assessment = analyze(_scan)
    print(json.dumps(_assessment.model_dump(mode="json"), indent=2))
