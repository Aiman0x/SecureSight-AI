"""Pydantic schemas for the P4 agent: the analysis plan and the typed tool results.

Every schema forbids extra fields and uses ``Literal`` for tool names, so an
unknown tool name or an unexpected field fails validation instead of being used.
"""
from __future__ import annotations

from typing import Literal, Union

from pydantic import BaseModel, ConfigDict, Field

ToolName = Literal[
    "analyze_security_findings",
    "prioritize_security_risks",
    "explain_security_issue",
    "generate_remediation",
    "generate_security_summary",
]

MAX_PLAN_STEPS = 8


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PlanStep(_Strict):
    tool: ToolName
    finding_ids: list[str] = Field(default_factory=list)
    reason: str = ""


class AnalysisPlan(_Strict):
    steps: list[PlanStep]


# ----- tool results -----

class Theme(_Strict):
    name: str
    finding_ids: list[str]
    note: str = ""


class AnalysisOutput(_Strict):
    themes: list[Theme]


class PriorityText(_Strict):
    finding_id: str
    reason: str
    recommended_action: str


class PrioritizationOutput(_Strict):
    items: list[PriorityText]


class ExplanationOutput(_Strict):
    finding_id: str
    explanation: str


class RemediationOutput(_Strict):
    # Models sometimes return a list of steps instead of one string; both are accepted and the tool
    # joins a list into plain text.
    finding_id: str
    remediation: Union[str, list[str]]
    config_example: Union[str, list[str]] = ""


class SummaryOutput(_Strict):
    summary: str
    key_points: list[str] = Field(default_factory=list)
