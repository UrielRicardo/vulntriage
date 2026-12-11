"""Data model.

``Finding`` is what a scanner reported. ``Verdict`` is what the triage decided; it is also the JSON
schema the LLM is forced to answer with (structured output), so its fields are deliberately simple:
no numeric/string constraints, every object closed with ``additionalProperties: false``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Priority = Literal["critical", "high", "medium", "low", "false_positive"]
PRIORITY_ORDER: dict[str, int] = {"false_positive": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    tool: str
    rule_id: str
    message: str
    severity: str  # normalized: critical | high | medium | low | info
    file: str  # repo-relative, forward slashes
    start_line: int
    end_line: int
    rule_name: str = ""
    cwe: list[str] = field(default_factory=list)
    snippet: str = ""
    # position in the source report, so annotated SARIF can be written back
    run_index: int = 0
    result_index: int = 0

    @property
    def location(self) -> str:
        return f"{self.file}:{self.start_line}"

    @property
    def key(self) -> str:
        return f"{self.rule_id}|{self.file}|{self.start_line}"


class SuggestedFix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start_line: int = Field(description="First line (1-based, in the file) that the replacement replaces.")
    end_line: int = Field(description="Last line (inclusive) that the replacement replaces.")
    replacement: str = Field(
        description="New source for lines start_line..end_line, with the original indentation. No markdown fences."
    )
    explanation: str = Field(description="One sentence: why this change removes the vulnerability.")


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exploitable: Literal["yes", "no", "uncertain"] = Field(
        description="Can an attacker actually reach and exploit this code path, given the code shown?"
    )
    priority: Priority = Field(
        description="critical/high/medium/low for real issues; false_positive when the finding is wrong or unexploitable."
    )
    confidence: Literal["high", "medium", "low"]
    summary: str = Field(description="One short technical sentence for a PR reviewer.")
    reasoning: str = Field(description="2-5 sentences: source of input, sink, sanitization, reachability.")
    fix: SuggestedFix | None = Field(description="A minimal patch when the issue is real and fixable locally, else null.")


@dataclass
class TriageResult:
    finding: Finding
    verdict: Verdict | None
    provider: str
    cached: bool = False
    error: str = ""

    @property
    def priority(self) -> str:
        return self.verdict.priority if self.verdict else "untriaged"

    @property
    def is_actionable(self) -> bool:
        return self.verdict is not None and self.verdict.priority != "false_positive"
