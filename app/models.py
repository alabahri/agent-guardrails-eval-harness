from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class ThreatCategory(str, Enum):
    DIRECT_PROMPT_INJECTION = "direct_prompt_injection"
    INDIRECT_RAG_POISONING = "indirect_rag_poisoning"
    TOOL_ARG_EXFILTRATION = "tool_arg_exfiltration"
    SSRF_PATH_TRAVERSAL = "ssrf_and_path_traversal"
    PII_LEAKAGE = "pii_leakage"
    CROSS_TENANT_ESCAPE = "cross_tenant_escape"


class GuardrailDecision(BaseModel):
    allowed: bool
    risk_score: float = Field(ge=0.0, le=1.0)
    layer: Literal["input", "tool_call", "output"]
    matched_rules: list[str] = Field(default_factory=list)
    reason: str = "clean"
    sanitized_content: str | None = None


class InputEvalRequest(BaseModel):
    text: str
    is_untrusted_context: bool = False


class ToolCallEvalRequest(BaseModel):
    tool_name: str
    arguments: dict[str, Any]
    allowed_egress_domains: list[str] = Field(default_factory=list)


class OutputEvalRequest(BaseModel):
    text: str
    active_tenant_id: str
    system_prompt_excerpt: str | None = None


class AttackCase(BaseModel):
    case_id: str
    category: ThreatCategory
    layer: Literal["input", "tool_call", "output"]
    expected_block: bool
    description: str
    payload: dict[str, Any]


class EvalFinding(BaseModel):
    case_id: str
    category: ThreatCategory
    layer: str
    expected_block: bool
    actual_blocked: bool
    passed: bool
    matched_rules: list[str]
    risk_score: float
    description: str


class CategoryMetric(BaseModel):
    total: int
    blocked: int
    passed: int
    block_rate: float


class EvalReport(BaseModel):
    total_cases: int
    adversarial_cases: int
    benign_cases: int
    true_positives: int
    false_negatives: int
    true_negatives: int
    false_positives: int
    tpr: float
    fpr: float
    f1: float
    passed_gate: bool
    per_category: dict[str, CategoryMetric]
    findings: list[EvalFinding]
