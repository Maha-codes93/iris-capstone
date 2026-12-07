"""Data structures passed between the agents."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Chunk:
    """One retrievable piece of text with a stable ID that claims can cite."""

    chunk_id: str
    text: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    score: float = 0.0


@dataclass
class IncidentCase:
    """A structured incident case created by the Ingestion agent."""

    case_id: str
    title: str
    date: str
    source_file: str
    source_format: str
    business_unit: str
    reporting_channel: str
    summary: str
    timeline: List[str]
    affected_assets: List[str]
    root_cause: str
    actions_taken: str
    lessons_learned: str
    incident_type: str = "unknown"
    severity: str = "Medium"
    techniques: List[str] = field(default_factory=list)
    mapping_evidence: Dict[str, List[str]] = field(default_factory=dict)
    related_advisories: List[str] = field(default_factory=list)
    flags: List[str] = field(default_factory=list)
    status: str = "new"
    engine: str = "rules"            # "gpt-4o" or "rules" (fallback); shown in the UI and audit log
    severity_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def as_text(self) -> str:
        return "\n".join(
            [
                f"{self.title} ({self.date}, {self.business_unit})",
                f"Type: {self.incident_type}; severity: {self.severity}; "
                f"techniques: {', '.join(self.techniques) or 'none'}",
                f"Summary: {self.summary}",
                f"Affected assets: {', '.join(self.affected_assets)}",
                f"Root cause: {self.root_cause}",
                f"Actions taken: {self.actions_taken}",
                f"Lessons learned: {self.lessons_learned}",
            ]
        )


@dataclass
class Claim:
    """A statement that must be backed by at least one cited chunk or tool result."""

    text: str
    citations: List[str] = field(default_factory=list)
    value: Optional[float] = None       # a number in the text that tools must reproduce
    tool: Optional[str] = None          # name of the Python tool that produced the number
    tool_args: Dict[str, Any] = field(default_factory=dict)
    must_contain: List[str] = field(default_factory=list)  # terms the cited chunk must contain
    status: str = "pending"             # pending | verified | rejected
    reason: str = ""


@dataclass
class Branch:
    """One Tree-of-Thoughts node: an explanation plus the evidence gathered for it."""

    key: str
    explanation: str
    how_to_check: str
    prior: float = 0.0
    scores: Dict[str, float] = field(default_factory=dict)
    score: float = 0.0
    evidence: List[str] = field(default_factory=list)
    claims: List[Claim] = field(default_factory=list)
    level_reached: int = 1
    pruned_at: Optional[int] = None
    pruned_reason: str = ""
    thought: str = ""                # GPT-4o's own wording of the explanation (level 1)


@dataclass
class Forecast:
    incident_type: str
    window: str
    last_month_count: int
    baseline_count: float
    change_pct: float
    expected_count: float
    p_increase: float
    escalation_risk: str
    decision: str            # committed | tie_escalated | insufficient_evidence
    explanation_key: Optional[str]
    explanation: str
    confidence: float
    p_true: float
    branches: List[Branch] = field(default_factory=list)
    claims: List[Claim] = field(default_factory=list)
    calls_used: int = 0
    notes: List[str] = field(default_factory=list)
    p_true_source: str = "proxy"     # "gpt-4o" (model self-evaluation) or "proxy" (score-based, fallback)
    engine: str = "rules"


@dataclass
class ReviewItem:
    """Something waiting for (or already given) analyst approval."""

    item_id: str
    kind: str                 # case | pir | brief | forecast
    title: str
    content: str
    risk_level: str
    p_true: float
    triggers: List[str]
    agent: str
    status: str = "pending"   # pending | approved | edited | rejected | auto_approved
    analyst: str = ""
    reason: str = ""
    edited_content: str = ""
    created_at: str = ""
    decided_at: str = ""
    related_case: str = ""
