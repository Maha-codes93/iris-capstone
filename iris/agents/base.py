"""Shared context handed to every agent (least privilege: read-only data access only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

import pandas as pd

from ..config import SETTINGS, Settings
from ..llm import LLMClient
from ..memory import RunMemory
from ..threat_intel import AttackKB, ThreatFeed
from ..tracing import Tracer


@dataclass
class AgentContext:
    store: object                       # vector store (agents add/query; never delete)
    kb: AttackKB
    feed: ThreatFeed
    tickets: pd.DataFrame
    events: List[Dict[str, str]]
    llm: LLMClient
    tracer: Tracer
    settings: Settings = field(default_factory=lambda: SETTINGS)
    memory: RunMemory = field(default_factory=lambda: RunMemory("init"))
    sources: object = None              # live sources (MCPSources or DirectSources)
