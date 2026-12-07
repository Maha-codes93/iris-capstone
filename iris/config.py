"""Central settings for IRIS.

Every threshold below comes from the capstone design document. Change a value
here and every agent, guardrail and evaluation uses the new value.

Engine (design document): GPT-4o for the three agents, OpenAI embeddings,
CrewAI for orchestration, LangChain (LCEL) as the Tree-of-Thoughts controller,
ChromaDB for retrieval and MCP for live sources. If no OPENAI_API_KEY is set,
IRIS falls back to deterministic rules and local embeddings and says so in the UI.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
SAMPLES_DIR = ROOT / "samples"

try:  # read OPENAI_API_KEY etc. from a .env file in the project folder, if there is one
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # python-dotenv is optional
    pass

RUNTIME_DIR = Path(os.getenv("IRIS_RUNTIME_DIR", ROOT / "runtime"))


def _env_date(name: str, default: str) -> date:
    return date.fromisoformat(os.getenv(name, default))


@dataclass
class Settings:
    # "Today" for the demo. The sample data runs to the end of November 2026,
    # so the default forecast covers the next 30 days from 1 December 2026.
    as_of: date = field(default_factory=lambda: _env_date("IRIS_AS_OF", "2026-12-01"))

    # --- Retrieval (design doc: top 5 incidents, 3 playbook chunks, 3 techniques)
    top_k_incidents: int = 5
    top_k_playbooks: int = 3
    top_k_techniques: int = 3
    retrieval_years: int = 2          # only cite incidents from the last 2 years
    min_similarity: float = 0.15      # below this, evidence counts as "weak" (tuned from 0.20: see evaluation report)
    playbook_chunk_words: int = 350   # roughly 300-500 tokens per playbook chunk

    # --- Tree of Thoughts (design doc: 4 branches, beam width 2, depth 3, 10 calls)
    tot_branches: int = 4
    tot_beam_width: int = 2
    tot_max_depth: int = 3
    tot_max_calls: int = 10
    tot_commit_threshold: float = 0.75
    tot_tie_margin: float = 0.10

    # --- Human oversight (design doc: P(True) cutoff 0.7, escalation 15-30 %)
    ptrue_cutoff: float = 0.70
    escalation_band: tuple = (0.15, 0.30)
    max_override_rate: float = 0.20
    max_review_loops: int = 2

    # --- Evaluation targets (design doc)
    target_groundedness: float = 0.95
    target_mapping_accuracy: float = 0.90
    target_catch_rate: float = 0.90

    # --- Engine (design doc: GPT-4o, OpenAI embeddings, CrewAI, LangChain)
    llm_provider: str = field(default_factory=lambda: os.getenv("IRIS_LLM", "openai").lower())
    openai_model: str = field(default_factory=lambda: os.getenv("OPENAI_MODEL", "gpt-4o"))
    embedding_backend: str = field(default_factory=lambda: os.getenv("IRIS_EMBEDDINGS", "openai").lower())
    openai_embedding_model: str = field(default_factory=lambda: os.getenv("OPENAI_EMBEDDING_MODEL", "text-embedding-3-small"))
    vector_backend: str = field(default_factory=lambda: os.getenv("IRIS_VECTOR_BACKEND", "chroma").lower())
    use_crewai: bool = field(default_factory=lambda: os.getenv("IRIS_USE_CREWAI", "1") != "0")
    use_mcp: bool = field(default_factory=lambda: os.getenv("IRIS_USE_MCP", "1") != "0")
    llm_max_retries: int = 2
    llm_timeout_s: float = 60.0

    @property
    def has_openai_key(self) -> bool:
        return bool(os.getenv("OPENAI_API_KEY"))

    @property
    def mode(self) -> str:
        """'gpt4o' when the OpenAI engine is configured, otherwise 'rules' (offline fallback)."""
        return "gpt4o" if self.llm_provider == "openai" and self.has_openai_key else "rules"


SETTINGS = Settings()

SEVERITY_WEIGHT = {"Low": 1, "Medium": 2, "High": 4, "Critical": 8}
SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]

INCIDENT_TYPES = [
    "phishing",
    "malware",
    "ransomware",
    "unauthorized_access",
    "credential_stuffing",
    "data_leak",
    "ddos",
    "spam",
    "policy_violation",
]
