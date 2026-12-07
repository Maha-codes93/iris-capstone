import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

# The default suite tests the offline rules engine: make sure no real key is used.
for var in ("OPENAI_API_KEY", "OPENAI_BASE_URL"):
    os.environ.pop(var, None)

from iris.config import Settings  # noqa: E402
from iris.orchestrator import IRISPipeline  # noqa: E402


@pytest.fixture(scope="session")
def pipe():
    """Rules-mode pipeline, in memory, direct sources (fast; no files written)."""
    p = IRISPipeline(runtime_dir=None, backend="memory", settings=Settings(), use_mcp=False)
    p.bootstrap()
    return p


@pytest.fixture
def report_text():
    return lambda name: (ROOT / "samples" / "new_reports" / name).read_text(encoding="utf-8")
