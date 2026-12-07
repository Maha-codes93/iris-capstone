import pytest

from iris import tools as T


@pytest.fixture(scope="module")
def forecasts(pipe):
    return {f.incident_type: f for f in pipe.forecaster.forecast("2026-11")}


@pytest.mark.parametrize("itype,expected", [
    ("phishing", "reporting_change"),      # Report Phish button launched 1 Nov
    ("spam", "reporting_change"),
    ("malware", "single_source"),          # LAPTOP-0420 raised 9 tickets
    ("unauthorized_access", "real_increase"),
])
def test_tree_of_thoughts_picks_the_built_in_explanation(forecasts, itype, expected):
    f = forecasts[itype]
    assert f.decision == "committed"
    assert f.explanation_key == expected


def test_tot_respects_beam_depth_and_budget(pipe, forecasts):
    s = pipe.settings
    for f in forecasts.values():
        if not f.branches:
            continue
        assert len(f.branches) <= s.tot_branches
        assert sum(b.pruned_at == 1 for b in f.branches) == s.tot_branches - s.tot_beam_width
        assert max(b.level_reached for b in f.branches) <= s.tot_max_depth
        assert f.calls_used <= s.tot_max_calls


def test_stable_types_skip_tree_of_thoughts(forecasts):
    assert forecasts["ddos"].decision == "stable" and not forecasts["ddos"].branches


def test_similar_incidents_find_recurring_root_cause(pipe, report_text):
    case = pipe.ingestion.run(report_text("IR-2026-041.md"), "IR-2026-041.md", index=False)
    rag = pipe.forecaster.similar_incidents(case)
    recurring = {r["case_id"] for r in rag["recurring"]}
    assert {"IR-2025-007", "IR-2026-034"} <= recurring
    # 2-year date filter: the 2024 phishing case must never be returned
    assert all(h.metadata["date"] >= "2024-11-26" for h in rag["similar"])


def test_tools_compute_share_not_just_counts(pipe):
    cs = T.change_stats(pipe.ctx.tickets, "phishing", "2026-11")
    assert cs["count"] == 32 and cs["count_change_pct"] > 50
    assert abs(cs["share_change_pts"]) < 2   # the "frequency trap": share barely moved
    assert T.poisson_p_exceed(0, 1) == 0.0
    assert 0 < T.poisson_p_exceed(5, 4) < 1
