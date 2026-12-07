from iris.guardrails import unsupported_numbers
from iris.models import Claim


def test_reviewer_verifies_good_claims_and_rejects_bad_ones(pipe):
    r = pipe.reviewer
    good = Claim("IR-2025-007 root cause: VPN allowed password-only logins.", ["IR-2025-007#root_cause"],
                 must_contain=["IR-2025-007"])
    assert r.check_claim(good).status == "verified"
    bad = [
        Claim("Unsupported statement.", []),                                          # no citation
        Claim("Something.", ["IR-2025-007#does_not_exist"]),                         # missing chunk
        Claim("Mapped to T9999 Fake.", ["ATTACK:T1133"]),                            # invalid technique
        Claim("phishing: 99 tickets.", ["tool:count"], value=99, tool="count",
              tool_args={"incident_type": "phishing", "month": "2026-11"}),           # wrong number
        Claim("USB worm advisory.", ["ADV:SAMPLE-ADV-2025-03-04"]),                  # stale advisory
    ]
    assert all(r.check_claim(c).status == "rejected" for c in bad)


def test_llm_text_with_invented_numbers_is_blocked():
    assert unsupported_numbers("Phishing rose to 45 tickets.", [32, 21]) == [45.0]
    assert unsupported_numbers("Phishing reached 32 tickets in 2026.", [32]) == []


def test_report_flow_routes_critical_case_to_analyst(pipe, report_text):
    result = pipe.process_report(report_text("IR-2026-041.md"), "IR-2026-041.md")
    kinds = {i.kind: i for i in result["items"]}
    assert kinds["case"].status == "pending"
    assert any("Critical" in t for t in kinds["case"].triggers)
    assert kinds["pir"].status == "pending"                     # drafts always need approval
    assert all(c.status == "verified" for c in result["pir"]["claims"])


def test_analyst_decisions_are_logged_and_lessons_saved(pipe, report_text):
    result = pipe.process_report(report_text("IR-2026-041.md"), "IR-2026-041.md")
    pir = next(i for i in result["items"] if i.kind == "pir")
    before = pipe.store.count("analyst_notes")
    pipe.apply_decision(pir.item_id, "approved", "Test Analyst")
    assert pipe.store.count("analyst_notes") == before + 1
    case = next(i for i in result["items"] if i.kind == "case")
    pipe.apply_decision(case.item_id, "rejected", "Test Analyst", "wrong severity")
    assert pipe.feedback.data["overrides"][-1]["reason"] == "wrong severity"


def test_rejected_pir_triggers_automatic_feedback_loop(pipe, report_text):
    """A rejected post-incident report must come back revised, in the review queue,
    with the rejection reason saved to long-term memory."""
    result = pipe.process_report(report_text("IR-2026-041.md"), "IR-2026-041.md")
    pir = next(i for i in result["items"] if i.kind == "pir")
    notes_before = pipe.store.count("analyst_notes")
    item, revision = pipe.apply_decision(pir.item_id, "rejected", "Test Analyst", "containment section is too vague")
    assert item.status == "rejected"
    assert revision is not None and revision.kind == "pir" and revision.status == "pending"
    assert revision.related_case == pir.related_case
    assert "containment section is too vague" in revision.content
    assert pipe.store.count("analyst_notes") == notes_before + 1          # lesson saved
    pending_ids = [i.item_id for i in pipe.feedback.items("pending")]
    assert revision.item_id in pending_ids                                 # back in the queue
    # approving a case item must NOT create a revision
    case = next(i for i in result["items"] if i.kind == "case" and i.status == "pending")
    _, rev2 = pipe.apply_decision(case.item_id, "approved", "Test Analyst")
    assert rev2 is None


def test_forecast_brief_is_always_sent_for_approval(pipe):
    fr = pipe.run_forecast()
    brief = next(i for i in fr["items"] if i.kind == "brief")
    assert brief.status == "pending"
    assert "Analyst sign-off" in brief.content
