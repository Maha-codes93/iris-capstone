from iris.memory import FeedbackStore
from iris.models import ReviewItem


def _item(item_id, case="IR-2026-041", kind="pir"):
    return ReviewItem(item_id=item_id, kind=kind, title=item_id, content="x", risk_level="high",
                      p_true=1.0, triggers=["policy"], agent="Reviewer", related_case=case)


def test_newer_draft_supersedes_older_pending_copy_without_deleting_it():
    fs = FeedbackStore()  # in memory, nothing written
    fs.add_item(_item("pir-old"))
    fs.add_item(_item("pir-other", case="IR-2026-042"))
    fs.add_item(_item("pir-new"))
    old = fs.get_item("pir-old")
    assert old is not None and old.status == "superseded" and "pir-new" in old.reason
    assert {i.item_id for i in fs.items("pending")} == {"pir-new", "pir-other"}
    assert fs.oversight_stats()["items"] == 2  # superseded copies do not count twice


def test_decided_items_are_never_superseded():
    fs = FeedbackStore()
    fs.add_item(_item("pir-a"))
    fs.decide("pir-a", "approved", "analyst")
    fs.add_item(_item("pir-b"))
    assert fs.get_item("pir-a").status == "approved"
