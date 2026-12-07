from datetime import date

from tracker.evaluate import Gold, Story
from tracker.searchbase import Answer, compare, score, stories

GOLD = Gold("Volt Typhoon", ["DEV-0391"], [
    Story("found", "Router report", {"vendor.test/report"}, [["VersaMem"]]),
    Story("missed", "Other report", {"other.test/x"}, [["NoSuchName"]])])

ANSWER = Answer(
    text=("Here is what was reported.\n### Router report (2026-12-01)\nVolt Typhoon used a new router implant. "
          "Researchers said the implant persisted across reboots.\n"
          "### Old story (2025-01-10)\nVolt Typhoon was named in an advisory.\n"
          "### Unsourced claim (2026-11-20)\nThe group expanded to new sectors this month.\n"),
    chunks=["https://www.vendor.test/report/", "https://old.test/a"],
    supports=[("Volt Typhoon used a new router implant.", [0]), ("Volt Typhoon was named in an advisory.", [1])])


def fetch(url, ua):
    return {"https://www.vendor.test/report/": "Volt Typhoon used a new router implant. Other text.",
            "https://old.test/a": "Unrelated page."}.get(url)


def test_plain_search_is_scored_with_the_tools_rules():
    found = stories(ANSWER)
    assert [s["date"] for s in found] == ["2026-12-01", "2025-01-10", "2026-11-20"]
    assert found[0]["urls"] == ["https://www.vendor.test/report/"] and found[2]["urls"] == []
    result = score(GOLD, found, date(2026, 11, 7), date(2026, 12, 7), [], fetch=fetch)
    assert result["recall"] == 0.5 and result["found"] == ["found"]
    assert result["precision"] == 1 / 3          # one gold story; one out of window; one unlabeled
    assert result["named"] == 1                  # only the vendor page names the group
    assert (result["verbatim"], result["sentences"]) == (1, 4)
    text = compare(GOLD, {"recall_value": 1.0, "precision_value": 0.9}, [(ANSWER, result)], "model-x")
    assert "| Recall (gold stories found) | 100% | 50% | 50% |" in text and "Missed gold stories: missed" in text
