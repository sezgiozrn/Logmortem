"""
tests/test_utc.py — every time the model sees is UTC.

collect_logs() read naive --start-time/--end-time as this machine's local
time and stamped each log event in local time, while deploy times from
GitHub are UTC. On a Pacific-time Mac that queried CloudWatch for the wrong
window and made every log line look 7-8 h away from the deploys, which breaks
the deploy correlation the RCA is built on.
"""

import os
import time
import warnings
from datetime import datetime, timedelta, timezone

import pytest

import src.collector as collector
from src.collector import build_context, utc_iso
from src.formatter import format_markdown

T0 = datetime(2026, 4, 8, 2, 0, tzinfo=timezone.utc)
T0_MS = int(T0.timestamp() * 1000)


@pytest.fixture
def pacific_machine():
    """Run the test as if the machine's clock were set to US Pacific time."""
    old = os.environ.get("TZ")
    os.environ["TZ"] = "America/Los_Angeles"
    time.tzset()
    yield
    if old is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = old
    time.tzset()


class FakeLogs:
    class exceptions:
        class ResourceNotFoundException(Exception):
            pass

    def __init__(self):
        self.calls = []

    def filter_log_events(self, **kwargs):
        self.calls.append(kwargs)
        return {"events": [
            {"timestamp": T0_MS + 5 * 60_000, "message": "ERROR db: too many connections"},
            {"timestamp": T0_MS + 5 * 60_000 + 250, "message": "ERROR retry failed"},
        ]}


def test_collect_logs_window_and_stamps_are_utc(pacific_machine, monkeypatch):
    fake = FakeLogs()
    monkeypatch.setattr(collector.boto3, "client", lambda name: fake)
    naive_start, naive_end = datetime(2026, 4, 8, 2, 0), datetime(2026, 4, 8, 3, 0)

    events = collector.collect_logs("/aws/ecs/api", naive_start, naive_end)

    call = fake.calls[0]
    assert call["startTime"] == T0_MS - 10 * 60_000            # 10 min pre-window
    assert call["endTime"] == T0_MS + 60 * 60_000
    assert [e["timestamp"] for e in events] == [
        "2026-04-08T02:05:00Z", "2026-04-08T02:05:00.250Z"]


def test_aware_and_naive_inputs_give_the_same_window(pacific_machine, monkeypatch):
    fake = FakeLogs()
    monkeypatch.setattr(collector.boto3, "client", lambda name: fake)
    pacific = timezone(timedelta(hours=-7))
    collector.collect_logs("/g", datetime(2026, 4, 7, 19, 0, tzinfo=pacific),
                           datetime(2026, 4, 7, 20, 0, tzinfo=pacific))
    collector.collect_logs("/g", datetime(2026, 4, 8, 2, 0), datetime(2026, 4, 8, 3, 0))
    assert fake.calls[0]["startTime"] == fake.calls[1]["startTime"]
    assert fake.calls[0]["endTime"] == fake.calls[1]["endTime"]


def test_build_context_puts_logs_and_deploys_on_one_clock(pacific_machine):
    pacific = timezone(timedelta(hours=-7))
    ctx = build_context(
        log_group="/aws/ecs/api",
        start_time=datetime(2026, 4, 7, 19, 0, tzinfo=pacific),   # aware
        end_time=datetime(2026, 4, 8, 3, 0),                      # naive = UTC
        alert="5xx above 5%",
        logs=[{"timestamp": "2026-04-08T02:05:00", "message": "ERROR db down"},
              {"timestamp": "2026-04-07T19:04:00-07:00", "message": "ERROR pool exhausted"}],
        deploys=[{"time": "2026-04-08T01:30:00Z", "workflow": "deploy", "status": "success",
                  "commit": "abc12345", "commit_message": "bump pool", "author": "a"}],
    )
    assert ctx["start_time"] == "2026-04-08T02:00:00Z"
    assert ctx["end_time"] == "2026-04-08T03:00:00Z"
    assert ctx["duration_minutes"] == 60
    assert [e["timestamp"] for e in ctx["all_logs"]] == [
        "2026-04-08T02:04:00Z", "2026-04-08T02:05:00Z"]
    assert ctx["deploys"][0]["time"] == "2026-04-08T01:30:00Z"


def test_utc_iso():
    assert utc_iso(datetime(2026, 4, 8, 2, 0)) == "2026-04-08T02:00:00Z"
    assert utc_iso("2026-04-08T02:00:00Z") == "2026-04-08T02:00:00Z"
    assert utc_iso("2026-04-07T19:00:00.5-07:00") == "2026-04-08T02:00:00.500Z"
    assert utc_iso("not a time") == "not a time"
    assert utc_iso("") == ""


def test_formatter_uses_timezone_aware_utc():
    ctx = build_context(log_group="/g", start_time=T0, end_time=T0 + timedelta(hours=1),
                        alert="a", logs=[], deploys=[])
    rca = {"title": "t", "severity": "P2", "summary": "s", "timeline": [], "root_cause": "r",
           "contributing_factors": [], "impact": "i", "trigger": "t",
           "deploy_correlation": None, "action_items": [], "hypotheses": []}
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        md = format_markdown(rca, ctx)
    assert "| **Start** | 2026-04-08T02:00:00Z |" in md
