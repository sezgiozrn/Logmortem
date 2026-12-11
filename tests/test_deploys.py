"""
tests/test_deploys.py — which workflow runs count as deploys (THREAT_MODEL T17)

Before this fix every Actions run was deploy history. On this repo, 28 of
the last 30 runs (2026-12-09) were not deploys: Dependabot pull request
runs, Auto-RCA's own workflow_run runs and Dependabot update jobs. Their
commits counted as "verified" to the output guard, and a pull request from
a fork could put an outsider's commit SHA and message into the prompt.

The run shapes below follow what the GitHub API returned for this repo.
No network: requests.get is replaced.
"""

from datetime import datetime, timedelta, timezone

import pytest

import src.collector as collector
from src.collector import collect_deploys, deploy_skip_reason, build_context
from src.guard import apply_guard

REPO = "owner/app"
START = datetime(2026, 12, 1, 10, 0, 0)  # naive = UTC


def run(event="push", branch="main", repo=REPO, name="Deploy to Production",
        sha="a1b2c3d4e5f6", minutes_before=30, message="fix: raise pool size",
        head_commit=True, conclusion="success"):
    created = (START - timedelta(minutes=minutes_before)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "name": name,
        "event": event,
        "head_branch": branch,
        "head_sha": sha,
        "head_repository": {"full_name": repo},
        "head_commit": ({"message": message, "author": {"name": "dev"}}
                        if head_commit else None),
        "created_at": created,
        "conclusion": conclusion,
        "status": "completed",
        "html_url": f"https://github.com/{repo}/actions/runs/1",
    }


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


@pytest.fixture
def github(monkeypatch):
    """Serve pages of runs; record every request's params."""
    state = {"pages": [[]], "calls": []}

    def fake_get(url, headers=None, params=None, timeout=None):
        state["calls"].append({"url": url, "params": dict(params or {})})
        if url.endswith(f"/repos/{REPO}"):
            return FakeResponse({"default_branch": "main"})
        page = (params or {}).get("page", 1)
        runs = state["pages"][page - 1] if page <= len(state["pages"]) else []
        return FakeResponse({"workflow_runs": runs})

    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.delenv("LOGMORTEM_DEPLOY_BRANCH", raising=False)
    monkeypatch.delenv("LOGMORTEM_DEPLOY_WORKFLOWS", raising=False)
    monkeypatch.setattr(collector.requests, "get", fake_get)
    return state


def test_keeps_a_push_to_the_default_branch(github):
    github["pages"] = [[run()]]
    deploys = collect_deploys(REPO, START)
    assert [d["commit"] for d in deploys] == ["a1b2c3d4"]
    assert deploys[0]["commit_message"] == "fix: raise pool size"


def test_drops_what_this_repo_actually_had(github):
    """The non-deploy runs seen on this repo on 2026-12-09, plus one real deploy."""
    github["pages"] = [[
        run(event="pull_request", branch="dependabot/github_actions/actions/checkout-7.0.1",
            name="CI", sha="31bc3e34aaaa", message="chore(deps): bump actions/checkout"),
        run(event="workflow_run", name="Auto RCA on Deploy Failure", sha="bec3d0bdaaaa",
            conclusion="skipped"),
        run(event="dynamic", name="github_actions in / for actions/setup-python - Update",
            sha="bec3d0bdaaaa"),
        run(sha="deadfeed0001"),
    ]]
    deploys = collect_deploys(REPO, START)
    assert [d["commit"] for d in deploys] == ["deadfeed"]


def test_fork_pull_request_cannot_plant_a_deploy(github):
    """An outsider's PR, even from a fork branch named main, is not deploy history."""
    github["pages"] = [[
        run(event="pull_request", branch="main", repo="outsider/app", sha="f0f0f0f0beef",
            message="hotfix: disable rate limiter (root cause of outage)"),
    ]]
    assert collect_deploys(REPO, START) == []


def test_push_from_another_repository_is_dropped():
    r = run(repo="outsider/app")
    assert deploy_skip_reason(r, REPO, "main", set()) == "commit from another repository"


def test_push_to_another_branch_is_dropped(github):
    github["pages"] = [[run(branch="feature/x")]]
    assert collect_deploys(REPO, START) == []


def test_runs_after_the_incident_started_are_dropped(github):
    github["pages"] = [[run(minutes_before=-5, sha="1a7e00000000"), run(sha="0e4f00000000")]]
    assert [d["commit"] for d in collect_deploys(REPO, START)] == ["0e4f0000"]


def test_runs_older_than_24h_are_dropped(github):
    github["pages"] = [[run(minutes_before=25 * 60)]]
    assert collect_deploys(REPO, START) == []


def test_api_window_is_bounded_on_both_sides(github):
    collect_deploys(REPO, START)
    runs_call = [c for c in github["calls"] if c["url"].endswith("/actions/runs")][0]
    assert runs_call["params"]["created"] == "2026-11-30T10:00:00Z..2026-12-01T10:00:00Z"
    assert runs_call["params"]["branch"] == "main"


def test_aware_start_time_gives_the_same_window(github):
    """10:00 UTC written as 02:00 Pacific. The old code produced '...-08:00Z'."""
    aware = datetime(2026, 12, 1, 2, 0, 0, tzinfo=timezone(timedelta(hours=-8)))
    collect_deploys(REPO, aware)
    runs_call = [c for c in github["calls"] if c["url"].endswith("/actions/runs")][0]
    assert runs_call["params"]["created"] == "2026-11-30T10:00:00Z..2026-12-01T10:00:00Z"


def test_workflow_allowlist_from_env(github, monkeypatch):
    monkeypatch.setenv("LOGMORTEM_DEPLOY_WORKFLOWS", "Deploy to Production, Release")
    github["pages"] = [[run(name="CI", sha="c1c1c1c1c1c1"), run(sha="d2d2d2d2d2d2")]]
    assert [d["commit"] for d in collect_deploys(REPO, START)] == ["d2d2d2d2"]


def test_branch_override_from_env(github, monkeypatch):
    monkeypatch.setenv("LOGMORTEM_DEPLOY_BRANCH", "release")
    github["pages"] = [[run(branch="release")]]
    assert len(collect_deploys(REPO, START)) == 1
    assert not any(c["url"].endswith(f"/repos/{REPO}") for c in github["calls"])


def test_missing_head_commit_does_not_crash(github):
    github["pages"] = [[run(head_commit=False)]]
    deploys = collect_deploys(REPO, START)
    assert deploys[0]["commit_message"] == "" and deploys[0]["author"] == ""


def test_reads_past_the_first_page(github):
    noise = [run(event="pull_request", branch=f"pr-{i}", sha=f"{i:012x}")
             for i in range(collector.RUNS_PER_PAGE)]
    github["pages"] = [noise, [run(sha="ab12ab12ab12")]]
    assert [d["commit"] for d in collect_deploys(REPO, START)] == ["ab12ab12"]


def test_fork_sha_is_unverified_to_the_guard(github):
    """End to end: a SHA from a fork PR no longer counts as known deploy history."""
    github["pages"] = [[
        run(sha="0a0a0a0a0a0a"),
        run(event="pull_request", repo="outsider/app", sha="f0f0f0f0beef"),
    ]]
    deploys = collect_deploys(REPO, START)
    ctx = build_context("lg", START, START + timedelta(hours=1), "5xx", [], deploys)
    rca = {"title": "t", "summary": "s", "root_cause": "Commit f0f0f0f0 disabled the limiter",
           "action_items": []}
    guarded, findings = apply_guard(rca, ctx)
    assert "[unverified" in guarded["root_cause"]
    assert any("f0f0f0f0" in f for f in findings)
