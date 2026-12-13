"""
collector.py — fetches CloudWatch logs and GitHub Actions deploy history
"""

import os
import re
import boto3
import requests
from datetime import datetime, timedelta, timezone

from src.noise import is_health_noise
from src.redact import redact_events

# Context budget: how many lines the prompt gets
ERROR_LOG_CAP = 50
ALL_LOG_CAP = 200
_HEAD_SHARE = 0.25  # of the cap kept from the start of the window; the rest from the end
_DIGITS = re.compile(r"\d+")
# HTTP status codes survive the collapse: "HTTP 500" and "HTTP 503" are
# different failures and must stay two lines (THREAT_MODEL T11).
_STATUS = re.compile(
    r"(?:HTTP/\d(?:\.\d)?\"?\s+|\bHTTP\s+|\bstatus(?:[_ ]?code)?[\"']?\s*[:= ]\s*[\"']?|"
    r"\bcode[\"']?\s*[:=]\s*|\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+)"
    r"([1-5]\d\d)\b"
    r"|\b([1-5]\d\d)(?=\s+(?:Internal|Service|Bad|Gateway|Not|Too|Forbidden|Unauthorized|"
    r"Request|Payload|Conflict|Gone|OK|Created|Accepted|Moved|Found)\b)",
    re.IGNORECASE,
)


def collapse_key(message: str) -> str:
    """Lines that differ only in numbers share a key, except HTTP status codes."""
    out, last = [], 0
    for m in _STATUS.finditer(message):
        g = 1 if m.group(1) else 2
        out.append(_DIGITS.sub("#", message[last:m.start(g)]))
        out.append(m.group(g))
        last = m.end(g)
    out.append(_DIGITS.sub("#", message[last:]))
    return "".join(out)


def select_lines(events: list[dict], cap: int) -> tuple[list[dict], int, int]:
    """
    Pick which log lines fit in the prompt (THREAT_MODEL T11).

    Plain `events[:cap]` keeps only the start of the window, so anyone who
    can write log lines (including outsiders, through logged request fields)
    could flood the start of an incident and push the decisive lines out.

    1. Collapse repeats: lines identical except for numbers become one line
       with a repeat_count, so a flood of the same message costs one slot.
       HTTP status codes count as text, so a 500 and a 503 stay apart.
    2. If still over the cap, keep the first 25% and the last 75% of the
       window instead of only the first N.

    Returns (selected, omitted_count, collapsed_count). Order stays chronological.
    """
    kept: dict[str, dict] = {}
    collapsed = []
    for e in events:
        key = collapse_key(e.get("message", ""))
        if key in kept:
            kept[key]["repeat_count"] += 1
            continue
        item = {**e, "repeat_count": 1}
        kept[key] = item
        collapsed.append(item)

    dupes = len(events) - len(collapsed)
    if len(collapsed) <= cap:
        return collapsed, 0, dupes
    head = max(1, int(cap * _HEAD_SHARE))
    tail = cap - head
    return collapsed[:head] + collapsed[-tail:], len(collapsed) - cap, dupes


def collect_logs(log_group: str, start_time: datetime, end_time: datetime) -> list[dict]:
    """
    Fetch log events from CloudWatch Logs for the given group and time range.
    Returns a list of {timestamp, message} dicts, sorted by time, with
    timestamps in UTC. Drops only successful routine health checks (src/noise.py).
    Naive start/end times are taken as UTC, not as this machine's local time.
    """
    client = boto3.client("logs")
    start_time, end_time = _as_utc(start_time), _as_utc(end_time)

    start_ms = int(start_time.timestamp() * 1000)
    end_ms = int(end_time.timestamp() * 1000)

    # Extend window slightly before incident to catch pre-incident signals
    pre_window_ms = int((start_time - timedelta(minutes=10)).timestamp() * 1000)

    events = []
    kwargs = {
        "logGroupName": log_group,
        "startTime": pre_window_ms,
        "endTime": end_ms,
        "limit": 500,
    }

    try:
        while True:
            response = client.filter_log_events(**kwargs)
            for event in response.get("events", []):
                msg = event.get("message", "").strip()
                if is_health_noise(msg):
                    continue
                events.append({
                    "timestamp": utc_iso(datetime.fromtimestamp(
                        event["timestamp"] / 1000, tz=timezone.utc)),
                    "message": msg,
                })
            next_token = response.get("nextToken")
            if not next_token:
                break
            kwargs["nextToken"] = next_token
    except client.exceptions.ResourceNotFoundException:
        print(f"   ⚠️  Log group '{log_group}' not found in CloudWatch")
    except Exception as e:
        print(f"   ⚠️  CloudWatch error: {e}")

    return sorted(events, key=lambda x: time_key(x["timestamp"]))


# Which workflow runs count as deploys (THREAT_MODEL T17)
DEPLOY_EVENTS = ("push", "workflow_dispatch")
DEPLOY_LOOKBACK = timedelta(hours=24)
RUNS_PER_PAGE = 100
MAX_RUN_PAGES = 5


def _as_utc(dt: datetime) -> datetime:
    """Naive datetimes are taken as UTC; aware ones are converted to UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def utc_iso(value) -> str:
    """
    One timestamp format for everything the model sees: 2026-05-14T09:22:41Z.
    Accepts a datetime or an ISO string; naive values are UTC. Text that isn't
    a timestamp is returned unchanged.
    """
    if isinstance(value, datetime):
        dt = _as_utc(value)
    else:
        try:
            dt = _as_utc(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
        except ValueError:
            return str(value)
    spec = "milliseconds" if dt.microsecond else "seconds"
    return dt.isoformat(timespec=spec).replace("+00:00", "Z")


def time_key(value) -> tuple:
    """Sort key for mixed timestamp text ("…:00Z" sorts after "…:00.250Z" as a string)."""
    try:
        return (0, _as_utc(datetime.fromisoformat(str(value).replace("Z", "+00:00"))), "")
    except ValueError:
        return (1, datetime.min.replace(tzinfo=timezone.utc), str(value))


def _gh_time(value: str) -> datetime | None:
    """Parse a GitHub API timestamp (2026-12-01T10:00:00Z). None if missing or malformed."""
    if not value:
        return None
    try:
        return _as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def deploy_skip_reason(run: dict, repo: str, branch: str, workflows: set[str]) -> str | None:
    """
    Why a workflow run is not a deploy, or None if it is one.

    Every Actions run used to count as deploy history, including pull
    request runs. Anyone can start one from a fork, so an outsider's commit
    SHA and message reached the prompt's deploy section and the output
    guard treated that SHA as verified. Only runs triggered by a push (or a
    manual dispatch) on this repo's default branch count now.
    """
    if run.get("event") not in DEPLOY_EVENTS:
        return f"event {run.get('event') or 'unknown'}"
    if run.get("head_branch") != branch:
        return "not the default branch"
    head_repo = ((run.get("head_repository") or {}).get("full_name") or "").lower()
    if head_repo != repo.lower():
        return "commit from another repository"
    if workflows and run.get("name") not in workflows:
        return "not a deploy workflow"
    return None


def _default_branch(repo: str, headers: dict) -> str:
    try:
        r = requests.get(f"https://api.github.com/repos/{repo}", headers=headers, timeout=10)
        r.raise_for_status()
        return r.json().get("default_branch") or "main"
    except requests.exceptions.RequestException:
        return "main"


def collect_deploys(
    repo: str,
    start_time: datetime,
    branch: str | None = None,
    workflows: list[str] | None = None,
) -> list[dict]:
    """
    Fetch the deploys in the 24h before the incident start: workflow runs
    triggered by a push or manual dispatch on the repo's default branch,
    created before the incident started.

    branch defaults to LOGMORTEM_DEPLOY_BRANCH, else the repo's default
    branch. workflows (or LOGMORTEM_DEPLOY_WORKFLOWS, comma-separated)
    limits deploys to those workflow names; unset means any workflow.

    Returns a list of {time, workflow, status, commit, commit_message,
    author, url} dicts, oldest first.
    """
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        print("   ⚠️  GITHUB_TOKEN not set, skipping deploy history")
        return []

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
    }

    branch = branch or os.getenv("LOGMORTEM_DEPLOY_BRANCH") or _default_branch(repo, headers)
    if workflows is None:
        env = os.getenv("LOGMORTEM_DEPLOY_WORKFLOWS", "")
        workflows = [w.strip() for w in env.split(",") if w.strip()]
    allowed = set(workflows)

    end = _as_utc(start_time)
    since = end - DEPLOY_LOOKBACK
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    url = f"https://api.github.com/repos/{repo}/actions/runs"
    params = {
        "created": f"{since.strftime(fmt)}..{end.strftime(fmt)}",
        "branch": branch,
        "per_page": RUNS_PER_PAGE,
    }

    deploys, seen, skipped = [], 0, {}
    try:
        for page in range(1, MAX_RUN_PAGES + 1):
            response = requests.get(url, headers=headers,
                                    params={**params, "page": page}, timeout=10)
            response.raise_for_status()
            runs = response.json().get("workflow_runs", [])
            seen += len(runs)

            for run in runs:
                created = _gh_time(run.get("created_at", ""))
                if created is None or not (since <= created <= end):
                    reason = "outside the 24h before the incident"
                else:
                    reason = deploy_skip_reason(run, repo, branch, allowed)
                if reason:
                    skipped[reason] = skipped.get(reason, 0) + 1
                    continue

                commit = run.get("head_commit") or {}
                deploys.append({
                    "time": run.get("created_at", ""),
                    "workflow": run.get("name", ""),
                    "status": run.get("conclusion") or run.get("status") or "",
                    "commit": (run.get("head_sha") or "")[:8],
                    "commit_message": (commit.get("message") or "").split("\n")[0],
                    "author": (commit.get("author") or {}).get("name", ""),
                    "url": run.get("html_url", ""),
                })

            if len(runs) < RUNS_PER_PAGE:
                break
        else:
            print(f"   ⚠️  More than {MAX_RUN_PAGES * RUNS_PER_PAGE} runs in the window; "
                  "older ones were not read")
    except requests.exceptions.RequestException as e:
        print(f"   ⚠️  GitHub API error: {e}")

    if skipped:
        detail = ", ".join(f"{n} {why}" for why, n in sorted(skipped.items()))
        print(f"   Kept {len(deploys)} of {seen} workflow runs as deploys (skipped: {detail})")

    return sorted(deploys, key=lambda x: x["time"])


def build_context(
    log_group: str,
    start_time: datetime,
    end_time: datetime,
    alert: str,
    logs: list[dict],
    deploys: list[dict],
) -> dict:
    """
    Assemble all collected data into a single context dict
    passed to the RCA generator.
    """
    # Everything in UTC (a log stamped in local time looked 8 h away from the
    # deploys on a Pacific-time machine, which breaks deploy correlation)
    start_time, end_time = _as_utc(start_time), _as_utc(end_time)
    duration_minutes = int((end_time - start_time).total_seconds() / 60)
    logs = sorted(({**e, "timestamp": utc_iso(e["timestamp"])} for e in logs),
                  key=lambda e: time_key(e["timestamp"]))
    deploys = sorted(({**d, "time": utc_iso(d.get("time", ""))} for d in deploys),
                     key=lambda d: time_key(d["time"]))

    # Secrets / personal data never reach the prompt or the RCA (THREAT_MODEL T10)
    logs, redacted_logs = redact_events(logs, "message")
    deploys, redacted_deploys = redact_events(deploys, "commit_message")

    # Extract error-level logs for prominence
    error_logs = [
        e for e in logs
        if any(kw in e["message"].lower() for kw in [
            "error", "exception", "fatal", "critical",
            "oom", "killed", "failed", "timeout", "refused"
        ])
    ]

    selected_errors, _, _ = select_lines(error_logs, ERROR_LOG_CAP)
    selected_logs, omitted, collapsed = select_lines(logs, ALL_LOG_CAP)

    return {
        "log_group": log_group,
        "start_time": utc_iso(start_time),
        "end_time": utc_iso(end_time),
        "duration_minutes": duration_minutes,
        "alert": alert,
        "total_log_events": len(logs),
        "error_log_count": len(error_logs),
        "error_logs": selected_errors,
        "all_logs": selected_logs,
        "omitted_log_events": omitted,
        "collapsed_repeats": collapsed,
        "deploys": deploys,
        "recent_deploys": [d for d in deploys if d.get("status") in ["failure", "success"]],
        "redacted_values": redacted_logs + redacted_deploys,
    }
