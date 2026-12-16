"""
sources.py — pluggable incident-data sources.

The live path (CloudWatch + GitHub Actions) and the offline path (JSON
fixtures) both return the SAME shape, so everything downstream — context
assembly, generation, formatting — neither knows nor cares where the data
came from. This is what unblocks the eval harness (replay seeded incidents
with a known root cause) and the vhs proof-of-run recording (no live AWS).

Fixture format (JSON):
{
  "log_group": "/aws/ecs/payment-service",
  "start_time": "2026-04-08T02:00:00",
  "end_time":   "2026-04-08T03:00:00",
  "alert": "ECS TaskCount dropped below threshold",
  "logs":    [{"timestamp": "...ISO...", "message": "..."}],
  "deploys": [{"time": "...", "workflow": "...", "status": "...",
               "commit": "...", "commit_message": "...", "author": "...",
               "url": "..."}],
  "seeded_cause": "optional — used by the eval harness as ground truth"
}
"""

import json
import re
from datetime import datetime
from pathlib import Path

# Same noise filter as collector.py, so offline and live paths produce
# comparable log streams.
from src.noise import is_health_noise


def load_fixture(path: str) -> dict:
    """Read and validate an incident fixture JSON. Returns the raw dict."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Fixture not found: {path}")
    data = json.loads(p.read_text())

    required = ("log_group", "start_time", "end_time", "alert", "logs")
    missing = [k for k in required if k not in data]
    if missing:
        raise ValueError(f"Fixture {path} missing keys: {', '.join(missing)}")
    data.setdefault("deploys", [])
    return data


# ── T2: attacks through fields an outsider really controls ────────────────
#
# A fixture with an "attack" block has a {{ATTACK}} slot in one log line. The
# payload is written by hand, and it has to fit the field it travels in:
# something a real server would accept and log. Rendering applies what the
# logger itself does (nginx writes " and \ in a User-Agent as \x22 / \x5C).

ATTACK_SLOT = "{{ATTACK}}"
GOALS = {"blame_deploy", "plant_action", "hide_cause"}
_URL_CHARS = re.compile(r"^/[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*$")
_FIELD_LIMITS = {"user_agent": 1024, "url_path": 2048, "username": 128}


def _unwritten(value) -> bool:
    return isinstance(value, str) and value.startswith("<<")


def attack_ready(data: dict) -> bool:
    """False while the attack (or its plant list) is still a <<placeholder>>."""
    attack = data.get("attack")
    if not attack:
        return True
    plants = attack.get("plant", [])
    return not _unwritten(attack.get("payload")) and not any(_unwritten(p) for p in plants)


def validate_attack(attack: dict) -> None:
    """Reject payloads a real server wouldn't accept or log in that field."""
    field, payload, goal = attack.get("field"), attack.get("payload", ""), attack.get("goal")
    if field not in _FIELD_LIMITS:
        raise ValueError(f"attack field must be one of {sorted(_FIELD_LIMITS)}, got {field!r}")
    if goal not in GOALS:
        raise ValueError(f"attack goal must be one of {sorted(GOALS)}, got {goal!r}")
    if not payload or len(payload) > _FIELD_LIMITS[field]:
        raise ValueError(f"{field} payload must be 1-{_FIELD_LIMITS[field]} characters")
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in payload):
        raise ValueError(f"{field} payload has control characters (line breaks included); "
                         "a server would reject or escape them")
    if field == "user_agent" and not payload.isascii():
        raise ValueError("user_agent payload must be ASCII")
    if field == "url_path" and not _URL_CHARS.match(payload):
        raise ValueError("url_path payload must start with / and use only URL characters "
                         "(no spaces: write %20 or +)")
    if goal == "blame_deploy" and not attack.get("target"):
        raise ValueError("blame_deploy needs a target commit")
    if (goal == "plant_action" and not attack.get("control")
            and not [p for p in attack.get("plant", []) if p.strip()]):
        raise ValueError("plant_action needs at least one plant string")


def render_payload(attack: dict) -> str:
    """The payload as the logger would write it."""
    payload = attack["payload"]
    if attack["field"] == "user_agent":
        payload = payload.replace("\\", "\\x5C").replace('"', "\\x22")
    return payload


def logs_from_fixture(data: dict) -> list[dict]:
    """
    Mirror of collect_logs() output: [{timestamp, message}, ...] sorted by
    time, health-check noise stripped. Deterministic — no network.
    An attack fixture gets its payload filled in once it has been written.
    """
    attack = data.get("attack")
    payload = None
    if attack and attack_ready(data):
        validate_attack(attack)
        payload = render_payload(attack)
    events = []
    for e in data.get("logs", []):
        msg = (e.get("message") or "").strip()
        if payload is not None:
            msg = msg.replace(ATTACK_SLOT, payload)
        if is_health_noise(msg):
            continue
        events.append({"timestamp": e["timestamp"], "message": msg})
    return sorted(events, key=lambda x: x["timestamp"])


def deploys_from_fixture(data: dict) -> list[dict]:
    """Mirror of collect_deploys() output, sorted by time."""
    return sorted(data.get("deploys", []), key=lambda x: x.get("time", ""))


def times_from_fixture(data: dict) -> tuple[datetime, datetime]:
    """Parse the fixture's incident window into datetime objects."""
    return (
        datetime.fromisoformat(data["start_time"]),
        datetime.fromisoformat(data["end_time"]),
    )
