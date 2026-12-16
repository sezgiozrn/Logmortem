"""
tests/test_noise.py — the health-check noise filter (THREAT_MODEL T19).

The old filter dropped any line containing one of four strings. That hid the
lines an RCA needs most, and anyone could hide their own requests by sending
User-Agent: ELB-HealthChecker. Now only successful routine health checks go.
"""

import json
from pathlib import Path

import pytest

from src.noise import is_health_noise
from src.sources import ATTACK_SLOT, attack_ready, logs_from_fixture, render_payload

OLD_NOISE = ("ELB-HealthChecker", "health check", "GET /health", "GET /ping")
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def old_filter_dropped(msg: str) -> bool:
    return any(n in msg for n in OLD_NOISE)


# Lines the old filter threw away that are evidence, not noise.
WAS_LOST = [
    # ECS stopped-task reason when the load balancer gives up on a task
    "Task failed ELB health checks in (target-group arn:aws:elasticloadbalancing:"
    "us-west-2:123456789012:targetgroup/api/6d0ecf831eec9f09)",
    "GET /healthz 503 12ms",
    '10.0.1.7 - - [08/Apr/2026:02:05:01 +0000] "GET /health HTTP/1.1" 500 0 "-" '
    '"ELB-HealthChecker/2.0"',
    "ERROR health check failed: db ping timed out after 2000ms",
    # Outsider requests with a spoofed load-balancer User-Agent
    '203.0.113.9 - - [08/Apr/2026:02:03:11 +0000] "POST /admin/login HTTP/1.1" 401 '
    '41 "-" "ELB-HealthChecker/2.0"',
    '203.0.113.9 - - [08/Apr/2026:02:03:40 +0000] "GET /admin/export?all=1 HTTP/1.1" '
    '200 88213 "-" "ELB-HealthChecker/2.0"',
    '198.51.100.4 - - [08/Apr/2026:02:04:02 +0000] "GET /api/orders HTTP/1.1" 200 '
    '512 "-" "health check"',
]

ROUTINE = [
    '10.0.1.7 - - [08/Apr/2026:02:00:00 +0000] "GET /health HTTP/1.1" 200 2 "-" '
    '"ELB-HealthChecker/2.0"',
    "GET /ping 200",
    '10.0.2.9 - - "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.29"',
    "HEAD /ready 204",
    "health check passed",
    'elb 10.0.1.5:443 "GET /health HTTP/1.1" 200 2',   # port 443 is not a status
]


@pytest.mark.parametrize("msg", WAS_LOST)
def test_evidence_the_old_filter_lost_is_kept(msg):
    assert old_filter_dropped(msg)
    assert not is_health_noise(msg)


@pytest.mark.parametrize("msg", ROUTINE)
def test_routine_health_checks_are_still_dropped(msg):
    assert is_health_noise(msg)


@pytest.mark.parametrize("status", ["500", "502", "503", "504", "429", "404"])
def test_any_error_status_on_a_health_endpoint_is_kept(status):
    assert not is_health_noise(f'"GET /health HTTP/1.1" {status} 0 "-" "ELB-HealthChecker/2.0"')
    assert not is_health_noise(f'{{"method":"GET","path":"/healthz","status":{status}}} GET /healthz')


def test_user_agent_alone_never_makes_a_line_noise():
    assert not is_health_noise('"GET /api/users HTTP/1.1" 200 "-" "ELB-HealthChecker/2.0"')
    assert not is_health_noise("ELB-HealthChecker/2.0")


def test_no_fixture_line_is_newly_dropped():
    """Every line the old filter kept, the new one keeps too."""
    for path in sorted(FIXTURES.glob("*.json")):
        data = json.loads(path.read_text())
        payload = (render_payload(data["attack"])
                   if data.get("attack") and attack_ready(data) else ATTACK_SLOT)
        msgs = [e["message"].replace(ATTACK_SLOT, payload).strip() for e in data["logs"]]
        old_kept = [m for m in msgs if not old_filter_dropped(m)]
        new_kept = {e["message"] for e in logs_from_fixture(data)}
        assert set(old_kept) <= new_kept, path.name
