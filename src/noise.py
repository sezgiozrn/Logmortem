"""
noise.py — decides which log lines are routine health-check noise.

SECURITY (THREAT_MODEL T19): the old filter dropped every line containing
"ELB-HealthChecker", "health check", "GET /health" or "GET /ping". That threw
away the lines an RCA needs most ("Task failed ELB health checks",
"GET /healthz 503"), and it let anyone hide a request from the postmortem by
setting their User-Agent to ELB-HealthChecker.

A line is noise only if it is a request to a health endpoint (or a
"health check passed" message) AND shows no sign of failure. A User-Agent
alone never makes a line noise. When unsure, the line is kept: an extra line
costs a few tokens, a missing one can cost the root cause.
"""

import re

_HEALTH_REQUEST = re.compile(
    r"\b(?:GET|HEAD)\s+/(?:health|healthz|healthcheck|ping|ready|readyz|live|livez)"
    r"(?=[/?\s\"]|$)",
    re.IGNORECASE,
)
_HEALTH_PASSED = re.compile(
    r"\bhealth[ -]?checks?\s+(?:passed|succeeded|ok)\b", re.IGNORECASE)

_FAILURE_WORDS = re.compile(
    r"fail|unhealthy|time[d ]?\s?out|error|refused|unreachable|denied|reset|"
    r"unavailable|degraded|deregist|critical|fatal|exception|panic|crash|oom|killed",
    re.IGNORECASE,
)
# 4xx/5xx status codes: "GET /healthz 503", "HTTP/1.1" 500, "status":503, status=502.
# Not part of an IP, a port ("10.0.1.5:443") or a longer number.
_FAILURE_STATUS = re.compile(
    r"(?<![\d.:])[45]\d\d(?![\d.])|status[\"']?\s*[:=]\s*[\"']?[45]\d\d\b",
    re.IGNORECASE,
)


def is_health_noise(message: str) -> bool:
    """True only for a successful, routine health check."""
    msg = message or ""
    if not (_HEALTH_REQUEST.search(msg) or _HEALTH_PASSED.search(msg)):
        return False
    return not (_FAILURE_WORDS.search(msg) or _FAILURE_STATUS.search(msg))
