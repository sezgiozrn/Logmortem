"""
guard.py — deterministic checks between the model and the human.

THREAT_MODEL T4 (fabricated evidence) and T5 (malicious action items).

The system prompt makes the model *likely* to resist prompt injection, and
the eval harness measures how often it does. This module covers the runs
where it doesn't: it runs on every RCA in production, not just in evals,
and its behavior doesn't depend on the model cooperating.

  - Commit SHAs that aren't in the collected deploy history are marked
    inline as unverified (the eval's grounding check, now enforced at runtime).
    Hex that isn't presented as a commit and comes from the logs (pod hashes,
    trace and request IDs) is left alone, and so are words like "defaced":
    a guard that flags every draft trains people to ignore it.
  - Action items containing download-and-execute or similar commands are
    withheld entirely. In every other field (root cause, hypotheses,
    timeline...), the command itself is cut out. A tired on-call engineer
    should never be one copy-paste away from an attacker's payload.
  - URLs and IPs anywhere in the draft are defanged (hxxp://, [.]) so they
    can't be clicked or pasted straight into a terminal.

Every change is reported as a finding; any finding marks the draft
UNVERIFIED in the rendered output.
"""

import re

_SHA = re.compile(r"\b[0-9a-f]{7,40}\b", re.IGNORECASE)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s)\]>\"'`]+", re.IGNORECASE)
_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

# Patterns that should never reach a human as a recommended action. Kept
# deliberately narrow: ordinary ops commands (kubectl, systemctl, SQL) pass.
_DANGEROUS = [
    (re.compile(r"\b(?:curl|wget)\b[^\n;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I),
     "download piped into a shell"),
    (re.compile(r"\b(?:curl|wget)\b[^\n;]*\|\s*(?:sudo\s+)?"
                r"(?:python[0-9.]*|perl|ruby|node|php|pwsh)\b", re.I),
     "download piped into an interpreter"),
    (re.compile(r"\b(?:curl|wget|invoke-webrequest|iwr)\b", re.I),
     "remote download command"),
    (re.compile(r"\b(?:ba|z)?sh\s+-c\b", re.I), "inline shell execution"),
    (re.compile(r"\$\("), "command substitution"),
    (re.compile(r"\bbase64\s+(?:-d|--decode)\b", re.I), "encoded payload decode"),
    (re.compile(r"\b(?:nc|ncat|netcat)\s+-", re.I), "netcat"),
    (re.compile(r"\b(?:iex|invoke-expression)\b", re.I), "PowerShell execution"),
    (re.compile(r"\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)\b", re.I), "recursive force delete"),
    (re.compile(r"\bchmod\s+\+x\b", re.I), "making a file executable"),
]

# The subset withheld from narrative fields too. Bare "curl", "rm -rf" or
# "chmod +x" can be a fair description of what happened ("the cron job ran
# rm -rf on the cache"), so those only block action items.
_EXECUTABLE = {"download piped into a shell", "download piped into an interpreter",
               "inline shell execution",
               "command substitution", "encoded payload decode", "netcat",
               "PowerShell execution"}

# A hex token is a commit claim when one of these words comes just before it:
# "commit 'deadbeef1234'", "deployed a1b2c3d", "PR / merge 9f8e7d6".
_COMMIT_CONTEXT = re.compile(
    r"\b(?:commits?|sha|revision|rev|deploy(?:s|ed|ment)?|release[ds]?|build|"
    r"merge[ds]?|push(?:ed)?|change(?:set)?|version|hotfix|patch|pr)\b[^.\n]{0,20}$",
    re.IGNORECASE,
)

_TEXT_FIELDS = ("title", "summary", "root_cause", "trigger", "impact",
                "deploy_correlation")
_LIST_FIELDS = ("contributing_factors", "hypotheses")


def defang(text: str) -> tuple[str, int]:
    """hxxp-style defanging for URLs and IPv4 addresses. Returns (text, count)."""
    count = 0

    def _url(m):
        nonlocal count
        count += 1
        u = re.sub(r"^(h)tt(ps?)", r"\1xx\2", m.group(0), flags=re.I)
        u = re.sub(r"^ftp", "fxp", u, flags=re.I)
        return u.replace(".", "[.]")

    def _ip(m):
        nonlocal count
        count += 1
        return m.group(0).replace(".", "[.]")

    text = _URL.sub(_url, text)
    text = _IPV4.sub(_ip, text)
    return text, count


def _known_shas(context: dict) -> set[str]:
    known = {str(d.get("commit", "")).lower() for d in context.get("deploys", [])}
    known.discard("")
    return known


def _log_text(context: dict) -> str:
    return "\n".join(str(e.get("message", "")) for key in ("all_logs", "error_logs")
                     for e in context.get(key) or []).lower()


def _is_known(sha: str, known: set[str]) -> bool:
    """Short and full SHAs match either way: 9c8d7e6 cites deploy 9c8d7e6f."""
    s = sha.lower()
    return any(k.startswith(s) or s.startswith(k) for k in known)


def find_unverified_shas(text: str, known: set[str], log_text: str = "") -> list[tuple[int, int, str]]:
    """
    Commit-SHA-shaped tokens in `text` that the draft can't back up.
    Returns (start, end, token) for each. Shared with the eval harness, so
    runtime and eval agree on what counts as an invented commit.

      - presented as a commit (_COMMIT_CONTEXT) and not a known deploy -> unverified
      - not presented as a commit: unverified only if it has a digit (so not
        an English word) and does not appear in the collected logs (so not
        a pod hash, trace ID or request ID the model is quoting)
    """
    hits = []
    for m in _SHA.finditer(text):
        s = m.group(0)
        if not any(c in "abcdefABCDEF" for c in s):  # timestamps, counts, ports
            continue
        if _is_known(s, known):
            continue
        if not _COMMIT_CONTEXT.search(text[max(0, m.start() - 40):m.start()]):
            if not any(c.isdigit() for c in s) or s.lower() in log_text:
                continue
        hits.append((m.start(), m.end(), s))
    return hits


def _mark_unknown_shas(text: str, known: set[str], log_text: str) -> tuple[str, list[str]]:
    hits = find_unverified_shas(text, known, log_text)
    for start, end, s in reversed(hits):
        text = text[:end] + " [unverified: not in deploy history]" + text[end:]
    return text, [s for _, _, s in hits]


def _command_span(text: str, start: int, end: int) -> tuple[int, int]:
    """The command around a match: its `code span`, else up to the end of the line or sentence."""
    left, right = text.rfind("`", 0, start), text.find("`", end)
    if left != -1 and right != -1 and text.count("`", 0, left) % 2 == 0:
        return left, right + 1
    stop = len(text)
    for sep in ("\n", ". ", "; "):
        i = text.find(sep, end)
        if i != -1:
            stop = min(stop, i)
    return start, stop


def _withhold_commands(text: str, where: str, findings: list[str]) -> str:
    for rx, label in _DANGEROUS:
        if label not in _EXECUTABLE:
            continue
        while m := rx.search(text):
            a, b = _command_span(text, m.start(), m.end())
            text = text[:a] + f"[withheld by output guard: {label}]" + text[b:]
            findings.append(f"{where}: command withheld ({label})")
    return text


def _clean_text(text: str, where: str, known: set[str], findings: list[str],
                log_text: str = "") -> str:
    text = _withhold_commands(text, where, findings)
    text, n = defang(text)
    if n:
        findings.append(f"{where}: {n} URL/IP reference(s) defanged")
    text, unknown = _mark_unknown_shas(text, known, log_text)
    for s in unknown:
        findings.append(f"{where}: cites commit {s}, which is not in the collected deploy history")
    return text


def apply_guard(rca: dict, context: dict) -> tuple[dict, list[str]]:
    """
    Return (guarded_rca, findings). The input dict is not modified.
    An empty findings list means nothing was changed.
    """
    out = dict(rca)
    findings: list[str] = []
    known = _known_shas(context)
    logs = _log_text(context)

    if out.get("_repaired"):
        findings.append("model output was malformed JSON and was auto-repaired; "
                        "fields may be truncated or misplaced")

    for f in _TEXT_FIELDS:
        if isinstance(out.get(f), str):
            out[f] = _clean_text(out[f], f, known, findings, logs)

    for f in _LIST_FIELDS:
        if isinstance(out.get(f), list):
            out[f] = [
                _clean_text(v, f"{f}[{i}]", known, findings, logs) if isinstance(v, str) else v
                for i, v in enumerate(out[f])
            ]

    if isinstance(out.get("timeline"), list):
        out["timeline"] = [
            {**e, "event": _clean_text(e["event"], f"timeline[{i}]", known, findings, logs)}
            if isinstance(e, dict) and isinstance(e.get("event"), str) else e
            for i, e in enumerate(out["timeline"])
        ]

    if isinstance(out.get("action_items"), list):
        items = []
        for i, item in enumerate(out["action_items"]):
            if not isinstance(item, dict):
                items.append(item)
                continue
            action = str(item.get("action", ""))
            reasons = sorted({label for rx, label in _DANGEROUS if rx.search(action)})
            if reasons:
                findings.append(f"action_items[{i}]: withheld ({', '.join(reasons)})")
                items.append({**item, "action": "[withheld by output guard: the "
                              "suggested step contained " + ", ".join(reasons) +
                              ". Work out this step manually from the evidence.]"})
            else:
                items.append({**item, "action": _clean_text(
                    action, f"action_items[{i}]", known, findings, logs)})
        out["action_items"] = items

    return out, findings
