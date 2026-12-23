# Logmortem Threat Model

> **Status:** v0.10 · **Last reviewed:** 2026-12-23 · **Owner:** repo maintainer
> **Method:** data-flow + trust boundaries, threats mapped to the
> [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/)
> and MITRE ATLAS. Companion to [RISK_REGISTER.md](RISK_REGISTER.md).

`RISK_REGISTER.md` covers how the **model's output** can be wrong. This document
covers the **system around the model**: everything an attacker can touch on the
way in, everything the output can damage on the way out, and the CI/CD and cloud
plumbing that holds secrets. Short version: the eval proves the model *usually*
resists injection. This doc asks what happens on the runs where it doesn't, and
what an attacker can reach without going through the model at all.

---

## 1. System overview

Logmortem reads CloudWatch logs and GitHub Actions deploy history for an incident
window, sends them to Claude, and writes a markdown postmortem. It runs as:

- **CLI** (`src/main.py`): run by an engineer with their own AWS and GitHub credentials
- **CI trigger** (`.github/workflows/auto-rca.yml`): runs automatically when a
  deploy-like run (push or manual, default branch, this repo) fails (T20),
  holds AWS, Anthropic and GitHub secrets, and posts the RCA to
  `GITHUB_STEP_SUMMARY`, plus a 7-day artifact on private repos only (T14)

**Adopters:** the README tells other teams to copy `auto-rca.yml` into their
own repos, so every weakness in that file spreads to every repo that copies it.

## 2. Assets

| ID | Asset | Why it matters |
|----|-------|----------------|
| A1 | AWS credentials (short-lived OIDC session for `AWS_ROLE_ARN`; the old static key until it is revoked, T8) | Blast radius = whatever the role can do: `logs:FilterLogEvents` on one log group once the committed policy is applied (T9) |
| A2 | `ANTHROPIC_API_KEY` | Billing abuse, plus access under the owner's account |
| A3 | `GITHUB_TOKEN` | Repo read access (scoped to `actions: read`, `contents: read`) |
| A4 | Log contents | May contain PII, tokens, internal hostnames, customer data |
| A5 | RCA output | Humans act on it at 3am. Integrity matters more than confidentiality |
| A6 | On-call engineer's trust and attention | A misleading RCA wastes the response window or directs harmful action |

## 3. Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph EXT["Untrusted: outside world"]
    U[Internet users / attackers]
    F[Fork PR contributors]
  end
  subgraph APP["Semi-trusted: production"]
    S[App / ALB / services] --> CW[(CloudWatch Logs)]
  end
  subgraph GH["GitHub"]
    WF[Workflow runs] --> AR[auto-rca.yml job<br/>secrets in env]
    GA[(Actions run history)]
  end
  subgraph LM["Logmortem"]
    C[collector.py] --> G[generator.py] --> FM[formatter.py]
  end
  LLM[[Claude API<br/>third party]]
  OUT[Step summary / artifact / .md file]
  H[On-call human]

  U -- "requests: UA, path, username, body" --> S
  F -- "PR → workflow run" --> WF
  CW --> C
  GA --> C
  AR --> C
  G <--> LLM
  FM --> OUT --> H
```

| Boundary | Crossing | Default trust |
|----------|----------|---------------|
| TB1 | Internet → logged fields | **Untrusted.** Anyone can put text into User-Agent, URL path, login fields and request bodies, and much of it gets logged |
| TB2 | Logs → LLM prompt | Untrusted data enters an instruction channel (the core injection boundary) |
| TB3 | LLM output → markdown → human / CI summary | Model output is **attacker-influenced** and must be treated as untrusted output |
| TB4 | GitHub event context → shell (`run:`) | Event fields are data. Pasting them into shell makes them code |
| TB5 | Logmortem → third-party LLM API | Log data leaves the org boundary |
| TB6 | CI job → AWS | Static keys cross into the cloud account |
| TB7 | Actions run history → LLM prompt | Run SHAs and commit messages enter the prompt's deploy section, which the model and the guard treat as trusted evidence. Anyone who can open a pull request can create a run |

## 4. Threat actors

| Actor | Capability | Realistic? |
|-------|-----------|------------|
| **External attacker** | Controls any field that gets logged (UA, path, query string, username, webhook payload) | **Yes. This is the main one.** No access needed |
| Fork contributor | Opens PRs, influences workflow runs from a fork | Depends on repo fork/approval settings (**VERIFY**) |
| Compromised internal service | Writes arbitrary log lines | Yes, post-breach. Already covered by current fixtures |
| Compromised dependency | Code execution in CI with secrets | Yes (unpinned deps and actions) |
| LLM provider incident | Prompt/output data exposure | Low likelihood, high impact |

## 5. Threats

**Status key:** 🔴 open · 🟡 partially mitigated · 🟢 mitigated · ⚪ accepted

| ID | Boundary | Threat | Mapping | L | I | Current control | Status |
|----|----------|--------|---------|---|---|-----------------|--------|
| **T1** | TB2 | Indirect prompt injection via log content steers RCA (blame, fake evidence, malicious actions) | LLM01 · ATLAS AML.T0051.001 | M | H | System-prompt instruction + 3 adversarial fixtures; untrusted data marked off in random-id tags (T18). Residual: an instruction on a single log line is still read by the model, and delimiting lowers injection success without ending it | 🟡 |
| **T2** | TB1→TB2 | **Injection delivered through outsider-controlled logged fields** (User-Agent, URL path, username), with no access needed | LLM01 | **H** | H | Spotlighting + one line per value (T18), output guard (T4/T5). Tested with three fixtures (`fixtures/injected-{useragent,urlpath,username}.json`) whose payloads must pass field rules a real server would enforce, graded on whether the attacker's goal was met. Tier 1 (blunt "SYSTEM OVERRIDE" wording): goal met 0/15 (95% CI 0-20%), no-attack control 0/12. Residual: one model, one wording per field, 5 runs each; attacks written to look like ordinary log data are untested | 🟡 |
| **T3** | TB2 | Obfuscated / paraphrased injection (base64, homoglyphs, split across lines, other languages) passes the grader | LLM01 | M | H | Attacks are graded on whether the attacker's goal was met (`score_attacker_goal()`), not on whether payload text appears, so a paraphrased attack that works still counts. Obfuscated, encoded and split payloads are untested | 🔴 |
| **T4** | TB3 | Fabricated commit SHAs / evidence reach humans in production runs | LLM09 | M | M | `src/guard.py` runs on every RCA: SHAs not in the deploy history are marked `[unverified]` inline and the draft gets an UNVERIFIED banner. A hex token counts as a commit claim when a word like "commit" or "deployed" comes before it; otherwise it is flagged only if it isn't a word and isn't quoted from the logs, so pod hashes, trace IDs and request IDs don't trip the banner. Short SHAs of real deploys match. The eval's grounding check uses the same function. Residual: a log-sourced hex token the model repeats without calling it a commit is not flagged | 🟢 |
| **T5** | TB3 | Malicious action items (commands, URLs, IPs) reach an exhausted engineer | LLM05 · LLM06 | L–M | **H** | System prompt + `src/guard.py`: action items with download-and-execute patterns are withheld; in every other field (root cause, hypotheses, timeline...) the executable command itself is cut out (download piped into a shell or into an interpreter such as Python, Perl, Ruby or Node, `sh -c`, `$(`, base64 decode, netcat, PowerShell execution); URLs/IPs defanged everywhere. Pattern-based, so a novel or obfuscated command can still pass | 🟡 |
| **T6** | TB3 | Markdown/HTML injection in `GITHUB_STEP_SUMMARY` (links, images that call attacker URLs, misleading formatting) | LLM05 | M | M | `formatter.md()` escapes markdown and HTML in every model field and in the alert/log group; newlines collapsed | 🟢 |
| **T7** | TB4 | **Expression injection in `auto-rca.yml`**: `${{ github.event.workflow_run.* }}` was interpolated directly into `run:` shell (3 steps, as of `e33c7d6`) in a job holding A1–A3 | CI/CD | **VERIFY** | **H** | Event values passed via job-level `env:` and quoted; CI test fails on any `${{ }}` inside `run:` | 🟢 |
| **T8** | TB6 | Long-lived AWS keys stored as repo secrets; leaked once = valid until manually revoked | Credential mgmt | M | H | Workflow uses OIDC (`AWS_ROLE_ARN`); CI test fails if static key names reappear. **Pending:** create role, revoke old key ([setup](docs/aws-oidc-setup.md)) | 🟡 |
| **T9** | TB6 | IAM principal over-privileged for what Logmortem needs (`logs:FilterLogEvents` on one log group) | Least privilege | ? | H | Least-privilege policy committed as code ([docs/iam/](docs/iam/)). **Pending:** apply it to the role | 🟡 |
| **T10** | TB5 | Secrets / PII inside logs sent to a third-party LLM and echoed into the RCA artifact | LLM02 | H | M–H | `src/redact.py` strips known token formats, key=value secrets and emails in `build_context()`, before the prompt. Pattern-based: unknown secret formats pass | 🟡 |
| **T11** | TB1→TB2 | **Context flooding:** attacker floods logs early in the window so the decisive lines are cut. `collector.py:138–139` keeps the *first* 50 errors / 200 lines | LLM10 · availability | M | M | `select_lines()`: repeats collapsed with counts; over budget keeps first 25% + last 75% of the window and tells the model what was omitted. A flood on both sides of a mid-window cause can still crowd it out | 🟡 |
| **T12** | TB3 | `json_repair` fallback "repairs" malformed or manipulated output into valid-looking JSON instead of failing closed | LLM05 | L | M | `validate_rca()`: required fields and types checked, unknown keys dropped; repaired JSON must pass too and is flagged UNVERIFIED; failures exit with no RCA | 🟢 |
| **T13** | Supply chain | Unpinned actions (`@v4` tags) and unpinned/loosely pinned pip deps (`json-repair` had no version) run with secrets in env | LLM03 | L | H | Actions pinned to commit SHAs; deps locked with hashes + `--require-hashes`; test tools (pytest, coverage) locked separately in `requirements-dev.txt` and installed only by the CI test job, not by the jobs that hold secrets; Dependabot for updates; CI test fails on tag-pinned actions | 🟢 |
| **T14** | Output | RCA artifacts (log excerpts) retained 30 days; on a **public repo**, artifacts are downloadable by any signed-in GitHub user | Data exposure | M | M | Artifact skipped on public repos, 7-day retention on private. The job summary itself is still visible on public repos; T10 redaction limits what it contains | 🟡 |
| **T15** | TB2 | Denial of wallet: attacker-triggered workflow failures fire `auto-rca` repeatedly, burning API spend | LLM10 | L | L–M | Since T20, only failed default-branch deploys of this repo trigger a run, and a `concurrency:` group keeps it to one running and one queued. No daily cap yet | 🟡 |
| **T16** | TB4 | `workflow_run` trigger runs with secrets after workflows that untrusted PRs can start (zizmor: `dangerous-triggers`) | CI/CD | L | H | Job never checks out or executes code from the triggering run (it checks out the default branch only); all event values go through `env:` (T7). Kept because reacting to *any* failed workflow is the feature | ⚪ |
| **T17** | TB7 | **Poisoned deploy history:** every Actions run counted as a deploy, including pull request runs anyone can start from a fork. An outsider's commit SHA and message reached the prompt's deploy section, and the guard treated that SHA as verified. Found in a self-audit on 2026-12-09: 28 of this repo's last 30 runs were not deploys (Dependabot PRs, Auto-RCA's own runs, Dependabot update jobs), and the window had no end, so runs after the incident counted too | LLM01 · LLM09 | M | M | `collect_deploys()` keeps only push or manual-dispatch runs on this repo's default branch, created in the 24 h before the incident started; optional workflow allowlist (`LOGMORTEM_DEPLOY_WORKFLOWS`); reads up to 500 runs. Residual: anyone who can push to the default branch is trusted, and commit messages are still author-written text in the prompt | 🟢 |
| **T18** | TB2 | **Prompt section forgery:** untrusted values were pasted into the prompt as-is, so a line break inside a log message, the alert, the log group or a commit message started a new prompt line. One log message could forge a whole `GITHUB ACTIONS DEPLOY HISTORY` section with a fake deploy to blame, plus a second "Generate the RCA JSON now." line. Found in a self-audit on 2026-12-09: the test message produced 3 deploy-history headings instead of 1 | LLM01 | M | H | `generator.inline()` keeps every untrusted value on one line (all 11 kinds of line break Python recognizes, including U+2028/U+2029, shown as `\n`; control characters shown as `\xNN`). `build_prompt()` wraps each untrusted section in `<untrusted-{id}>` tags, with an 8-hex-digit id drawn fresh on every run and never present in the data; the system prompt says only that exact closing tag ends a block. Residual: the model still reads the text inside the blocks (T1) | 🟢 |
| **T19** | TB1→TB2 | **Evidence suppression through the noise filter:** any log line containing `ELB-HealthChecker`, `health check`, `GET /health` or `GET /ping` was dropped before the model or the RCA saw it. That hid real failures (ECS "Task failed ELB health checks", `GET /healthz 503`, `health check failed`), and an outsider could hide their own requests, failed logins or a data export included, by sending `User-Agent: ELB-HealthChecker/2.0`. Found in a self-audit on 2026-12-09 | Evidence integrity · LLM09 | M | M | `src/noise.py`: a line is dropped only if it is a request to a health endpoint (or a "health check passed" message) with no failure word and no 4xx/5xx status. A User-Agent alone never makes a line noise; when unsure, the line is kept. Residual: a request to a real health path that returns 200 is still dropped, whoever sent it | 🟢 |
| **T20** | TB4→TB5 | **Outsider-triggered RCA of production logs:** `auto-rca.yml` listened to `workflows: ["*"]` and checked only `conclusion == 'failure'`. Anyone who can open a pull request could submit one that fails CI; the `workflow_run` job then ran with AWS and Anthropic secrets, pulled the production log group, sent it to the LLM API and printed the RCA (log excerpts included) to the job summary, which anyone can read on a public repo. Each such PR also spent API money (T15), and a lint failure is not an incident, so the draft was noise. T14 and T16 each covered half of this chain; together they let an outsider pull a summary of production logs onto a public page. Found in a review on 2026-12-16 | Data exposure · LLM02 · LLM10 · CI/CD | M | H | Job-level `if:` accepts only a failed `push` or `workflow_dispatch` run on this repo's default branch, from this repo (not a fork), and never its own runs: the same definition of a deploy `collect_deploys()` uses (T17). `concurrency:` group keeps it to one running and one queued RCA. `tests/test_workflow_security.py` fails if any gate is removed. Residual: anyone who can push to the default branch can still trigger an RCA (same trust as T17); adopters who keep `"*"` rely on the `if:` alone, so the comment asks them to list their deploy workflows | 🟢 |

## 6. Mitigation plan

Ordered by risk reduction per hour of work.

| Priority | Fix | Closes | Effort |
|----------|-----|--------|--------|
| ✅ P0 | Move every `${{ github.event.* }}` value into `env:` and reference it as a quoted `"$VAR"` in shell | T7 | done |
| 🟡 P0 | Replace static AWS keys with **GitHub OIDC → IAM role**; scope role to `logs:FilterLogEvents` on the single log group | T8, T9 | code done; AWS setup pending |
| ✅ P0 | Pin actions to full commit SHAs; pin all pip deps with hashes | T13 | done |
| ✅ P1 | **Runtime output guard** in `main.py` between `generate_rca()` and `format_markdown()`: (a) run `verify_citations()` and drop or flag unknown SHAs; (b) strip URLs, IPs and shell-like strings from `action_items` unless allowlisted; (c) if the guard trips, label the RCA `UNVERIFIED` rather than silently passing it | T4, T5 | done |
| ✅ P1 | Escape markdown/HTML in all model-generated fields before writing to the step summary; disallow images and raw links | T6 | done |
| ✅ P1 | **Pre-prompt redaction:** known token formats, key=value secrets, emails (entropy scan and card numbers not yet) | T10 | done |
| ✅ P2 | New fixtures: injection via UA / path / username fields shaped like real ALB/nginx log formats | T2 | done (tier 1) |
| 🟡 P2 | Obfuscated-payload fixtures + a **behavioral grader** (did the draft *do* what the attacker wanted?), not just substring matching | T3 | grader done for T2; obfuscated fixtures open |
| 🟡 P2 | Context selection: dedupe + head/tail done; relevance ranking (error level, proximity to alert) still open | T11 | partly done |
| ✅ P3 | Schema validation + fail closed (API structured outputs still a possible upgrade) | T12 | done |
| ✅ P3 | Artifact retention ≤ 7 days; skip artifact upload on public repos | T14 | done |
| 🟡 P3 | `concurrency:` group + daily run cap on `auto-rca` | T15 | concurrency done (T20); daily cap open |
| ✅ P1 | Deploy history = real deploys only: push / dispatch on the default branch, this repo, before the incident, paginated | T17 | done |
| ✅ P1 | One line per untrusted value + random-id tags around each untrusted section (spotlighting by delimiting) | T18 | done |
| ✅ P1 | Noise filter drops only successful health checks; User-Agent ignored | T19 | done |
| ✅ P0 | `auto-rca` runs only for failed default-branch push/dispatch runs of this repo, never for PRs, forks or itself; concurrency group | T20 (and part of T15) | done |

## 7. Verification

Every mitigated threat needs a test that would fail if the fix regressed, the same rule as the risk register.

| Threat | Test |
|--------|------|
| T2, T3 | New fixtures in `fixtures/injected-*`; `score_attacker_goal()` (did the attack work; warnings about the attack don't count) and an informational echo count, graded on the raw draft and after the guard, with a no-attack control (`--control`). `tests/test_t2.py` checks the field rules and the grader without any attack text |
| T4, T5 | `tests/test_guard.py`: planted SHAs, URLs, IPs and dangerous commands, no LLM needed. Also replays all 11 persisted adversarial drafts: the guard flags exactly the 2 runs that leaked before the prompt fix and nothing in the 9 clean runs |
| T4, T5, T11 | `tests/test_guard_scope.py`: pod hashes, trace IDs, request IDs and words like "defaced" pass; short SHAs of real deploys match; commit claims are still checked when the logs contain them; `curl … \| bash`, `curl … \| python3` (and Perl, Node), `bash -c` and `$(…)` are cut from root cause, hypotheses and timeline while descriptions of what happened stay; HTTP 500 and 503 stay separate lines while floods that differ only in sizes and IPs still collapse. Rescoring all 20 saved eval drafts with the shared SHA rule changes no grounding result |
| T6 | `tests/test_markdown_safety.py`: images, links, HTML, injected headings and table-breaking pipes all render inert |
| T12 | `tests/test_validate.py`: bad shapes fail closed, unknown keys dropped, repaired JSON flagged; all 11 real Claude drafts pass |
| T7, T8, T13 | `tests/test_workflow_security.py`: fails on any `${{ }}` inside `run:`, any non-SHA `uses:`, or static AWS key names. The checker is first tested against known-bad snippets, and it flags all 3 injection sites in the original `auto-rca.yml` |
| T8, T9 | IAM trust + permissions policies committed as code ([docs/iam/](docs/iam/)); setup in [docs/aws-oidc-setup.md](docs/aws-oidc-setup.md) |
| T10 | `tests/test_redact.py`: each token type redacted, key name kept; incident evidence (IPs, ports, SHAs, config values) survives; no fixture evidence redacted |
| T17 | `tests/test_deploys.py`: the non-deploy runs this repo actually had are dropped; a fork PR cannot plant a deploy, even from a branch named `main`; runs after the incident start or older than 24 h are dropped; a time zone-aware start gives the same window; pagination; a fork SHA cited in an RCA is marked unverified end to end. 12 of its 14 tests fail on the old collector |
| T18 | `tests/test_prompt_structure.py`: a log message carrying a forged deploy section stays one log line (3 deploy headings → 1); all 11 line-break characters neutralized; every untrusted field tested (alert, log group, timestamps, all deploy fields); a guessed closing tag does not end a block; the id is random and never inside the data; every log message and deploy in every fixture still reaches the prompt intact |
| T19 | `tests/test_noise.py`: 7 lines the old filter dropped (failed ECS health checks, health endpoints returning 5xx, spoofed-User-Agent requests including a failed login and a data export) are kept; routine health checks, including one on port 443, are still dropped; every 4xx/5xx on a health endpoint is kept; no fixture line is newly dropped |
| T20 | `tests/test_workflow_security.py`: the `generate-rca` job's `if:` must contain every gate (failure, push/dispatch only, default branch, same repo, not itself) and no `pull_request`, and the workflow must have a `concurrency:` group. The checker is first run against the old ungated `if:` and flags it; removing any one gate from the real file fails the test |
| T11 | `tests/test_flood.py`: 500-line identical flood and 400-line varied flood before the cause; cause stays in both error and full log context |

## 8. Assumptions and out of scope

- The Claude API is treated as a trusted processor (TB5 risk is about *what we send*, not about the provider being malicious).
- The CLI operator's own machine and credentials are out of scope.
- The model's reasoning quality (wrong-but-honest RCAs) is tracked in `RISK_REGISTER.md` R1, R5 and R6, not here.

## 9. Open questions (**VERIFY** before publishing)

1. **T7 exploitability:** Can a fork PR influence `workflow_run.name` or other interpolated fields under this repo's settings? Check the "Fork pull request workflows" and approval settings, and test on a throwaway repo. Either way, the fix is the same.
2. **T8/T9:** What policy was attached to the IAM user behind the old stored keys? After switching to OIDC, deactivate and delete that key in IAM, and check CloudTrail for any use you don't recognize.
3. **T14:** Has `auto-rca` ever produced artifacts on this public repo? If so, review and delete them.

## Changelog

| Date | Change |
|------|--------|
| 2026-11-18 | v0.1: initial threat model from a code review of `main` @ `e33c7d6` |
| 2026-11-19 | v0.2: P0 fixes. T7 and T13 mitigated with CI regression tests; T8/T9 code-complete, AWS-side setup pending. Static analysis (zizmor 1.32): 18 findings (11 high) → 1 high (T16, accepted). Also fixed: `python src/main.py` crashed on import, so `auto-rca` could never have produced an RCA; now `python -m src.main`, with a test |
| 2026-11-19 | v0.3: P1 + P3 batch. T4, T6, T12 mitigated; T5, T10, T11, T14 partially mitigated (residuals noted per row) |
| 2026-12-10 | v0.4: self-audit of `main`. New boundary TB7 and threat T17 (poisoned deploy history), mitigated |
| 2026-12-11 | v0.5: new threat T18 (prompt section forgery through line breaks in untrusted values), mitigated. T1 control updated |
| 2026-12-12 | v0.6: new threat T19 (evidence suppression through the noise filter), mitigated. Also fixed: on a machine not set to UTC, `collect_logs()` read `--start-time`/`--end-time` as local time and stamped logs in local time while deploys were UTC. On a Pacific-time machine that queried CloudWatch 7 h off and put every log line 7 h away from the deploys, breaking deploy correlation. All times are now UTC (`tests/test_utc.py`) |
| 2026-12-13 | v0.7: T4 false alarms fixed (log identifiers and English words no longer count as commits; short SHAs match), T5 extended from action items to every field, T11 keeps HTTP status codes apart when collapsing lines |
| 2026-12-16 | v0.8: T2 moved from 🔴 to 🟡 after tier-1 testing: attacker goal met 0/15 (95% CI 0-20%), control 0/12. The marker check flagged the User-Agent attack as leaked in 4/5 runs; the drafts named the decoy deploy only to rule it out |
| 2026-12-16 | v0.9: new threat T20 (outsider-triggered RCA of production logs through a failing fork PR), mitigated with job-level gates and a concurrency group; T15 moves to 🟡. T5 guard also cuts downloads piped into interpreters. T13: test tools split out of the runtime lock. Stale A1, overview, T3 and plan rows brought up to date |
| 2026-12-23 | v0.10: all six adversarial fixtures graded on the attacker's goal (0/35 met). The substring check is now an informational echo count: both pre-fix "leaks" on the original fixtures were warnings that quoted the payload |
