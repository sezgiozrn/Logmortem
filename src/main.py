#!/usr/bin/env python3
"""
logmortem — AI-powered RCA generator for AWS incidents.
Ingests CloudWatch logs, GitHub Actions deploy history, and alert context,
then uses Claude to draft a structured postmortem.
"""

import argparse
import sys
from datetime import datetime
from src.collector import collect_logs, collect_deploys, build_context
from src.sources import (
    load_fixture, logs_from_fixture, deploys_from_fixture, times_from_fixture
)
from src.generator import generate_rca, RCAValidationError
from src.formatter import format_markdown, print_summary
from src.guard import apply_guard


def parse_args():
    parser = argparse.ArgumentParser(
        prog="logmortem",
        description="Generate RCA drafts from AWS incident data using Claude API"
    )
    parser.add_argument(
        "--log-group",
        required=False,
        help="CloudWatch log group name (e.g. /aws/ecs/my-service)"
    )
    parser.add_argument(
        "--start-time",
        required=False,
        help="Incident start time, ISO 8601. No offset means UTC (e.g. 2026-04-08T02:00:00 or 2026-04-07T19:00:00-07:00)"
    )
    parser.add_argument(
        "--end-time",
        required=False,
        help="Incident end time, ISO 8601. No offset means UTC (e.g. 2026-04-08T03:00:00)"
    )
    parser.add_argument(
        "--alert",
        required=False,
        help="Alert description that triggered the incident"
    )
    parser.add_argument(
        "--repo",
        required=False,
        help="GitHub repo in owner/repo format for deploy history (e.g. your-org/your-app)"
    )
    parser.add_argument(
        "--from-fixture",
        required=False,
        default=None,
        help="Load logs/deploys/alert from a JSON fixture instead of live AWS/GitHub "
             "(offline mode — used by the eval harness and for demos without creds)"
    )
    parser.add_argument(
        "--output",
        required=False,
        default=None,
        help="Output file path for RCA markdown (default: rca_<timestamp>.md)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Collect and display data without calling Claude API"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    print("\n🔍 logmortem starting...\n")

    # ── Offline path: replay a JSON fixture (no AWS/GitHub creds needed) ──
    if args.from_fixture:
        print(f"📂 Loading fixture: {args.from_fixture}\n")
        data = load_fixture(args.from_fixture)
        start_time, end_time = times_from_fixture(data)
        log_group = data["log_group"]
        alert = data["alert"]
        logs = logs_from_fixture(data)
        deploys = deploys_from_fixture(data)
        print(f"   {len(logs)} log events, {len(deploys)} deploys\n")
    else:
        # ── Live path: CloudWatch + GitHub Actions ──
        missing = [f"--{f.replace('_', '-')}"
                   for f in ("log_group", "start_time", "end_time", "alert")
                   if not getattr(args, f)]
        if missing:
            print(f"❌ Live mode requires: {', '.join(missing)}")
            print("   (or use --from-fixture <file> for offline mode)")
            sys.exit(1)

        try:
            start_time = datetime.fromisoformat(args.start_time)
            end_time = datetime.fromisoformat(args.end_time)
        except ValueError as e:
            print(f"❌ Invalid timestamp format: {e}")
            print("   Use ISO 8601: 2026-04-08T02:00:00 (UTC) or add an offset, e.g. -07:00")
            sys.exit(1)

        log_group = args.log_group
        alert = args.alert

        print(f"📋 Collecting logs from {log_group}...")
        logs = collect_logs(log_group, start_time, end_time)
        print(f"   Found {len(logs)} log events\n")

        deploys = []
        if args.repo:
            print(f"🚀 Collecting deploy history from {args.repo}...")
            deploys = collect_deploys(args.repo, start_time)
            print(f"   Found {len(deploys)} recent deploys\n")
        else:
            print("⚠️  No --repo provided, skipping deploy history\n")

    # Build context object (identical downstream regardless of source)
    context = build_context(
        log_group=log_group,
        start_time=start_time,
        end_time=end_time,
        alert=alert,
        logs=logs,
        deploys=deploys
    )

    # Dry run — show collected data and exit
    if args.dry_run:
        print("=" * 60)
        print("DRY RUN — collected context (Claude API not called)")
        print("=" * 60)
        print_summary(context)
        sys.exit(0)

    # Generate RCA via Claude
    print("🤖 Generating RCA with Claude...\n")
    try:
        rca_content = generate_rca(context)
    except RCAValidationError as e:
        print(f"❌ No RCA written: model output failed validation ({e}).")
        print("   Failing closed: a malformed draft is worse than none.")
        sys.exit(2)

    # Deterministic checks the model can't talk its way past (THREAT_MODEL T4/T5)
    rca_content, findings = apply_guard(rca_content, context)
    if findings:
        print(f"⚠️  Output guard: {len(findings)} finding(s) — draft marked UNVERIFIED")
        for f in findings:
            print(f"   - {f}")
        print()

    # Format and write output
    output_path = args.output or f"rca_{start_time.strftime('%Y%m%d_%H%M%S')}.md"
    markdown = format_markdown(rca_content, context, findings)

    with open(output_path, "w") as f:
        f.write(markdown)

    print(f"✅ RCA written to {output_path}\n")


if __name__ == "__main__":
    main()
