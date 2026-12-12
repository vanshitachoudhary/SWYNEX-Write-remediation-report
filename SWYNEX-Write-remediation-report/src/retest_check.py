#!/usr/bin/env python3
"""Retest helper: check a POST-FIX event log against the remediation plan.

For every remediation action, look for events in the post-fix log that still match
the same finding rule. CLOSED = no matches; OPEN = matches remain (listed).
If the post-fix log has no valid records, nothing is reported CLOSED: status is NOT RETESTED.

Usage:
  python src/retest_check.py --plan output/remediation_plan.csv --post-fix input/synthetic_post_fix_example.csv --out-dir output
Exit codes: 0 = ran, 2 = unusable input.
"""
import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rules import REQUIRED_LOG, find, validate_log_rows  # noqa: E402

PLAN_REQUIRED = ["remediation_id", "priority", "rule_id", "event_ids"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True)
    ap.add_argument("--post-fix", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for label, p in (("plan", a.plan), ("post-fix log", a.post_fix)):
        if not Path(p).is_file():
            print(f"ERROR: {label} file not found: {p}")
            return 2
    with Path(a.plan).open(newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        miss = [c for c in PLAN_REQUIRED if c not in (rd.fieldnames or [])]
        if miss:
            print(f"ERROR: plan missing required column(s): {', '.join(miss)}")
            return 2
        plan = list(rd)
    with Path(a.post_fix).open(newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        miss = [c for c in REQUIRED_LOG if c not in (rd.fieldnames or [])]
        if miss:
            print(f"ERROR: post-fix log missing required column(s): {', '.join(miss)}")
            return 2
        rows = list(rd)

    valid, rejected = validate_log_rows(rows)
    print(f"Post-fix log: {a.post_fix}  rows read: {len(rows)}  valid: {len(valid)}  rejected: {len(rejected)}")
    matches = {}
    for v in valid:
        rule = find(v)
        if rule and rule != "EXCLUDED_FP":
            matches.setdefault(rule, []).append(v["event_id"])

    res = []
    for p in plan:
        left = sorted(matches.get(p["rule_id"], []))
        if not valid:
            status, note = "NOT RETESTED", "post-fix log has no valid records; cannot show the issue is fixed"
        elif left:
            status, note = "OPEN", f"{len(left)} event(s) still match rule {p['rule_id']}"
        else:
            status, note = "CLOSED", f"no events match rule {p['rule_id']} in the post-fix log"
        res.append({"remediation_id": p["remediation_id"], "priority": p["priority"], "rule_id": p["rule_id"], "status": status,
                    "remaining_events": "; ".join(left) if left else "none", "previously_affected_events": p["event_ids"],
                    "evidence_note": note})
    with (out / "retest_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(res[0].keys()) if res else
                           ["remediation_id", "priority", "rule_id", "status", "remaining_events", "previously_affected_events", "evidence_note"])
        w.writeheader()
        w.writerows(res)
    for r in res:
        print(f"  {r['remediation_id']} {r['rule_id']}: {r['status']} (remaining: {r['remaining_events']})")
    print(f"Closed: {sum(r['status']=='CLOSED' for r in res)}  Open: {sum(r['status']=='OPEN' for r in res)}  "
          f"Not retested: {sum(r['status']=='NOT RETESTED' for r in res)}")
    if not valid:
        print("WARNING: no valid post-fix records; nothing reported as CLOSED.")
    print(f"Wrote {out/'retest_results.csv'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
