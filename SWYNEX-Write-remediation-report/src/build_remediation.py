#!/usr/bin/env python3
"""Task 4: turn Task 3 defensive findings into a PRIORITISED remediation plan,
a retest plan (evidence to collect), and a remediation memo.

Offline and read-only: reads local CSV files, writes local files. No scanning, no exploitation.

Usage:
  python src/build_remediation.py --findings input/defensive_findings_task3.csv \
      --practice-data input/practice-data.csv --out-dir output

Prioritisation (documented in README):
  * Findings are grouped by rule (one remediation action per rule).
  * Tier: P1 if the group has any high-severity finding, P2 if medium only, P3 if low only.
  * Inside a tier: higher risk weight first (high=3, medium=2, low=1, summed), then rule id.
  * Assets are sequenced by summed finding weight (ties by asset id).
Exit codes: 0 = ran, 2 = unusable input.
"""
import argparse
import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rules import (ASSET_PATTERN, EVENT_PATTERN, RULE_INFO, SEV_RANK, SEV_WEIGHT, SEVERITIES,  # noqa: E402
                   REQUIRED_LOG, find, validate_log_rows)

FREQ_REQUIRED = ["finding_id", "rule_id", "finding_severity", "asset", "event_id"]
TIMEFRAME = {"P1": "within 7 days (suggested)", "P2": "within 30 days (suggested)", "P3": "next planned review (suggested)"}
OWNER = "NOT ASSIGNED (no owner in supplied data)"
MEMO_DATE = "12 December 2026"


def read_csv(path):
    with Path(path).open(newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        return list(rd.fieldnames or []), list(rd)


def reconstruct_findings(log_rows):
    """Learning guide step 3: rebuild a small baseline of findings from the supplied log."""
    valid, _ = validate_log_rows(log_rows)
    out = []
    for v in valid:
        rule = find(v)
        if rule and rule != "EXCLUDED_FP":
            out.append({"rule_id": rule, "finding_severity": RULE_INFO[rule][1], "asset": v["asset"], "event_id": v["event_id"],
                        "service": v["service"], "event_type": v["event_type"], "event_severity": v["severity"], "decision": v["decision"]})
    out.sort(key=lambda f: (SEV_RANK[f["finding_severity"]], f["asset"], f["event_id"]))
    for i, f in enumerate(out, start=1):
        f["finding_id"] = f"F-{i:03d}"
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default=None)
    ap.add_argument("--practice-data", default=None)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    log_rows = []
    if a.practice_data:
        if not Path(a.practice_data).is_file():
            print(f"ERROR: practice data file not found: {a.practice_data}")
            return 2
        cols, log_rows = read_csv(a.practice_data)
        miss = [c for c in REQUIRED_LOG if c not in cols]
        if miss:
            print(f"ERROR: practice data missing required column(s): {', '.join(miss)}")
            return 2
    log_index = {(r.get("event_id") or "").strip(): (r.get("asset") or "").strip() for r in log_rows}

    reconstructed = False
    if a.findings and Path(a.findings).is_file():
        cols, rows = read_csv(a.findings)
        miss = [c for c in FREQ_REQUIRED if c not in cols]
        if miss:
            print(f"ERROR: findings file missing required column(s): {', '.join(miss)}")
            return 2
        print(f"Findings: {a.findings}  rows read: {len(rows)}")
    elif log_rows:
        rows = reconstruct_findings(log_rows)
        reconstructed = True
        print("Findings: baseline findings file not found; reconstructed from supplied practice data")
    else:
        print("ERROR: no findings file and no practice data to reconstruct from")
        return 2

    seen, valid, rejected = set(), [], []
    for ln, r in enumerate(rows, start=2):
        why = [f"empty {c}" for c in FREQ_REQUIRED if (r.get(c) or "").strip() == ""]
        if not why:
            v = {k: (r.get(k) or "").strip() for k in
                 ["finding_id", "rule_id", "finding_severity", "asset", "event_id", "service", "event_type", "event_severity", "decision"]}
            if v["rule_id"] not in RULE_INFO:
                why.append("rule_id not a known rule (D1-D5)")
            if v["finding_severity"] not in SEVERITIES:
                why.append("finding_severity not in {low, medium, high}")
            if not ASSET_PATTERN.match(v["asset"]):
                why.append("asset does not match LAB-NN")
            if not EVENT_PATTERN.match(v["event_id"]):
                why.append("event_id does not match EVENT-NNNN")
            if v["finding_id"] in seen:
                why.append("duplicate finding_id")
            if log_index and not why:
                if v["event_id"] not in log_index:
                    why.append("event_id not found in practice data")
                elif log_index[v["event_id"]] != v["asset"]:
                    why.append("asset does not match practice data for this event")
        if why:
            rejected.append({"line": ln, **{c: r.get(c, "") for c in FREQ_REQUIRED}, "reason": "; ".join(why)})
        else:
            seen.add(v["finding_id"])
            valid.append(v)

    # group by rule -> remediation actions
    groups = defaultdict(list)
    for f in valid:
        groups[f["rule_id"]].append(f)
    acts = []
    for rule, fs in groups.items():
        top = min((f["finding_severity"] for f in fs), key=lambda s: SEV_RANK[s])
        tier = {"high": "P1", "medium": "P2", "low": "P3"}[top]
        acts.append({"rule_id": rule, "tier": tier, "weight": sum(SEV_WEIGHT[f["finding_severity"]] for f in fs), "top": top, "fs": fs})
    acts.sort(key=lambda x: (x["tier"], -x["weight"], x["rule_id"]))

    plan = []
    for i, x in enumerate(acts, start=1):
        info = RULE_INFO[x["rule_id"]]
        fs = sorted(x["fs"], key=lambda f: f["finding_id"])
        plan.append({
            "remediation_id": f"R-{i:02d}", "priority": x["tier"], "rule_id": x["rule_id"], "issue": info[0],
            "affected_assets": "; ".join(sorted({f["asset"] for f in fs})),
            "finding_ids": "; ".join(f["finding_id"] for f in fs),
            "event_ids": "; ".join(sorted(f["event_id"] for f in fs)),
            "finding_count": len(fs), "highest_severity": x["top"], "risk_weight": x["weight"],
            "recommended_action": info[2], "suggested_timeframe": TIMEFRAME[x["tier"]], "owner": OWNER,
            "success_criterion": info[3], "retest_evidence": info[4],
            "retest_method": f"Rerun src/retest_check.py on the post-fix log; expected: no {x['rule_id']} matches.",
        })
    rid = {p["rule_id"]: p["remediation_id"] for p in plan}

    retest = []
    for f in sorted(valid, key=lambda f: (rid[f["rule_id"]], f["finding_id"])):
        info = RULE_INFO[f["rule_id"]]
        retest.append({
            "remediation_id": rid[f["rule_id"]], "finding_id": f["finding_id"], "asset": f["asset"], "event_id": f["event_id"],
            "retest_check": f"Look for the same activity as {f['event_id']} on {f['asset']} "
                            f"({f['event_type'] or 'n/a'}, service {f['service'] or 'n/a'}) in the post-fix log.",
            "expected_post_fix_result": info[3], "evidence_to_collect": info[4],
            "status": "NOT YET RETESTED",
        })

    by_asset = defaultdict(list)
    for f in valid:
        by_asset[f["asset"]].append(f)
    seq = []
    for asset, fs in by_asset.items():
        seq.append({"asset_id": asset, "findings": len(fs), "risk_score": sum(SEV_WEIGHT[f["finding_severity"]] for f in fs),
                    "remediation_ids": "; ".join(sorted({rid[f["rule_id"]] for f in fs}))})
    seq.sort(key=lambda s: (-s["risk_score"], s["asset_id"]))
    for n, s in enumerate(seq, start=1):
        s["order"] = n

    def write(name, cols, data):
        with (out / name).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(data)

    PC = ["remediation_id", "priority", "rule_id", "issue", "affected_assets", "finding_ids", "event_ids", "finding_count",
          "highest_severity", "risk_weight", "recommended_action", "suggested_timeframe", "owner", "success_criterion",
          "retest_evidence", "retest_method"]
    RC = ["remediation_id", "finding_id", "asset", "event_id", "retest_check", "expected_post_fix_result", "evidence_to_collect", "status"]
    write("remediation_plan.csv", PC, plan)
    write("retest_plan.csv", RC, retest)
    write("asset_sequence.csv", ["order", "asset_id", "findings", "risk_score", "remediation_ids"], seq)
    write("rejected_findings.csv", ["line"] + FREQ_REQUIRED + ["reason"], rejected)

    # memo
    L = ["# Remediation Memo", "",
         "**To:** Practice lab owner (fictional)  ", "**From:** Vanshita Choudhary, Cyber Security Intern, SWYNEX Technologies  ",
         f"**Date:** {MEMO_DATE}  ", "**Subject:** Prioritised defensive remediation and retest evidence, Authorized practice lab audit (simulated)", "",
         "_All data is fictional practice data reviewed offline. Priorities come from documented rules; timeframes are suggestions to adjust to local policy._", ""]
    if not valid:
        L += ["**WARNING: no valid findings, so there is nothing to remediate.**", ""]
    else:
        n1 = sum(1 for p in plan if p["priority"] == "P1")
        L += ["## 1. Summary", "",
              f"The Task 3 review produced {len(valid)} findings across {len(seq)} assets. They group into {len(plan)} remediation actions "
              f"({n1} priority P1, {len(plan) - n1} lower priority). Start with {seq[0]['asset_id']}, which carries the highest risk score "
              f"({seq[0]['risk_score']}). Each action has a success criterion and the evidence needed to prove it is fixed.", "",
              "## 2. Prioritised actions", "",
              "| ID | Priority | Issue | Assets | Findings | Timeframe |", "|---|---|---|---|---|---|"]
        for p in plan:
            L.append(f"| {p['remediation_id']} | {p['priority']} | {p['issue']} | {p['affected_assets']} | {p['finding_count']} | {p['suggested_timeframe']} |")
        L += ["", "## 3. Action details and retest evidence", ""]
        for p in plan:
            L += [f"### {p['remediation_id']} ({p['priority']}): {p['issue']}", "",
                  f"- **Affected assets:** {p['affected_assets']}",
                  f"- **Findings / events:** {p['finding_ids']} / {p['event_ids']}",
                  f"- **Recommended action:** {p['recommended_action']}",
                  f"- **Owner:** {p['owner']}",
                  f"- **Success criterion:** {p['success_criterion']}",
                  f"- **Retest evidence to collect:** {p['retest_evidence']}",
                  f"- **Retest method:** {p['retest_method']}", ""]
        L += ["## 4. Suggested order by asset", "", "| Order | Asset | Findings | Risk score | Actions |", "|---|---|---|---|---|"]
        for s in seq:
            L.append(f"| {s['order']} | {s['asset_id']} | {s['findings']} | {s['risk_score']} | {s['remediation_ids']} |")
        L += ["", "## 5. Retest status", "",
              f"All {len(retest)} findings are listed in `retest_plan.csv` with status **NOT YET RETESTED**. Nothing is marked fixed until "
              "post-fix evidence exists; `src/retest_check.py` shows how a post-fix log would be checked.", "",
              "## 6. Limitations", "",
              "- Priorities and timeframes are rule-based suggestions, not a formal risk assessment.",
              "- The supplied data has no owners, timestamps or real configuration settings, so owners are unassigned and effort cannot be estimated.",
              "- A clean retest of the log shows the pattern is gone in that log, not that the lab is secure."]
    (out / "remediation_memo.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    print(f"Valid findings: {len(valid)}  Rejected: {len(rejected)}  Remediation actions: {len(plan)}  Retest rows: {len(retest)}")
    for p in plan:
        print(f"  {p['remediation_id']} {p['priority']} {p['rule_id']} weight={p['risk_weight']} assets={p['affected_assets']}")
    print("Asset order:", [s["asset_id"] for s in seq])
    for r in rejected:
        print(f"  REJECTED line {r['line']} ({r['finding_id'] or 'no id'}): {r['reason']}")
    if not valid:
        print("WARNING: no valid findings; outputs are header-only.")
    print(f"Wrote outputs to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
