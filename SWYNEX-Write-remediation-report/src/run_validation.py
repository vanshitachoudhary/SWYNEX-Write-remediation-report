#!/usr/bin/env python3
"""Run validation cases for build_remediation.py and retest_check.py ->
validation/validation-results.csv. pass_fail is computed from observed output.
Test inputs in validation/test-inputs/ are SYNTHETIC and created by this script."""
import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TI, EV = ROOT / "validation/test-inputs", ROOT / "validation/evidence"
FND = "input/defensive_findings_task3.csv"
LOG = "input/practice-data.csv"
FH = "finding_id,rule_id,finding_severity,asset,event_id,service,event_type,event_severity,decision\n"
LH = "event_id,asset,service,severity,event_type,decision\n"
TI.mkdir(parents=True, exist_ok=True)
EV.mkdir(parents=True, exist_ok=True)


def rd(rel):
    f = ROOT / rel
    return list(csv.DictReader(f.open())) if f.exists() else []


def logit(tid, p, label):
    (EV / f"{tid}.log").write_text(f"$ {label}\nexit code: {p.returncode}\n--- stdout ---\n{p.stdout}--- stderr ---\n{p.stderr}")
    return f"validation/evidence/{tid}.log"


def build(tid, findings=FND, practice=LOG):
    out = f"validation/test-output/{tid}"
    cmd = [sys.executable, "src/build_remediation.py", "--out-dir", out]
    if findings:
        cmd += ["--findings", findings]
    if practice:
        cmd += ["--practice-data", practice]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    ev = logit(tid, p, "build_remediation.py " + " ".join(cmd[2:]))
    return p, rd(f"{out}/remediation_plan.csv"), rd(f"{out}/retest_plan.csv"), rd(f"{out}/asset_sequence.csv"), rd(f"{out}/rejected_findings.csv"), ev


def retest(tid, plan, post):
    out = f"validation/test-output/{tid}"
    cmd = [sys.executable, "src/retest_check.py", "--plan", plan, "--post-fix", post, "--out-dir", out]
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    ev = logit(tid, p, "retest_check.py " + " ".join(cmd[2:]))
    return p, rd(f"{out}/retest_results.csv"), ev


def synth(name, body):
    f = TI / name
    f.write_text(body)
    return f.relative_to(ROOT).as_posix()


res = []

# T01 normal. Expected values come from an INDEPENDENT awk count (validation/evidence/T01_independent_count.txt)
p, plan, rt, seq, rej, ev = build("T01")
got = [(r["remediation_id"], r["priority"], r["rule_id"]) for r in plan]
want = [("R-01", "P1", "D2"), ("R-02", "P1", "D4"), ("R-03", "P2", "D5"), ("R-04", "P2", "D1"), ("R-05", "P2", "D3")]
order = [s["asset_id"] for s in seq]
ok = (p.returncode == 0 and got == want and len(rt) == 11 and order == ["LAB-02", "LAB-01", "LAB-03"] and not rej
      and all(r["status"] == "NOT YET RETESTED" for r in rt) and (ROOT / "validation/test-output/T01/remediation_memo.md").exists())
res.append(("T01", "Normal input (Task 3 findings + practice data)",
            "exit 0; 5 actions in order D2(P1), D4(P1), D5(P2), D1(P2), D3(P2); 11 retest rows all 'NOT YET RETESTED'; asset order LAB-02, LAB-01, LAB-03; 0 rejected; memo written",
            f"exit {p.returncode}; actions={[g[2] + '/' + g[1] for g in got]}; {len(rt)} retest rows; statuses={sorted({r['status'] for r in rt})}; asset order={order}; {len(rej)} rejected",
            ok, ev))
t01_plan = "validation/test-output/T01/remediation_plan.csv"

# T02 empty findings
p, plan, rt, seq, rej, ev = build("T02", findings=synth("T02_empty_findings.csv", FH), practice=None)
ok = p.returncode == 0 and not plan and not rt and "WARNING" in p.stdout
res.append(("T02", "Missing or empty input (header-only findings file)", "exit 0, no crash; 0 actions; 0 retest rows; warning printed",
            f"exit {p.returncode}; {len(plan)} actions; {len(rt)} retest rows; warning printed: {'WARNING' in p.stdout}", ok, ev))

# T02b blank value
p, plan, rt, seq, rej, ev = build("T02b", findings=synth("T02b_blank_asset.csv",
    FH + "F-901,D2,high,LAB-02,EVENT-0022,Repair,configuration_change,high,allow\nF-902,D4,high,,EVENT-0004,Repair,login,high,allow\n"), practice=None)
ok = [r["finding_id"] for r in rej] == ["F-902"] and "empty asset" in rej[0]["reason"] and [r["rule_id"] for r in plan] == ["D2"]
res.append(("T02b", "Missing value inside a findings row (blank asset)", "blank not filled in; F-902 rejected ('empty asset'); F-901 still planned",
            f"rejected={[(r['finding_id'], r['reason']) for r in rej]}; actions={[r['rule_id'] for r in plan]}", ok, ev))

# T03 constraint violation: severity
p, plan, rt, seq, rej, ev = build("T03", findings=synth("T03_invalid_severity.csv",
    FH + "F-901,D2,high,LAB-02,EVENT-0022,Repair,configuration_change,high,allow\nF-902,D4,critical,LAB-02,EVENT-0004,Repair,login,high,allow\n"), practice=None)
ok = [r["finding_id"] for r in rej] == ["F-902"] and "finding_severity" in rej[0]["reason"] and [r["rule_id"] for r in plan] == ["D2"]
res.append(("T03", "Constraint violation (finding_severity 'critical')", "F-902 rejected with severity reason; not planned; F-901 planned",
            f"rejected={[(r['finding_id'], r['reason']) for r in rej]}; actions={[r['rule_id'] for r in plan]}", ok, ev))

# T04 cross-check with practice data
p, plan, rt, seq, rej, ev = build("T04", findings=synth("T04_crosscheck.csv",
    FH + "F-901,D2,high,LAB-02,EVENT-0022,Repair,configuration_change,high,allow\n"
         "F-902,D2,high,LAB-02,EVENT-9999,Repair,configuration_change,high,allow\n"
         "F-903,D2,high,LAB-01,EVENT-0022,Repair,configuration_change,high,allow\n"))
reasons = {r["finding_id"]: r["reason"] for r in rej}
ok = (set(reasons) == {"F-902", "F-903"} and "not found" in reasons["F-902"] and "does not match" in reasons["F-903"]
      and len(plan) == 1 and plan[0]["finding_ids"] == "F-901")
res.append(("T04", "Constraint violation (finding does not match practice data)",
            "F-902 rejected (event not in practice data); F-903 rejected (asset mismatch for EVENT-0022); F-901 kept",
            f"rejected={reasons}; planned findings={[r['finding_ids'] for r in plan]}", ok, ev))

# T05 priority tier before volume
p, plan, rt, seq, rej, ev = build("T05", findings=synth("T05_priority.csv",
    FH + "F-901,D5,medium,LAB-01,EVENT-9501,Repair,login,high,review\nF-902,D5,medium,LAB-01,EVENT-9502,Repair,login,high,review\n"
         "F-903,D5,medium,LAB-01,EVENT-9503,Repair,login,high,review\nF-904,D2,high,LAB-01,EVENT-9504,Repair,configuration_change,high,allow\n"), practice=None)
got = [(r["rule_id"], r["priority"], r["risk_weight"]) for r in plan]
ok = got == [("D2", "P1", "3"), ("D5", "P2", "6")]
res.append(("T05", "Prioritisation (high-severity tier ranks above a bigger medium group)",
            "D2 (1 high finding, weight 3) ranks P1 ahead of D5 (3 medium findings, weight 6) which is P2", f"order={got}", ok, ev))

# T06 duplicate finding_id
p, plan, rt, seq, rej, ev = build("T06", findings=synth("T06_duplicate_finding_id.csv",
    FH + "F-901,D2,high,LAB-02,EVENT-0022,Repair,configuration_change,high,allow\nF-901,D2,high,LAB-02,EVENT-0022,Repair,configuration_change,high,allow\n"), practice=None)
ok = len(rej) == 1 and "duplicate" in rej[0]["reason"] and plan and plan[0]["finding_count"] == "1"
res.append(("T06", "Duplicate finding_id", "second F-901 rejected as duplicate; D2 action counts 1 finding (no double counting)",
            f"rejected={[r['reason'] for r in rej]}; finding_count={[r['finding_count'] for r in plan]}", bool(ok), ev))

# T07 missing column
p, plan, rt, seq, rej, ev = build("T07", findings=synth("T07_missing_column.csv",
    "finding_id,rule_id,finding_severity,asset\nF-901,D2,high,LAB-02\n"), practice=None)
ok = p.returncode == 2 and "event_id" in p.stdout and not plan
res.append(("T07", "Required column missing (event_id)", "exit 2 with 'missing required column(s): event_id'; no plan produced",
            f"exit {p.returncode}; message: {p.stdout.strip()}", ok, ev))

# T08 findings file missing -> reconstruct from practice data
p, plan, rt, seq, rej, ev = build("T08", findings="input/does_not_exist.csv", practice=LOG)
ok = p.returncode == 0 and "reconstructed" in p.stdout and [r["rule_id"] for r in plan] == ["D2", "D4", "D5", "D1", "D3"] and len(rt) == 11
res.append(("T08", "Task 3 findings unavailable (reconstruct from supplied practice data)",
            "exit 0; message says reconstructed; same 5 actions and 11 retest rows as T01",
            f"exit {p.returncode}; reconstructed note: {'reconstructed' in p.stdout}; actions={[r['rule_id'] for r in plan]}; {len(rt)} retest rows", ok, ev))

# T09 retest on SYNTHETIC post-fix log (decisions for EVENT-0001/0004/0022/0024 changed to deny)
p, rr, ev = retest("T09", t01_plan, "input/synthetic_post_fix_example.csv")
st = {r["rule_id"]: (r["status"], r["remaining_events"]) for r in rr}
ok = (p.returncode == 0 and st.get("D2", ("",))[0] == "CLOSED" and st.get("D4", ("",))[0] == "CLOSED" and st.get("D1", ("",))[0] == "CLOSED"
      and st.get("D3") == ("OPEN", "EVENT-0007")
      and st.get("D5") == ("OPEN", "EVENT-0008; EVENT-0012; EVENT-0013; EVENT-0014; EVENT-0017; EVENT-0020"))
res.append(("T09", "Retest on synthetic post-fix log (partial fix)",
            "D2, D4, D1 CLOSED; D3 OPEN (EVENT-0007); D5 OPEN (6 events still in review)", f"{st}", ok, ev))

# T10 retest on the ORIGINAL (unfixed) log: everything must stay OPEN
p, rr, ev = retest("T10", t01_plan, LOG)
ok = p.returncode == 0 and len(rr) == 5 and all(r["status"] == "OPEN" for r in rr)
res.append(("T10", "Retest on the original unfixed log (sanity check)", "all 5 actions OPEN (nothing is reported fixed when it is not)",
            f"statuses={[(r['rule_id'], r['status']) for r in rr]}", ok, ev))

# T11 retest with empty post-fix log must not report CLOSED
p, rr, ev = retest("T11", t01_plan, synth("T11_empty_post_fix.csv", LH))
ok = p.returncode == 0 and len(rr) == 5 and all(r["status"] == "NOT RETESTED" for r in rr) and "WARNING" in p.stdout
res.append(("T11", "Retest with empty post-fix log", "exit 0; all 5 actions 'NOT RETESTED' (never CLOSED); warning printed",
            f"exit {p.returncode}; statuses={sorted({r['status'] for r in rr})}; warning: {'WARNING' in p.stdout}", ok, ev))

with (ROOT / "validation/validation-results.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["test_id", "test_case", "expected", "observed", "pass_fail", "evidence"])
    for t in res:
        w.writerow([t[0], t[1], t[2], t[3], "PASS" if t[4] else "FAIL", t[5]])
for t in res:
    print("PASS" if t[4] else "FAIL", t[0], t[1])
sys.exit(0 if all(t[4] for t in res) else 1)
