# SWYNEX Task 4: Write Remediation Report

**Project:** Authorized practice lab audit (simulated) | **Program:** SWYNEX Cyber Security Internship
**Author:** Vanshita Choudhary

> All data is **fictional/synthetic**, supplied by SWYNEX. This is a **local, offline, read-only** analysis of CSV files: no network access, no scanning, no exploitation, no real systems, accounts or credentials.

## What this does
Turns the 11 defensive findings from Task 3 into a **prioritised remediation plan**, defines the **retest evidence** needed to prove each fix, and writes a **remediation memo** (the main deliverable). A small retest helper shows how a post-fix log would be checked.

## Deliverable
**`output/remediation_memo.md`**: summary, prioritised actions, per-action detail (recommended action, success criterion, retest evidence, retest method), asset order, retest status and limitations.
Supporting files: `remediation_plan.csv`, `retest_plan.csv` (one row per finding), `asset_sequence.csv`, `rejected_findings.csv`.

## Workflow (original to output)
```
input/defensive_findings_task3.csv  (Task 3 output = baseline findings)
input/practice-data.csv             (original records, used to cross-check each finding)
        |
        v   src/build_remediation.py   (validate + cross-check -> group by rule -> prioritise -> retest plan -> memo)
        |
        +--> output/remediation_memo.md        <- main deliverable
        +--> output/remediation_plan.csv       (5 prioritised actions)
        +--> output/retest_plan.csv            (11 findings, evidence to collect, status NOT YET RETESTED)
        +--> output/asset_sequence.csv         (which asset to fix first)
        +--> output/rejected_findings.csv      (rows that failed a check, with reason)

input/synthetic_post_fix_example.csv  (SYNTHETIC post-fix log, clearly labelled)
        |
        v   src/retest_check.py   (re-apply the finding rules to the post-fix log)
        +--> output/retest_results_synthetic_example.csv
```

## Prioritisation rules
1. One remediation action per finding rule (D1 to D5).
2. **Tier:** P1 if the group contains a high-severity finding, P2 if medium only, P3 if low only.
3. Inside a tier: higher risk weight first (high=3, medium=2, low=1, summed), then rule ID. So a single high-severity issue outranks a larger group of medium ones.
4. Assets are ordered by summed finding weight (ties by asset ID).
5. Suggested timeframes (P1 within 7 days, P2 within 30 days) are suggestions to adjust to local policy.

## Result (supplied data)
| ID | Priority | Issue | Assets | Findings |
|---|---|---|---|---|
| R-01 | P1 | High-severity configuration changes were allowed | LAB-02 | 1 |
| R-02 | P1 | High-severity activity was allowed | LAB-02 | 1 |
| R-03 | P2 | High-severity alerts left unresolved in review | LAB-01, LAB-02, LAB-03 | 6 |
| R-04 | P2 | Access denied events were allowed | LAB-01, LAB-02 | 2 |
| R-05 | P2 | Medium-severity configuration changes allowed without review | LAB-03 | 1 |

Asset order: LAB-02 (score 12), then LAB-01 (6), then LAB-03 (6).

## Retest evidence
Each action lists a success criterion and the evidence to collect (for example approval records, a post-fix log excerpt, and a retest run). **All 11 findings are marked `NOT YET RETESTED`**, because no real post-fix evidence exists. Nothing is marked fixed without evidence.

`retest_check.py` demonstrates the method on a **synthetic** post-fix log in which four decisions (EVENT-0001, 0004, 0022, 0024) were changed to `deny` to simulate fixes (see `validation/evidence/synthetic_post_fix_changes.txt`). Result: R-01, R-02 and R-04 CLOSED; R-03 and R-05 OPEN, with the remaining events listed. This is an illustration, not a real result.

## How to reproduce
Python 3.8+, no extra packages.
```bash
python3 src/build_remediation.py --findings input/defensive_findings_task3.csv --practice-data input/practice-data.csv --out-dir output
python3 src/retest_check.py --plan output/remediation_plan.csv --post-fix input/synthetic_post_fix_example.csv --out-dir output
python3 src/run_validation.py     # runs all validation cases, rewrites validation/validation-results.csv
```
(On Windows use `python` or `py` instead of `python3`. `retest_check.py` writes `retest_results.csv`; the copy in `output/` was renamed `retest_results_synthetic_example.csv`.)

## Assumptions and decisions
1. Task 3's findings are the baseline. If the findings file is missing, they are reconstructed from `practice-data.csv` using the same rules (learning guide step 3).
2. Each finding must match the practice data (event exists, same asset). Mismatches are rejected, not corrected.
3. Owners are **not assigned**: the supplied data has no owner field, so none is invented.
4. Recommendations and success criteria are generic defensive best practice for a fictional lab.
5. Empty values are never filled in; invalid rows are rejected with a reason. Duplicate IDs are rejected.
6. An empty or invalid post-fix log is reported as `NOT RETESTED`, never `CLOSED`.

## Validation
Twelve cases in `validation/validation-results.csv` (expected / observed / pass_fail / evidence), all PASS. `pass_fail` is computed by `src/run_validation.py` from observed output. Evidence logs are in `validation/evidence/`; synthetic test inputs (labelled as such) are in `validation/test-inputs/`.

| ID | Case | Result |
|---|---|---|
| T01 | Normal input (Task 3 findings + practice data) | PASS |
| T02 | Empty input (header-only findings) | PASS |
| T02b | Blank value in a findings row | PASS |
| T03 | Constraint violation: severity "critical" | PASS |
| T04 | Constraint violation: finding does not match practice data | PASS |
| T05 | Prioritisation: high tier outranks bigger medium group | PASS |
| T06 | Duplicate finding_id | PASS |
| T07 | Required column missing | PASS |
| T08 | Task 3 findings unavailable (reconstruct) | PASS |
| T09 | Retest on synthetic post-fix log (partial fix) | PASS |
| T10 | Retest on the unfixed log (all stay OPEN) | PASS |
| T11 | Retest with empty post-fix log (NOT RETESTED) | PASS |

T01's expected priorities come from an **independent awk count** (`validation/evidence/T01_independent_count.txt`), not from the scripts being tested.

## Limitations
- Priorities and timeframes are rule-based suggestions, not a formal risk assessment (no CVSS, no business impact data).
- The data has no owners, timestamps or real configuration settings, so effort and responsibility cannot be estimated.
- A clean retest of a log shows the pattern is gone in that log, not that the lab is secure.
- The post-fix example is synthetic and only demonstrates the method.
- Validation covers the cases listed, not every possible malformed input.

## Files
`input/` original data, dictionary, Task 3 baseline, synthetic post-fix example | `src/` code | `output/` memo and plans | `validation/` results, evidence, synthetic test inputs
