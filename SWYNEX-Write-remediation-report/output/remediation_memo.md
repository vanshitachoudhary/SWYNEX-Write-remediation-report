# Remediation Memo

**To:** Practice lab owner (fictional)  
**From:** Vanshita Choudhary, Cyber Security Intern, SWYNEX Technologies  
**Date:** 12 December 2026  
**Subject:** Prioritised defensive remediation and retest evidence, Authorized practice lab audit (simulated)

_All data is fictional practice data reviewed offline. Priorities come from documented rules; timeframes are suggestions to adjust to local policy._

## 1. Summary

The Task 3 review produced 11 findings across 3 assets. They group into 5 remediation actions (2 priority P1, 3 lower priority). Start with LAB-02, which carries the highest risk score (12). Each action has a success criterion and the evidence needed to prove it is fixed.

## 2. Prioritised actions

| ID | Priority | Issue | Assets | Findings | Timeframe |
|---|---|---|---|---|---|
| R-01 | P1 | High-severity configuration changes were allowed | LAB-02 | 1 | within 7 days (suggested) |
| R-02 | P1 | High-severity activity was allowed | LAB-02 | 1 | within 7 days (suggested) |
| R-03 | P2 | High-severity alerts left unresolved in review | LAB-01; LAB-02; LAB-03 | 6 | within 30 days (suggested) |
| R-04 | P2 | Access denied events were allowed (control inconsistency) | LAB-01; LAB-02 | 2 | within 30 days (suggested) |
| R-05 | P2 | Medium-severity configuration changes allowed without review | LAB-03 | 1 | within 30 days (suggested) |

## 3. Action details and retest evidence

### R-01 (P1): High-severity configuration changes were allowed

- **Affected assets:** LAB-02
- **Findings / events:** F-002 / EVENT-0022
- **Recommended action:** Enforce change control: require approval and deny-by-default for high-severity configuration changes, and alert on unapproved changes.
- **Owner:** NOT ASSIGNED (no owner in supplied data)
- **Success criterion:** No high-severity configuration_change event has decision=allow (it is review or deny until approved).
- **Retest evidence to collect:** (1) Approval or ticket reference for each high-severity change after the fix; (2) post-fix log excerpt showing the change type now deny or review; (3) retest run showing no D2 matches.
- **Retest method:** Rerun src/retest_check.py on the post-fix log; expected: no D2 matches.

### R-02 (P1): High-severity activity was allowed

- **Affected assets:** LAB-02
- **Findings / events:** F-001 / EVENT-0004
- **Recommended action:** Add a step-up control for high-severity activity (for example review, MFA or lockout) instead of allowing it outright.
- **Owner:** NOT ASSIGNED (no owner in supplied data)
- **Success criterion:** No high-severity event (other than configuration changes) has decision=allow.
- **Retest evidence to collect:** (1) Description or screenshot of the step-up control in the lab; (2) post-fix log excerpt showing the activity now review or deny; (3) retest run showing no D4 matches.
- **Retest method:** Rerun src/retest_check.py on the post-fix log; expected: no D4 matches.

### R-03 (P2): High-severity alerts left unresolved in review

- **Affected assets:** LAB-01; LAB-02; LAB-03
- **Findings / events:** F-003; F-004; F-007; F-008; F-010; F-011 / EVENT-0008; EVENT-0012; EVENT-0013; EVENT-0014; EVENT-0017; EVENT-0020
- **Recommended action:** Set a triage deadline (SLA) for high-severity alerts and clear the review backlog, recording a final decision and reason for each.
- **Owner:** NOT ASSIGNED (no owner in supplied data)
- **Success criterion:** No high-severity event remains at decision=review.
- **Retest evidence to collect:** (1) Triage record with final decision and reason for each cleared alert; (2) post-fix log showing no high-severity event left in review; (3) retest run showing no D5 matches.
- **Retest method:** Rerun src/retest_check.py on the post-fix log; expected: no D5 matches.

### R-04 (P2): Access denied events were allowed (control inconsistency)

- **Affected assets:** LAB-01; LAB-02
- **Findings / events:** F-005; F-006 / EVENT-0001; EVENT-0024
- **Recommended action:** Review access-control enforcement and decision logging so every access_denied event is enforced as a block; correct any rule or logging fault found.
- **Owner:** NOT ASSIGNED (no owner in supplied data)
- **Success criterion:** No access_denied event is recorded with decision=allow.
- **Retest evidence to collect:** (1) Reviewed access-control rule/log-pipeline notes for the asset; (2) post-fix log excerpt showing the same event type now recorded as deny; (3) retest run showing no D1 matches.
- **Retest method:** Rerun src/retest_check.py on the post-fix log; expected: no D1 matches.

### R-05 (P2): Medium-severity configuration changes allowed without review

- **Affected assets:** LAB-03
- **Findings / events:** F-009 / EVENT-0007
- **Recommended action:** Require a ticket or review step for every configuration change, including medium severity, and keep a change log.
- **Owner:** NOT ASSIGNED (no owner in supplied data)
- **Success criterion:** No medium-severity configuration_change event has decision=allow.
- **Retest evidence to collect:** (1) Change-log entry or ticket per change after the fix; (2) post-fix log excerpt showing review or deny; (3) retest run showing no D3 matches.
- **Retest method:** Rerun src/retest_check.py on the post-fix log; expected: no D3 matches.

## 4. Suggested order by asset

| Order | Asset | Findings | Risk score | Actions |
|---|---|---|---|---|
| 1 | LAB-02 | 5 | 12 | R-01; R-02; R-03; R-04 |
| 2 | LAB-01 | 3 | 6 | R-03; R-04 |
| 3 | LAB-03 | 3 | 6 | R-03; R-05 |

## 5. Retest status

All 11 findings are listed in `retest_plan.csv` with status **NOT YET RETESTED**. Nothing is marked fixed until post-fix evidence exists; `src/retest_check.py` shows how a post-fix log would be checked.

## 6. Limitations

- Priorities and timeframes are rule-based suggestions, not a formal risk assessment.
- The supplied data has no owners, timestamps or real configuration settings, so owners are unassigned and effort cannot be estimated.
- A clean retest of the log shows the pattern is gone in that log, not that the lab is secure.
