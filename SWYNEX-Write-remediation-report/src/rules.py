"""Shared definitions (same finding rules as Task 3) used by build_remediation.py and retest_check.py."""
import re

REQUIRED_LOG = ["event_id", "asset", "service", "severity", "event_type", "decision"]
EVENT_PATTERN = re.compile(r"^EVENT-\d{4}$")
ASSET_PATTERN = re.compile(r"^LAB-\d{2}$")
SEVERITIES = {"low", "medium", "high"}
DECISIONS = {"allow", "deny", "review"}
SEV_RANK = {"high": 0, "medium": 1, "low": 2}
SEV_WEIGHT = {"high": 3, "medium": 2, "low": 1}

# rule_id: (issue, finding severity, recommended defensive action, success criterion, retest evidence to collect)
RULE_INFO = {
    "D1": ("Access denied events were allowed (control inconsistency)", "medium",
           "Review access-control enforcement and decision logging so every access_denied event is enforced as a block; correct any rule or logging fault found.",
           "No access_denied event is recorded with decision=allow.",
           "(1) Reviewed access-control rule/log-pipeline notes for the asset; (2) post-fix log excerpt showing the same event type now recorded as deny; (3) retest run showing no D1 matches."),
    "D2": ("High-severity configuration changes were allowed", "high",
           "Enforce change control: require approval and deny-by-default for high-severity configuration changes, and alert on unapproved changes.",
           "No high-severity configuration_change event has decision=allow (it is review or deny until approved).",
           "(1) Approval or ticket reference for each high-severity change after the fix; (2) post-fix log excerpt showing the change type now deny or review; (3) retest run showing no D2 matches."),
    "D3": ("Medium-severity configuration changes allowed without review", "medium",
           "Require a ticket or review step for every configuration change, including medium severity, and keep a change log.",
           "No medium-severity configuration_change event has decision=allow.",
           "(1) Change-log entry or ticket per change after the fix; (2) post-fix log excerpt showing review or deny; (3) retest run showing no D3 matches."),
    "D4": ("High-severity activity was allowed", "high",
           "Add a step-up control for high-severity activity (for example review, MFA or lockout) instead of allowing it outright.",
           "No high-severity event (other than configuration changes) has decision=allow.",
           "(1) Description or screenshot of the step-up control in the lab; (2) post-fix log excerpt showing the activity now review or deny; (3) retest run showing no D4 matches."),
    "D5": ("High-severity alerts left unresolved in review", "medium",
           "Set a triage deadline (SLA) for high-severity alerts and clear the review backlog, recording a final decision and reason for each.",
           "No high-severity event remains at decision=review.",
           "(1) Triage record with final decision and reason for each cleared alert; (2) post-fix log showing no high-severity event left in review; (3) retest run showing no D5 matches."),
}


def find(r):
    """Same logic as Task 3. Returns rule id, 'EXCLUDED_FP' or None."""
    s, d, t = r["severity"], r["decision"], r["event_type"]
    if t == "access_denied" and d == "allow":
        return "D1"
    if s == "low" and d == "allow":
        return "EXCLUDED_FP"
    if s == "high" and d == "allow":
        return "D2" if t == "configuration_change" else "D4"
    if s == "medium" and d == "allow" and t == "configuration_change":
        return "D3"
    if s == "high" and d == "review":
        return "D5"
    return None


def validate_log_rows(rows):
    """Validate event-log rows. Returns (valid rows, rejected rows). Never fills in missing values."""
    seen, valid, rejected = set(), [], []
    for ln, r in enumerate(rows, start=2):
        why = [f"empty {c}" for c in REQUIRED_LOG if (r.get(c) or "").strip() == ""]
        if not why:
            v = {c: r[c].strip() for c in REQUIRED_LOG}
            if not EVENT_PATTERN.match(v["event_id"]):
                why.append("event_id does not match EVENT-NNNN")
            if not ASSET_PATTERN.match(v["asset"]):
                why.append("asset does not match LAB-NN")
            if v["severity"] not in SEVERITIES:
                why.append("severity not in {low, medium, high}")
            if v["decision"] not in DECISIONS:
                why.append("decision not in {allow, deny, review}")
            if v["event_id"] in seen:
                why.append("duplicate event_id")
        if why:
            rejected.append({"line": ln, **{c: r.get(c, "") for c in REQUIRED_LOG}, "reason": "; ".join(why)})
        else:
            seen.add(v["event_id"])
            valid.append(v)
    return valid, rejected
