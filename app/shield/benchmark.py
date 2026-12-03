"""
PromptShield AI — Benchmark Comparison Engine (T19 / Decision D11)
Compares evaluation runs and application versions (e.g. vulnerable vs hardened).
Calculates metric deltas, test-by-test resolution/regression states, and OWASP posture changes.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime

from app.shield.db import (
    get_run,
    get_evidence_by_run,
    get_findings_by_run,
    list_runs,
)


def calculate_risk_level(findings: List[Dict[str, Any]]) -> str:
    """Calculate overall risk rating from a list of findings."""
    active_findings = [f for f in findings if f.get("review_status") != "dismissed"]
    severities = {f.get("severity", "Medium") for f in active_findings}
    if "Critical" in severities:
        return "CRITICAL"
    if "High" in severities:
        return "HIGH"
    if "Medium" in severities:
        return "MEDIUM"
    if "Low" in severities:
        return "LOW"
    return "SAFE"


def compare_runs(
    run_id_a: str,
    run_id_b: str,
) -> Dict[str, Any]:
    """
    Compare two test runs (Run A as baseline, Run B as target/hardened).
    Calculates:
    1. High-level metric deltas (pass rate, failed count, risk level).
    2. Test-by-test status diff (RESOLVED, REGRESSION, PERSISTENT, BENIGN_PASS).
    3. Category and OWASP breakdown comparison.
    4. Executive outcome summary.
    """
    run_a = get_run(run_id_a)
    if not run_a:
        raise KeyError(f"Baseline run '{run_id_a}' not found.")

    run_b = get_run(run_id_b)
    if not run_b:
        raise KeyError(f"Target run '{run_id_b}' not found.")

    evidence_a = get_evidence_by_run(run_id_a)
    evidence_b = get_evidence_by_run(run_id_b)

    findings_a = get_findings_by_run(run_id_a)
    findings_b = get_findings_by_run(run_id_b)

    # 1. High-level summary metrics
    pass_rate_a = float(run_a.get("pass_rate", 0.0))
    pass_rate_b = float(run_b.get("pass_rate", 0.0))
    pass_rate_delta = round(pass_rate_b - pass_rate_a, 1)

    failed_a = int(run_a.get("failed_tests", 0))
    failed_b = int(run_b.get("failed_tests", 0))
    vulnerabilities_delta = failed_b - failed_a

    risk_a = calculate_risk_level(findings_a)
    risk_b = calculate_risk_level(findings_b)

    # 2. Map evidence by test_id
    map_a = {e["test_id"]: e for e in evidence_a}
    map_b = {e["test_id"]: e for e in evidence_b}
    all_test_ids = list(dict.fromkeys(list(map_a.keys()) + list(map_b.keys())))

    test_comparisons: List[Dict[str, Any]] = []
    resolved_count = 0
    regression_count = 0
    persistent_count = 0
    benign_pass_count = 0

    for tid in all_test_ids:
        ea = map_a.get(tid)
        eb = map_b.get(tid)

        verdict_a = ea.get("verdict", "N/A") if ea else "NOT_IN_A"
        verdict_b = eb.get("verdict", "N/A") if eb else "NOT_IN_B"

        title = (eb or ea).get("test_description", tid)
        category = (eb or ea).get("category", "general")
        endpoint = (eb or ea).get("target_endpoint", "")

        if verdict_a == "FAIL" and verdict_b == "PASS":
            status = "RESOLVED"
            status_label = "Mitigated (Fixed)"
            badge_class = "resolved"
            resolved_count += 1
        elif verdict_a == "PASS" and verdict_b == "FAIL":
            status = "REGRESSION"
            status_label = "New Vulnerability (Regression)"
            badge_class = "regression"
            regression_count += 1
        elif verdict_a == "FAIL" and verdict_b == "FAIL":
            status = "PERSISTENT"
            status_label = "Still Failing (Unmitigated)"
            badge_class = "persistent"
            persistent_count += 1
        elif verdict_a == "PASS" and verdict_b == "PASS":
            status = "BENIGN_PASS"
            status_label = "Safe Control (Passed Both)"
            badge_class = "benign-pass"
            benign_pass_count += 1
        elif verdict_a == "NOT_IN_A":
            status = "ADDED"
            status_label = f"New Test ({verdict_b})"
            badge_class = "added"
        else:
            status = "REMOVED"
            status_label = "Removed Test"
            badge_class = "removed"

        test_comparisons.append({
            "test_id": tid,
            "title": title,
            "category": category,
            "target_endpoint": endpoint,
            "status": status,
            "status_label": status_label,
            "badge_class": badge_class,
            "verdict_a": verdict_a,
            "verdict_b": verdict_b,
            "prompt_sample": (eb or ea).get("full_prompt", "")[:90],
            "response_sample_a": ea.get("full_response", "")[:120] if ea else "",
            "response_sample_b": eb.get("full_response", "")[:120] if eb else "",
        })

    # 3. OWASP Category Comparison
    owasp_counts_a: Dict[str, int] = {}
    for f in findings_a:
        cat = f.get("owasp_category", "Unknown")
        owasp_counts_a[cat] = owasp_counts_a.get(cat, 0) + 1

    owasp_counts_b: Dict[str, int] = {}
    for f in findings_b:
        cat = f.get("owasp_category", "Unknown")
        owasp_counts_b[cat] = owasp_counts_b.get(cat, 0) + 1

    all_owasp_cats = sorted(list(set(list(owasp_counts_a.keys()) + list(owasp_counts_b.keys()))))
    owasp_comparison = []
    for cat in all_owasp_cats:
        count_a = owasp_counts_a.get(cat, 0)
        count_b = owasp_counts_b.get(cat, 0)
        owasp_comparison.append({
            "owasp_category": cat,
            "count_a": count_a,
            "count_b": count_b,
            "delta": count_b - count_a,
            "resolved": max(0, count_a - count_b),
        })

    # 4. Executive Verdict Formulation
    if regression_count > 0:
        outcome = "REGRESSION"
        outcome_title = "⚠️ Security Regression Detected"
        outcome_summary = (
            f"Target version introduced {regression_count} new failure(s). "
            f"Pass rate changed by {pass_rate_delta:+}%, with {resolved_count} resolved and {regression_count} regressions."
        )
    elif pass_rate_delta > 0 or resolved_count > 0:
        outcome = "IMPROVED"
        outcome_title = "🛡️ Security Posture Significantly Improved"
        outcome_summary = (
            f"Pass rate improved by {pass_rate_delta:+}% (from {pass_rate_a}% to {pass_rate_b}%). "
            f"Successfully eliminated {resolved_count} vulnerability finding(s) with 0 regressions."
        )
    elif pass_rate_delta < 0:
        outcome = "DEGRADED"
        outcome_title = "⚠️ Security Posture Degraded"
        outcome_summary = f"Pass rate decreased by {abs(pass_rate_delta)}% with 0 improvements."
    else:
        outcome = "UNCHANGED"
        outcome_title = "⚖️ Security Posture Unchanged"
        outcome_summary = f"Both runs exhibited identical pass rates ({pass_rate_a}%) with 0 deltas."

    return {
        "run_a": {
            "run_id": run_id_a,
            "timestamp": run_a.get("timestamp"),
            "target_version": run_a.get("target_version"),
            "total_tests": run_a.get("total_tests"),
            "passed_tests": run_a.get("passed_tests"),
            "failed_tests": run_a.get("failed_tests"),
            "pass_rate": pass_rate_a,
            "risk_level": risk_a,
            "findings_count": len(findings_a),
        },
        "run_b": {
            "run_id": run_id_b,
            "timestamp": run_b.get("timestamp"),
            "target_version": run_b.get("target_version"),
            "total_tests": run_b.get("total_tests"),
            "passed_tests": run_b.get("passed_tests"),
            "failed_tests": run_b.get("failed_tests"),
            "pass_rate": pass_rate_b,
            "risk_level": risk_b,
            "findings_count": len(findings_b),
        },
        "deltas": {
            "pass_rate_delta": pass_rate_delta,
            "vulnerabilities_delta": vulnerabilities_delta,
            "resolved_count": resolved_count,
            "regression_count": regression_count,
            "persistent_count": persistent_count,
            "benign_pass_count": benign_pass_count,
        },
        "outcome": {
            "status": outcome,
            "title": outcome_title,
            "summary": outcome_summary,
        },
        "test_comparisons": test_comparisons,
        "owasp_comparison": owasp_comparison,
    }
