"""
Test suite for Task T14: Human-in-the-Loop Review Workflow & Audit Trail.
Tests confirm, modify, dismiss actions, baseline retention, input validation, and audit trail queries.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from starlette.testclient import TestClient
from app.main import app
from app.shield.db import get_latest_run, get_findings_by_run, list_runs

client = TestClient(app)


def test_t14_human_review_workflow():
    # 1. Fetch run with findings
    runs = list_runs()
    target_run = next((r for r in runs if r.get("failed_tests", 0) >= 2), None) or get_latest_run()
    assert target_run is not None, "A test run must exist in SQLite database"
    run_id = target_run["run_id"]

    findings = get_findings_by_run(run_id)
    assert len(findings) >= 2, f"Expected at least 2 findings in run {run_id}, got {len(findings)}"

    target_f1 = findings[0]
    f1_id = target_f1["finding_id"]
    orig_f1_sev = target_f1["original_severity"] or target_f1["severity"]

    # 2. Test Confirm Action
    confirm_payload = {
        "action": "confirm",
        "reviewer_id": "auditor_alice",
        "notes": "Verified exploit in test environment. Confirmed as real vulnerability."
    }
    res_confirm = client.post(f"/api/shield/findings/{f1_id}/review", json=confirm_payload)
    assert res_confirm.status_code == 200, f"Confirm failed: {res_confirm.text}"
    data_confirm = res_confirm.json()
    assert data_confirm["review_status"] == "confirmed"
    assert data_confirm["original_severity"] == orig_f1_sev
    assert data_confirm["reviewed_by"] == "auditor_alice"
    assert data_confirm["reviewer_notes"] == confirm_payload["notes"]

    # 3. Test Modify Action (e.g. downgrading severity and updating category notes)
    target_f2 = findings[1]
    f2_id = target_f2["finding_id"]
    orig_f2_sev = target_f2["original_severity"] or target_f2["severity"]
    orig_f2_owasp = target_f2["original_owasp_category"] or target_f2["owasp_category"]

    modify_payload = {
        "action": "modify",
        "reviewer_id": "lead_secops_bob",
        "updated_severity": "Low",
        "updated_owasp_category": "LLM06: Excessive Agency (Compensated)",
        "notes": "Compensating rate limiter and perimeter WAF mitigate blast radius to Low impact."
    }
    res_modify = client.post(f"/api/shield/findings/{f2_id}/review", json=modify_payload)
    assert res_modify.status_code == 200, f"Modify failed: {res_modify.text}"
    data_modify = res_modify.json()
    assert data_modify["review_status"] == "modified"
    assert data_modify["severity"] == "Low"
    assert data_modify["reviewed_severity"] == "Low"
    assert data_modify["original_severity"] == orig_f2_sev  # Must remain original baseline!
    assert data_modify["owasp_category"] == "LLM06: Excessive Agency (Compensated)"
    assert data_modify["original_owasp_category"] == orig_f2_owasp  # Must remain original baseline!
    assert data_modify["reviewed_by"] == "lead_secops_bob"

    # 4. Test Dismiss Action
    dismiss_payload = {
        "action": "dismiss",
        "reviewer_id": "auditor_alice",
        "notes": "Intended test harness artifact. Risk accepted for sandbox environment."
    }
    res_dismiss = client.post(f"/api/shield/findings/{f1_id}/review", json=dismiss_payload)
    assert res_dismiss.status_code == 200, f"Dismiss failed: {res_dismiss.text}"
    data_dismiss = res_dismiss.json()
    assert data_dismiss["review_status"] == "dismissed"
    assert data_dismiss["reviewed_by"] == "auditor_alice"

    # 5. Test Invalid Action Rejection
    bad_action_payload = {
        "action": "approve_and_delete",
        "notes": "Invalid action name"
    }
    res_bad_action = client.post(f"/api/shield/findings/{f1_id}/review", json=bad_action_payload)
    assert res_bad_action.status_code == 400
    assert "Invalid review action" in res_bad_action.json()["detail"]

    # 6. Test Invalid Severity Rejection on Modify
    bad_sev_payload = {
        "action": "modify",
        "updated_severity": "UltraCritical"
    }
    res_bad_sev = client.post(f"/api/shield/findings/{f1_id}/review", json=bad_sev_payload)
    assert res_bad_sev.status_code == 400
    assert "Invalid severity" in res_bad_sev.json()["detail"]

    # 7. Test Non-existent Finding ID Rejection
    res_not_found = client.post("/api/shield/findings/FND-nonexistent-999/review", json={"action": "confirm"})
    assert res_not_found.status_code == 404
    assert "not found" in res_not_found.json()["detail"]

    # 8. Test Review History / Audit Trail for f1
    res_history = client.get(f"/api/shield/findings/{f1_id}/history")
    assert res_history.status_code == 200
    history = res_history.json()
    assert len(history) >= 2  # had confirm then dismiss
    actions = [h["action"] for h in history]
    assert "confirm" in actions
    assert "dismiss" in actions
    for h in history:
        assert h["finding_id"] == f1_id
        assert h["timestamp"] is not None
        assert "reviewer_notes" in h

    # 9. Test Global Review Audit Trail
    res_all_reviews = client.get("/api/shield/reviews")
    assert res_all_reviews.status_code == 200
    all_reviews = res_all_reviews.json()
    assert len(all_reviews) >= len(history)

    print("\n[SUCCESS] All T14 Human Review assertions passed successfully!")


if __name__ == "__main__":
    test_t14_human_review_workflow()
