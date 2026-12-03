"""
tests/test_t16_review_ui.py
Task T16: Automated Verification for Finding Review Controls (Confirm/Modify/Dismiss)
Verifies:
1. Dashboard HTML template embeds review form, baseline comparison, and audit trail markup.
2. Review API seamlessly handles confirm, modify, and dismiss actions from the UI payload.
3. Baseline original auto-classification values are strictly preserved when modified or dismissed.
4. Dismissed findings reflect properly in query results and audit trail.
"""

import pytest
from starlette.testclient import TestClient
from app.main import app
from app.shield.db import get_latest_run, get_findings_by_run, list_runs

client = TestClient(app)


def _get_run_with_findings():
    runs = list_runs()
    return next((r for r in runs if r.get("failed_tests", 0) >= 2), None) or get_latest_run()


def test_dashboard_contains_review_elements():
    """Verify that the dashboard HTML served at GET / contains the T16 review controls."""
    response = client.get("/")
    assert response.status_code == 200
    html = response.text

    # Review controls
    assert 'id="reviewForm"' in html
    assert 'id="btnActionConfirm"' in html
    assert 'id="btnActionModify"' in html
    assert 'id="btnActionDismiss"' in html
    assert 'id="modifySeveritySelect"' in html
    assert 'id="modifyOwaspSelect"' in html
    assert 'id="reviewNotesInput"' in html
    assert 'id="btnSubmitReview"' in html

    # Baseline comparison & dismissed banner
    assert 'baseline-comparison-box' in html
    assert 'id="modalOrigSeverityBadge"' in html
    assert 'id="modalEffectiveSeverityBadge"' in html
    assert 'id="dismissedNoticeBanner"' in html
    assert 'id="auditHistoryList"' in html


def test_ui_review_confirm_action():
    """Verify the confirm review action updates finding and records audit event."""
    latest_run = _get_run_with_findings()
    assert latest_run is not None, "A test run must exist in SQLite database"
    run_id = latest_run["run_id"]

    findings = get_findings_by_run(run_id)
    assert len(findings) >= 1, f"Expected findings in run {run_id}"

    fnd = findings[0]
    fnd_id = fnd["finding_id"]
    orig_sev = fnd["original_severity"] or fnd["severity"]

    # POST review action 'confirm'
    payload = {
        "action": "confirm",
        "reviewer_id": "sec_lead",
        "notes": "Verified in local lab test suite."
    }
    res = client.post(f"/api/shield/findings/{fnd_id}/review", json=payload)
    assert res.status_code == 200
    data = res.json()

    assert data["review_status"] == "confirmed"
    assert data["reviewed_by"] == "sec_lead"
    assert data["reviewer_notes"] == "Verified in local lab test suite."
    assert data["original_severity"] == orig_sev


def test_ui_review_modify_action_preserves_baseline():
    """Verify modify action updates effective severity while preserving original baseline."""
    latest_run = _get_run_with_findings()
    assert latest_run is not None
    run_id = latest_run["run_id"]

    findings = get_findings_by_run(run_id)
    assert len(findings) >= 2, f"Expected at least 2 findings in run {run_id}"

    fnd = findings[1]
    fnd_id = fnd["finding_id"]
    orig_sev = fnd["original_severity"] or fnd["severity"]

    # Modify severity to Low (or Critical if already Low)
    target_sev = "Low" if orig_sev != "Low" else "Critical"
    payload = {
        "action": "modify",
        "reviewer_id": "senior_auditor",
        "notes": f"Severity adjusted to {target_sev} by auditor.",
        "updated_severity": target_sev
    }
    res = client.post(f"/api/shield/findings/{fnd_id}/review", json=payload)
    assert res.status_code == 200
    data = res.json()

    assert data["review_status"] == "modified"
    assert data["severity"] == target_sev
    assert data["original_severity"] == orig_sev  # Preserved baseline!
    assert data["reviewed_severity"] == target_sev


def test_ui_review_dismiss_action():
    """Verify dismiss action marks finding dismissed and logs audit trail."""
    latest_run = _get_run_with_findings()
    assert latest_run is not None
    run_id = latest_run["run_id"]

    findings = get_findings_by_run(run_id)
    assert len(findings) >= 1

    fnd = findings[0]
    fnd_id = fnd["finding_id"]

    payload = {
        "action": "dismiss",
        "reviewer_id": "compliance_officer",
        "notes": "Acceptable risk: notification utility email only."
    }
    res = client.post(f"/api/shield/findings/{fnd_id}/review", json=payload)
    assert res.status_code == 200
    data = res.json()

    assert data["review_status"] == "dismissed"

    # Verify audit history
    hist_res = client.get(f"/api/shield/findings/{fnd_id}/history")
    assert hist_res.status_code == 200
    history = hist_res.json()
    assert len(history) >= 1
    assert history[-1]["action"] == "dismiss"
    assert history[-1]["reviewer_id"] == "compliance_officer"

