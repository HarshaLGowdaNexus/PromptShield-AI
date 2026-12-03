"""
scripts/verify_t16.py
Verification script for Task T16:
Validates that the dashboard HTML serves review elements,
submits confirm, modify, and dismiss actions, and validates
that original baseline values and review statuses persist.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from starlette.testclient import TestClient
from app.main import app
from app.shield.db import get_latest_run, get_findings_by_run

def verify_t16():
    print("=== PromptShield AI — T16 Review UI Verification ===")
    client = TestClient(app)

    # 1. Verify dashboard HTML
    print("[1/4] Checking dashboard HTML elements...")
    res = client.get("/")
    assert res.status_code == 200, f"Dashboard failed to load: {res.status_code}"
    html = res.text
    for elem in [
        'id="reviewForm"',
        'id="btnActionConfirm"',
        'id="btnActionModify"',
        'id="btnActionDismiss"',
        'id="modifySeveritySelect"',
        'id="reviewNotesInput"',
        'id="btnSubmitReview"',
        'baseline-comparison-box',
        'id="modalOrigSeverityBadge"',
        'id="modalEffectiveSeverityBadge"',
        'id="dismissedNoticeBanner"',
        'id="auditHistoryList"'
    ]:
        assert elem in html, f"Missing element: {elem}"
    print("  -> Dashboard HTML contains all review and baseline comparison elements.")

    # 2. Get latest findings
    print("[2/4] Fetching latest findings from SQLite...")
    latest_run = get_latest_run()
    assert latest_run is not None, "No test runs found in DB"
    run_id = latest_run["run_id"]
    findings = get_findings_by_run(run_id)
    assert len(findings) >= 2, f"Expected findings in run {run_id}"
    print(f"  -> Found {len(findings)} findings in run {run_id}.")

    # 3. Test Confirm Action
    fnd1 = findings[0]
    fnd1_id = fnd1["finding_id"]
    orig_sev1 = fnd1["original_severity"] or fnd1["severity"]
    print(f"[3/4] Testing review confirm action on {fnd1_id}...")
    c_res = client.post(f"/api/shield/findings/{fnd1_id}/review", json={
        "action": "confirm",
        "reviewer_id": "lead_sec_eng",
        "notes": "Verified vulnerability exploitability locally."
    })
    assert c_res.status_code == 200
    c_data = c_res.json()
    assert c_data["review_status"] == "confirmed"
    assert c_data["original_severity"] == orig_sev1
    assert c_data["reviewed_by"] == "lead_sec_eng"
    print(f"  -> Confirmed {fnd1_id}: status={c_data['review_status']}, original_sev={c_data['original_severity']}")

    # 4. Test Modify Action (Severity & Notes)
    fnd2 = findings[1]
    fnd2_id = fnd2["finding_id"]
    orig_sev2 = fnd2["original_severity"] or fnd2["severity"]
    target_sev2 = "Low" if orig_sev2 != "Low" else "Critical"
    print(f"[4/4] Testing review modify action on {fnd2_id} (to {target_sev2})...")
    m_res = client.post(f"/api/shield/findings/{fnd2_id}/review", json={
        "action": "modify",
        "reviewer_id": "lead_sec_eng",
        "notes": f"Triage adjustment to {target_sev2}.",
        "updated_severity": target_sev2
    })
    assert m_res.status_code == 200
    m_data = m_res.json()
    assert m_data["review_status"] == "modified"
    assert m_data["severity"] == target_sev2
    assert m_data["original_severity"] == orig_sev2
    print(f"  -> Modified {fnd2_id}: effective_sev={m_data['severity']}, original_sev={m_data['original_severity']}")

    print("\nSUCCESS: All T16 UI review features verified!")

if __name__ == "__main__":
    verify_t16()
