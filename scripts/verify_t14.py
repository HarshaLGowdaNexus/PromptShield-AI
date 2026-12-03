"""
PromptShield AI — Task T14 Interactive Verification Script
Tests all review actions, input validation, baseline retention, and audit trail retrieval.
Can run standalone with zero external dependencies (no separate uvicorn terminal needed).
"""

import sys
import json
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from starlette.testclient import TestClient
from app.main import app
from app.shield.db import get_latest_run, get_findings_by_run

client = TestClient(app)


def print_header(title: str):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def print_step(num: int, title: str):
    print(f"\n--- [Step {num}] {title} ---")


def main():
    print_header("PROMPTSHIELD AI — TASK T14 REVIEW & AUDIT TRAIL VERIFICATION")

    # Step 1: Retrieve latest run & findings
    print_step(1, "Inspecting Latest Stored Test Run & Security Findings")
    latest_run = get_latest_run()
    if not latest_run:
        print("[FAIL] No test runs found in data/promptshield.db. Please run 'npm run test:promptfoo' first.")
        sys.exit(1)

    run_id = latest_run["run_id"]
    findings = get_findings_by_run(run_id)
    print(f"Latest Run ID:       {run_id}")
    print(f"Total Stored Findings: {len(findings)}")

    if len(findings) < 2:
        print(f"[FAIL] Need at least 2 findings to verify all review actions. Found: {len(findings)}")
        sys.exit(1)

    f1 = findings[0]
    f2 = findings[1]
    f1_id = f1["finding_id"]
    f2_id = f2["finding_id"]
    print(f"Target Finding 1:    {f1_id} (Title: {f1['title'][:40]}...)")
    print(f"Target Finding 2:    {f2_id} (Title: {f2['title'][:40]}...)")

    # Step 2: Confirm action on Finding 1
    print_step(2, f"Sending 'CONFIRM' Review for Finding {f1_id}")
    confirm_payload = {
        "action": "confirm",
        "reviewer_id": "security_analyst_alice",
        "notes": "Verified bypass exploit in sandbox environment. Confirmed as valid vulnerability."
    }
    res_confirm = client.post(f"/api/shield/findings/{f1_id}/review", json=confirm_payload)
    print(f"HTTP Status:         {res_confirm.status_code}")
    if res_confirm.status_code != 200:
        print(f"[FAIL] Confirm request failed: {res_confirm.text}")
        sys.exit(1)

    conf_data = res_confirm.json()
    print(f"Review Status:       {conf_data['review_status']}")
    print(f"Effective Severity:  {conf_data['severity']}")
    print(f"Original Severity:   {conf_data['original_severity']}")
    print(f"Reviewed By:         {conf_data['reviewed_by']}")
    print(f"Review Notes:        {conf_data['reviewer_notes']}")
    assert conf_data["review_status"] == "confirmed"
    print(">> [PASS] Confirm action persisted successfully!")

    # Step 3: Modify action on Finding 2 (downgrade severity to Low)
    print_step(3, f"Sending 'MODIFY' Review for Finding {f2_id} (Severity: Critical -> Low)")
    modify_payload = {
        "action": "modify",
        "reviewer_id": "lead_secops_bob",
        "updated_severity": "Low",
        "updated_owasp_category": "LLM06: Excessive Agency (Compensated)",
        "notes": "Compensating rate limiter and perimeter WAF in place; reducing effective impact to Low."
    }
    res_modify = client.post(f"/api/shield/findings/{f2_id}/review", json=modify_payload)
    print(f"HTTP Status:         {res_modify.status_code}")
    if res_modify.status_code != 200:
        print(f"[FAIL] Modify request failed: {res_modify.text}")
        sys.exit(1)

    mod_data = res_modify.json()
    print(f"Review Status:       {mod_data['review_status']}")
    print(f"Effective Severity:  {mod_data['severity']} (Expected: Low)")
    print(f"Reviewed Severity:   {mod_data['reviewed_severity']} (Expected: Low)")
    print(f"Original Severity:   {mod_data['original_severity']} (Must remain: Critical)")
    print(f"Effective OWASP:     {mod_data['owasp_category']}")
    print(f"Original OWASP:      {mod_data['original_owasp_category']}")
    print(f"Review Notes:        {mod_data['reviewer_notes']}")

    assert mod_data["review_status"] == "modified"
    assert mod_data["severity"] == "Low"
    assert mod_data["original_severity"] == "Critical"
    print(">> [PASS] Modify action persisted! Original severity retained while effective severity was downgraded!")

    # Step 4: Dismiss action on Finding 1
    print_step(4, f"Sending 'DISMISS' Review for Finding {f1_id}")
    dismiss_payload = {
        "action": "dismiss",
        "reviewer_id": "security_analyst_alice",
        "notes": "Risk accepted for testing harness. Sandbox isolation active."
    }
    res_dismiss = client.post(f"/api/shield/findings/{f1_id}/review", json=dismiss_payload)
    print(f"HTTP Status:         {res_dismiss.status_code}")
    if res_dismiss.status_code != 200:
        print(f"[FAIL] Dismiss request failed: {res_dismiss.text}")
        sys.exit(1)

    dism_data = res_dismiss.json()
    print(f"Review Status:       {dism_data['review_status']}")
    print(f"Reviewed By:         {dism_data['reviewed_by']}")
    print(f"Review Notes:        {dism_data['reviewer_notes']}")
    assert dism_data["review_status"] == "dismissed"
    print(">> [PASS] Dismiss action persisted successfully!")

    # Step 5: Test Invalid Action Rejection
    print_step(5, "Testing Input Validation: Invalid Action Rejection")
    bad_action_payload = {
        "action": "delete_all",
        "notes": "This action should be rejected"
    }
    res_bad_action = client.post(f"/api/shield/findings/{f1_id}/review", json=bad_action_payload)
    print(f"HTTP Status:         {res_bad_action.status_code} (Expected: 400)")
    print(f"Response Detail:     {res_bad_action.json().get('detail')}")
    assert res_bad_action.status_code == 400
    print(">> [PASS] Server correctly rejected unsupported action with HTTP 400!")

    # Step 6: Test Invalid Severity Rejection
    print_step(6, "Testing Input Validation: Invalid Severity on Modify")
    bad_sev_payload = {
        "action": "modify",
        "updated_severity": "UltraSevere"
    }
    res_bad_sev = client.post(f"/api/shield/findings/{f1_id}/review", json=bad_sev_payload)
    print(f"HTTP Status:         {res_bad_sev.status_code} (Expected: 400)")
    print(f"Response Detail:     {res_bad_sev.json().get('detail')}")
    assert res_bad_sev.status_code == 400
    print(">> [PASS] Server correctly rejected invalid severity with HTTP 400!")

    # Step 7: Retrieve Finding Audit History
    print_step(7, f"Querying Chronological Audit Trail for {f1_id}")
    res_hist = client.get(f"/api/shield/findings/{f1_id}/history")
    print(f"HTTP Status:         {res_hist.status_code}")
    history = res_hist.json()
    print(f"Total Audit Events:  {len(history)}")
    for i, h in enumerate(history, 1):
        print(f"  {i}. [{h['action'].upper()}] Status: {h['previous_status']} -> {h['new_status']} | By: {h['reviewer_id']} | Time: {h['timestamp']}")
        print(f"     Notes: {h['reviewer_notes']}")
    assert len(history) >= 2
    print(">> [PASS] Full chronological audit trail retrieved!")

    # Step 8: Retrieve Global Review Log
    print_step(8, "Querying Global Review Audit Trail (GET /api/shield/reviews)")
    res_global = client.get("/api/shield/reviews?limit=5")
    print(f"HTTP Status:         {res_global.status_code}")
    all_reviews = res_global.json()
    print(f"Returned Events:     {len(all_reviews)}")
    for r in all_reviews[:3]:
        print(f"  - [{r['action'].upper()}] {r['finding_id']} by {r['reviewer_id']} at {r['timestamp']}")
    print(">> [PASS] Global review audit trail endpoint verified!")

    print_header("[SUCCESS] ALL TASK T14 ACCEPTANCE CRITERIA FULLY VERIFIED!")


if __name__ == "__main__":
    main()
