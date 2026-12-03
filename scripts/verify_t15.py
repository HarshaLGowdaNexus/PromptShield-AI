"""
PromptShield AI — Task T15 Dashboard Verification Script
Validates HTML dashboard delivery, static asset accessibility, and findings data pipeline.
"""

import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from starlette.testclient import TestClient
from app.main import app

client = TestClient(app)


def print_header(title: str):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def print_step(num: int, title: str):
    print(f"\n--- [Step {num}] {title} ---")


def main():
    print_header("PROMPTSHIELD AI — TASK T15 WEB DASHBOARD VERIFICATION")

    # Step 1: Verify Root Route HTML Delivery
    print_step(1, "Testing Dashboard HTML Delivery at GET /")
    res_root = client.get("/")
    print(f"HTTP Status:          {res_root.status_code} (Expected: 200)")
    print(f"Content-Type:         {res_root.headers.get('content-type')}")
    assert res_root.status_code == 200
    assert "text/html" in res_root.headers.get("content-type", "")

    html = res_root.text
    required_elements = [
        "PromptShield AI",
        "runSelect",
        "kpiTotalTests",
        "kpiPassRate",
        "chartPassFail",
        "chartOwasp",
        "findingsTableBody",
        "detailModal",
        "modalReproPowerShell",
        "modalReproCurl",
    ]
    for elem in required_elements:
        assert elem in html, f"Missing required HTML element/id: {elem}"
    print(f">> [PASS] Dashboard HTML contains all required UI components ({len(required_elements)} checked)!")

    # Step 2: Verify Static Assets
    print_step(2, "Testing Static Assets Delivery (/static/css & /static/js)")
    res_css = client.get("/static/css/dashboard.css")
    print(f"CSS Status:           {res_css.status_code} ({len(res_css.text)} bytes)")
    assert res_css.status_code == 200

    res_js = client.get("/static/js/dashboard.js")
    print(f"JS Status:            {res_js.status_code} ({len(res_js.text)} bytes)")
    assert res_js.status_code == 200
    print(">> [PASS] Static assets served cleanly!")

    # Step 3: Verify Data Pipeline for Dashboard KPIs
    print_step(3, "Testing Data Pipeline (Runs & Findings Feed)")
    res_runs = client.get("/api/shield/runs")
    assert res_runs.status_code == 200
    runs = res_runs.json()
    print(f"Total Runs Available: {len(runs)}")
    assert len(runs) > 0

    latest = runs[0]
    run_id = latest["run_id"]
    print(f"Latest Run ID:        {run_id}")
    print(f"Stored Total Tests:   {latest['total_tests']}")
    print(f"Stored Pass Rate:     {latest['pass_rate']}%")

    res_findings = client.get(f"/api/shield/runs/{run_id}/findings")
    assert res_findings.status_code == 200
    findings = res_findings.json()
    print(f"Findings in Run:      {len(findings)}")
    assert len(findings) > 0

    # Step 4: Verify Evidence & Reproduction Steps on Findings
    print_step(4, "Validating Evidence & Reproduction Fields for Detail Drawer")
    f = findings[0]
    print(f"Sample Finding:       {f['finding_id']} - {f['title'][:45]}...")
    print(f"Severity:             {f['severity']} (Original: {f['original_severity']})")
    print(f"OWASP Category:       {f['owasp_category']}")
    print(f"Review Status:        {f['review_status']}")
    print(f"Evidence Prompt:      {f['full_prompt'][:60]}...")
    print(f"Repro PowerShell:     {f['reproduction_powershell'][:70]}...")

    assert f["full_prompt"] is not None
    assert f["reproduction_powershell"] is not None
    assert f["explanation"] is not None
    assert f["mitigation"] is not None
    print(">> [PASS] All evidence and reproduction fields verified!")

    print_header("[SUCCESS] ALL TASK T15 ACCEPTANCE CRITERIA FULLY VERIFIED!")
    print("\nTo view the interactive Web Dashboard in your browser:")
    print("  1. Run:  python -m uvicorn app.main:app --port 8000")
    print("  2. Open: http://localhost:8000/")


if __name__ == "__main__":
    main()
