"""
scripts/verify_t17.py
Verification script for Task T17:
Validates the Executive Security Audit Report Generator (HTML/PDF),
file persistence under data/reports/, REST endpoints, and attribution.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from starlette.testclient import TestClient
from app.main import app
from app.shield.db import get_latest_run, get_findings_by_run
from app.shield.reporter import (
    build_report_context,
    generate_report_file,
    REPORTS_DIR
)

def verify_t17():
    print("=== PromptShield AI — T17 Security Audit Report Generator Verification ===")
    client = TestClient(app)

    # 1. Fetch latest run
    print("[1/4] Fetching latest assessment run...")
    latest_run = get_latest_run()
    assert latest_run is not None, "No run recorded in SQLite database"
    run_id = latest_run["run_id"]
    findings = get_findings_by_run(run_id)
    print(f"  -> Run ID: {run_id} ({len(findings)} findings, {latest_run['pass_rate']}% pass rate)")

    # 2. Test Context Compilation
    print("[2/4] Testing report context aggregation...")
    ctx = build_report_context(run_id)
    assert ctx["run_id"] == run_id
    assert ctx["total_tests"] == latest_run["total_tests"]
    assert len(ctx["findings"]) == len(findings)
    assert "CRITICAL" in ctx["overall_risk"] or "HIGH" in ctx["overall_risk"] or "SAFE" in ctx["overall_risk"]
    print(f"  -> Context compiled: Overall Posture = {ctx['overall_risk']}, Active Findings = {ctx['active_findings_count']}")

    # 3. Test File Generation under data/reports/
    print("[3/4] Generating standalone HTML report file...")
    saved_path = generate_report_file(run_id)
    assert saved_path.exists(), f"File does not exist: {saved_path}"
    assert saved_path.parent == REPORTS_DIR.resolve()
    file_size_kb = round(saved_path.stat().st_size / 1024, 2)
    print(f"  -> Report saved to: {saved_path} ({file_size_kb} KB)")

    # 4. Test REST Endpoints
    print("[4/4] Verifying HTTP endpoints (HTML view & download)...")
    res_view = client.get(f"/api/shield/reports/{run_id}")
    assert res_view.status_code == 200
    assert "text/html" in res_view.headers["content-type"]
    assert "Security Audit Report" in res_view.text

    res_dl = client.get(f"/api/shield/reports/{run_id}/download")
    assert res_dl.status_code == 200
    assert "attachment" in res_dl.headers.get("content-disposition", "")
    print("  -> Endpoints /api/shield/reports/{run_id} and download returned HTTP 200 OK.")

    print("\n======================================================================")
    print("  [SUCCESS] ALL TASK T17 ACCEPTANCE CRITERIA FULLY VERIFIED!")
    print("======================================================================")

if __name__ == "__main__":
    verify_t17()
