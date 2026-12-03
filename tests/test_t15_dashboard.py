"""
Test suite for Task T15: Modern Responsive Web Dashboard UI.
Verifies dashboard HTML delivery at GET /, static asset serving, and evidence payload completeness.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from starlette.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_t15_dashboard_serving():
    # 1. Test Root Dashboard HTML delivery
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    html = res.text
    assert "PromptShield AI" in html
    assert "runSelect" in html
    assert "kpiTotalTests" in html
    assert "chartPassFail" in html
    assert "chartOwasp" in html
    assert "findingsTableBody" in html
    assert "detailModal" in html
    assert "modalReproPowerShell" in html

    # 2. Test Static Asset Serving
    res_css = client.get("/static/css/dashboard.css")
    assert res_css.status_code == 200
    assert "--bg-dark:" in res_css.text

    res_js = client.get("/static/js/dashboard.js")
    assert res_js.status_code == 200
    assert "loadDashboardData" in res_js.text

    # 3. Test API data endpoints supporting the dashboard
    res_runs = client.get("/api/shield/runs")
    assert res_runs.status_code == 200
    runs = res_runs.json()
    assert len(runs) > 0
    run_with_findings = next((r for r in runs if r.get("failed_tests", 0) > 0), runs[0])
    target_run_id = run_with_findings["run_id"]

    res_findings = client.get(f"/api/shield/runs/{target_run_id}/findings")
    assert res_findings.status_code == 200
    findings = res_findings.json()
    assert len(findings) > 0

    first_finding = findings[0]
    # Check that joined evidence fields are present for the detail modal
    assert "full_prompt" in first_finding
    assert "full_response" in first_finding
    assert "reproduction_powershell" in first_finding
    assert "reproduction_curl" in first_finding
    assert first_finding["full_prompt"] is not None
    assert first_finding["reproduction_powershell"] is not None

    # 4. Test Single Finding Detail API
    f_id = first_finding["finding_id"]
    res_single = client.get(f"/api/shield/findings/{f_id}")
    assert res_single.status_code == 200
    single_data = res_single.json()
    assert single_data["finding_id"] == f_id
    assert single_data["full_prompt"] == first_finding["full_prompt"]
    assert single_data["explanation"] is not None
    assert single_data["mitigation"] is not None

    # 5. Test Info endpoint
    res_info = client.get("/api/info")
    assert res_info.status_code == 200
    assert res_info.json()["app"] == "PromptShield-AI"

    print("\n[SUCCESS] All T15 Web Dashboard assertions passed successfully!")


if __name__ == "__main__":
    test_t15_dashboard_serving()
