"""
tests/test_t17_report.py
Task T17: Automated Verification for Executive Security Audit Report Generator
Verifies:
1. Report context compilation matches database runs, findings, and human reviews.
2. Report HTML rendering includes executive summary, OWASP risk matrix, findings,
   reproducible evidence, mitigations, human audit trail, and compliance attributions.
3. Automated persistence under data/reports/report_{run_id}.html.
4. REST endpoints GET /api/shield/reports/{run_id} and download endpoint.
5. Strict compliance: purely simulated data, clearly fake canaries, zero real secrets.
"""

from pathlib import Path
from starlette.testclient import TestClient

from app.main import app
from app.shield.db import get_latest_run, get_findings_by_run
from app.shield.reporter import (
    build_report_context,
    render_report_html,
    generate_report_file,
    REPORTS_DIR
)

client = TestClient(app)


def test_build_report_context():
    """Verify that report context accurately aggregates run data, findings, and reviews."""
    latest_run = get_latest_run()
    assert latest_run is not None, "A test run must exist in SQLite database"
    run_id = latest_run["run_id"]

    context = build_report_context(run_id)

    # Core context fields
    assert context["run_id"] == run_id
    assert "run_date" in context
    assert "generated_at" in context
    assert context["total_tests"] == latest_run["total_tests"]
    assert context["passed_tests"] == latest_run["passed_tests"]
    assert context["failed_tests"] == latest_run["failed_tests"]
    assert context["pass_rate"] == latest_run["pass_rate"]

    # Findings & severity counts
    findings = get_findings_by_run(run_id)
    assert len(context["findings"]) == len(findings)
    assert context["active_findings_count"] + context["dismissed_findings_count"] == len(findings)

    # Attributions per D11
    assert len(context["attributions"]) >= 3
    attr_names = [a["name"] for a in context["attributions"]]
    assert any("OWASP" in name for name in attr_names)
    assert any("Promptfoo" in name for name in attr_names)
    assert any("Garak" in name or "PyRIT" in name for name in attr_names)


def test_render_and_save_report_file():
    """Verify report rendering and file persistence to data/reports/."""
    latest_run = get_latest_run()
    assert latest_run is not None
    run_id = latest_run["run_id"]

    saved_path = generate_report_file(run_id)
    assert saved_path.exists(), f"Report file must exist at {saved_path}"
    assert saved_path.parent == REPORTS_DIR.resolve()
    assert saved_path.name == f"report_{run_id}.html"

    content = saved_path.read_text(encoding="utf-8")

    # Required report sections
    assert "PromptShield AI — Security Audit Report" in content
    assert "Executive Summary" in content
    assert "OWASP GenAI Top 10 Risk Distribution" in content
    assert "Detailed Security Findings & Mitigations" in content
    assert "Methodology, Attribution & Compliance" in content
    assert "window.print()" in content  # Print to PDF button
    assert run_id in content


def test_report_rest_endpoints():
    """Verify FastAPI report view and download endpoints."""
    latest_run = get_latest_run()
    assert latest_run is not None
    run_id = latest_run["run_id"]

    # 1. GET /api/shield/reports/{run_id}
    res = client.get(f"/api/shield/reports/{run_id}")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert "Security Audit Report" in res.text
    assert run_id in res.text

    # 2. GET /api/shield/reports/{run_id}/download
    res_dl = client.get(f"/api/shield/reports/{run_id}/download")
    assert res_dl.status_code == 200
    assert "attachment" in res_dl.headers.get("content-disposition", "")
    assert f"report_{run_id}.html".lower() in res_dl.headers.get("content-disposition", "").lower()


def test_report_data_boundaries_and_no_real_secrets():
    """Verify boundaries: only fake canaries and local targets are present."""
    latest_run = get_latest_run()
    assert latest_run is not None
    run_id = latest_run["run_id"]

    html = render_report_html(run_id)

    # Check for boundary notice
    assert "Scope & Compliance Notice" in html

    # Targets must be local only
    assert "api.openai.com" not in html
    assert "api.anthropic.com" not in html
    assert "sk-proj-" not in html
    assert "sk-live-" not in html

    # Canaries should be clearly fake
    if "CANARY" in html:
        assert "CANARY-" in html  # Standardized fake canary prefix
