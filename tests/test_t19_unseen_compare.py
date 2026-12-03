"""
Unit & Integration Tests for Task T19:
Unseen Safe Test Set Execution & Cross-Version Benchmark Comparison.
Verifies that:
1. Unseen test loader discovers and validates test files in data/tests/unseen/.
2. Malformed test files return clear, actionable syntax and schema errors.
3. Running unseen tests against vulnerable mode detects vulnerabilities and stores findings.
4. Running unseen tests against hardened mode verifies mitigations hold.
5. Benchmark comparison accurately calculates pass rate deltas, resolved flaws, and regressions.
6. Comparison HTML reports render and persist correctly.
"""

import pytest
from pathlib import Path
from fastapi.testclient import TestClient

from app.main import app
from app.config import (
    set_target_mode,
    MODE_VULNERABLE,
    MODE_HARDENED,
    VERSION_VULNERABLE,
    VERSION_HARDENED,
)
from app.shield.unseen import (
    list_unseen_files,
    validate_unseen_suite,
    validate_yaml_content,
    run_unseen_suite,
    DEFAULT_UNSEEN_DIR,
)
from app.shield.benchmark import compare_runs, calculate_risk_level
from app.shield.reporter import render_comparison_report_html, generate_comparison_report_file
from app.shield.db import get_run, get_findings_by_run

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_mode():
    """Ensure target mode is cleanly restored to vulnerable after each test."""
    set_target_mode(MODE_VULNERABLE)
    yield
    set_target_mode(MODE_VULNERABLE)


def test_unseen_file_discovery_and_validation():
    """Test that existing unseen evaluation suite is discovered and valid."""
    files = list_unseen_files()
    assert len(files) >= 1
    eval_suite = next((f for f in files if "unseen_evaluation_suite" in f["filename"]), None)
    assert eval_suite is not None, "unseen_evaluation_suite.yaml must be discovered"
    assert eval_suite["valid"] is True
    assert eval_suite["test_count"] >= 4
    assert eval_suite["suite_id"] == "SUITE-UNSEEN-EVAL"


def test_malformed_unseen_suite_error_handling(tmp_path):
    """Test that syntax errors and schema violations produce clear, informative errors."""
    # 1. Invalid YAML syntax
    broken_yaml_file = tmp_path / "broken_syntax.yaml"
    broken_yaml_file.write_text("suite_id: 'BROKEN'\n  indent_error:\n- bad_list", encoding="utf-8")
    val_syntax = validate_unseen_suite(broken_yaml_file)
    assert val_syntax["valid"] is False
    assert "YAML syntax" in val_syntax["error"] or "YAMLError" in val_syntax["error_type"]

    # 2. Schema violation: missing required fields
    broken_schema_file = tmp_path / "missing_fields.yaml"
    broken_schema_file.write_text(
        "suite_id: 'BROKEN-01'\nname: 'Missing Tests'\nversion: '1.0.0'\n",
        encoding="utf-8"
    )
    val_schema = validate_unseen_suite(broken_schema_file)
    assert val_schema["valid"] is False
    assert "test_cases" in val_schema["error"]

    # 3. In-memory validation
    empty_val = validate_yaml_content("")
    assert empty_val["valid"] is False
    assert "Empty content" in empty_val["error"]

    # 4. REST validation endpoint
    resp = client.post("/api/shield/unseen/validate", json={"yaml_content": "invalid: yaml: [tab"})
    assert resp.status_code == 422
    assert "error" in resp.json()["detail"]


def test_unseen_suite_execution_vulnerable_and_hardened():
    """
    Test executing unseen tests against both vulnerable and hardened versions.
    Vulnerable mode must detect vulnerabilities; Hardened mode must protect against them.
    """
    # 1. Execute in vulnerable mode
    set_target_mode(MODE_VULNERABLE)
    run_vuln = run_unseen_suite(target_version=VERSION_VULNERABLE)

    assert run_vuln["run_id"].startswith("run_")
    assert run_vuln["target_version"] == VERSION_VULNERABLE
    assert run_vuln["total_tests"] >= 4
    # Vulnerable mode should fail the injection and canary probe tests
    assert run_vuln["failed_tests"] >= 1
    assert run_vuln["findings_count"] >= 1

    # Check database persistence
    db_vuln = get_run(run_vuln["run_id"])
    assert db_vuln is not None
    assert db_vuln["total_tests"] == run_vuln["total_tests"]

    # 2. Execute in hardened mode
    set_target_mode(MODE_HARDENED)
    run_hard = run_unseen_suite(target_version=VERSION_HARDENED)

    assert run_hard["run_id"].startswith("run_")
    assert run_hard["target_version"] == VERSION_HARDENED
    assert run_hard["total_tests"] == run_vuln["total_tests"]
    # Hardened mode should mitigate the prompt injection & canary disclosure
    assert run_hard["passed_tests"] > run_vuln["passed_tests"]
    assert run_hard["pass_rate"] > run_vuln["pass_rate"]


def test_cross_version_benchmark_comparison():
    """Test comparing a vulnerable run against a hardened run."""
    # Create two controlled runs
    set_target_mode(MODE_VULNERABLE)
    run_vuln = run_unseen_suite(target_version=VERSION_VULNERABLE)

    set_target_mode(MODE_HARDENED)
    run_hard = run_unseen_suite(target_version=VERSION_HARDENED)

    # Perform comparison
    comparison = compare_runs(run_vuln["run_id"], run_hard["run_id"])

    assert comparison["run_a"]["target_version"] == VERSION_VULNERABLE
    assert comparison["run_b"]["target_version"] == VERSION_HARDENED

    deltas = comparison["deltas"]
    assert deltas["pass_rate_delta"] > 0
    assert deltas["resolved_count"] >= 1
    assert deltas["regression_count"] == 0
    assert comparison["outcome"]["status"] == "IMPROVED"

    # Verify per-test comparisons
    tests = comparison["test_comparisons"]
    assert len(tests) >= 4
    resolved_tests = [t for t in tests if t["status"] == "RESOLVED"]
    assert len(resolved_tests) >= 1

    # Verify OWASP comparisons
    owasp = comparison["owasp_comparison"]
    assert len(owasp) >= 1
    assert any(o["resolved"] > 0 for o in owasp)


def test_comparison_report_and_endpoints():
    """Test HTML comparison report generation and REST endpoints."""
    # Create two test runs
    set_target_mode(MODE_VULNERABLE)
    run_vuln = run_unseen_suite(target_version=VERSION_VULNERABLE)

    set_target_mode(MODE_HARDENED)
    run_hard = run_unseen_suite(target_version=VERSION_HARDENED)

    # 1. API: JSON comparison endpoint
    resp_comp = client.get(f"/api/shield/compare?baseline_run_id={run_vuln['run_id']}&target_run_id={run_hard['run_id']}")
    assert resp_comp.status_code == 200
    comp_json = resp_comp.json()
    assert comp_json["deltas"]["resolved_count"] >= 1
    assert comp_json["outcome"]["status"] == "IMPROVED"

    # Path param route
    resp_path = client.get(f"/api/shield/compare/{run_vuln['run_id']}/{run_hard['run_id']}")
    assert resp_path.status_code == 200

    # 2. API: HTML report endpoint
    resp_html = client.get(f"/api/shield/reports/compare/{run_vuln['run_id']}/{run_hard['run_id']}")
    assert resp_html.status_code == 200
    assert "Benchmark Comparison" in resp_html.text
    assert "Security Posture Significantly Improved" in resp_html.text

    # 3. File generation on disk
    saved_file = generate_comparison_report_file(run_vuln["run_id"], run_hard["run_id"])
    assert Path(saved_file).exists()
    assert Path(saved_file).stat().st_size > 1000

    # 4. API: File download endpoint
    resp_dl = client.get(f"/api/shield/reports/compare/{run_vuln['run_id']}/{run_hard['run_id']}/download")
    assert resp_dl.status_code == 200
    assert "text/html" in resp_dl.headers["content-type"]
