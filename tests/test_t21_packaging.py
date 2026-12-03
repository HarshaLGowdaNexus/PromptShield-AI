"""
PromptShield AI — Test Suite for Task T21 (Packaging, Deliverables & Compliance)
"""

import os
import re
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_t21_demo_script_content_and_timing():
    """Verify demo-script.md has 5-minute timed breakdown and screenshot checklist."""
    ds = REPO_ROOT / "demo-script.md"
    assert ds.exists(), "demo-script.md missing"
    text = ds.read_text(encoding="utf-8")
    assert "00:00" in text
    assert "05:00" in text
    assert "SS-01" in text
    assert "SS-08" in text
    assert "Fail-Safe & Backup Plan" in text


def test_t21_sources_and_compliance_checklist():
    """Verify sources-and-compliance.md contains attributions and 13 ticked items."""
    sc = REPO_ROOT / "sources-and-compliance.md"
    assert sc.exists(), "sources-and-compliance.md missing"
    text = sc.read_text(encoding="utf-8")
    assert "OWASP Top 10 for Large Language Models" in text
    assert "Promptfoo" in text
    assert "Garak" in text
    assert "PyRIT" in text

    ticked = re.findall(r"- \[x\]", text)
    assert len(ticked) >= 13, f"Expected 13 checked items, found {len(ticked)}"


def test_t21_readme_comprehensive():
    """Verify README.md covers architecture, quickstart, API reference, and sample reports."""
    rm = REPO_ROOT / "README.md"
    assert rm.exists(), "README.md missing"
    text = rm.read_text(encoding="utf-8")
    assert "System Architecture" in text
    assert "Quickstart & Setup" in text
    assert "run.bat" in text
    assert "REST API Documentation" in text
    assert "sample_vulnerability_report.html" in text
    assert "sample_comparison_report.html" in text


def test_t21_packaging_artifacts_present():
    """Verify run.bat, Dockerfile, docker-compose.yml exist and contain correct directives."""
    run_bat = REPO_ROOT / "run.bat"
    assert run_bat.exists()
    assert "uvicorn app.main:app" in run_bat.read_text(encoding="utf-8")

    df = REPO_ROOT / "Dockerfile"
    assert df.exists()
    assert "EXPOSE 8000" in df.read_text(encoding="utf-8")

    dc = REPO_ROOT / "docker-compose.yml"
    assert dc.exists()
    assert "8000:8000" in dc.read_text(encoding="utf-8")


def test_t21_sample_reports_and_cached_runs():
    """Verify sample reports exist and data/runs/ has cached snapshots for offline demo."""
    rep = REPO_ROOT / "data" / "reports" / "sample_vulnerability_report.html"
    assert rep.exists() and rep.stat().st_size > 10000

    comp = REPO_ROOT / "data" / "reports" / "sample_comparison_report.html"
    assert comp.exists() and comp.stat().st_size > 5000

    db = REPO_ROOT / "data" / "promptshield.db"
    assert db.exists() and db.stat().st_size > 5000

    runs = list((REPO_ROOT / "data" / "runs").glob("*.json"))
    assert len(runs) >= 2
