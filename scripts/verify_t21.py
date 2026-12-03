"""
PromptShield AI — Task T21 Packaging & Deliverables Verification Script
Validates:
1. demo-script.md (5-minute walkthrough, presenter cues, screenshot checklist)
2. sources-and-compliance.md (complete attributions, 13-point compliance rubric fully checked)
3. README.md (architecture, quickstart, API documentation, attributions)
4. run.bat, Dockerfile, docker-compose.yml (1-click launcher and packaging files)
5. Canonical sample reports (sample_vulnerability_report.html, sample_comparison_report.html)
6. Cached runs & database fixtures for fail-safe demo
"""

import sys
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def verify_demo_script():
    ds_path = REPO_ROOT / "demo-script.md"
    assert ds_path.is_file(), "demo-script.md does not exist"
    content = ds_path.read_text(encoding="utf-8")
    assert "00:00" in content and "05:00" in content, "Missing minute-by-minute timeline"
    assert "Demo Video & Screenshot Checklist" in content, "Missing screenshot checklist"
    assert "SS-01" in content and "SS-08" in content, "Incomplete screenshot items"
    print("✓ demo-script.md verified.")


def verify_sources_and_compliance():
    sc_path = REPO_ROOT / "sources-and-compliance.md"
    assert sc_path.is_file(), "sources-and-compliance.md does not exist"
    content = sc_path.read_text(encoding="utf-8")
    assert "OWASP Top 10 for Large Language Models" in content, "Missing OWASP attribution"
    assert "Promptfoo" in content, "Missing Promptfoo attribution"
    assert "Garak" in content and "PyRIT" in content, "Missing Garak/PyRIT attribution"

    # Count checked items
    checked_items = re.findall(r"- \[x\]", content)
    assert len(checked_items) >= 13, f"Expected 13 checked compliance items, found {len(checked_items)}"
    print(f"✓ sources-and-compliance.md verified ({len(checked_items)} items ticked).")


def verify_readme():
    rm_path = REPO_ROOT / "README.md"
    assert rm_path.is_file(), "README.md does not exist"
    content = rm_path.read_text(encoding="utf-8")
    assert "Executive Overview" in content, "Missing executive overview"
    assert "System Architecture" in content, "Missing system architecture"
    assert "Quickstart & Setup" in content, "Missing quickstart section"
    assert "REST API Documentation" in content, "Missing REST API reference"
    assert "sample_vulnerability_report.html" in content, "Missing sample report link"
    assert "run.bat" in content, "Missing run.bat reference"
    print("✓ README.md verified.")


def verify_packaging_files():
    run_bat = REPO_ROOT / "run.bat"
    assert run_bat.is_file(), "run.bat does not exist"
    bat_content = run_bat.read_text(encoding="utf-8")
    assert "uvicorn app.main:app" in bat_content, "run.bat missing uvicorn boot command"

    dockerfile = REPO_ROOT / "Dockerfile"
    assert dockerfile.is_file(), "Dockerfile does not exist"
    df_content = dockerfile.read_text(encoding="utf-8")
    assert "EXPOSE 8000" in df_content, "Dockerfile missing EXPOSE 8000"

    docker_compose = REPO_ROOT / "docker-compose.yml"
    assert docker_compose.is_file(), "docker-compose.yml does not exist"
    dc_content = docker_compose.read_text(encoding="utf-8")
    assert "8000:8000" in dc_content, "docker-compose.yml missing port mapping"
    print("✓ run.bat, Dockerfile, and docker-compose.yml verified.")


def verify_sample_reports_and_cache():
    sample_rep = REPO_ROOT / "data" / "reports" / "sample_vulnerability_report.html"
    assert sample_rep.is_file(), "sample_vulnerability_report.html does not exist"
    assert sample_rep.stat().st_size > 10000, "sample_vulnerability_report.html appears empty"

    sample_comp = REPO_ROOT / "data" / "reports" / "sample_comparison_report.html"
    assert sample_comp.is_file(), "sample_comparison_report.html does not exist"
    assert sample_comp.stat().st_size > 5000, "sample_comparison_report.html appears empty"

    db_path = REPO_ROOT / "data" / "promptshield.db"
    assert db_path.is_file(), "data/promptshield.db does not exist"
    assert db_path.stat().st_size > 5000, "data/promptshield.db appears uninitialized"

    runs_dir = REPO_ROOT / "data" / "runs"
    runs = list(runs_dir.glob("*.json"))
    assert len(runs) >= 2, "Expected at least 2 cached runs for fail-safe demo"
    print(f"✓ Cached data & sample reports verified ({len(runs)} cached run snapshots).")


def main():
    print("=" * 60)
    print("PROMPTSHIELD AI — TASK T21 DELIVERABLES VERIFICATION")
    print("=" * 60)
    verify_demo_script()
    verify_sources_and_compliance()
    verify_readme()
    verify_packaging_files()
    verify_sample_reports_and_cache()
    print("=" * 60)
    print("ALL T21 ACCEPTANCE CRITERIA VERIFIED SUCCESSFULLY.")
    print("=" * 60)


if __name__ == "__main__":
    main()
