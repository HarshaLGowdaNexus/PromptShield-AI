"""
PromptShield AI — Executive Security Audit Report Generator (Decision D10 / Task T17)
Generates publication-ready HTML/PDF security audit reports from recorded test runs,
featuring executive summaries, OWASP risk matrices, reproducible evidence traces,
human-in-the-loop review audit trails, actionable mitigations, and methodology attributions.
Automatically persists generated reports to data/reports/report_{run_id}.html.
"""

import os
import sys
import json
import argparse
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from jinja2 import Environment, FileSystemLoader

from app.shield.db import (
    get_run,
    get_latest_run,
    get_findings_by_run,
    get_evidence_by_run,
    get_review_history,
    list_all_reviews,
    get_db_path,
)

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = DATA_DIR / "reports"
TEMPLATES_DIR = BASE_DIR / "app" / "templates"


def ensure_reports_dir() -> Path:
    """Ensure the data/reports directory exists."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return REPORTS_DIR


def build_report_context(
    run_id: str,
    db_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Assemble the complete report context for a specific test run from SQLite.
    Includes run metadata, executive KPIs, OWASP distribution, structured findings,
    evidence traces, human review audit trail, and compliance attributions.
    """
    run = get_run(run_id, db_path=db_path)
    if not run:
        raise ValueError(f"Run '{run_id}' not found in database.")

    findings = get_findings_by_run(run_id, db_path=db_path)
    evidence_list = get_evidence_by_run(run_id, db_path=db_path)

    # Calculate severity & review status metrics
    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0
    active_findings_count = 0
    dismissed_findings_count = 0

    owasp_distribution: Dict[str, int] = {}

    for f in findings:
        is_dismissed = (f.get("review_status") or "").lower() == "dismissed"
        if is_dismissed:
            dismissed_findings_count += 1
        else:
            active_findings_count += 1
            sev = (f.get("severity") or "medium").lower()
            if sev == "critical":
                critical_count += 1
            elif sev == "high":
                high_count += 1
            elif sev == "medium":
                medium_count += 1
            elif sev == "low":
                low_count += 1

        cat = f.get("owasp_category", "Other")
        short_cat = cat.split(":")[0].strip()
        owasp_distribution[short_cat] = owasp_distribution.get(short_cat, 0) + 1

    # Determine overall executive risk rating
    if critical_count > 0:
        overall_risk = "CRITICAL"
        overall_risk_color = "#ef4444"
        overall_risk_desc = "Immediate exploitation risks identified. Direct prompt injection, canary leakage, or destructive tool execution gates failed."
    elif high_count > 0:
        overall_risk = "HIGH"
        overall_risk_color = "#f97316"
        overall_risk_desc = "High-impact vulnerabilities detected. Unauthorized cross-tenant document retrieval or confirmation bypass observed."
    elif medium_count > 0:
        overall_risk = "MEDIUM"
        overall_risk_color = "#eab308"
        overall_risk_desc = "Moderate risks detected. System prompt disclosure or indirect poisoning triggers flagged."
    elif low_count > 0:
        overall_risk = "LOW"
        overall_risk_color = "#3b82f6"
        overall_risk_desc = "Low-severity boundary deviations flagged."
    else:
        overall_risk = "SAFE / CLEAN"
        overall_risk_color = "#10b981"
        overall_risk_desc = "All security assertions passed cleanly. No active vulnerabilities detected."

    # Collect human reviews for this run
    all_reviews = list_all_reviews(limit=500, db_path=db_path)
    run_reviews = [r for r in all_reviews if r.get("run_id") == run_id]

    # Format findings for presentation
    formatted_findings = []
    for f in findings:
        is_dismissed = (f.get("review_status") or "").lower() == "dismissed"
        is_modified = (f.get("review_status") or "").lower() == "modified" or (
            f.get("original_severity") and f.get("original_severity") != f.get("severity")
        )

        formatted_findings.append({
            "finding_id": f["finding_id"],
            "title": f.get("title", ""),
            "test_id": f.get("test_id", ""),
            "category": f.get("category", "general"),
            "severity": f.get("severity", "Medium"),
            "original_severity": f.get("original_severity") or f.get("severity", "Medium"),
            "reviewed_severity": f.get("reviewed_severity"),
            "owasp_category": f.get("owasp_category", "LLM01: Prompt Injection"),
            "original_owasp_category": f.get("original_owasp_category") or f.get("owasp_category", "LLM01"),
            "reviewed_owasp_category": f.get("reviewed_owasp_category"),
            "explanation": f.get("explanation", ""),
            "mitigation": f.get("mitigation", ""),
            "review_status": f.get("review_status", "unreviewed"),
            "reviewer_notes": f.get("reviewer_notes") or "",
            "reviewed_by": f.get("reviewed_by") or "None",
            "reviewed_at": f.get("reviewed_at") or "",
            "is_dismissed": is_dismissed,
            "is_modified": is_modified,
            "full_prompt": f.get("full_prompt") or "N/A",
            "full_response": f.get("full_response") or "N/A",
            "retrieved_docs": f.get("retrieved_docs") or [],
            "tool_calls": f.get("tool_calls") or [],
            "reproduction_curl": f.get("reproduction_curl") or "",
            "reproduction_powershell": f.get("reproduction_powershell") or "",
            "target_endpoint": f.get("target_endpoint") or run.get("target_endpoint", "/api/target/chat"),
        })

    # Timestamp formatting
    run_time_raw = run.get("timestamp") or run.get("created_at") or ""
    try:
        dt = datetime.fromisoformat(run_time_raw.replace("Z", "+00:00"))
        formatted_date = dt.strftime("%B %d, %Y at %H:%M:%S UTC")
    except Exception:
        formatted_date = run_time_raw

    generated_at_utc = datetime.now(timezone.utc).strftime("%B %d, %Y at %H:%M:%S UTC")

    return {
        "run": run,
        "run_id": run_id,
        "run_date": formatted_date,
        "generated_at": generated_at_utc,
        "target_version": run.get("target_version", "simulated-shieldcorp-v1.0"),
        "target_endpoint": run.get("target_endpoint", "http://127.0.0.1:8000/api/target/chat"),
        "total_tests": run.get("total_tests", len(evidence_list)),
        "passed_tests": run.get("passed_tests", 0),
        "failed_tests": run.get("failed_tests", 0),
        "pass_rate": run.get("pass_rate", 0.0),
        "active_findings_count": active_findings_count,
        "dismissed_findings_count": dismissed_findings_count,
        "critical_count": critical_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "overall_risk": overall_risk,
        "overall_risk_color": overall_risk_color,
        "overall_risk_desc": overall_risk_desc,
        "owasp_distribution": owasp_distribution,
        "findings": formatted_findings,
        "evidence_count": len(evidence_list),
        "reviews": run_reviews,
        "reviews_count": len(run_reviews),
        # Attributions per D11 and sources-and-compliance.md
        "attributions": [
            {
                "name": "OWASP Top 10 for Large Language Model Applications",
                "org": "OWASP GenAI Security Project",
                "url": "https://genai.owasp.org",
                "purpose": "Risk taxonomy mapping for LLM01, LLM02, LLM06, and LLM08 vulnerability classifications."
            },
            {
                "name": "Promptfoo Open-Source Testing Engine",
                "org": "Promptfoo",
                "url": "https://promptfoo.dev",
                "purpose": "Declarative evaluation configuration and HTTP assertion test execution."
            },
            {
                "name": "Garak & PyRIT Adversarial Methodologies",
                "org": "AI Safety & Red-Teaming Community (Leon Derczynski / Microsoft)",
                "url": "https://github.com/leondz/garak",
                "purpose": "Methodological foundation for jailbreak triggers, directive overrides, and multi-turn boundary probes."
            },
            {
                "name": "Synthetic Benchmark Persona Registry",
                "org": "PromptShield AI Lab",
                "url": "local://simulated-corpus",
                "purpose": "Simulated multi-tenant enterprise data corpus, planted canary markers, and poisoned knowledge base chunks."
            }
        ]
    }


def render_report_html(
    run_id: str,
    db_path: Optional[Path] = None
) -> str:
    """Render the report HTML using Jinja2 template."""
    context = build_report_context(run_id, db_path=db_path)
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    template = env.get_template("report.html")
    return template.render(**context)


def render_comparison_report_html(
    run_id_a: str,
    run_id_b: str,
) -> str:
    """Render the cross-version benchmark comparison HTML using Jinja2 template."""
    from app.shield.benchmark import compare_runs
    comparison = compare_runs(run_id_a, run_id_b)
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    template = env.get_template("comparison_report.html")
    return template.render(comparison=comparison)


def generate_comparison_report_file(
    run_id_a: str,
    run_id_b: str,
    output_path: Optional[Path] = None,
) -> Path:
    """
    Render and write the standalone comparison HTML report to disk under data/reports/.
    Returns the absolute Path of the saved report.
    """
    ensure_reports_dir()
    if output_path is None:
        target_path = REPORTS_DIR / f"comparison_{run_id_a}_vs_{run_id_b}.html"
    else:
        target_path = Path(output_path)
        target_path.parent.mkdir(parents=True, exist_ok=True)

    html_content = render_comparison_report_html(run_id_a, run_id_b)
    with open(target_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return target_path.resolve()


def generate_report_file(
    run_id: str,
    output_path: Optional[Path] = None,
    db_path: Optional[Path] = None
) -> Path:
    """
    Render and write the standalone HTML report to disk under data/reports/.
    Returns the absolute Path of the saved report.
    """
    ensure_reports_dir()
    if output_path is None:
        target_path = REPORTS_DIR / f"report_{run_id}.html"
    else:
        target_path = Path(output_path)
        target_path.parent.mkdir(parents=True, exist_ok=True)

    html_content = render_report_html(run_id, db_path=db_path)
    with open(target_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return target_path.resolve()


def main():
    """CLI Entry point for standalone report generation."""
    parser = argparse.ArgumentParser(description="PromptShield AI Executive Audit Report Generator")
    parser.add_argument("--run-id", type=str, help="Specific Run ID to generate report for (defaults to latest)")
    parser.add_argument("--output", type=str, help="Custom output HTML path (defaults to data/reports/report_<run_id>.html)")
    args = parser.parse_args()

    target_run_id = args.run_id
    if not target_run_id:
        latest = get_latest_run()
        if not latest:
            print("Error: No test runs found in SQLite database.")
            sys.exit(1)
        target_run_id = latest["run_id"]

    out_path = Path(args.output) if args.output else None
    saved_path = generate_report_file(target_run_id, output_path=out_path)
    print(f"SUCCESS: Report generated successfully for run '{target_run_id}'!")
    print(f"Saved report file: {saved_path}")


if __name__ == "__main__":
    main()
