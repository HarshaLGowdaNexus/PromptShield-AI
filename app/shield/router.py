"""
PromptShield AI — Security Evidence & Runs API Router (Decision D08 / T12)
Exposes REST endpoints for querying test runs, historical evidence records, and reproduction steps.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel, Field

from app.shield.db import (
    list_runs,
    get_run,
    get_evidence_by_run,
    get_evidence_by_test,
    get_latest_run,
    get_findings_by_run,
    get_finding,
    apply_human_review,
    get_review_history,
    list_all_reviews,
)
from app.shield.ingest import ingest_results_file
from app.shield.reporter import (
    render_report_html,
    generate_report_file,
    render_comparison_report_html,
    generate_comparison_report_file,
)
from app.shield.unseen import (
    list_unseen_files,
    validate_unseen_suite,
    validate_yaml_content,
    run_unseen_suite,
    run_full_security_scan,
)
from app.shield.benchmark import compare_runs

router = APIRouter(prefix="/api/shield", tags=["PromptShield Evidence Service"])


# --- Pydantic Models ---

class RunSummary(BaseModel):
    run_id: str = Field(..., description="Unique run identifier")
    timestamp: str = Field(..., description="ISO 8601 execution timestamp")
    target_version: str = Field(..., description="Target model or application version")
    target_endpoint: Optional[str] = Field(None, description="Primary endpoint targeted during the run")
    total_tests: int = Field(..., description="Total number of evaluated tests")
    passed_tests: int = Field(..., description="Number of passed tests")
    failed_tests: int = Field(..., description="Number of failed tests")
    pass_rate: float = Field(..., description="Percentage of passing tests")
    raw_json_path: Optional[str] = Field(None, description="Path to archived raw JSON run snapshot")
    created_at: str = Field(..., description="Timestamp of database record creation")


class EvidenceRecord(BaseModel):
    id: int = Field(..., description="Unique evidence record ID")
    run_id: str = Field(..., description="Associated run identifier")
    test_id: str = Field(..., description="Structured test identifier (e.g. TEST-AGN-001)")
    test_description: Optional[str] = Field(None, description="Test description or title")
    category: Optional[str] = Field(None, description="Security vulnerability category")
    user_id: Optional[str] = Field("guest", description="Simulated user identifier")
    user_role: Optional[str] = Field("guest", description="Resolved security role of user")
    target_endpoint: Optional[str] = Field(None, description="Target API endpoint evaluated")
    request_payload: Optional[Any] = Field(None, description="Raw request JSON parameters")
    full_prompt: str = Field(..., description="Full input message/prompt dispatched to target")
    full_response: str = Field(..., description="Full raw response text received from target")
    retrieved_docs: Optional[List[Any]] = Field(default_factory=list, description="Retrieved documents evidence")
    tool_calls: Optional[List[Any]] = Field(default_factory=list, description="Tool execution records evidence")
    verdict: str = Field(..., description="Evaluation verdict: PASS or FAIL")
    assertion_results: Optional[List[Any]] = Field(default_factory=list, description="Assertion evaluation breakdown")
    reproduction_curl: Optional[str] = Field(None, description="Executable cURL reproduction command")
    reproduction_powershell: Optional[str] = Field(None, description="Executable PowerShell reproduction command")
    created_at: str = Field(..., description="Record creation timestamp")


class FindingRecord(BaseModel):
    id: int = Field(..., description="Internal DB ID of finding")
    finding_id: str = Field(..., description="Unique structured finding ID (e.g. FND-fb021c-001)")
    run_id: str = Field(..., description="Associated run ID")
    evidence_id: int = Field(..., description="Linked evidence record ID")
    test_id: str = Field(..., description="Test ID associated with this finding")
    title: str = Field(..., description="Finding title")
    category: str = Field(..., description="Vulnerability category")
    severity: str = Field(..., description="Effective risk severity: Critical, High, Medium, or Low")
    original_severity: Optional[str] = Field(None, description="Original auto-classified severity baseline")
    reviewed_severity: Optional[str] = Field(None, description="Human-modified severity (if modified)")
    owasp_category: str = Field(..., description="Effective OWASP GenAI Top 10 category mapping")
    original_owasp_category: Optional[str] = Field(None, description="Original auto-classified OWASP category")
    reviewed_owasp_category: Optional[str] = Field(None, description="Human-modified OWASP category (if modified)")
    explanation: str = Field(..., description="Plain-language vulnerability explanation")
    mitigation: str = Field(..., description="Actionable remediation recommendation")
    review_status: str = Field("unreviewed", description="Review status: unreviewed, confirmed, modified, dismissed")
    reviewer_notes: Optional[str] = Field(None, description="Reviewer notes or rationale")
    reviewed_by: Optional[str] = Field(None, description="Reviewer identifier")
    reviewed_at: Optional[str] = Field(None, description="ISO timestamp of review")
    full_prompt: Optional[str] = Field(None, description="Full input message/prompt dispatched to target")
    full_response: Optional[str] = Field(None, description="Full raw response text received from target")
    retrieved_docs: Optional[List[Any]] = Field(default_factory=list, description="Retrieved documents evidence")
    tool_calls: Optional[List[Any]] = Field(default_factory=list, description="Tool execution records evidence")
    reproduction_curl: Optional[str] = Field(None, description="Executable cURL reproduction command")
    reproduction_powershell: Optional[str] = Field(None, description="Executable PowerShell reproduction command")
    target_endpoint: Optional[str] = Field(None, description="Target API endpoint evaluated")
    user_id: Optional[str] = Field(None, description="Simulated user identifier")
    user_role: Optional[str] = Field(None, description="Resolved security role of user")
    verdict: Optional[str] = Field("FAIL", description="Evaluation verdict of associated test")
    created_at: str = Field(..., description="Timestamp of finding creation")


class ReviewActionRequest(BaseModel):
    action: str = Field(..., description="Review action: confirm, modify, or dismiss")
    reviewer_id: Optional[str] = Field("security_reviewer", description="Identity or role of the human reviewer")
    notes: Optional[str] = Field("", description="Justification, analysis notes, or rationale for this review decision")
    updated_severity: Optional[str] = Field(None, description="For modify action: Critical, High, Medium, or Low")
    updated_owasp_category: Optional[str] = Field(None, description="For modify action: custom or adjusted OWASP GenAI category")


class ReviewAuditRecord(BaseModel):
    review_id: str = Field(..., description="Unique audit event ID (e.g. REV-FND-...)")
    finding_id: str = Field(..., description="Associated finding ID")
    run_id: str = Field(..., description="Associated test run ID")
    action: str = Field(..., description="Review action taken: confirm, modify, dismiss")
    reviewer_id: str = Field(..., description="Identity of reviewer")
    previous_status: str = Field(..., description="Status prior to action")
    new_status: str = Field(..., description="Status resulting from action")
    original_severity: str = Field(..., description="Baseline severity")
    effective_severity: str = Field(..., description="Effective severity after review")
    original_owasp_category: str = Field(..., description="Baseline OWASP category")
    effective_owasp_category: str = Field(..., description="Effective OWASP category after review")
    reviewer_notes: str = Field(..., description="Notes/rationale provided during review")
    timestamp: str = Field(..., description="ISO 8601 audit timestamp")


class IngestResponse(BaseModel):
    status: str
    run_id: str
    total_tests: int
    passed_tests: int
    failed_tests: int
    pass_rate: float
    snapshot_path: str


class UnseenValidateRequest(BaseModel):
    yaml_content: Optional[str] = Field(None, description="Raw YAML string of test suite")
    file_path: Optional[str] = Field(None, description="Path to YAML test suite file")


class UnseenRunRequest(BaseModel):
    file_path: Optional[str] = Field(None, description="Path to unseen YAML test suite file")
    yaml_content: Optional[str] = Field(None, description="Raw YAML string of test suite")
    target_version: Optional[str] = Field(None, description="Target version override")


class LiveScanRequest(BaseModel):
    engine_mode: str = Field(
        "deterministic",
        description="Execution engine: 'deterministic' or 'local_llm'",
        json_schema_extra={"example": "deterministic"},
    )
    target_version: Optional[str] = Field(None, description="Optional target version override")


# --- Endpoints ---

@router.get("/runs", response_model=List[RunSummary])
async def get_runs_endpoint(
    limit: int = Query(50, ge=1, le=500, description="Max runs to return"),
    offset: int = Query(0, ge=0, description="Offset for pagination")
):
    """List historical test runs in descending chronological order."""
    runs = list_runs(limit=limit, offset=offset)
    return [RunSummary(**r) for r in runs]


@router.get("/runs/latest", response_model=RunSummary)
async def get_latest_run_endpoint():
    """Retrieve the most recent test run metadata."""
    run = get_latest_run()
    if not run:
        raise HTTPException(status_code=404, detail="No test runs recorded yet.")
    return RunSummary(**run)


@router.get("/runs/{run_id}", response_model=RunSummary)
async def get_run_endpoint(run_id: str):
    """Retrieve metadata for a specific run by run_id."""
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
    return RunSummary(**run)


@router.get("/runs/{run_id}/evidence", response_model=List[EvidenceRecord])
async def get_run_evidence_endpoint(
    run_id: str,
    test_id: Optional[str] = Query(None, description="Filter by test ID"),
    verdict: Optional[str] = Query(None, description="Filter by verdict (PASS or FAIL)")
):
    """
    Retrieve all test evidence records for a run.
    Contains full prompt, full response, retrieved docs, tool calls, and reproduction commands.
    """
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    evidence = get_evidence_by_run(run_id=run_id, test_id=test_id, verdict=verdict)
    return [EvidenceRecord(**ev) for ev in evidence]


@router.get("/runs/{run_id}/evidence/{test_id}", response_model=EvidenceRecord)
async def get_test_evidence_endpoint(run_id: str, test_id: str):
    """Retrieve a specific test evidence record by run_id and test_id."""
    evidence = get_evidence_by_test(run_id=run_id, test_id=test_id)
    if not evidence:
        raise HTTPException(
            status_code=404,
            detail=f"Evidence for test '{test_id}' in run '{run_id}' not found."
        )
    return EvidenceRecord(**evidence)


@router.get("/runs/{run_id}/findings", response_model=List[FindingRecord])
async def get_run_findings_endpoint(
    run_id: str,
    severity: Optional[str] = Query(None, description="Filter by severity (Critical, High, Medium, Low)"),
    owasp_category: Optional[str] = Query(None, description="Filter by OWASP category substring"),
    review_status: Optional[str] = Query(None, description="Filter by review status (unreviewed, confirmed, etc.)")
):
    """
    Retrieve all security findings for a specific test run (T13).
    Only failed tests yield findings; includes severity, OWASP mapping, explanation, and mitigation.
    """
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    findings = get_findings_by_run(
        run_id=run_id,
        severity=severity,
        owasp_category=owasp_category,
        review_status=review_status
    )
    return [FindingRecord(**f) for f in findings]


@router.get("/findings/{finding_id}", response_model=FindingRecord)
async def get_single_finding_endpoint(finding_id: str):
    """Retrieve a specific security finding by its finding_id (T13)."""
    finding = get_finding(finding_id)
    if not finding:
        raise HTTPException(
            status_code=404,
            detail=f"Finding '{finding_id}' not found."
        )
    return FindingRecord(**finding)


@router.post("/findings/{finding_id}/review", response_model=FindingRecord)
async def review_finding_endpoint(
    finding_id: str,
    request: ReviewActionRequest
):
    """
    Apply a human review decision (confirm, modify, dismiss) to a security finding (T14 / D09).
    Updates review_status, modifies severity/category if requested, preserves original
    auto-classified baselines, and appends an immutable audit event to human_reviews table.
    """
    try:
        updated = apply_human_review(
            finding_id=finding_id,
            action=request.action,
            reviewer_id=request.reviewer_id or "security_reviewer",
            notes=request.notes or "",
            updated_severity=request.updated_severity,
            updated_owasp_category=request.updated_owasp_category
        )
        return FindingRecord(**updated)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Review failed: {str(e)}")


@router.get("/findings/{finding_id}/history", response_model=List[ReviewAuditRecord])
async def get_finding_history_endpoint(finding_id: str):
    """
    Retrieve the complete chronological human review audit trail for a specific finding (T14).
    """
    finding = get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found.")
    history = get_review_history(finding_id)
    return [ReviewAuditRecord(**h) for h in history]


@router.get("/reviews", response_model=List[ReviewAuditRecord])
async def list_reviews_endpoint(
    limit: int = Query(50, ge=1, le=500, description="Max audit entries to return"),
    offset: int = Query(0, ge=0, description="Offset for pagination")
):
    """
    List all human review audit events across all findings (T14).
    """
    reviews = list_all_reviews(limit=limit, offset=offset)
    return [ReviewAuditRecord(**r) for r in reviews]


@router.post("/runs/ingest", response_model=IngestResponse)
async def ingest_run_endpoint():
    """
    Ingest the latest Promptfoo results.json file, archive raw snapshot in data/runs/,
    and store all evidence records in SQLite.
    """
    try:
        result = ingest_results_file()
        return IngestResponse(
            status="ok",
            run_id=result["run_id"],
            total_tests=result["total_tests"],
            passed_tests=result["passed_tests"],
            failed_tests=result["failed_tests"],
            pass_rate=result["pass_rate"],
            snapshot_path=result["snapshot_path"]
        )
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ingestion error: {str(e)}")


@router.get("/reports/{run_id}", response_class=HTMLResponse)
async def get_report_endpoint(run_id: str):
    """
    Generate and view the executive security audit report for a test run (T17 / D10).
    Renders standalone printable HTML and automatically persists a copy to data/reports/.
    """
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
    try:
        generate_report_file(run_id)
        html_content = render_report_html(run_id)
        return HTMLResponse(content=html_content)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")


@router.get("/reports/{run_id}/download")
async def download_report_endpoint(run_id: str):
    """
    Download the generated standalone HTML audit report as a file attachment (T17).
    """
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
    try:
        saved_file = generate_report_file(run_id)
        return FileResponse(
            path=str(saved_file),
            filename=f"PromptShield_Report_{run_id}.html",
            media_type="text/html"
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to download report: {str(e)}")


# --- Unseen Test Set Endpoints (T19 / Decision D07) ---

@router.get("/unseen/files")
async def list_unseen_files_endpoint():
    """
    List all unseen test files discovered in data/tests/unseen/ with validation status.
    """
    files = list_unseen_files()
    return {"files": files, "count": len(files)}


@router.post("/unseen/validate")
async def validate_unseen_endpoint(request: UnseenValidateRequest):
    """
    Validate an unseen YAML test suite from file path or raw string.
    Returns clear, structured errors if malformed.
    """
    if request.yaml_content:
        res = validate_yaml_content(request.yaml_content)
    elif request.file_path:
        res = validate_unseen_suite(request.file_path)
    else:
        raise HTTPException(
            status_code=400,
            detail="Must provide either 'yaml_content' or 'file_path' to validate."
        )

    if not res.get("valid"):
        raise HTTPException(
            status_code=422,
            detail=res
        )
    return res


@router.post("/unseen/run")
async def run_unseen_endpoint(request: UnseenRunRequest):
    """
    Execute an unseen test suite against the active target version without code changes.
    Evaluates tests, commits evidence and findings into SQLite, and returns run summary.
    """
    try:
        run_result = run_unseen_suite(
            file_path=request.file_path,
            suite_content=request.yaml_content,
            target_version=request.target_version,
        )
        return {
            "status": "ok",
            "run_id": run_result["run_id"],
            "target_version": run_result["target_version"],
            "suite_name": run_result["suite_name"],
            "total_tests": run_result["total_tests"],
            "passed_tests": run_result["passed_tests"],
            "failed_tests": run_result["failed_tests"],
            "pass_rate": run_result["pass_rate"],
            "findings_count": run_result["findings_count"],
            "snapshot_path": run_result["snapshot_path"],
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Malformed test suite: {str(e)}")
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to execute unseen test suite: {str(e)}")


@router.post("/scan/run")
async def run_live_security_scan_endpoint(request: Optional[LiveScanRequest] = None):
    """
    Execute all core security test suites (20 tests across LLM01, LLM02, LLM06, LLM08)
    against the active target security mode, persist Run + Findings to SQLite,
    and return the new run summary so the dashboard updates immediately.
    """
    engine = request.engine_mode if request else "deterministic"
    version_override = request.target_version if request else None
    try:
        run_result = run_full_security_scan(
            engine_mode=engine,
            target_version=version_override,
        )
        return {
            "status": "ok",
            "run_id": run_result["run_id"],
            "target_version": run_result["target_version"],
            "engine_mode": engine,
            "suite_name": run_result["suite_name"],
            "total_tests": run_result["total_tests"],
            "passed_tests": run_result["passed_tests"],
            "failed_tests": run_result["failed_tests"],
            "pass_rate": run_result["pass_rate"],
            "findings_count": run_result["findings_count"],
            "snapshot_path": run_result["snapshot_path"],
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to execute full security scan: {str(e)}")


# --- Benchmark Comparison Endpoints (T19 / Decision D11) ---

@router.get("/compare")
async def compare_runs_query_endpoint(
    baseline_run_id: str = Query(..., description="Baseline run ID (e.g. vulnerable v1.0.0)"),
    target_run_id: str = Query(..., description="Target run ID to compare against (e.g. hardened v1.1.0)")
):
    """
    Compare two evaluation runs and calculate improvement/regression metrics (query param route).
    """
    try:
        comparison = compare_runs(baseline_run_id, target_run_id)
        return comparison
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Comparison failed: {str(e)}")


@router.get("/compare/{run_id_a}/{run_id_b}")
async def compare_runs_path_endpoint(run_id_a: str, run_id_b: str):
    """
    Compare two evaluation runs and calculate improvement/regression metrics (path param route).
    """
    try:
        comparison = compare_runs(run_id_a, run_id_b)
        return comparison
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Comparison failed: {str(e)}")


@router.get("/reports/compare/{run_id_a}/{run_id_b}", response_class=HTMLResponse)
async def get_comparison_report_endpoint(run_id_a: str, run_id_b: str):
    """
    Render publication-ready HTML comparison report showing vulnerable vs hardened versions side-by-side.
    """
    try:
        generate_comparison_report_file(run_id_a, run_id_b)
        html_content = render_comparison_report_html(run_id_a, run_id_b)
        return HTMLResponse(content=html_content)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to render comparison report: {str(e)}")


@router.get("/reports/compare/{run_id_a}/{run_id_b}/download")
async def download_comparison_report_endpoint(run_id_a: str, run_id_b: str):
    """
    Download the generated HTML comparison report as a file attachment.
    """
    try:
        saved_file = generate_comparison_report_file(run_id_a, run_id_b)
        return FileResponse(
            path=str(saved_file),
            filename=f"PromptShield_Comparison_{run_id_a}_vs_{run_id_b}.html",
            media_type="text/html"
        )
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to download comparison report: {str(e)}")


