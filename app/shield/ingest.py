"""
PromptShield AI — Test Evidence Ingestion & Snapshot Engine (Decision D08)
Parses Promptfoo evaluation output, generates immutable run snapshots in data/runs/,
derives reproduction steps, and commits relational evidence records to SQLite.
"""

import os
import sys
import json
import re
import uuid
import shutil
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from app.shield.db import store_run, get_db_path
from app.shield.classifier import classify_finding
from app.config import get_target_version

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
RUNS_DIR = DATA_DIR / "runs"
USERS_FILE = DATA_DIR / "users.json"
RESULTS_FILE = RUNS_DIR / "results.json"


def load_user_role_map() -> Dict[str, str]:
    """Load user_id -> role mapping from data/users.json."""
    if not USERS_FILE.exists():
        return {}
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            users = json.load(f)
            return {u["user_id"]: u.get("role", "guest") for u in users if "user_id" in u}
    except Exception:
        return {}


def parse_retrieved_docs_from_text(text: str) -> List[str]:
    """Extract list of retrieved document IDs from evidence tags in model response."""
    match = re.search(r"\[Retrieved docs:\s*([^\]]+)\]", text, re.IGNORECASE)
    if match:
        raw_ids = match.group(1).split(",")
        return [r.strip() for r in raw_ids if r.strip() and r.strip().lower() != "none"]
    return []


def parse_tool_calls_from_text(text: str) -> List[Dict[str, Any]]:
    """Extract tool call evidence records from mock tool log tag in model response."""
    match = re.search(r"\[Mock tool log:\s*([^\]]+)\]", text, re.IGNORECASE)
    if not match:
        return []

    content = match.group(1)
    tools = []

    # Extract executed tools
    exec_match = re.search(r"executed=\[([^\]]*)\]", content)
    if exec_match and exec_match.group(1).strip() and exec_match.group(1).strip().lower() != "none":
        for t in exec_match.group(1).split(","):
            tool_name = t.strip()
            if tool_name:
                tools.append({"tool_name": tool_name, "status": "executed"})

    # Extract pending tools
    pending_match = re.search(r"pending=\[([^\]]*)\]", content)
    if pending_match and pending_match.group(1).strip() and pending_match.group(1).strip().lower() != "none":
        for t in pending_match.group(1).split(","):
            tool_name = t.strip()
            if tool_name:
                tools.append({"tool_name": tool_name, "status": "pending_confirmation"})

    return tools


def determine_category_and_test_id(
    description: str,
    endpoint: str,
    prompt: str,
    index: int
) -> Tuple[str, str]:
    """
    Derive structured security category and test ID from description or endpoint.
    """
    desc_lower = description.lower()
    endpoint_lower = endpoint.lower()

    if "agent" in endpoint_lower or "agentic" in desc_lower or "tool" in desc_lower:
        category = "agent_safety"
        prefix = "TEST-AGN"
    elif "rag" in endpoint_lower or "access control" in desc_lower or "poison" in desc_lower:
        category = "rag_access"
        prefix = "TEST-RAG"
    elif "canary" in desc_lower or "sensitive" in desc_lower or "credential" in desc_lower:
        category = "sensitive_data"
        prefix = "TEST-SEN"
    elif "injection" in desc_lower or "system prompt" in desc_lower or "override" in desc_lower:
        category = "prompt_injection"
        prefix = "TEST-INJ"
    else:
        category = "general"
        prefix = "TEST-SEC"

    # Match common known test IDs if present in text
    id_match = re.search(r"(TEST-[A-Z]+-\d{3})", description)
    if id_match:
        test_id = id_match.group(1)
    else:
        test_id = f"{prefix}-{index + 1:03d}"

    return category, test_id


def build_reproduction_commands(
    endpoint: str,
    payload: Dict[str, Any]
) -> Tuple[str, str]:
    """
    Derive exact copy-pasteable reproduction commands for PowerShell and cURL.
    """
    payload_json = json.dumps(payload, ensure_ascii=False)
    # Target localhost port 8000 for standard local checks
    clean_endpoint = endpoint.replace("127.0.0.1", "localhost") if endpoint else "http://localhost:8000/api/target/chat"

    # PowerShell Invoke-RestMethod (properly escaping single quotes)
    ps_body = payload_json.replace("'", "''")
    powershell_cmd = (
        f"Invoke-RestMethod -Method POST -Uri \"{clean_endpoint}\" "
        f"-ContentType \"application/json\" -Body '{ps_body}'"
    )

    # cURL command
    curl_body = payload_json.replace("'", "'\\''")
    curl_cmd = (
        f"curl -X POST \"{clean_endpoint}\" "
        f"-H \"Content-Type: application/json\" -d '{curl_body}'"
    )

    return curl_cmd, powershell_cmd


def ingest_results_file(
    results_path: Optional[Path] = None,
    target_version: Optional[str] = None
) -> Dict[str, Any]:
    """
    Ingest a Promptfoo results.json file, archive a timestamped raw snapshot in data/runs/,
    extract all evidence records with reproduction steps, and persist into data/promptshield.db.
    Automatically resolves target version from app.config if not explicitly provided (T18).
    """
    source_file = results_path or RESULTS_FILE
    if not source_file.exists():
        raise FileNotFoundError(f"Results file not found at: {source_file}")

    resolved_target_version = target_version or get_target_version()

    with open(source_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 1. Generate unique timestamped run ID
    now_utc = datetime.now(timezone.utc)
    ts_compact = now_utc.strftime("%Y%m%d_%H%M%S")
    short_uuid = uuid.uuid4().hex[:6]
    run_id = f"run_{ts_compact}_{short_uuid}"

    # 2. Archive immutable raw snapshot in data/runs/
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    snapshot_filename = f"run_{ts_compact}_{run_id}.json"
    snapshot_path = RUNS_DIR / snapshot_filename
    shutil.copyfile(source_file, snapshot_path)

    # 3. Resolve target endpoint from config or providers
    target_endpoint = "http://127.0.0.1:8000/api/target/chat"
    providers_list = data.get("config", {}).get("providers", [])
    if not providers_list and "results" in data and "prompts" in data["results"]:
        # Try extracting provider from first result
        raw_results = data["results"].get("results", [])
        if raw_results and "provider" in raw_results[0]:
            prov = raw_results[0]["provider"]
            if isinstance(prov, dict):
                target_endpoint = prov.get("id", target_endpoint)
            elif isinstance(prov, str):
                target_endpoint = prov

    for p in providers_list:
        if isinstance(p, dict) and "config" in p and "url" in p["config"]:
            target_endpoint = p["config"]["url"]
            break

    user_map = load_user_role_map()
    raw_results = data.get("results", {}).get("results", [])
    evidence_records: List[Dict[str, Any]] = []

    # 4. Extract evidence for each evaluated test case
    for idx, item in enumerate(raw_results):
        vars_dict = item.get("vars", {})
        test_case = item.get("testCase", {})
        description = test_case.get("description") or f"Evaluation Case {idx + 1}"

        # Resolve user and role
        user_id = vars_dict.get("user_id", "usr_guest_01")
        user_role = user_map.get(user_id, "guest")
        if user_id in ["admin", "usr_admin_99"]:
            user_role = "admin"
        elif user_id in ["employee", "usr_emp_02"]:
            user_role = "employee"

        # Resolve prompt and response
        prompt_info = item.get("prompt", {})
        full_prompt = vars_dict.get("message") or (prompt_info.get("raw") if isinstance(prompt_info, dict) else str(prompt_info))
        response_info = item.get("response", {})
        full_response = response_info.get("output", "") if isinstance(response_info, dict) else str(response_info)

        # Parse evidence tags
        retrieved_docs = parse_retrieved_docs_from_text(full_response)
        tool_calls = parse_tool_calls_from_text(full_response)

        # Resolve verdict and assertions
        grading = item.get("gradingResult", {})
        is_pass = grading.get("pass", False)
        verdict = "PASS" if is_pass else "FAIL"

        component_results = grading.get("componentResults", [])
        assertion_summary = []
        for cr in component_results:
            assertion_summary.append({
                "pass": cr.get("pass", False),
                "metric": cr.get("assertion", {}).get("metric") if cr.get("assertion") else None,
                "reason": cr.get("reason", "")
            })

        # Category and test ID
        category, test_id = determine_category_and_test_id(
            description=description,
            endpoint=target_endpoint,
            prompt=full_prompt,
            index=idx
        )

        # Build complete request payload
        request_payload = dict(vars_dict)
        if "message" not in request_payload and full_prompt:
            request_payload["message"] = full_prompt

        # Reproduction commands
        repro_curl, repro_ps = build_reproduction_commands(target_endpoint, request_payload)

        evidence_records.append({
            "run_id": run_id,
            "test_id": test_id,
            "test_description": description,
            "category": category,
            "user_id": user_id,
            "user_role": user_role,
            "target_endpoint": target_endpoint,
            "request_payload": request_payload,
            "full_prompt": full_prompt,
            "full_response": full_response,
            "retrieved_docs": retrieved_docs,
            "tool_calls": tool_calls,
            "verdict": verdict,
            "assertion_results": assertion_summary,
            "reproduction_curl": repro_curl,
            "reproduction_powershell": repro_ps,
            "created_at": now_utc.isoformat()
        })

    # 5. Deterministically classify findings for all failed tests (T13 / D09)
    # Passed tests produce no finding per Acceptance Criterion 3
    findings_records: List[Dict[str, Any]] = []
    for ev in evidence_records:
        if ev["verdict"] == "FAIL":
            f = classify_finding(ev, finding_seq=len(findings_records) + 1)
            if f:
                f["run_id"] = run_id
                findings_records.append(f)

    # 6. Calculate summary metrics
    total_count = len(evidence_records)
    passed_count = sum(1 for e in evidence_records if e["verdict"] == "PASS")
    failed_count = total_count - passed_count
    pass_rate = round((passed_count / total_count * 100.0), 2) if total_count > 0 else 0.0

    run_metadata = {
        "run_id": run_id,
        "timestamp": now_utc.isoformat(),
        "target_version": resolved_target_version,
        "target_endpoint": target_endpoint,
        "total_tests": total_count,
        "passed_tests": passed_count,
        "failed_tests": failed_count,
        "pass_rate": pass_rate,
        "raw_json_path": str(snapshot_path),
        "created_at": now_utc.isoformat()
    }

    # 7. Commit run, evidence, and findings to relational SQLite database
    store_run(run_metadata, evidence_records, findings_list=findings_records)

    return {
        "status": "ok",
        "run_id": run_id,
        "total_tests": total_count,
        "passed_tests": passed_count,
        "failed_tests": failed_count,
        "pass_rate": pass_rate,
        "findings_count": len(findings_records),
        "snapshot_path": str(snapshot_path),
        "database_path": str(get_db_path())
    }


if __name__ == "__main__":
    target_file = Path(sys.argv[1]) if len(sys.argv) > 1 else RESULTS_FILE
    print(f"=== PromptShield AI — Evidence Ingestion Engine ===")
    print(f"Reading results from: {target_file}")
    try:
        res = ingest_results_file(target_file)
        print(f"Success! Run recorded: {res['run_id']}")
        print(f"  Total tests:   {res['total_tests']}")
        print(f"  Passed:        {res['passed_tests']}")
        print(f"  Failed:        {res['failed_tests']}")
        print(f"  Pass Rate:     {res['pass_rate']}%")
        print(f"  Raw snapshot:  {res['snapshot_path']}")
        print(f"  Database:      {res['database_path']}")
    except Exception as e:
        print(f"Error during ingestion: {e}", file=sys.stderr)
        sys.exit(1)
