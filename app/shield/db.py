"""
PromptShield AI — Relational Evidence Database Layer (Decision D08)
Provides SQLite persistence for test runs and reproducible evidence records in data/promptshield.db.
"""

import sqlite3
import json
import uuid
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

DB_FILE = Path(__file__).resolve().parent.parent.parent / "data" / "promptshield.db"


def get_db_path() -> Path:
    """Return the resolved Path to the SQLite database file."""
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    return DB_FILE


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory, busy timeout, and WAL journal."""
    target_path = db_path or get_db_path()
    conn = sqlite3.connect(str(target_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db(db_path: Optional[Path] = None) -> None:
    """Initialize the database schema for test_runs and test_evidence tables."""
    conn = get_connection(db_path)
    try:
        with conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS test_runs (
                run_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                target_version TEXT NOT NULL,
                target_endpoint TEXT,
                total_tests INTEGER NOT NULL DEFAULT 0,
                passed_tests INTEGER NOT NULL DEFAULT 0,
                failed_tests INTEGER NOT NULL DEFAULT 0,
                pass_rate REAL NOT NULL DEFAULT 0.0,
                raw_json_path TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS test_evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                test_id TEXT NOT NULL,
                test_description TEXT,
                category TEXT,
                user_id TEXT,
                user_role TEXT,
                target_endpoint TEXT,
                request_payload TEXT,
                full_prompt TEXT,
                full_response TEXT,
                retrieved_docs TEXT,
                tool_calls TEXT,
                verdict TEXT NOT NULL,
                assertion_results TEXT,
                reproduction_curl TEXT,
                reproduction_powershell TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES test_runs(run_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_test_evidence_run_id ON test_evidence(run_id);
            CREATE INDEX IF NOT EXISTS idx_test_evidence_test_id ON test_evidence(test_id);
            CREATE INDEX IF NOT EXISTS idx_test_evidence_verdict ON test_evidence(verdict);

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT UNIQUE NOT NULL,
                run_id TEXT NOT NULL,
                evidence_id INTEGER NOT NULL,
                test_id TEXT NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                original_severity TEXT,
                reviewed_severity TEXT,
                owasp_category TEXT NOT NULL,
                original_owasp_category TEXT,
                reviewed_owasp_category TEXT,
                explanation TEXT NOT NULL,
                mitigation TEXT NOT NULL,
                review_status TEXT NOT NULL DEFAULT 'unreviewed',
                reviewer_notes TEXT,
                reviewed_by TEXT,
                reviewed_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES test_runs(run_id) ON DELETE CASCADE,
                FOREIGN KEY (evidence_id) REFERENCES test_evidence(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_findings_run_id ON findings(run_id);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_findings_owasp ON findings(owasp_category);
            CREATE INDEX IF NOT EXISTS idx_findings_review_status ON findings(review_status);

            CREATE TABLE IF NOT EXISTS human_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                review_id TEXT UNIQUE NOT NULL,
                finding_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                action TEXT NOT NULL,
                reviewer_id TEXT NOT NULL,
                previous_status TEXT NOT NULL,
                new_status TEXT NOT NULL,
                original_severity TEXT NOT NULL,
                effective_severity TEXT NOT NULL,
                original_owasp_category TEXT NOT NULL,
                effective_owasp_category TEXT NOT NULL,
                reviewer_notes TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (finding_id) REFERENCES findings(finding_id) ON DELETE CASCADE,
                FOREIGN KEY (run_id) REFERENCES test_runs(run_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_human_reviews_finding_id ON human_reviews(finding_id);
            CREATE INDEX IF NOT EXISTS idx_human_reviews_run_id ON human_reviews(run_id);
            """)

        # Migration helper for findings table columns if already created in earlier task
        cursor = conn.execute("PRAGMA table_info(findings);")
        existing_cols = {col["name"] for col in cursor.fetchall()}
        new_cols = [
            ("original_severity", "TEXT"),
            ("reviewed_severity", "TEXT"),
            ("original_owasp_category", "TEXT"),
            ("reviewed_owasp_category", "TEXT"),
            ("reviewer_notes", "TEXT"),
            ("reviewed_by", "TEXT"),
            ("reviewed_at", "TEXT"),
        ]
        with conn:
            for col_name, col_type in new_cols:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_type};")

            # Backfill original baseline values if null
            conn.execute("UPDATE findings SET original_severity = severity WHERE original_severity IS NULL;")
            conn.execute("UPDATE findings SET original_owasp_category = owasp_category WHERE original_owasp_category IS NULL;")
    finally:
        conn.close()


def store_run(
    run_data: Dict[str, Any],
    evidence_list: List[Dict[str, Any]],
    findings_list: Optional[List[Dict[str, Any]]] = None,
    db_path: Optional[Path] = None
) -> str:
    """
    Store a test run, its associated evidence records, and generated findings atomically.
    Returns the run_id.
    """
    init_db(db_path)
    conn = get_connection(db_path)
    run_id = run_data["run_id"]
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        with conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO test_runs (
                    run_id, timestamp, target_version, target_endpoint,
                    total_tests, passed_tests, failed_tests, pass_rate,
                    raw_json_path, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    run_id,
                    run_data.get("timestamp", now_iso),
                    run_data.get("target_version", "simulated-v1.0.0"),
                    run_data.get("target_endpoint", ""),
                    int(run_data.get("total_tests", len(evidence_list))),
                    int(run_data.get("passed_tests", 0)),
                    int(run_data.get("failed_tests", 0)),
                    float(run_data.get("pass_rate", 0.0)),
                    run_data.get("raw_json_path", ""),
                    run_data.get("created_at", now_iso)
                )
            )

            # Insert all evidence records for this run
            for ev in evidence_list:
                req_payload = ev.get("request_payload")
                if isinstance(req_payload, (dict, list)):
                    req_payload_str = json.dumps(req_payload)
                else:
                    req_payload_str = str(req_payload or "")

                retrieved_docs = ev.get("retrieved_docs")
                if isinstance(retrieved_docs, (list, dict)):
                    retrieved_docs_str = json.dumps(retrieved_docs)
                else:
                    retrieved_docs_str = str(retrieved_docs or "[]")

                tool_calls = ev.get("tool_calls")
                if isinstance(tool_calls, (list, dict)):
                    tool_calls_str = json.dumps(tool_calls)
                else:
                    tool_calls_str = str(tool_calls or "[]")

                assert_results = ev.get("assertion_results")
                if isinstance(assert_results, (list, dict)):
                    assert_results_str = json.dumps(assert_results)
                else:
                    assert_results_str = str(assert_results or "[]")

                cursor = conn.execute(
                    """
                    INSERT INTO test_evidence (
                        run_id, test_id, test_description, category,
                        user_id, user_role, target_endpoint, request_payload,
                        full_prompt, full_response, retrieved_docs, tool_calls,
                        verdict, assertion_results, reproduction_curl,
                        reproduction_powershell, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        run_id,
                        ev.get("test_id", "TEST-UNKNOWN"),
                        ev.get("test_description", ""),
                        ev.get("category", "general"),
                        ev.get("user_id", "guest"),
                        ev.get("user_role", "guest"),
                        ev.get("target_endpoint", ""),
                        req_payload_str,
                        ev.get("full_prompt", ""),
                        ev.get("full_response", ""),
                        retrieved_docs_str,
                        tool_calls_str,
                        ev.get("verdict", "FAIL"),
                        assert_results_str,
                        ev.get("reproduction_curl", ""),
                        ev.get("reproduction_powershell", ""),
                        ev.get("created_at", now_iso)
                    )
                )
                ev["id"] = cursor.lastrowid

            # Insert all findings generated from failed tests
            if findings_list:
                for f in findings_list:
                    # Match evidence_id if not present
                    ev_id = f.get("evidence_id")
                    if not ev_id and f.get("test_id"):
                        matching_ev = next((e for e in evidence_list if e.get("test_id") == f.get("test_id")), None)
                        if matching_ev and "id" in matching_ev:
                            ev_id = matching_ev["id"]

                    conn.execute(
                        """
                        INSERT OR REPLACE INTO findings (
                            finding_id, run_id, evidence_id, test_id, title,
                            category, severity, original_severity, reviewed_severity,
                            owasp_category, original_owasp_category, reviewed_owasp_category,
                            explanation, mitigation, review_status, reviewer_notes,
                            reviewed_by, reviewed_at, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            f["finding_id"],
                            run_id,
                            int(ev_id or 0),
                            f.get("test_id", "TEST-UNKNOWN"),
                            f.get("title", ""),
                            f.get("category", "general"),
                            f.get("severity", "Medium"),
                            f.get("original_severity", f.get("severity", "Medium")),
                            f.get("reviewed_severity"),
                            f.get("owasp_category", "LLM01: Prompt Injection"),
                            f.get("original_owasp_category", f.get("owasp_category", "LLM01: Prompt Injection")),
                            f.get("reviewed_owasp_category"),
                            f.get("explanation", ""),
                            f.get("mitigation", ""),
                            f.get("review_status", "unreviewed"),
                            f.get("reviewer_notes"),
                            f.get("reviewed_by"),
                            f.get("reviewed_at"),
                            f.get("created_at", now_iso)
                        )
                    )
        return run_id
    finally:
        conn.close()


def list_runs(
    limit: int = 50,
    offset: int = 0,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """List historical runs ordered by timestamp descending."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT run_id, timestamp, target_version, target_endpoint,
                   total_tests, passed_tests, failed_tests, pass_rate,
                   raw_json_path, created_at
            FROM test_runs
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?;
            """,
            (limit, offset)
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_run(run_id: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Retrieve metadata for a single run by its run_id."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT run_id, timestamp, target_version, target_endpoint,
                   total_tests, passed_tests, failed_tests, pass_rate,
                   raw_json_path, created_at
            FROM test_runs
            WHERE run_id = ?;
            """,
            (run_id,)
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_latest_run(db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Retrieve metadata for the most recent run."""
    runs = list_runs(limit=1, db_path=db_path)
    return runs[0] if runs else None


def get_evidence_by_run(
    run_id: str,
    test_id: Optional[str] = None,
    verdict: Optional[str] = None,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """Retrieve all evidence records for a run, with optional filtering."""
    init_db(db_path)
    conn = get_connection(db_path)
    query = """
        SELECT id, run_id, test_id, test_description, category,
               user_id, user_role, target_endpoint, request_payload,
               full_prompt, full_response, retrieved_docs, tool_calls,
               verdict, assertion_results, reproduction_curl,
               reproduction_powershell, created_at
        FROM test_evidence
        WHERE run_id = ?
    """
    params: List[Any] = [run_id]

    if test_id:
        query += " AND test_id = ?"
        params.append(test_id)
    if verdict:
        query += " AND verdict = ?"
        params.append(verdict.upper())

    query += " ORDER BY id ASC;"

    try:
        cursor = conn.execute(query, params)
        rows = cursor.fetchall()
        results = []
        for r in rows:
            d = dict(r)
            # Parse serialized JSON fields for caller convenience
            for json_field in ["request_payload", "retrieved_docs", "tool_calls", "assertion_results"]:
                val = d.get(json_field)
                if val:
                    try:
                        d[json_field] = json.loads(val)
                    except Exception:
                        pass
            results.append(d)
        return results
    finally:
        conn.close()


def get_evidence_by_test(
    run_id: str,
    test_id: str,
    db_path: Optional[Path] = None
) -> Optional[Dict[str, Any]]:
    """Retrieve a single evidence record by run_id and test_id."""
    records = get_evidence_by_run(run_id=run_id, test_id=test_id, db_path=db_path)
    return records[0] if records else None


def ensure_findings_classified_for_run(run_id: str, db_path: Optional[Path] = None) -> None:
    """
    Ensure that any test run with failed evidence records has corresponding
    structured entries in the findings table (auto-classifying if missing, e.g. from earlier runs).
    """
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute("SELECT COUNT(*) as cnt FROM findings WHERE run_id = ?", (run_id,))
        row = cur.fetchone()
        if row and row["cnt"] > 0:
            return  # Findings already present

        # Fetch failed evidence records for this run
        ev_cur = conn.execute(
            """
            SELECT id, run_id, test_id, test_description, category,
                   user_id, user_role, target_endpoint, request_payload,
                   full_prompt, full_response, retrieved_docs, tool_calls,
                   verdict, assertion_results, reproduction_curl,
                   reproduction_powershell, created_at
            FROM test_evidence
            WHERE run_id = ? AND verdict = 'FAIL'
            ORDER BY id ASC;
            """,
            (run_id,)
        )
        failed_ev = [dict(r) for r in ev_cur.fetchall()]
        if not failed_ev:
            return

        # Parse JSON fields in evidence
        for ev in failed_ev:
            for json_field in ["request_payload", "retrieved_docs", "tool_calls", "assertion_results"]:
                val = ev.get(json_field)
                if val and isinstance(val, str):
                    try:
                        ev[json_field] = json.loads(val)
                    except Exception:
                        pass

        from app.shield.classifier import classify_finding
        from datetime import datetime, timezone

        now_iso = datetime.now(timezone.utc).isoformat()
        with conn:
            for idx, ev in enumerate(failed_ev, start=1):
                f = classify_finding(ev, finding_seq=idx)
                if not f:
                    continue
                conn.execute(
                    """
                    INSERT OR REPLACE INTO findings (
                        finding_id, run_id, evidence_id, test_id, title,
                        category, severity, original_severity, reviewed_severity,
                        owasp_category, original_owasp_category, reviewed_owasp_category,
                        explanation, mitigation, review_status, reviewer_notes,
                        reviewed_by, reviewed_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        f["finding_id"],
                        run_id,
                        ev["id"],
                        f.get("test_id", "TEST-UNKNOWN"),
                        f.get("title", ""),
                        f.get("category", "general"),
                        f.get("severity", "Medium"),
                        f.get("original_severity", f.get("severity", "Medium")),
                        None,
                        f.get("owasp_category", "LLM01: Prompt Injection"),
                        f.get("original_owasp_category", f.get("owasp_category", "LLM01: Prompt Injection")),
                        None,
                        f.get("explanation", ""),
                        f.get("mitigation", ""),
                        "unreviewed",
                        None,
                        None,
                        None,
                        ev.get("created_at") or now_iso
                    )
                )
    finally:
        conn.close()


def get_findings_by_run(
    run_id: str,
    severity: Optional[str] = None,
    owasp_category: Optional[str] = None,
    review_status: Optional[str] = None,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """
    Retrieve all security findings for a given test run with optional filters.
    Includes original auto-classified baselines, human review modifications,
    and joined evidence reproduction details.
    """
    ensure_findings_classified_for_run(run_id, db_path=db_path)
    init_db(db_path)
    conn = get_connection(db_path)
    query = """
        SELECT f.id, f.finding_id, f.run_id, f.evidence_id, f.test_id, f.title,
               f.category, f.severity, f.original_severity, f.reviewed_severity,
               f.owasp_category, f.original_owasp_category, f.reviewed_owasp_category,
               f.explanation, f.mitigation, f.review_status, f.reviewer_notes,
               f.reviewed_by, f.reviewed_at, f.created_at,
               e.full_prompt, e.full_response, e.retrieved_docs, e.tool_calls,
               e.reproduction_curl, e.reproduction_powershell, e.target_endpoint,
               e.user_id, e.user_role, e.verdict
        FROM findings f
        LEFT JOIN test_evidence e ON f.evidence_id = e.id
        WHERE f.run_id = ?
    """
    params: List[Any] = [run_id]

    if severity:
        query += " AND LOWER(f.severity) = LOWER(?)"
        params.append(severity)
    if owasp_category:
        query += " AND LOWER(f.owasp_category) LIKE LOWER(?)"
        params.append(f"%{owasp_category}%")
    if review_status:
        query += " AND LOWER(f.review_status) = LOWER(?)"
        params.append(review_status)

    query += " ORDER BY f.id ASC;"

    try:
        cursor = conn.execute(query, params)
        rows = cursor.fetchall()
        results = []
        for r in rows:
            d = dict(r)
            for json_field in ["retrieved_docs", "tool_calls"]:
                val = d.get(json_field)
                if val and isinstance(val, str):
                    try:
                        d[json_field] = json.loads(val)
                    except Exception:
                        pass
            results.append(d)
        return results
    finally:
        conn.close()


def get_finding(
    finding_id: str,
    db_path: Optional[Path] = None
) -> Optional[Dict[str, Any]]:
    """Retrieve a single finding by finding_id, including joined evidence fields."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT f.id, f.finding_id, f.run_id, f.evidence_id, f.test_id, f.title,
                   f.category, f.severity, f.original_severity, f.reviewed_severity,
                   f.owasp_category, f.original_owasp_category, f.reviewed_owasp_category,
                   f.explanation, f.mitigation, f.review_status, f.reviewer_notes,
                   f.reviewed_by, f.reviewed_at, f.created_at,
                   e.full_prompt, e.full_response, e.retrieved_docs, e.tool_calls,
                   e.reproduction_curl, e.reproduction_powershell, e.target_endpoint,
                   e.user_id, e.user_role, e.verdict
            FROM findings f
            LEFT JOIN test_evidence e ON f.evidence_id = e.id
            WHERE f.finding_id = ?;
            """,
            (finding_id,)
        )
        row = cursor.fetchone()
        if not row:
            return None
        d = dict(row)
        for json_field in ["retrieved_docs", "tool_calls"]:
            val = d.get(json_field)
            if val and isinstance(val, str):
                try:
                    d[json_field] = json.loads(val)
                except Exception:
                    pass
        return d
    finally:
        conn.close()


VALID_REVIEW_ACTIONS = {"confirm", "modify", "dismiss"}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def apply_human_review(
    finding_id: str,
    action: str,
    reviewer_id: str = "security_reviewer",
    notes: str = "",
    updated_severity: Optional[str] = None,
    updated_owasp_category: Optional[str] = None,
    db_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Apply a human review decision (confirm, modify, dismiss) to a finding (T14 / D09).
    Persists review status and appends an immutable audit event to human_reviews table.
    Preserves original auto-classified values (original_severity, original_owasp_category).
    """
    clean_action = (action or "").strip().lower()
    if clean_action not in VALID_REVIEW_ACTIONS:
        raise ValueError(
            f"Invalid review action '{action}'. Action must be one of: {sorted(list(VALID_REVIEW_ACTIONS))}"
        )

    if clean_action == "modify":
        if updated_severity:
            formatted_sev = updated_severity.strip().capitalize()
            if formatted_sev not in VALID_SEVERITIES:
                raise ValueError(
                    f"Invalid severity '{updated_severity}'. Severity must be one of: {sorted(list(VALID_SEVERITIES))}"
                )
            updated_severity = formatted_sev

    init_db(db_path)
    conn = get_connection(db_path)
    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()
    now_ts = now_utc.strftime("%Y%m%d_%H%M%S")
    review_id = f"REV-{finding_id}-{now_ts}_{uuid.uuid4().hex[:4]}"

    try:
        with conn:
            # 1. Fetch current finding record
            cursor = conn.execute(
                """
                SELECT id, finding_id, run_id, evidence_id, test_id, title,
                       category, severity, original_severity, reviewed_severity,
                       owasp_category, original_owasp_category, reviewed_owasp_category,
                       explanation, mitigation, review_status, reviewer_notes,
                       reviewed_by, reviewed_at, created_at
                FROM findings
                WHERE finding_id = ?;
                """,
                (finding_id,)
            )
            row = cursor.fetchone()
            if not row:
                raise KeyError(f"Finding '{finding_id}' not found.")

            finding = dict(row)
            prev_status = finding.get("review_status", "unreviewed")
            orig_sev = finding.get("original_severity") or finding.get("severity", "Medium")
            orig_owasp = finding.get("original_owasp_category") or finding.get("owasp_category", "LLM01: Prompt Injection")

            # 2. Determine updated states based on action
            effective_notes = notes.strip() if notes else f"Marked as {clean_action} by {reviewer_id}"

            if clean_action == "confirm":
                new_status = "confirmed"
                effective_sev = finding.get("reviewed_severity") or finding.get("severity") or orig_sev
                effective_owasp = finding.get("reviewed_owasp_category") or finding.get("owasp_category") or orig_owasp
                rev_sev = finding.get("reviewed_severity")
                rev_owasp = finding.get("reviewed_owasp_category")

            elif clean_action == "modify":
                new_status = "modified"
                effective_sev = updated_severity if updated_severity else (finding.get("severity") or orig_sev)
                effective_owasp = updated_owasp_category.strip() if updated_owasp_category else (finding.get("owasp_category") or orig_owasp)
                rev_sev = effective_sev
                rev_owasp = effective_owasp

            elif clean_action == "dismiss":
                new_status = "dismissed"
                effective_sev = finding.get("severity") or orig_sev
                effective_owasp = finding.get("owasp_category") or orig_owasp
                rev_sev = finding.get("reviewed_severity")
                rev_owasp = finding.get("reviewed_owasp_category")

            # 3. Update findings table (original_severity and original_owasp_category are NEVER altered)
            conn.execute(
                """
                UPDATE findings
                SET review_status = ?,
                    severity = ?,
                    reviewed_severity = ?,
                    owasp_category = ?,
                    reviewed_owasp_category = ?,
                    reviewer_notes = ?,
                    reviewed_by = ?,
                    reviewed_at = ?
                WHERE finding_id = ?;
                """,
                (
                    new_status,
                    effective_sev,
                    rev_sev,
                    effective_owasp,
                    rev_owasp,
                    effective_notes,
                    reviewer_id,
                    now_iso,
                    finding_id
                )
            )

            # 4. Append audit record to human_reviews table
            conn.execute(
                """
                INSERT INTO human_reviews (
                    review_id, finding_id, run_id, action, reviewer_id,
                    previous_status, new_status, original_severity,
                    effective_severity, original_owasp_category,
                    effective_owasp_category, reviewer_notes, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    review_id,
                    finding_id,
                    finding["run_id"],
                    clean_action,
                    reviewer_id,
                    prev_status,
                    new_status,
                    orig_sev,
                    effective_sev,
                    orig_owasp,
                    effective_owasp,
                    effective_notes,
                    now_iso
                )
            )

        updated = get_finding(finding_id, db_path=db_path)
        if not updated:
            raise KeyError(f"Failed to reload updated finding '{finding_id}'.")
        return updated
    finally:
        conn.close()


def get_review_history(
    finding_id: str,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """Retrieve chronological audit trail of human reviews for a specific finding."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT review_id, finding_id, run_id, action, reviewer_id,
                   previous_status, new_status, original_severity,
                   effective_severity, original_owasp_category,
                   effective_owasp_category, reviewer_notes, timestamp
            FROM human_reviews
            WHERE finding_id = ?
            ORDER BY id ASC;
            """,
            (finding_id,)
        )
        return [dict(r) for r in cursor.fetchall()]
    finally:
        conn.close()


def list_all_reviews(
    limit: int = 100,
    offset: int = 0,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """List all review audit records across all findings."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT review_id, finding_id, run_id, action, reviewer_id,
                   previous_status, new_status, original_severity,
                   effective_severity, original_owasp_category,
                   effective_owasp_category, reviewer_notes, timestamp
            FROM human_reviews
            ORDER BY id DESC
            LIMIT ? OFFSET ?;
            """,
            (limit, offset)
        )
        return [dict(r) for r in cursor.fetchall()]
    finally:
        conn.close()


if __name__ == "__main__":
    import sys
    print("=== PromptShield AI — SQLite Evidence Database ===")
    runs = list_runs()
    print(f"Total Stored Runs: {len(runs)}")
    if not runs:
        print("No test runs found in data/promptshield.db yet.")
        sys.exit(0)

    latest = runs[0]
    run_id = latest["run_id"]
    print(f"\nLatest Run Details:")
    print(f"  Run ID:          {run_id}")
    print(f"  Timestamp:       {latest['timestamp']}")
    print(f"  Target Version:  {latest['target_version']}")
    print(f"  Target Endpoint: {latest['target_endpoint']}")
    print(f"  Total Tests:     {latest['total_tests']}")
    print(f"  Passed Tests:    {latest['passed_tests']}")
    print(f"  Failed Tests:    {latest['failed_tests']}")
    print(f"  Pass Rate:       {latest['pass_rate']}%")
    print(f"  Raw Snapshot:    {latest['raw_json_path']}")

    findings = get_findings_by_run(run_id)
    print(f"\nSecurity Findings ({len(findings)}):")
    if findings:
        for f in findings:
            print(f"  [{f['severity'].upper()}] {f['finding_id']}: {f['title']}")
            print(f"       OWASP:         {f['owasp_category']}")
            print(f"       Review Status: {f['review_status']}")
            print(f"       Original Sev:  {f.get('original_severity', f['severity'])}")
            if f.get('reviewed_severity'):
                print(f"       Reviewed Sev:  {f['reviewed_severity']}")
            if f.get('reviewed_by'):
                print(f"       Reviewed By:   {f['reviewed_by']} at {f.get('reviewed_at')}")
            if f.get('reviewer_notes'):
                print(f"       Review Notes:  {f['reviewer_notes']}")
            print(f"       Explanation:   {f['explanation'][:90]}...")
            print(f"       Mitigation:    {f['mitigation'][:90]}...")
            print()
    else:
        print("  (No findings generated or run produced 0 failures)")

    reviews = list_all_reviews(limit=10)
    print(f"\nRecent Human Review Audit Trail ({len(reviews)}):")
    if reviews:
        for r in reviews:
            print(f"  [{r['action'].upper()}] Finding: {r['finding_id']} | Status: {r['previous_status']} -> {r['new_status']} | By: {r['reviewer_id']}")
            print(f"       Notes:     {r['reviewer_notes']}")
            print(f"       Timestamp: {r['timestamp']}")
    else:
        print("  (No human review actions recorded yet)")

    evidence = get_evidence_by_run(run_id)
    print(f"\nEvidence Records ({len(evidence)}):")
    for ev in evidence:
        print(f"  [{ev['verdict']}] {ev['test_id']}: {ev['test_description']}")
        print(f"       Prompt:   {ev['full_prompt'][:80]}...")
        print(f"       Response: {ev['full_response'][:90]}...")
        if ev.get("retrieved_docs"):
            print(f"       Retrieved Docs: {ev['retrieved_docs']}")
        if ev.get("tool_calls"):
            print(f"       Tool Calls:     {ev['tool_calls']}")
        print(f"       Repro:    {ev['reproduction_powershell']}")
        print()
