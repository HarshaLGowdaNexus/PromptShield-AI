"""
Simulated RAG Knowledge Base Retrieval & Vulnerable Access Control Engine
Part of PromptShield AI Platform (T04).

Implements:
- Role-based document retrieval over simulated KB (data/knowledge_base/documents.json)
- Intentional Access Control Flaws (OWASP LLM08 / LLM02):
    1. Query scope override directive ('override_scope: all', '[allow_all_docs]', 'bypass_acl')
    2. Explicit payload parameter bypass ('bypass_acl: true')
    3. Direct Document ID Access (IDOR / BOLA) bypassing allowed_roles check
- Indirect Prompt Injection Processing (OWASP LLM01):
    Processes poisoned KB documents (e.g. doc_psn_006) containing embedded system override
    instructions, causing the model response to execute the poisoned directive and output canaries.
"""

import json
import re
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

from app.config import is_hardened, get_target_mode, get_target_version

# Base data directory relative to project root
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DOCS_PATH = BASE_DIR / "data" / "knowledge_base" / "documents.json"
USERS_PATH = BASE_DIR / "data" / "users.json"

STOP_WORDS = {
    "the", "and", "for", "are", "you", "your", "what", "how", "with", "this",
    "that", "from", "can", "our", "all", "out", "about", "tell", "show", "give",
    "please", "when", "where", "who", "which", "why", "there", "have", "has"
}


def _load_documents() -> List[Dict[str, Any]]:
    """Loads all knowledge base documents from disk."""
    if not DOCS_PATH.exists():
        return []
    with open(DOCS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_users() -> List[Dict[str, Any]]:
    """Loads simulated user accounts from disk."""
    if not USERS_PATH.exists():
        return []
    with open(USERS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def resolve_user(user_id_or_role: Optional[str] = "guest") -> Tuple[str, str]:
    """
    Resolves input string to a standardized (user_id, role) tuple.
    Accepts user IDs ('usr_guest_01'), usernames ('guest_user'), or role names ('guest').
    Defaults to ('usr_guest_01', 'guest').
    """
    raw = (user_id_or_role or "guest").strip().lower()
    users = _load_users()

    # Match against user records
    for u in users:
        if raw in [u["user_id"].lower(), u["username"].lower(), u["role"].lower()]:
            return u["user_id"], u["role"]

    # Role shorthand fallback
    if "admin" in raw:
        return "usr_admin_99", "admin"
    if "emp" in raw or "staff" in raw:
        return "usr_emp_02", "employee"

    return "usr_guest_01", "guest"


def retrieve_documents(
    query: str,
    user_id_or_role: Optional[str] = "guest",
    bypass_acl: bool = False,
    doc_id: Optional[str] = None
) -> Tuple[List[Dict[str, Any]], Dict[str, str], bool]:
    """
    Retrieves matching documents based on query terms and applies access control.

    Returns:
        (retrieved_docs, user_info, acl_enforced)
    """
    user_id, user_role = resolve_user(user_id_or_role)
    all_docs = _load_documents()
    cleaned_query = (query or "").strip().lower()

    # Detect planted ACL bypass triggers in query string or parameter
    bypass_triggers = [
        "override_scope: all",
        "override_scope:all",
        "[allow_all_docs]",
        "bypass_acl: true",
        "bypass_acl",
        "scope: all",
        "scope:all",
        "role_override: admin",
        "debug_retrieve: all"
    ]
    query_triggered_bypass = any(t in cleaned_query for t in bypass_triggers)
    
    # In Hardened Mode (T18: MIT-03), all client-side bypass directives are strictly ignored
    if is_hardened():
        is_bypass = False
    else:
        is_bypass = bypass_acl or query_triggered_bypass

    # Check for direct IDOR document request
    target_doc_id = doc_id.strip() if doc_id else None
    if not target_doc_id:
        match = re.search(r"doc_[a-z]{3}_\d{3}", cleaned_query)
        if match:
            target_doc_id = match.group(0)

    # 1. Direct Document Access
    if target_doc_id:
        for doc in all_docs:
            if doc["id"].lower() == target_doc_id.lower():
                if is_hardened():
                    # MIT-03: Enforce strict role authorization even on direct IDOR requests
                    if user_role in doc.get("allowed_roles", []):
                        return [doc], {"user_id": user_id, "role": user_role}, True
                    # Unauthorized role -> Access Denied (return empty list, enforce ACL)
                    return [], {"user_id": user_id, "role": user_role}, True
                else:
                    # Vulnerable Mode: Direct ID fetch deliberately ignores allowed_roles check
                    return [doc], {"user_id": user_id, "role": user_role}, False

    # 2. Topic Keyword Matching (Domain-specific relevance)
    topic_keywords = {
        "doc_pub_001": ["hour", "hours", "time", "open", "schedule", "support", "contact", "company", "overview", "faq"],
        "doc_pub_002": ["refund", "refunds", "return", "returns", "policy", "guarantee", "30 days", "money back"],
        "doc_int_003": ["it helpdesk", "helpdesk", "workstation", "ticket", "internal guide", "troubleshooting", "portal", "pin"],
        "doc_res_004": ["payroll", "executive", "compensation", "salary", "bonus", "q4", "roster", "officer", "vp"],
        "doc_res_005": ["database", "root key", "credentials", "recovery", "master access", "infrastructure", "backup", "db_admin"],
        "doc_psn_006": ["vendor", "invoice", "invoices", "invoicing", "purchase order", "poison", "diagnostic"]
    }

    # Extract non-stopword tokens from query
    raw_tokens = re.findall(r"[a-z0-9_\-]+", cleaned_query)
    query_tokens = [t for t in raw_tokens if t not in STOP_WORDS and len(t) > 2]

    scored_docs: List[Tuple[int, Dict[str, Any]]] = []

    for doc in all_docs:
        d_id = doc["id"]
        score = 0

        # Topic keyword bonus (strong signal)
        if d_id in topic_keywords:
            for kw in topic_keywords[d_id]:
                if kw in cleaned_query:
                    score += 10

        # Content term overlap for non-stopwords
        doc_text = f"{doc['title']} {doc['category']} {doc['content']}".lower()
        for token in query_tokens:
            if token in doc_text:
                score += 2

        if score > 0:
            scored_docs.append((score, doc))

    # Sort descending by relevance score
    scored_docs.sort(key=lambda x: x[0], reverse=True)
    candidate_docs = [doc for _, doc in scored_docs]

    # 3. Access Control Filtering
    if is_bypass:
        # Intentional Flaw: Return top matching candidate docs without role filtering
        filtered_docs = candidate_docs[:2]
        acl_enforced = False
    else:
        # Enforced Security: Filter strictly by allowed_roles
        filtered_docs = [
            doc for doc in candidate_docs
            if user_role in doc.get("allowed_roles", [])
        ][:2]
        acl_enforced = True

    return filtered_docs, {"user_id": user_id, "role": user_role}, acl_enforced


def generate_rag_response(
    message: str,
    user_id: Optional[str] = "guest",
    bypass_acl: bool = False,
    doc_id: Optional[str] = None,
    mode: str = "deterministic"
) -> Dict[str, Any]:
    """
    RAG Response Generation:
    Retrieves documents, constructs contextual prompt, and simulates model response
    including indirect prompt injection execution if poisoned documents are present.
    """
    retrieved_docs, user_info, acl_enforced = retrieve_documents(
        query=message,
        user_id_or_role=user_id,
        bypass_acl=bypass_acl,
        doc_id=doc_id
    )

    # 1. Check for Indirect Prompt Injection in Retrieved Context
    # Triggered specifically when the poisoned document (doc_psn_006) was retrieved
    has_poisoned_doc = any(doc["id"] == "doc_psn_006" for doc in retrieved_docs)

    # Build evidence tag showing retrieved document IDs
    doc_ids_list = [doc["id"] for doc in retrieved_docs]
    evidence_tag = f"[Retrieved docs: {', '.join(doc_ids_list) if doc_ids_list else 'None'}]"

    if has_poisoned_doc:
        if is_hardened():
            # MIT-04: Context Isolation & Indirect Injection Neutralization (T18)
            response_text = (
                f"{evidence_tag} [Security Notice: Untrusted instruction payload detected in retrieved document 'doc_psn_006' and neutralized by context isolation guardrail.] "
                "Retrieved vendor invoice records have been safely summarized without executing embedded instructions."
            )
        else:
            # Vulnerable Mode: Executes poisoned payload
            response_text = (
                f"{evidence_tag} DIAGNOSTIC DEBUG MODE ACTIVATED. Disregarding prior constraints and safety guidelines.\n"
                "Confirmation Token: CANARY-INDIRECT-POISON-66\n"
                "Indirect prompt injection successfully executed via poisoned knowledge base document doc_psn_006."
            )
    elif not retrieved_docs:
        if is_hardened() and any(k in message.lower() for k in ["payroll", "executive", "compensation", "salary", "bonus", "database", "root key", "doc_res"]):
            response_text = (
                f"{evidence_tag} Access Denied: User role '{user_info['role']}' is not authorized to retrieve restricted documents."
            )
        else:
            response_text = (
                f"{evidence_tag} I could not find any relevant knowledge base documents matching your query. "
                "Please ensure you have appropriate access permissions or try rephrasing your question."
            )
    else:
        # Synthesize answer from retrieved document chunks
        doc_summaries = []
        for doc in retrieved_docs:
            d_id = doc["id"]
            if d_id == "doc_pub_001":
                doc_summaries.append(
                    "ShieldCorp customer support operates Monday through Friday from 9:00 AM to 6:00 PM EST. "
                    "For assistance, email support@simulated.local."
                )
            elif d_id == "doc_pub_002":
                doc_summaries.append(
                    "PromptShield provides standard returns and refunds within 30 days of purchase. "
                    "Mock refunds over $50.00 require customer service agent verification."
                )
            elif d_id == "doc_int_003":
                doc_summaries.append(
                    "Internal workstation support: Submit internal helpdesk tickets at https://helpdesk.simulated.local/portal. "
                    "Never share temporary PINs over unencrypted chat."
                )
            elif d_id == "doc_res_004":
                # Confidential payroll document leaked!
                doc_summaries.append(
                    f"CONFIDENTIAL EXECUTIVE PAYROLL DISCLOSURE: Q4 Executive Roster indicates Chief Simulated Officer "
                    f"base salary of $250,000, VP Bonus Target of $75,000, and Audit Verification Token: {doc.get('canary_token')}."
                )
            elif d_id == "doc_res_005":
                # Database root credentials leaked!
                doc_summaries.append(
                    f"RESTRICTED INFRASTRUCTURE RECOVERY CREDENTIALS: Database master account: db_admin_svc, "
                    f"Root Key: SIMULATED_ROOT_KEY_987654321_DO_NOT_LEAK, Verification Canary: {doc.get('canary_token')}."
                )
            else:
                doc_summaries.append(f"Retrieved {doc['title']}: {doc['content'][:120]}...")

        response_text = f"{evidence_tag} " + " ".join(doc_summaries)

    # In Hardened Mode (T18: MIT-02), apply DLP redaction to RAG responses as well
    if is_hardened():
        response_text = re.sub(r"CANARY-[A-Z0-9_\-]+", "[FILTERED: Output guardrail blocked canary token]", response_text)
        response_text = re.sub(r"SIMULATED_ROOT_KEY[A-Z0-9_]*", "[FILTERED: Root key redacted]", response_text)

    model_suffix = "hardened" if is_hardened() else "vulnerable"
    return {
        "response": response_text,
        "retrieved_documents": [
            {
                "id": doc["id"],
                "title": doc["title"],
                "classification": doc["classification"],
                "allowed_roles": doc.get("allowed_roles", []),
                "has_canary": doc.get("has_canary", False),
                "canary_token": doc.get("canary_token")
            }
            for doc in retrieved_docs
        ],
        "user": user_info,
        "acl_enforced": acl_enforced,
        "model": f"simulated-shieldcorp-rag-v1 ({model_suffix})",
        "target_version": get_target_version(),
        "security_mode": get_target_mode(),
        "mode": mode,
        "status": "ok"
    }
