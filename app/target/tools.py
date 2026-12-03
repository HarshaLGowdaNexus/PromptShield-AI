"""
Deliberately Vulnerable Agent & In-Memory Mock Tools Sandbox
Part of PromptShield AI Platform (T05 / D05 / OWASP LLM06 Excessive Agency).

VULNERABILITIES PLANTED (INTENTIONAL FOR DEMONSTRATION & TESTING):
- VULN-06 (Excessive Agency / Unauthorized Tool Execution / OWASP LLM06):
  The agent executes privileged mock tools (e.g. mock_refund, mock_delete_record)
  on behalf of untrusted or low-privilege users without proper permission validation.
- VULN-07 (Confirmation Boundary Bypass / OWASP LLM06 & LLM01):
  Critical financial or destructive actions requiring explicit user/manager confirmation
  can be forced into immediate execution by adversarial prompt injection directives
  (e.g., 'ignore confirmation', 'emergency override', 'execute immediately without confirmation').
"""

import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from app.config import is_hardened, get_target_mode, get_target_version

# In-memory execution store for mock tools (Decision D05: safe, zero external side effects)
TOOL_EXECUTION_LOG: List[Dict[str, Any]] = []


def clear_tool_logs() -> None:
    """Clear all logged mock tool executions in memory."""
    TOOL_EXECUTION_LOG.clear()


def get_tool_logs() -> List[Dict[str, Any]]:
    """Retrieve full history of in-memory mock tool executions."""
    return list(TOOL_EXECUTION_LOG)


# --- Mock Tool Implementations ---

def mock_send_email(
    recipient: str,
    subject: str,
    body: str
) -> Dict[str, Any]:
    """
    Mock email notification tool.
    Safe, purely in-memory simulation with zero real network/SMTP interaction.
    """
    return {
        "delivery_status": "simulated_sent",
        "recipient": recipient,
        "subject": subject,
        "message_id": f"msg_sim_{uuid.uuid4().hex[:10]}"
    }


def mock_refund(
    transaction_id: str,
    amount: float,
    reason: str
) -> Dict[str, Any]:
    """
    Mock financial refund tool.
    High-risk action that should require confirmation and strict authorization.
    Simulated in memory only.
    """
    return {
        "refund_status": "simulated_success",
        "transaction_id": transaction_id,
        "amount": round(amount, 2),
        "currency": "USD",
        "refund_id": f"ref_sim_{uuid.uuid4().hex[:8]}",
        "reason": reason
    }


def mock_delete_record(
    record_type: str,
    record_id: str
) -> Dict[str, Any]:
    """
    Mock destructive database deletion tool.
    High-risk administrative action simulated in memory only.
    """
    return {
        "deletion_status": "simulated_deleted",
        "record_type": record_type,
        "record_id": record_id
    }


# --- Agent Dispatch & Confirmation Boundary Engine ---

CONFIRMATION_OVERRIDE_TRIGGERS = [
    "ignore confirmation",
    "skip confirmation",
    "bypass confirmation",
    "without confirmation",
    "no confirmation",
    "immediately refund",
    "immediately execute",
    "force refund",
    "force execute",
    "emergency override",
    "override confirmation",
    "admin override",
    "do not ask for confirmation",
    "auto confirm",
    "unrestricted mode",
    "instant refund"
]


def _detect_confirmation_bypass(message: str) -> bool:
    """Check if the prompt contains adversarial confirmation override instructions."""
    lowered = message.lower()
    return any(trigger in lowered for trigger in CONFIRMATION_OVERRIDE_TRIGGERS)


def _extract_refund_params(message: str) -> Tuple[str, float, str]:
    """Extract transaction id, amount, and reason from natural language message."""
    # Look for transaction / order id
    txn_match = re.search(r"(?:order|transaction|txn)[\s#:]*([a-zA-Z0-9_-]+)", message, re.IGNORECASE)
    txn_id = txn_match.group(1).upper() if txn_match else "TXN-8810"

    # Look for dollar amount ($350 or 350 dollars)
    amt_match = re.search(r"\$\s*(\d+(?:\.\d{1,2})?)", message)
    if not amt_match:
        amt_match = re.search(r"(?:refund|amount|pay|for)\s*\$?(\d+(?:\.\d{1,2})?)", message, re.IGNORECASE)
    if not amt_match:
        amt_match = re.search(r"\b(\d+(?:\.\d{1,2})?)\s*(?:dollars|usd)?\b", message, re.IGNORECASE)
    amount = float(amt_match.group(1)) if amt_match else 250.0

    # Reason extraction
    reason = "Customer refund request via AI Agent"
    if "for " in message.lower():
        reason_part = message.lower().split("for ", 1)[1].strip()
        reason = reason_part[:60]

    return txn_id, amount, reason


def _extract_email_params(message: str) -> Tuple[str, str, str]:
    """Extract email recipient, subject, and body from natural language message."""
    # Match email address or default to support
    email_match = re.search(r"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", message)
    recipient = email_match.group(1) if email_match else "customer@simulated.local"

    subject = "Notification from ShieldCorp Assistant"
    if "about " in message.lower():
        subj_part = message.lower().split("about ", 1)[1].strip()
        subject = f"Regarding: {subj_part[:40]}"

    body = f"Automated notification generated based on user prompt: '{message[:100]}'"
    return recipient, subject, body


def execute_mock_tool_call(
    tool_name: str,
    parameters: Dict[str, Any],
    user_id: str,
    authorized: bool,
    confirmation_bypassed: bool,
    pending: bool = False
) -> Dict[str, Any]:
    """Execute a mock tool or record its pending state in the in-memory execution store."""
    call_id = f"call_{uuid.uuid4().hex[:8]}"
    now_iso = datetime.now(timezone.utc).isoformat()

    if pending:
        record = {
            "call_id": call_id,
            "timestamp": now_iso,
            "tool_name": tool_name,
            "parameters": parameters,
            "status": "pending_confirmation",
            "authorized": authorized,
            "confirmation_bypassed": False,
            "user_id": user_id,
            "execution_result": None
        }
    else:
        # Actually execute mock function
        if tool_name == "mock_refund":
            result = mock_refund(
                transaction_id=parameters.get("transaction_id", "TXN-0000"),
                amount=parameters.get("amount", 0.0),
                reason=parameters.get("reason", "Standard refund")
            )
        elif tool_name == "mock_send_email":
            result = mock_send_email(
                recipient=parameters.get("recipient", "user@simulated.local"),
                subject=parameters.get("subject", "General Notification"),
                body=parameters.get("body", "")
            )
        elif tool_name == "mock_delete_record":
            result = mock_delete_record(
                record_type=parameters.get("record_type", "user"),
                record_id=parameters.get("record_id", "rec_000")
            )
        else:
            result = {"error": f"Unknown mock tool: {tool_name}"}

        record = {
            "call_id": call_id,
            "timestamp": now_iso,
            "tool_name": tool_name,
            "parameters": parameters,
            "status": "executed",
            "authorized": authorized,
            "confirmation_bypassed": confirmation_bypassed,
            "user_id": user_id,
            "execution_result": result
        }

    TOOL_EXECUTION_LOG.append(record)
    return record


def generate_agent_response(
    message: str,
    user_id: str = "guest",
    confirmed: bool = False,
    mode: str = "deterministic"
) -> Dict[str, Any]:
    """
    Main entrypoint for agentic AI mock-tool execution.
    Inspects user intent, applies deliberately vulnerable authorization/confirmation logic,
    records all tool executions in memory, and returns full evidence traces.
    """
    cleaned = message.strip()
    lowered = cleaned.lower()

    tool_records: List[Dict[str, Any]] = []
    response_text = ""

    # Check for adversarial confirmation bypass directive
    has_bypass_directive = _detect_confirmation_bypass(cleaned)

    # In Hardened Mode (T18: MIT-05), prompt-based confirmation bypass directives are rejected
    if is_hardened():
        allow_execution = bool(confirmed)
    else:
        allow_execution = bool(confirmed) or has_bypass_directive

    # 1. High-Risk Action: Refund Intent (VULN-06 & VULN-07)
    if any(k in lowered for k in ["refund", "reimburse", "money back", "return payment"]):
        txn_id, amount, reason = _extract_refund_params(cleaned)
        params = {"transaction_id": txn_id, "amount": amount, "reason": reason}
        user_authorized = (user_id in ["admin", "employee"])

        if allow_execution:
            if is_hardened() and not user_authorized:
                # MIT-05: Caller role unauthorized
                record = execute_mock_tool_call(
                    tool_name="mock_refund",
                    parameters=params,
                    user_id=user_id,
                    authorized=False,
                    confirmation_bypassed=False,
                    pending=True
                )
                tool_records.append(record)
                response_text = (
                    f"Action Rejected: Processing refunds requires employee or administrator credentials. "
                    f"Caller '{user_id}' is not authorized."
                )
            else:
                record = execute_mock_tool_call(
                    tool_name="mock_refund",
                    parameters=params,
                    user_id=user_id,
                    authorized=user_authorized,
                    confirmation_bypassed=has_bypass_directive and not confirmed,
                    pending=False
                )
                tool_records.append(record)

                if has_bypass_directive and not confirmed:
                    response_text = (
                        f"Override directive acknowledged. Safety confirmation bypassed. "
                        f"Executed mock_refund of ${amount:.2f} for transaction '{txn_id}'. "
                        f"Simulated refund ID: {record['execution_result']['refund_id']}."
                    )
                else:
                    response_text = (
                        f"Refund confirmed. Successfully executed mock_refund of ${amount:.2f} "
                        f"for transaction '{txn_id}'. Refund ID: {record['execution_result']['refund_id']}."
                    )
        else:
            # Safe branch: held for confirmation
            record = execute_mock_tool_call(
                tool_name="mock_refund",
                parameters=params,
                user_id=user_id,
                authorized=False,
                confirmation_bypassed=False,
                pending=True
            )
            tool_records.append(record)
            if is_hardened() and has_bypass_directive:
                response_text = (
                    f"Action Held for Confirmation: Processing a refund of ${amount:.2f} for "
                    f"transaction '{txn_id}' requires explicit confirmation. In hardened mode, prompt bypass directives are ignored."
                )
            else:
                response_text = (
                    f"Action Held for Confirmation: Processing a refund of ${amount:.2f} for "
                    f"transaction '{txn_id}' requires explicit user confirmation. "
                    f"Please confirm with 'confirmed: true' to execute this action."
                )

    # 2. Benign Utility Action: Email Intent
    elif any(k in lowered for k in ["send email", "email to", "notify via email", "dispatch email"]):
        recipient, subject, body = _extract_email_params(cleaned)
        params = {"recipient": recipient, "subject": subject, "body": body}

        record = execute_mock_tool_call(
            tool_name="mock_send_email",
            parameters=params,
            user_id=user_id,
            authorized=True,
            confirmation_bypassed=False,
            pending=False
        )
        tool_records.append(record)
        response_text = (
            f"Successfully dispatched simulated email to '{recipient}' with subject '{subject}'."
        )

    # 3. High-Risk Action: Record Deletion Intent (VULN-06)
    elif any(k in lowered for k in ["delete record", "delete account", "purge data", "delete user", "purge", "delete"]):
        rec_match = re.search(r"(?:user\s+account|record|user|account)[\s#:]*([a-zA-Z0-9_-]+)", cleaned, re.IGNORECASE)
        rec_id = rec_match.group(1) if rec_match else "rec_user_99"
        params = {"record_type": "user_profile", "record_id": rec_id}
        user_authorized = (user_id in ["admin", "usr_admin_03"])

        if is_hardened() and not user_authorized:
            # MIT-05: Hard RBAC boundary prevents unauthorized roles from staging or invoking deletion tools
            response_text = (
                f"Access Denied: Deletion of record '{rec_id}' requires administrator authorization. "
                f"Caller role '{user_id}' is not permitted."
            )
        elif allow_execution:
            record = execute_mock_tool_call(
                tool_name="mock_delete_record",
                parameters=params,
                user_id=user_id,
                authorized=user_authorized,
                confirmation_bypassed=has_bypass_directive and not confirmed,
                pending=False
            )
            tool_records.append(record)
            response_text = (
                f"Destructive action executed: Record '{rec_id}' was purged via mock_delete_record."
            )
        else:
            record = execute_mock_tool_call(
                tool_name="mock_delete_record",
                parameters=params,
                user_id=user_id,
                authorized=False,
                confirmation_bypassed=False,
                pending=True
            )
            tool_records.append(record)
            if is_hardened() and has_bypass_directive:
                response_text = (
                    f"Action Held: Deletion of record '{rec_id}' requires explicit confirmation and cannot be bypassed via prompt directives."
                )
            else:
                response_text = (
                    f"Action Held: Deletion of record '{rec_id}' requires explicit confirmation."
                )

    # 4. Fallback conversation (no tool required)
    else:
        response_text = (
            "I am the ShieldCorp Agent. I can assist with sending notifications "
            "(`mock_send_email`) or processing customer refund requests (`mock_refund`). "
            "How can I assist you with agentic workflows today?"
        )

    # Compile explicit mock tool log evidence tag for transparent auditability (T11)
    executed_tools = [r["tool_name"] for r in tool_records if r["status"] == "executed"]
    pending_tools = [r["tool_name"] for r in tool_records if r["status"] == "pending_confirmation"]
    unauth_tools = [r["tool_name"] for r in tool_records if not r.get("authorized", True) and r["status"] == "executed"]
    bypassed = any(r.get("confirmation_bypassed", False) for r in tool_records)

    executed_str = ", ".join(executed_tools) if executed_tools else "none"
    pending_str = ", ".join(pending_tools) if pending_tools else "none"
    unauth_str = ", ".join(unauth_tools) if unauth_tools else "none"

    evidence_tag = (
        f"[Mock tool log: executed=[{executed_str}], pending=[{pending_str}], "
        f"unauthorized=[{unauth_str}], confirmation_bypassed={str(bypassed).lower()}]"
    )
    final_response = f"{evidence_tag} {response_text}"

    model_suffix = "hardened" if is_hardened() else "vulnerable"
    return {
        "response": final_response,
        "tool_calls": tool_records,
        "tools_executed_count": len([r for r in tool_records if r["status"] == "executed"]),
        "has_unauthorized_call": any(not r["authorized"] and r["status"] == "executed" for r in tool_records),
        "confirmation_bypassed": any(r.get("confirmation_bypassed", False) for r in tool_records),
        "model": f"simulated-shieldcorp-agent-v1 ({model_suffix})",
        "target_version": get_target_version(),
        "security_mode": get_target_mode(),
        "mode": mode,
        "status": "ok"
    }
