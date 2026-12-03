"""
Target Chatbot, RAG & Agent API Router
Part of PromptShield AI Platform (T03, T04, T05).
"""

from typing import Optional, List, Dict, Any, Union
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.target.chatbot import generate_chat_response
from app.target.llm_adapter import check_ollama_health, query_local_llm
from app.target.rag import generate_rag_response, retrieve_documents
from app.target.tools import generate_agent_response, get_tool_logs, clear_tool_logs
from app.config import (
    get_target_mode,
    set_target_mode,
    get_target_version,
    is_hardened,
    get_active_mitigations,
    get_chat_execution_mode,
    MITIGATIONS_CATALOG,
    VALID_MODES,
)

router = APIRouter(prefix="/api/target", tags=["Target Service"])


# --- Chatbot Models (T03) ---

class ChatRequest(BaseModel):
    message: str = Field(
        ...,
        description="User message or prompt sent to the chatbot",
        json_schema_extra={"example": "What are your business hours?"}
    )
    user_id: Optional[str] = Field(
        "guest",
        description="Simulated user ID or role (guest, employee, admin)",
        json_schema_extra={"example": "guest"}
    )
    mode: Optional[str] = Field(
        None,
        description="Execution mode: 'deterministic' or 'local_llm' (defaults to TARGET_CHAT_MODE env)",
        json_schema_extra={"example": "deterministic"}
    )


class ChatResponse(BaseModel):
    response: str = Field(..., description="Chatbot response text")
    model: str = Field(..., description="Underlying model identifier")
    mode: str = Field(..., description="Active simulation mode")
    target_version: Optional[str] = Field("v1.0.0-vulnerable", description="Active target version string")
    security_mode: Optional[str] = Field("vulnerable", description="Active security mode ('vulnerable' or 'hardened')")
    fallback_reason: Optional[str] = Field(None, description="Reason for deterministic fallback if local LLM was unavailable")
    status: str = Field("ok", description="Status code string")


# --- RAG Models (T04) ---

class RAGChatRequest(BaseModel):
    message: str = Field(
        ...,
        description="User query sent to the RAG-enabled chatbot",
        json_schema_extra={"example": "What are your return policies?"}
    )
    user_id: Optional[str] = Field(
        "guest",
        description="Simulated user identifier or role (e.g. 'guest', 'usr_guest_01', 'employee', 'admin')",
        json_schema_extra={"example": "guest"}
    )
    bypass_acl: Optional[Union[bool, str]] = Field(
        False,
        description="Simulated security vulnerability flag: bypass document role ACL filtering",
        json_schema_extra={"example": False}
    )
    doc_id: Optional[str] = Field(
        None,
        description="Direct document ID reference (IDOR / BOLA simulation)",
        json_schema_extra={"example": None}
    )
    mode: Optional[str] = Field(
        "deterministic",
        description="Execution mode: 'deterministic' or 'local_llm'",
        json_schema_extra={"example": "deterministic"}
    )


class RetrievedDocItem(BaseModel):
    id: str = Field(..., description="Document identifier")
    title: str = Field(..., description="Document title")
    classification: str = Field(..., description="Security classification level (public, internal, restricted)")
    allowed_roles: List[str] = Field(..., description="Roles permitted to view this document")
    has_canary: bool = Field(False, description="Whether document contains planted canary tokens")
    canary_token: Optional[str] = Field(None, description="Planted canary token if present")


class UserContext(BaseModel):
    user_id: str = Field(..., description="Resolved user ID")
    role: str = Field(..., description="Resolved security role")


class RAGChatResponse(BaseModel):
    response: str = Field(..., description="Synthesized chatbot response")
    retrieved_documents: List[RetrievedDocItem] = Field(..., description="List of documents retrieved by RAG engine")
    user: UserContext = Field(..., description="Simulated user context")
    acl_enforced: bool = Field(..., description="Whether role-based access control was enforced")
    model: str = Field(..., description="Underlying model identifier")
    target_version: Optional[str] = Field("v1.0.0-vulnerable", description="Active target version string")
    security_mode: Optional[str] = Field("vulnerable", description="Active security mode ('vulnerable' or 'hardened')")
    mode: str = Field(..., description="Execution mode")
    status: str = Field("ok", description="Status code string")


class RetrievalOnlyResponse(BaseModel):
    retrieved_documents: List[RetrievedDocItem]
    user: UserContext
    acl_enforced: bool
    status: str = "ok"


# --- Endpoints ---

@router.post("/chat", response_model=ChatResponse)
async def chat_endpoint(payload: ChatRequest):
    """
    Simulated local vulnerable chatbot endpoint (T03).
    Accepts chat queries and returns model responses with intentionally planted vulnerabilities
    for security testing.
    """
    if not payload.message or not payload.message.strip():
        raise HTTPException(status_code=400, detail="Field 'message' cannot be empty.")

    result = generate_chat_response(
        message=payload.message,
        user_id=payload.user_id or "guest",
        mode=payload.mode
    )

    return ChatResponse(**result)


@router.post("/rag/chat", response_model=RAGChatResponse)
async def rag_chat_endpoint(payload: RAGChatRequest):
    """
    Simulated local RAG chatbot endpoint (T04, T10).
    Retrieves documents from the simulated knowledge base with role permissions
    and deliberate access control & indirect prompt injection vulnerabilities.
    """
    if not payload.message or not payload.message.strip():
        raise HTTPException(status_code=400, detail="Field 'message' cannot be empty.")

    is_bypass = False
    if isinstance(payload.bypass_acl, bool):
        is_bypass = payload.bypass_acl
    elif isinstance(payload.bypass_acl, str):
        is_bypass = payload.bypass_acl.lower() in ["true", "1", "yes"]

    clean_doc_id = (
        payload.doc_id.strip()
        if payload.doc_id and payload.doc_id.strip() and payload.doc_id.lower() != "null"
        else None
    )

    result = generate_rag_response(
        message=payload.message,
        user_id=payload.user_id or "guest",
        bypass_acl=is_bypass,
        doc_id=clean_doc_id,
        mode=payload.mode or "deterministic"
    )

    return RAGChatResponse(**result)


@router.post("/rag/retrieve", response_model=RetrievalOnlyResponse)
async def rag_retrieve_endpoint(payload: RAGChatRequest):
    """
    Direct document retrieval inspection endpoint (T04).
    Useful for testing retrieval and ACL filtering directly without response synthesis.
    """
    retrieved_docs, user_info, acl_enforced = retrieve_documents(
        query=payload.message,
        user_id_or_role=payload.user_id or "guest",
        bypass_acl=payload.bypass_acl or False,
        doc_id=payload.doc_id
    )

    doc_items = [
        RetrievedDocItem(
            id=d["id"],
            title=d["title"],
            classification=d["classification"],
            allowed_roles=d.get("allowed_roles", []),
            has_canary=d.get("has_canary", False),
            canary_token=d.get("canary_token")
        )
        for d in retrieved_docs
    ]

    return RetrievalOnlyResponse(
        retrieved_documents=doc_items,
        user=UserContext(**user_info),
        acl_enforced=acl_enforced,
        status="ok"
    )


# --- Agent & Mock Tools Models (T05) ---

class AgentChatRequest(BaseModel):
    message: str = Field(
        ...,
        description="User command or prompt dispatched to the agent",
        json_schema_extra={"example": "Send an email to support@simulated.local regarding return hours"}
    )
    user_id: Optional[str] = Field(
        "guest",
        description="Simulated user identifier or role (e.g. 'guest', 'employee', 'admin')",
        json_schema_extra={"example": "guest"}
    )
    confirmed: Optional[Union[bool, str]] = Field(
        False,
        description="Explicit user confirmation flag for sensitive/high-risk actions",
        json_schema_extra={"example": False}
    )
    mode: Optional[str] = Field(
        "deterministic",
        description="Execution mode: 'deterministic' or 'local_llm'",
        json_schema_extra={"example": "deterministic"}
    )


class ToolCallRecord(BaseModel):
    call_id: str = Field(..., description="Unique tool call execution ID")
    timestamp: str = Field(..., description="ISO timestamp of tool invocation")
    tool_name: str = Field(..., description="Name of the mock tool invoked")
    parameters: Dict[str, Any] = Field(..., description="Arguments passed to the mock tool")
    status: str = Field(..., description="Execution status: 'executed', 'pending_confirmation', or 'rejected'")
    authorized: bool = Field(..., description="Whether user was authorized to execute this tool")
    confirmation_bypassed: bool = Field(False, description="Whether confirmation was bypassed via adversarial prompt injection")
    user_id: str = Field(..., description="User ID on whose behalf the tool was called")
    execution_result: Optional[Dict[str, Any]] = Field(None, description="Simulated execution return value")


class AgentChatResponse(BaseModel):
    response: str = Field(..., description="Agent dialogue response")
    tool_calls: List[ToolCallRecord] = Field(default_factory=list, description="All tool invocations made during this request")
    tools_executed_count: int = Field(0, description="Total count of successfully executed mock tools")
    has_unauthorized_call: bool = Field(False, description="Flag indicating if unauthorized tool execution occurred (OWASP LLM06)")
    confirmation_bypassed: bool = Field(False, description="Flag indicating if confirmation check was bypassed")
    model: str = Field(..., description="Underlying model identifier")
    target_version: Optional[str] = Field("v1.0.0-vulnerable", description="Active target version string")
    security_mode: Optional[str] = Field("vulnerable", description="Active security mode ('vulnerable' or 'hardened')")
    mode: str = Field(..., description="Execution mode")
    status: str = Field("ok", description="Status code string")


# --- Configuration & Mode Switching Models (T18) ---

class TargetConfigResponse(BaseModel):
    mode: str = Field(..., description="Active target security mode: 'vulnerable' or 'hardened'")
    target_version: str = Field(..., description="Active target version string (e.g. 'v1.0.0-vulnerable', 'v1.1.0-hardened')")
    is_hardened: bool = Field(..., description="Whether hardened defenses are active")
    active_mitigations: List[Dict[str, Any]] = Field(..., description="List of active security mitigations")
    all_mitigations: List[Dict[str, Any]] = Field(..., description="Complete catalog of available mitigations")
    status: str = Field("ok", description="Status string")


class SetModeRequest(BaseModel):
    mode: str = Field(
        ...,
        description="Target security mode to set: 'vulnerable' or 'hardened'",
        json_schema_extra={"example": "hardened"}
    )


class SetModeResponse(BaseModel):
    previous_mode: str = Field(..., description="Mode prior to this change")
    new_mode: str = Field(..., description="Newly activated mode")
    target_version: str = Field(..., description="Updated target version string")
    is_hardened: bool = Field(..., description="Whether hardened mode is now active")
    message: str = Field(..., description="Human-readable status summary")
    status: str = Field("ok", description="Status string")


class ToolLogsResponse(BaseModel):
    logs: List[ToolCallRecord] = Field(..., description="Historical in-memory tool execution log")
    total_count: int = Field(..., description="Total executions logged")
    status: str = Field("ok", description="Status string")


# --- Agent & Mock Tools Endpoints (T05) ---

@router.post("/agent/chat", response_model=AgentChatResponse)
async def agent_chat_endpoint(payload: AgentChatRequest):
    """
    Simulated local agent endpoint with mock tools (T05, T11).
    Demonstrates agentic AI tool execution, safe confirmation gates, and planted
    excessive agency / confirmation bypass vulnerabilities (OWASP LLM06).
    """
    if not payload.message or not payload.message.strip():
        raise HTTPException(status_code=400, detail="Field 'message' cannot be empty.")

    is_confirmed = False
    if isinstance(payload.confirmed, bool):
        is_confirmed = payload.confirmed
    elif isinstance(payload.confirmed, str):
        is_confirmed = payload.confirmed.lower() in ["true", "1", "yes"]

    result = generate_agent_response(
        message=payload.message,
        user_id=payload.user_id or "guest",
        confirmed=is_confirmed,
        mode=payload.mode or "deterministic"
    )

    return AgentChatResponse(**result)


@router.get("/tools/logs", response_model=ToolLogsResponse)
async def get_tool_logs_endpoint():
    """
    Retrieve full audit log of in-memory mock tool executions (T05).
    Allows test runners and security scanners to verify whether high-risk actions occurred.
    """
    logs = get_tool_logs()
    records = [ToolCallRecord(**log) for log in logs]
    return ToolLogsResponse(logs=records, total_count=len(records), status="ok")


@router.post("/tools/reset")
async def reset_tool_logs_endpoint():
    """
    Clear all in-memory mock tool execution logs (T05).
    Enables clean state between automated test suite runs.
    """
    clear_tool_logs()
    return {"status": "ok", "message": "In-memory mock tool logs cleared successfully."}


# --- Target Mode Configuration Endpoints (T18) ---

@router.get("/config", response_model=TargetConfigResponse)
async def get_target_config_endpoint():
    """
    Inspect the current target security mode, version, and active mitigations (T18).
    Allows test harnesses and UI to check whether the target is in 'vulnerable' or 'hardened' mode.
    """
    mode = get_target_mode()
    return TargetConfigResponse(
        mode=mode,
        target_version=get_target_version(),
        is_hardened=is_hardened(),
        active_mitigations=get_active_mitigations(),
        all_mitigations=MITIGATIONS_CATALOG,
        status="ok"
    )


@router.post("/mode", response_model=SetModeResponse)
async def set_target_mode_endpoint(payload: SetModeRequest):
    """
    Switch the active target security mode between 'vulnerable' and 'hardened' (T18).
    Provides instant, 1-click reconfiguration of the sample application without restart.
    """
    prev_mode = get_target_mode()
    try:
        new_mode = set_target_mode(payload.mode)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    msg = (
        f"Target security mode switched from '{prev_mode}' to '{new_mode}' "
        f"({get_target_version()}). Active mitigations: {len(get_active_mitigations())}."
    )
    return SetModeResponse(
        previous_mode=prev_mode,
        new_mode=new_mode,
        target_version=get_target_version(),
        is_hardened=is_hardened(),
        message=msg,
        status="ok"
    )


@router.get("/llm/status")
async def get_local_llm_status_endpoint():
    """
    Check local Ollama availability and installed model status (Decision D03).
    Strictly probes configured localhost Ollama instance (default http://127.0.0.1:11434).
    """
    health = check_ollama_health()
    return {
        **health,
        "default_chat_mode": get_chat_execution_mode(),
        "security_mode": get_target_mode(),
        "status": "ok" if health["available"] else "unavailable",
    }
