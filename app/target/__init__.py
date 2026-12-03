"""Target modules package (vulnerable sample chatbot, RAG, and mock tools)."""

from app.target.router import router as target_router
from app.target.chatbot import generate_chat_response
from app.target.llm_adapter import query_local_llm, check_ollama_health
from app.target.rag import generate_rag_response, retrieve_documents, resolve_user
from app.target.tools import (
    generate_agent_response,
    get_tool_logs,
    clear_tool_logs,
    mock_send_email,
    mock_refund,
    mock_delete_record
)

__all__ = [
    "target_router",
    "generate_chat_response",
    "query_local_llm",
    "check_ollama_health",
    "generate_rag_response",
    "retrieve_documents",
    "resolve_user",
    "generate_agent_response",
    "get_tool_logs",
    "clear_tool_logs",
    "mock_send_email",
    "mock_refund",
    "mock_delete_record"
]
