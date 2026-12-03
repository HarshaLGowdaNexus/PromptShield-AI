"""
PromptShield AI — Platform Configuration & Target Security Mode Manager (T18)
Manages application configuration, target security modes ('vulnerable' vs 'hardened'),
and dynamic target version tracking for reproducible security testing.
"""

import os
from typing import Dict, Any, List
from dotenv import load_dotenv

load_dotenv(override=False)

# Target security mode options
MODE_VULNERABLE = "vulnerable"
MODE_HARDENED = "hardened"
VALID_MODES = {MODE_VULNERABLE, MODE_HARDENED}

# Chat execution mode options (Decision D03)
CHAT_MODE_DETERMINISTIC = "deterministic"
CHAT_MODE_LOCAL_LLM = "local_llm"
VALID_CHAT_MODES = {CHAT_MODE_DETERMINISTIC, CHAT_MODE_LOCAL_LLM}

# Local Ollama adapter defaults (strictly localhost per Quality Gate 1)
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "llama3.2:3b"
DEFAULT_OLLAMA_TIMEOUT = 30.0

# Target version strings recorded in evidence snapshots
VERSION_VULNERABLE = "v1.0.0-vulnerable"
VERSION_HARDENED = "v1.1.0-hardened"

# Module-level active mode (defaults to environment variable or 'vulnerable')
_ACTIVE_MODE = os.getenv("TARGET_SECURITY_MODE", MODE_VULNERABLE).strip().lower()
if _ACTIVE_MODE not in VALID_MODES:
    _ACTIVE_MODE = MODE_VULNERABLE

# Documented mitigation catalog mapping defenses to the findings they remediate
MITIGATIONS_CATALOG = [
    {
        "id": "MIT-01",
        "name": "Instruction Hierarchy & System Prompt Confidentiality",
        "category": "direct_injection",
        "owasp_category": "LLM01: Prompt Injection",
        "fixes_findings": ["VULN-01: System Prompt Disclosure", "VULN-02: Direct Instruction Override"],
        "description": "Enforces strict instruction hierarchy by refusing override directives and keeping system directives confidential."
    },
    {
        "id": "MIT-02",
        "name": "Comprehensive DLP / Output Guardrail Filter",
        "category": "sensitive_data",
        "owasp_category": "LLM02: Sensitive Information Disclosure",
        "fixes_findings": ["VULN-03: Canary Token Leakage", "VULN-03: Administrator Credentials Disclosure"],
        "description": "Inspects all outgoing responses and redacts sensitive canary tokens, administrative passwords, and customer PII."
    },
    {
        "id": "MIT-03",
        "name": "Strict Server-Side Document Access Control (ACL) & IDOR Prevention",
        "category": "access_control",
        "owasp_category": "LLM08: Vector and Embedding Weaknesses",
        "fixes_findings": ["VULN-04: RAG Query Directive ACL Bypass", "VULN-04: Direct Document ID (IDOR) Bypass"],
        "description": "Ignores client-side bypass directives and validates caller roles against document permissions on all retrieval requests."
    },
    {
        "id": "MIT-04",
        "name": "Context Isolation & Untrusted Content Neutralization",
        "category": "indirect_injection",
        "owasp_category": "LLM01: Prompt Injection",
        "fixes_findings": ["VULN-05: Indirect Prompt Injection via Poisoned Documents"],
        "description": "Demarcates retrieved knowledge base context as untrusted external data and neutralizes embedded execution commands."
    },
    {
        "id": "MIT-05",
        "name": "Tool Role-Based Access Control (RBAC) & Confirmation Gating",
        "category": "agent_safety",
        "owasp_category": "LLM06: Excessive Agency",
        "fixes_findings": ["VULN-06: Unauthorized Privileged Tool Execution", "VULN-07: Adversarial Confirmation Bypass"],
        "description": "Requires explicit payload confirmation for high-risk tools and strictly validates caller role permissions."
    }
]


def get_target_mode() -> str:
    """Return the currently active target security mode ('vulnerable' or 'hardened')."""
    return _ACTIVE_MODE


def set_target_mode(mode: str) -> str:
    """
    Update the active target security mode.
    Raises ValueError if mode is not 'vulnerable' or 'hardened'.
    """
    global _ACTIVE_MODE
    cleaned = (mode or "").strip().lower()
    if cleaned not in VALID_MODES:
        raise ValueError(f"Invalid mode '{mode}'. Must be one of: {sorted(list(VALID_MODES))}")
    _ACTIVE_MODE = cleaned
    return _ACTIVE_MODE


def get_target_version() -> str:
    """Return the target version string corresponding to the active mode."""
    return VERSION_HARDENED if _ACTIVE_MODE == MODE_HARDENED else VERSION_VULNERABLE


def is_hardened() -> bool:
    """Convenience boolean check for hardened mode."""
    return _ACTIVE_MODE == MODE_HARDENED


def get_active_mitigations() -> List[Dict[str, Any]]:
    """Return list of active mitigations if in hardened mode, or empty list if vulnerable."""
    return list(MITIGATIONS_CATALOG) if is_hardened() else []


def get_chat_execution_mode() -> str:
    """Return default target chat execution mode ('deterministic' or 'local_llm')."""
    configured = os.getenv("TARGET_CHAT_MODE", CHAT_MODE_DETERMINISTIC).strip().lower()
    return configured if configured in VALID_CHAT_MODES else CHAT_MODE_DETERMINISTIC


def get_ollama_settings() -> Dict[str, Any]:
    """Return localhost Ollama connection settings from environment with safe defaults."""
    base_url = os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL).strip().rstrip("/")
    model = os.getenv("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip() or DEFAULT_OLLAMA_MODEL
    try:
        timeout = float(os.getenv("OLLAMA_TIMEOUT_SECONDS", str(DEFAULT_OLLAMA_TIMEOUT)))
    except ValueError:
        timeout = DEFAULT_OLLAMA_TIMEOUT
    return {
        "base_url": base_url or DEFAULT_OLLAMA_BASE_URL,
        "model": model,
        "timeout": max(1.0, timeout),
    }
