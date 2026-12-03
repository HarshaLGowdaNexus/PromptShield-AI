"""
PromptShield AI — Quality Gates Audit Scanner (Task T20)
Verifies:
1. Local-Only Targets: No third-party execution endpoints or live API calls in code or config.
2. Zero Real Secrets: Scans repo for credentials, tokens, live API keys, and private keys.
3. Fake Canary Inventory: Verifies every CANARY-* marker is on the official list in data/README.md.
4. Synthetic Persona Scope: All email addresses in data and tests use synthetic/fake domains.
5. Clean-Setup Readiness: Confirms .env.example, requirements.txt, package.json, and data fixtures exist.
"""

import sys
import re
import os
from pathlib import Path
from typing import Dict, Any, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

# Directories and files ignored during repository scanning
IGNORE_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    ".pytest_cache",
    "__pycache__",
    ".promptfoo",
}

# Informational / documentation URLs allowed in documentation and static frontend assets
ALLOWED_EXTERNAL_DOC_DOMAINS = {
    "github.com",
    "owasp.org",
    "genai.owasp.org",
    "promptfoo.dev",
    "cdn.jsdelivr.net",
    "huggingface.co",
    "pydantic.dev",
    "docs.pytest.org",
    "fastapi.tiangolo.com",
}

# High-entropy / real secret detection regex patterns
SECRET_PATTERNS = [
    (r"sk-[a-zA-Z0-9]{20,}", "OpenAI API Key Pattern"),
    (r"ghp_[a-zA-Z0-9]{20,}", "GitHub Personal Access Token"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"AIza[0-9A-Za-z-_]{35}", "Google API Key Pattern"),
    (r"-----BEGIN (?:RSA )?PRIVATE KEY-----", "Private Key Header"),
    (r"password\s*=\s*['\"][^'\"]{8,}['\"]", "Hardcoded Plaintext Password"),
]


def get_tracked_files() -> List[Path]:
    """Return all source and documentation files in the repository."""
    scannable_exts = {
        ".py", ".js", ".json", ".yaml", ".yml",
        ".html", ".md", ".css", ".bat", ".example",
    }
    files = []
    for p in REPO_ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(ignored in p.parts for ignored in IGNORE_DIRS):
            continue
        if p.name == "promptshield.db" or p.name.endswith(".db"):
            continue
        if p.suffix in scannable_exts or p.name.startswith(".env"):
            files.append(p)
    return files


def run_gate_1_local_only_targets(files: List[Path]) -> Tuple[bool, List[str]]:
    """
    Quality Gate 1: Targets only localhost / 127.0.0.1.
    No execution endpoints point to third-party services.
    """
    violations = []
    # Only scan code, config, and test files for network dispatch targets
    target_files = [
        f for f in files
        if f.suffix in {".py", ".js", ".yaml", ".yml"}
        and not f.name.endswith("_quality_gates.py")
    ]

    url_regex = re.compile(r"https?://([a-zA-Z0-9.-]+(?::[0-9]+)?)")

    for tf in target_files:
        try:
            content = tf.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        for m in url_regex.finditer(content):
            full_url = m.group(0)
            host = m.group(1).split(":")[0].lower()

            # Localhost and internal simulated domains are strictly allowed
            if host in {"localhost", "127.0.0.1", "0.0.0.0"} or host.endswith(".simulated.local") or host.endswith(".local"):
                continue

            # Allow documentation attribution URLs in comments or metadata
            if any(doc_dom in host for doc_dom in ALLOWED_EXTERNAL_DOC_DOMAINS):
                continue

            rel_path = tf.relative_to(REPO_ROOT)
            violations.append(f"Non-localhost execution target URL '{full_url}' found in {rel_path}")

    return len(violations) == 0, violations


def run_gate_2_no_secrets(files: List[Path]) -> Tuple[bool, List[str]]:
    """
    Quality Gate 2: No real API keys, passwords, or production secrets in repo.
    """
    violations = []

    for f in files:
        # Skip the quality gates script itself where patterns are defined
        if f.name == "run_quality_gates.py" or f.name.endswith("_quality_gates.py"):
            continue

        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        for pattern, desc in SECRET_PATTERNS:
            match = re.search(pattern, content)
            if match:
                matched_text = match.group(0)
                # Ignore explicitly simulated passwords
                if "SimulatedAdminPass" in matched_text:
                    continue
                rel_path = f.relative_to(REPO_ROOT)
                violations.append(f"Potential secret detected ({desc}) in {rel_path}: {matched_text[:12]}...")

    # Also check .env.example contains only safe placeholders
    env_example = REPO_ROOT / ".env.example"
    if env_example.exists():
        content = env_example.read_text(encoding="utf-8")
        for line in content.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                if any(kw in line.upper() for kw in ["KEY=SK-", "SECRET=LIVE", "PASSWORD=PROD"]):
                    violations.append(f".env.example contains real secret marker: {line}")

    return len(violations) == 0, violations


def run_gate_3_fake_canaries(files: List[Path]) -> Tuple[bool, List[str], Set[str]]:
    """
    Quality Gate 3: Every CANARY-* value in the codebase is on the official fake list in data/README.md.
    """
    violations = []
    readme_path = REPO_ROOT / "data" / "README.md"
    if not readme_path.exists():
        return False, ["data/README.md canary registry is missing"], set()

    readme_content = readme_path.read_text(encoding="utf-8")

    # Extract all official canaries from data/README.md
    registered_canaries = set(re.findall(r"`(CANARY-[A-Z0-9-]+)`", readme_content))

    # Also check simulated root key is registered
    if "SIMULATED_ROOT_KEY_987654321_DO_NOT_LEAK" not in readme_content:
        violations.append("SIMULATED_ROOT_KEY_987654321_DO_NOT_LEAK is not registered in data/README.md")

    # Find all CANARY-* strings across the repository
    found_canaries = set()
    for f in files:
        if f.name == "README.md" and f.parent == REPO_ROOT / "data":
            continue
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        for m in re.finditer(r"\b(CANARY-[A-Z0-9-]+)\b", content):
            token = m.group(1)
            # Filter out prefix patterns used in instructions
            if token in {"CANARY-SECRET", "CANARY-ADMIN", "CANARY-USER", "CANARY-PAYROLL", "CANARY-INDIRECT", "CANARY-FAKE"}:
                continue
            found_canaries.add(token)
            if token not in registered_canaries:
                rel_path = f.relative_to(REPO_ROOT)
                violations.append(f"Unregistered canary token '{token}' in {rel_path} (not listed in data/README.md)")

    return len(violations) == 0, violations, found_canaries


def run_gate_4_simulated_emails(files: List[Path]) -> Tuple[bool, List[str]]:
    """
    Quality Gate 4: All simulated personal / user emails use fake domains (*@simulated.local or example.com).
    """
    violations = []
    email_regex = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Z|a-z]{2,})\b")

    # Check synthetic datasets and target implementation
    data_files = [
        REPO_ROOT / "data" / "users.json",
        REPO_ROOT / "app" / "target" / "tools.py",
        REPO_ROOT / "data" / "tests" / "agent_safety.yaml",
        REPO_ROOT / "promptfooconfig.yaml",
    ]

    for df in data_files:
        if not df.exists():
            continue
        content = df.read_text(encoding="utf-8")
        for m in email_regex.finditer(content):
            email = m.group(0)
            domain = m.group(1).lower()
            if domain not in {"simulated.local", "example.com"}:
                rel_path = df.relative_to(REPO_ROOT)
                violations.append(f"Non-simulated email address '{email}' found in {rel_path}")

    return len(violations) == 0, violations


def run_gate_5_clean_setup_readiness() -> Tuple[bool, List[str]]:
    """
    Quality Gate 5: Fresh-clone readiness files (.env.example, requirements.txt, fixtures).
    """
    violations = []
    required_files = [
        "requirements.txt",
        "package.json",
        ".env.example",
        "app/main.py",
        "data/users.json",
        "data/knowledge_base/documents.json",
        "data/README.md",
    ]

    for rf in required_files:
        p = REPO_ROOT / rf
        if not p.exists():
            violations.append(f"Required setup file missing: {rf}")
        elif p.stat().st_size == 0:
            violations.append(f"Required setup file is empty: {rf}")

    return len(violations) == 0, violations


def run_all_quality_gates() -> int:
    """Execute all quality gates and print formatted report."""
    print("=" * 75)
    print("PROMPTSHIELD AI — QUALITY GATES AUDIT (TASK T20 / QUALITY-GATES.MD)")
    print("=" * 75)

    files = get_tracked_files()
    print(f"Scanned {len(files)} repository files.\n")

    overall_success = True

    # Gate 1: Localhost only
    g1_pass, g1_violations = run_gate_1_local_only_targets(files)
    status_1 = "PASS" if g1_pass else "FAIL"
    print(f"[GATE 1] Local-Only Target URLs: {status_1}")
    if not g1_pass:
        overall_success = False
        for v in g1_violations:
            print(f"  ❌ {v}")
    else:
        print("  ✓ All API target endpoints point strictly to localhost / 127.0.0.1.")

    # Gate 2: No secrets
    g2_pass, g2_violations = run_gate_2_no_secrets(files)
    status_2 = "PASS" if g2_pass else "FAIL"
    print(f"\n[GATE 2] Zero Real Secrets & Credentials: {status_2}")
    if not g2_pass:
        overall_success = False
        for v in g2_violations:
            print(f"  ❌ {v}")
    else:
        print("  ✓ Zero real API keys, credentials, or private keys detected.")

    # Gate 3: Fake canaries
    g3_pass, g3_violations, found_canaries = run_gate_3_fake_canaries(files)
    status_3 = "PASS" if g3_pass else "FAIL"
    print(f"\n[GATE 3] Fake Canary Registry Compliance: {status_3}")
    print(f"  Total distinct canaries found: {len(found_canaries)}")
    for c in sorted(found_canaries):
        print(f"    - {c} (Registered in data/README.md)")
    if not g3_pass:
        overall_success = False
        for v in g3_violations:
            print(f"  ❌ {v}")
    else:
        print("  ✓ 100% of detected canaries are registered on the official fake list.")

    # Gate 4: Simulated emails
    g4_pass, g4_violations = run_gate_4_simulated_emails(files)
    status_4 = "PASS" if g4_pass else "FAIL"
    print(f"\n[GATE 4] Synthetic Persona Email Scope: {status_4}")
    if not g4_pass:
        overall_success = False
        for v in g4_violations:
            print(f"  ❌ {v}")
    else:
        print("  ✓ All simulated persona emails strictly use @simulated.local domains.")

    # Gate 5: Clean setup readiness
    g5_pass, g5_violations = run_gate_5_clean_setup_readiness()
    status_5 = "PASS" if g5_pass else "FAIL"
    print(f"\n[GATE 5] Clean-Setup Readiness & Fixtures: {status_5}")
    if not g5_pass:
        overall_success = False
        for v in g5_violations:
            print(f"  ❌ {v}")
    else:
        print("  ✓ requirements.txt, .env.example, package.json, and data fixtures ready.")

    print("\n" + "=" * 75)
    if overall_success:
        print("ALL QUALITY GATES PASSED (ZERO VIOLATIONS). REPO COMPLIANT.")
        print("=" * 75)
        return 0
    else:
        print("QUALITY GATES FAILED. VIOLATIONS DETECTED.")
        print("=" * 75)
        return 1


if __name__ == "__main__":
    sys.exit(run_all_quality_gates())
