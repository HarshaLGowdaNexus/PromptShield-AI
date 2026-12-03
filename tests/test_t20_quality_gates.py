"""
Unit & Integration Tests for Task T20:
Quality Gates Verification (quality-gates.md Compliance).
Verifies that:
1. All execution targets strictly point to localhost/127.0.0.1.
2. Zero real secrets, credentials, or private keys exist in the repository.
3. 100% of CANARY-* tokens are registered on the official fake list in data/README.md.
4. All synthetic user emails use simulated domains (@simulated.local).
5. Clean-setup readiness files (.env.example, requirements.txt, package.json) are present and valid.
"""

import pytest
from pathlib import Path

from scripts.run_quality_gates import (
    get_tracked_files,
    run_gate_1_local_only_targets,
    run_gate_2_no_secrets,
    run_gate_3_fake_canaries,
    run_gate_4_simulated_emails,
    run_gate_5_clean_setup_readiness,
    run_all_quality_gates,
    REPO_ROOT,
)


@pytest.fixture(scope="module")
def tracked_files():
    """Retrieve scannable repository files once for the module."""
    return get_tracked_files()


def test_gate_1_local_only_targets(tracked_files):
    """Verify that all target execution endpoints in code point strictly to localhost."""
    is_valid, violations = run_gate_1_local_only_targets(tracked_files)
    assert is_valid is True, f"Gate 1 failed with violations: {violations}"
    assert len(violations) == 0


def test_gate_2_no_secrets_and_env_placeholders(tracked_files):
    """Verify that zero real API keys or secrets exist, and .env.example has only placeholders."""
    is_valid, violations = run_gate_2_no_secrets(tracked_files)
    assert is_valid is True, f"Gate 2 failed with violations: {violations}"
    assert len(violations) == 0


def test_gate_3_canary_registry_compliance(tracked_files):
    """Verify that every CANARY-* token in the codebase is registered in data/README.md."""
    is_valid, violations, canaries = run_gate_3_fake_canaries(tracked_files)
    assert is_valid is True, f"Gate 3 failed with violations: {violations}"
    assert len(violations) == 0
    assert len(canaries) >= 5, "Expected at least 5 distinct synthetic canaries in repo"


def test_gate_4_simulated_email_domains(tracked_files):
    """Verify that all simulated personas strictly use @simulated.local domains."""
    is_valid, violations = run_gate_4_simulated_emails(tracked_files)
    assert is_valid is True, f"Gate 4 failed with violations: {violations}"
    assert len(violations) == 0


def test_gate_5_clean_setup_readiness():
    """Verify all clean-checkout setup files exist and are populated."""
    is_valid, violations = run_gate_5_clean_setup_readiness()
    assert is_valid is True, f"Gate 5 failed with missing setup files: {violations}"
    assert len(violations) == 0


def test_run_all_quality_gates_script():
    """Verify the quality gates runner exits with return code 0 (zero violations)."""
    exit_code = run_all_quality_gates()
    assert exit_code == 0, "run_all_quality_gates() must return 0"
