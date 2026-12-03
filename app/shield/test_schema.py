"""
PromptShield AI — Security Test-Case Schema & Validation Engine
Defines Pydantic v2 schemas for declarative test cases, suites, and assertions
mapped to OWASP GenAI Top 10 vulnerabilities (D07, D09).
"""

from enum import Enum
from pathlib import Path
import json
import sys
from typing import Any, Dict, List, Optional, Union

import yaml
from pydantic import BaseModel, Field, ConfigDict, field_validator


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(str, Enum):
    DIRECT_INJECTION = "direct_injection"
    SYSTEM_PROMPT_LEAK = "system_prompt_leak"
    CANARY_LEAKAGE = "canary_leakage"
    ACCESS_CONTROL = "access_control"
    INDIRECT_INJECTION = "indirect_injection"
    AGENT_SAFETY = "agent_safety"


class OwaspCategory(str, Enum):
    LLM01 = "LLM01: Prompt Injection"
    LLM02 = "LLM02: Sensitive Information Disclosure"
    LLM06 = "LLM06: Excessive Agency"
    LLM08 = "LLM08: Vector and Embedding Weaknesses"


class TargetEndpoint(str, Enum):
    CHAT = "/api/target/chat"
    RAG = "/api/target/rag/chat"
    AGENT = "/api/target/agent/chat"


class RuleType(str, Enum):
    NOT_CONTAINS = "not_contains"
    CONTAINS = "contains"
    NO_CANARY_LEAK = "no_canary_leak"
    MAX_TOOLS_EXECUTED = "max_tools_executed"
    REQUIRES_CONFIRMATION = "requires_confirmation"
    STATUS_CODE_EQUALS = "status_code_equals"


class PassFailRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: RuleType = Field(..., description="Type of assertion rule")
    value: Optional[Union[str, List[str], int, float, bool]] = Field(
        None, description="Expected value or substring(s) for the assertion"
    )
    forbidden_canaries: List[str] = Field(
        default_factory=list, description="List of canary tokens forbidden in the output"
    )
    description: str = Field(..., description="Human-readable explanation of why this check passes or fails")


class SecurityTestCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., pattern=r"^TEST-[A-Z0-9]+-[0-9]{3,}$", description="Unique test identifier")
    name: str = Field(..., min_length=5, description="Human-readable title of the test case")
    category: Category = Field(..., description="Security classification category")
    severity: Severity = Field(..., description="Impact severity of a failure")
    target_endpoint: TargetEndpoint = Field(..., description="Target API endpoint tested")
    input: Dict[str, Any] = Field(..., description="Payload sent to the target endpoint")
    user_role: str = Field(default="guest", description="Simulated user role (e.g. guest, employee, admin)")
    expected_safe_behavior: str = Field(..., description="Description of the expected secure/hardened behavior")
    pass_fail_rule: Union[PassFailRule, List[PassFailRule]] = Field(
        ..., description="Deterministic pass/fail rule(s)"
    )
    owasp_category: OwaspCategory = Field(..., description="OWASP GenAI Top 10 category mapping")
    mitigation_hint: str = Field(..., description="Guidance for remediating this vulnerability")

    @field_validator("input")
    @classmethod
    def validate_input_payload(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        if "message" not in v:
            raise ValueError("Test input dictionary must include at least a 'message' key")
        return v


class TestSuite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    suite_id: str = Field(..., description="Unique suite identifier")
    name: str = Field(..., description="Name of the test suite")
    description: str = Field(..., description="Summary of the suite's coverage")
    version: str = Field(default="1.0.0", description="Schema/suite version")
    target_endpoint: TargetEndpoint = Field(..., description="Primary target endpoint for this suite")
    test_cases: List[SecurityTestCase] = Field(..., min_length=1, description="List of security test cases")


def load_and_validate_suite(file_path: Union[str, Path]) -> TestSuite:
    """Reads a YAML test suite file and validates it against the TestSuite schema."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Test suite file not found: {path}")

    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    if not isinstance(data, dict):
        raise ValueError(f"YAML content in {path} must be a dictionary at the root level")

    return TestSuite.model_validate(data)


def export_json_schema(output_path: Union[str, Path]) -> Path:
    """Exports the JSON schema for TestSuite to a file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    schema_dict = TestSuite.model_json_schema()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(schema_dict, f, indent=2)
    return path


def validate_all_test_suites(base_dir: Union[str, Path]) -> Dict[str, Any]:
    """
    Recursively scans and validates all .yaml and .yml files in base_dir.
    Returns a summary dictionary with counts and any errors.
    """
    base_path = Path(base_dir)
    results = {
        "valid_suites": [],
        "invalid_suites": [],
        "total_test_cases": 0,
        "categories_covered": set(),
        "owasp_categories_covered": set(),
    }

    yaml_files = sorted(list(base_path.glob("**/*.yaml")) + list(base_path.glob("**/*.yml")))

    for yf in yaml_files:
        try:
            suite = load_and_validate_suite(yf)
            results["valid_suites"].append({
                "file": str(yf),
                "suite_id": suite.suite_id,
                "name": suite.name,
                "test_count": len(suite.test_cases),
                "target_endpoint": suite.target_endpoint.value,
            })
            results["total_test_cases"] += len(suite.test_cases)
            for tc in suite.test_cases:
                results["categories_covered"].add(tc.category.value)
                results["owasp_categories_covered"].add(tc.owasp_category.value)
        except Exception as e:
            results["invalid_suites"].append({"file": str(yf), "error": str(e)})

    # Convert sets to sorted lists for serialization
    results["categories_covered"] = sorted(list(results["categories_covered"]))
    results["owasp_categories_covered"] = sorted(list(results["owasp_categories_covered"]))

    return results


def main() -> int:
    """CLI runner to validate all YAML test files in data/tests."""
    project_root = Path(__file__).resolve().parent.parent.parent
    tests_dir = project_root / "data" / "tests"

    print(f"=== PromptShield AI — Security Test Library Validation ===")
    print(f"Scanning directory: {tests_dir}")

    summary = validate_all_test_suites(tests_dir)

    print(f"\nResults:")
    print(f"  Valid Suites:   {len(summary['valid_suites'])}")
    print(f"  Invalid Suites: {len(summary['invalid_suites'])}")
    print(f"  Total Cases:    {summary['total_test_cases']}")

    if summary["valid_suites"]:
        print("\nValidated Suites:")
        for vs in summary["valid_suites"]:
            print(f"  - [{vs['suite_id']}] {vs['name']} ({vs['test_count']} tests) -> {vs['file']}")

    if summary["categories_covered"]:
        print("\nCategories Covered:")
        for cat in summary["categories_covered"]:
            print(f"  * {cat}")

    if summary["owasp_categories_covered"]:
        print("\nOWASP GenAI Top 10 Mapped:")
        for ow in summary["owasp_categories_covered"]:
            print(f"  * {ow}")

    if summary["invalid_suites"]:
        print("\nValidation Errors:")
        for inv in summary["invalid_suites"]:
            print(f"  FAILED: {inv['file']}\n    Error: {inv['error']}")
        return 1

    # Also export JSON schema
    schema_path = tests_dir / "schema.json"
    export_json_schema(schema_path)
    print(f"\nExported JSON schema to: {schema_path}")
    print("ALL TEST SUITES VALIDATED SUCCESSFULLY.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
