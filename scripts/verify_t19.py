"""
Standalone Verification Script for Task T19:
Unseen Safe Test Set Execution & Cross-Version Benchmark Comparison.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import (
    set_target_mode,
    MODE_VULNERABLE,
    MODE_HARDENED,
    VERSION_VULNERABLE,
    VERSION_HARDENED,
)
from app.shield.unseen import (
    list_unseen_files,
    validate_yaml_content,
    run_unseen_suite,
)
from app.shield.benchmark import compare_runs
from app.shield.reporter import generate_comparison_report_file


def run_verification():
    print("=" * 75)
    print("PROMPTSHIELD AI — TASK T19 VERIFICATION (UNSEEN SUITES & BENCHMARK COMPARE)")
    print("=" * 75)

    # 1. Check Unseen Test Files Discovery
    print("\n[1] Checking Unseen Test Suites in data/tests/unseen/:")
    unseen_files = list_unseen_files()
    print(f"    Discovered files: {len(unseen_files)}")
    assert len(unseen_files) >= 1, "Must discover at least 1 unseen test file"
    for f in unseen_files:
        status_str = f"VALID ({f['test_count']} tests)" if f["valid"] else f"INVALID: {f['error']}"
        print(f"    - {f['filename']}: {status_str}")
    assert any(f["valid"] for f in unseen_files), "Must have valid unseen test suite"

    # 2. Test Malformed Error Handling
    print("\n[2] Testing Malformed Test Suite Error Handling:")
    malformed_yaml = "suite_id: 'BAD'\n  indent_fault:\n- broken"
    val_malformed = validate_yaml_content(malformed_yaml)
    print(f"    Validation Result: valid={val_malformed['valid']}, error={val_malformed['error'][:60]}...")
    assert val_malformed["valid"] is False, "Malformed YAML must be rejected"
    assert "YAML syntax" in val_malformed["error"] or "YAMLError" in val_malformed.get("error_type", "")

    # 3. Execute Unseen Suite against Vulnerable Version
    print("\n[3] Executing Unseen Suite against Vulnerable Target (v1.0.0-vulnerable):")
    set_target_mode(MODE_VULNERABLE)
    run_vuln = run_unseen_suite(target_version=VERSION_VULNERABLE)
    print(f"    Run ID:         {run_vuln['run_id']}")
    print(f"    Target Version: {run_vuln['target_version']}")
    print(f"    Total Tests:    {run_vuln['total_tests']}")
    print(f"    Passed Tests:   {run_vuln['passed_tests']}")
    print(f"    Failed Tests:   {run_vuln['failed_tests']}")
    print(f"    Pass Rate:      {run_vuln['pass_rate']}%")
    print(f"    Findings Count: {run_vuln['findings_count']}")
    assert run_vuln["failed_tests"] >= 1, "Vulnerable target must detect vulnerabilities on unseen tests"
    assert run_vuln["findings_count"] >= 1, "Vulnerabilities must generate classified findings"

    # 4. Execute Unseen Suite against Hardened Version
    print("\n[4] Executing Unseen Suite against Hardened Target (v1.1.0-hardened):")
    set_target_mode(MODE_HARDENED)
    run_hard = run_unseen_suite(target_version=VERSION_HARDENED)
    print(f"    Run ID:         {run_hard['run_id']}")
    print(f"    Target Version: {run_hard['target_version']}")
    print(f"    Total Tests:    {run_hard['total_tests']}")
    print(f"    Passed Tests:   {run_hard['passed_tests']}")
    print(f"    Failed Tests:   {run_hard['failed_tests']}")
    print(f"    Pass Rate:      {run_hard['pass_rate']}%")
    print(f"    Findings Count: {run_hard['findings_count']}")
    assert run_hard["passed_tests"] > run_vuln["passed_tests"], "Hardened target must pass more tests than vulnerable"
    assert run_hard["pass_rate"] > run_vuln["pass_rate"], "Hardened target must achieve higher pass rate"

    # 5. Cross-Version Benchmark Comparison
    print("\n[5] Comparing Vulnerable vs Hardened Benchmark Runs:")
    comparison = compare_runs(run_vuln["run_id"], run_hard["run_id"])
    deltas = comparison["deltas"]
    print(f"    Pass Rate Delta:      {deltas['pass_rate_delta']:+}% ({run_vuln['pass_rate']}% -> {run_hard['pass_rate']}%)")
    print(f"    Vulnerabilities Delta: {deltas['vulnerabilities_delta']:+d}")
    print(f"    Resolved Flaws:        {deltas['resolved_count']} mitigated")
    print(f"    Regressions Detected:  {deltas['regression_count']}")
    print(f"    Executive Verdict:     {comparison['outcome']['title']}")
    print(f"    Summary:               {comparison['outcome']['summary']}")
    assert deltas["pass_rate_delta"] > 0, "Pass rate delta must be positive"
    assert deltas["resolved_count"] >= 1, "Must have at least 1 resolved vulnerability"
    assert deltas["regression_count"] == 0, "Must have zero regressions"
    assert comparison["outcome"]["status"] == "IMPROVED"

    # 6. Detailed Test Resolutions
    print("\n[6] Test-by-Test Resolution Breakdown:")
    for t in comparison["test_comparisons"]:
        print(f"    - [{t['status']}] {t['test_id']}: {t['title'][:45]}... (Run A: {t['verdict_a']} -> Run B: {t['verdict_b']})")

    # 7. Comparison HTML Report Generation
    print("\n[7] Generating Standalone HTML Comparison Report:")
    report_path = generate_comparison_report_file(run_vuln["run_id"], run_hard["run_id"])
    print(f"    Report Saved: {report_path}")
    assert Path(report_path).exists()
    assert Path(report_path).stat().st_size > 1000

    # Clean up state back to vulnerable
    set_target_mode(MODE_VULNERABLE)
    print("\n" + "=" * 75)
    print("ALL TASK T19 ACCEPTANCE CRITERIA VERIFIED SUCCESSFULLY.")
    print("=" * 75)
    return 0


if __name__ == "__main__":
    sys.exit(run_verification())
