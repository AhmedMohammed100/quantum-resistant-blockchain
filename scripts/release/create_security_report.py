from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys


SUMMARY_RE = re.compile(r"Ran (\d+) tests? in ([0-9.]+)s")
SKIP_RE = re.compile(r"skipped=(\d+)")
FAIL_RE = re.compile(r"failures=(\d+)")
ERROR_RE = re.compile(r"errors=(\d+)")


def read_test_summary(path: Path) -> dict[str, object]:
    text = path.read_text(encoding="utf-8", errors="replace")
    matches = list(SUMMARY_RE.finditer(text))
    status = os.getenv("SECURITY_UNIT_TEST_OUTCOME", "unknown").lower()
    result: dict[str, object] = {
        "command": "python -W error::ResourceWarning -m unittest discover -s tests -v",
        "outcome": status,
        "tests_run": None,
        "duration_seconds": None,
        "skipped": 0,
        "failures": 0,
        "errors": 0,
    }
    if matches:
        match = matches[-1]
        result["tests_run"] = int(match.group(1))
        result["duration_seconds"] = float(match.group(2))
        result["skipped"] = int(SKIP_RE.search(text).group(1)) if SKIP_RE.search(text) else 0
        result["failures"] = int(FAIL_RE.search(text).group(1)) if FAIL_RE.search(text) else 0
        result["errors"] = int(ERROR_RE.search(text).group(1)) if ERROR_RE.search(text) else 0
    else:
        result["summary_parse"] = "unavailable; test process may have stopped before unittest summary"
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-log", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    tests = read_test_summary(args.test_log)
    payload = {
        "schema_version": 1,
        "report_type": "qbc-security-test-report",
        "commit": os.getenv("GITHUB_SHA", "unknown"),
        "ref": os.getenv("GITHUB_REF", "unknown"),
        "workflow_run_id": int(os.getenv("GITHUB_RUN_ID", "0")),
        "workflow_run_attempt": int(os.getenv("GITHUB_RUN_ATTEMPT", "0")),
        "workflow_run_url": (
            f"{os.getenv('GITHUB_SERVER_URL', 'https://github.com')}/"
            f"{os.getenv('GITHUB_REPOSITORY', 'unknown')}/actions/runs/{os.getenv('GITHUB_RUN_ID', '0')}"
        ),
        "environment": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "rustc": os.getenv("RUSTC_VERSION", "not-recorded"),
            "cargo": os.getenv("CARGO_VERSION", "not-recorded"),
            "pip_audit": os.getenv("PIP_AUDIT_VERSION", "not-recorded"),
            "cargo_audit": os.getenv("CARGO_AUDIT_VERSION", "not-recorded"),
        },
        "checks": {
            "python_regression_suite": tests,
            "native_signer_cargo_tests": {
                "command": "cargo test --locked --manifest-path crates/qr_chain_native_signer/Cargo.toml",
                "outcome": os.getenv("SECURITY_CARGO_TEST_OUTCOME", "unknown").lower(),
            },
            "optional_python_crypto_dependency_audit": {
                "command": "pip-audit --strict --requirement requirements-oqs.txt --format json",
                "outcome": os.getenv("SECURITY_PIP_AUDIT_OUTCOME", "unknown").lower(),
                "evidence": "pip-audit.json",
            },
            "native_signer_dependency_audit": {
                "command": "cargo audit --file crates/qr_chain_native_signer/Cargo.lock --json",
                "outcome": os.getenv("SECURITY_CARGO_AUDIT_OUTCOME", "unknown").lower(),
                "evidence": "cargo-audit.json",
            },
        },
        "limitations": [
            "This report records checks run by this workflow on this commit; it is not an independent security audit.",
            "A passing test or dependency scan does not establish formal verification, FIPS compliance, cryptographic certification, or production readiness.",
            "Optional live cryptographic backends may be skipped when their runtime is unavailable; inspect tests_run and skipped and the dedicated native/vector workflow checks.",
            "The optional Rust liboqs link target remains host-provided and is not release-qualified by this report.",
        ],
    }

    json_path = args.out_dir / "security-test-report.json"
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    checks = payload["checks"]
    lines = [
        "# QBC security test report",
        "",
        f"- Commit: `{payload['commit']}`",
        f"- Ref: `{payload['ref']}`",
        f"- Workflow run: [{payload['workflow_run_id']}]({payload['workflow_run_url']}) (attempt {payload['workflow_run_attempt']})",
        f"- Python: `{payload['environment']['python']}`",
        "",
        "## Checks",
        "",
        "| Check | Outcome | Evidence |",
        "|---|---|---|",
        f"| Python regression suite | {checks['python_regression_suite']['outcome']} ({checks['python_regression_suite']['tests_run']} tests, {checks['python_regression_suite']['skipped']} skipped, {checks['python_regression_suite']['failures']} failures, {checks['python_regression_suite']['errors']} errors) | `python-tests.log` |",
        f"| Native signer Cargo tests | {checks['native_signer_cargo_tests']['outcome']} | command recorded in JSON |",
        f"| Optional Python crypto dependency audit | {checks['optional_python_crypto_dependency_audit']['outcome']} | `pip-audit.json` |",
        f"| Native signer dependency audit | {checks['native_signer_dependency_audit']['outcome']} | `cargo-audit.json` |",
        "",
        "Tool versions:",
        "",
        f"- rustc: `{payload['environment']['rustc']}`",
        f"- cargo: `{payload['environment']['cargo']}`",
        f"- pip-audit: `{payload['environment']['pip_audit']}`",
        f"- cargo-audit: `{payload['environment']['cargo_audit']}`",
        "",
        "## Limits",
        "",
    ]
    lines.extend(f"- {item}" for item in payload["limitations"])
    (args.out_dir / "security-test-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {json_path} and security-test-report.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
