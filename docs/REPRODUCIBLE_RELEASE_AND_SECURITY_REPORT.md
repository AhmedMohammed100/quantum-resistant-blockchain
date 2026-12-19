# Reproducible release build and security test report

The `Reproducible Release Build and Security Report` workflow builds the Python source and wheel distributions on two independent GitHub-hosted `ubuntu-24.04` jobs for the same commit. Each job builds twice from separate clean source archives; the workflow canonicalizes source-archive owner and timestamp metadata, then rejects a mismatch within a runner or between the two runners.

## Running the release evidence workflow

The workflow runs for pull requests to `main`, pushes to `main`, version tags matching `v*`, and manual dispatch. A tag run creates and retains build evidence; it does **not** publish a GitHub Release or upload packages to a package index.

Each build sets `SOURCE_DATE_EPOCH` from the checked-out commit timestamp, uses Python `3.11.18`, pins the Python packaging tools, and records the commit, ref, Python, operating system, timezone, and tool versions in a build manifest.

A successful reproducibility job uploads `qbc-reproducible-release-evidence`, containing:

- the verified wheel and source distribution;
- `reproducible-build-report.json` with per-runner manifests and SHA-256 digests.

The check establishes byte-identical artifacts from the two workflow runners under the recorded environment. It does not compare independently administered builders or assert that every host, native dependency, or future runner image produces identical output. The runner image label `ubuntu-24.04` is maintained by GitHub and is not a content-addressed VM image.

## Security test report

The `Security tests and dependency report` job runs the complete Python unittest suite, the locked native signer Cargo tests, pip-audit against the pinned optional OQS runtime requirement, and cargo-audit against the committed Rust lockfile. It uploads `qbc-security-test-report` with:

- `security-test-report.md` and `security-test-report.json`, bound to the exact commit and workflow run;
- the Python test log and raw pip-audit/cargo-audit JSON output.

The report records test totals and skipped tests when unittest produces its summary, along with tool versions and individual check outcomes. A failed check keeps its report artifact but fails the job. A step that could not run is recorded as `not-run` or `unknown`; the report must not be interpreted as a passing check.

## Evidence boundaries

The report covers only the checks executed by this workflow. The ML-DSA known-answer and cross-implementation checks, native stateful-signature ASan fuzzing, CodeQL, and extended network soak remain separate workflow gates; use their check results and retained artifacts for the same commit.

These artifacts are build and test evidence, not a signed release attestation or SBOM, and do not establish formal verification, FIPS compliance, cryptographic certification, independent security review, or production readiness. The optional Rust FFI link to host-provided liboqs remains outside the reproducible package profile and is not release-qualified.
