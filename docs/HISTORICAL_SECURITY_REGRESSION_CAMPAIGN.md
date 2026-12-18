# Historical Security Regression Campaign

**Baseline reviewed:** main at `5ec653b0eff0ca3482d72ba7f319ce0748dbddf7` (2026-12-02).  `72b19705c6fbfda666e7d7837da3c5bdf5f8ed90` is the code revision used for local execution; main advanced only by the documentation-only merge of PR #86.  
**Purpose:** preserve reproducible checks for previously identified consensus and security failure cases. This is internal regression evidence, not an independent audit or severity reassessment.

## Severity wording

The current master register does not classify any open finding as **Critical**. It records one confirmed historical crypto defect, QBC-SEC-001, as **High** and says its code fix and regression tests are in place while independent closure remains open. This campaign uses “historical security regression” for must-not-return cases; it does not upgrade historical severity labels or imply that every hardening issue was an exploited vulnerability.

## Historical regression matrix

| Historical case | Evidence and regression | Closure status |
|---|---|---|
| Consensus acceptance could be abused by inputless transfer minting, invalid difficulty/timestamps/genesis, malformed signatures, or migration claims carrying inputs/fees. | PR #1 recorded these consensus-boundary failure cases. Reproduce with the named cases in `tests/test_adversarial.py`; the tests craft invalid transaction/block objects and assert rejection at consensus/import boundaries. | Regression cases pass locally; current Hardening Gates CI also passes. No claim that all were externally exploited. |
| XMSS-style signature leaf-index aliasing could make a distinct serialized index identify the same Merkle leaf. | Confirmed historical QBC-SEC-001 from `docs/SECURITY_AUDIT_REGISTER.md`. `tests/test_crypto_verification_hardening.py` exercises index-plus-tree-capacity aliasing, capacity bounds, wrong path depth, malformed metadata, and valid-signature preservation. Signer restart/concurrency/reservation tests cover reuse controls. | Code and tests pass. Independent review is still required before the finding can be externally closed. |
| Optional LMS/XMSS provider boundaries could mishandle vulnerable native versions, state reservations, malformed encodings, or backend exceptions. | PR #56 and `docs/CRYPTO_IMPLEMENTATION_SECURITY_AUDIT_2026-11.md`; `tests/test_crypto_backend_safety.py`, `tests/test_xmss_security.py`, and `tests/test_xmss_signer_safety.py` test version gates, token replay, persistent reservation recovery, process-level XMSS contention, failed signing, malformed input, and controlled failure. | Python regressions pass. Native ASan LMS/XMSS fuzz workflow passes on current main; native process-level LMS/XMSS lifecycle evidence remains a separate release assurance requirement. |
| Privileged API parsing, request concurrency, peer replay storage, and consensus provider selection needed defensive gates. | PRs #29, #30, and #32 added respective protections. Regressions are in `tests/test_api_security.py`, `tests/test_api_concurrency.py`, `tests/test_peer_nonce_storage.py`, `tests/test_http_transport_hardening.py`, and provider allowlist cases in `tests/node_service_chain_tests.py`. | Selected regressions pass locally and are covered by the complete Hardening Gates workflow. These PRs describe hardening cases; this document does not classify each as a confirmed exploit. |
| ML-DSA-65 negative-input and provider-failure assurance gaps were identified in MSR-006. | `tests/test_mldsa65_hardening.py` covers malformed and oversized public-key/signature encodings, truncated values, mechanism mismatch before native loading, malformed private-key handling, provider initialization failure, and native verifier exceptions through the actual provider boundary. | New deterministic fake-backend cases complement live OQS tests and ACVP vectors; they do not establish certification or formal verification. |
| Snapshot reviewer quorum is not enforced by the current single-signer import schema (MSR-008). | `tests/test_snapshot.py::MigrationSnapshotTests.test_configured_multi_reviewer_quorum_fails_closed_with_single_signer_schema` verifies a signed snapshot remains blocked when configured quorum is two but only one attestation can be stored. | The regression preserves the public migration blocker; it does not implement multi-reviewer persistence or source-truth validation. |

## Local execution

The focused historical regression selection completed:

- **46 tests passed**, no failures or skips, in 38.687 seconds.
- It covers the consensus attack cases above, XMSS aliasing, optional backend/version and reservation failures, signer restart/concurrency, API authentication-before-body, rate-limit body handling, worker bounds, nonce storage, HTTP framing/redirect cases, provider allowlists, and cross-chain replay.

The broader adversarial/security command also completed **85 tests: 83 passed, 2 skipped**. The skips were the real optional OQS ML-DSA runtime test and the Rust extension integration test; those toolchains are not installed in this local environment. The standalone `cargo test -p qr_chain_native_signer` attempt could not start because Cargo is unavailable locally.

## Retained GitHub CI evidence on baseline main

- [Hardening Gates run 46997481007](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/46997481007) — all 7 jobs succeeded, including Python hardening on Linux/Python 3.11 and 3.12, Windows/Python 3.11, installed-package reproducibility, Go conformance, and official ML-DSA ACVP checks.
- [Native LMS/XMSS ASan fuzz run 46997481017](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/46997481017) — native fuzz job succeeded.
- [CodeQL run 46997481042](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/46997481042) — succeeded.
- [Dependency audit run 46997480921](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/46997480921) — succeeded.

### Newly disclosed `serde_json` parser advisories

The first PR CI run found `serde_json 1.0.154` in the native signer's locked dependency graph and RustSec advisories RUSTSEC-2026-0650 (crafted untrusted JSON can bypass the nesting guard and exhaust the stack) and RUSTSEC-2026-0649 (RawValue deserialized from a map can skip JSON validation). QBC parses untrusted native verification-batch JSON into typed Rust fields and `serde_json::Value`, making parser stack exhaustion a relevant denial-of-service concern. QBC does not deserialize `RawValue` directly, so the RawValue-specific advisory path is not currently exercised by production code; this stage treats the advisory as a dependency update and validates the actual QBC parser boundary with over-depth batch JSON.

This stage raises the native crate's minimum to `serde_json 1.0.157`, updates its lockfile from the crates.io index checksum, and adds a regression proving that deeply nested untrusted batch JSON is rejected by the parser rather than reaching signature verification. The dependency-audit workflow and native signer test job must both pass on the PR head before review is considered ready. This is remediation of an upstream dependency issue discovered during the stage, not a previously reported QBC exploit.

## CI regression gate added by this change

The workflow now has a named **Historical security regressions** job. It runs the targeted reproductions above on every pull request and push to main, independent of the larger matrix. The job also runs `cargo test --locked -p qr_chain_native_signer` so the Rust FFI length checks are exercised in CI even when the local machine cannot build the extension.

A failure in the focused gate blocks CI. Any new historical defect must add a minimized regression here or in its dedicated suite before remediation is considered complete. A green regression campaign is evidence for these cases only; it does not close architectural release gates or replace independent review.
