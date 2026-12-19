# Phase 1 high-severity finding disposition

**Disposition date:** 2026-12-19  
**Main revision assessed:** `9bc23de9a038ea52c6018cee0949788f5a5e9141`  
**Decision:** **NO-GO for Phase 1 exit.** No high-severity risk is accepted or waived by this disposition. Findings remain open until their acceptance criteria and required independent evidence are retained.

This record is an internal release-gate decision, not an independent security review. Green project-owned CI demonstrates the named tests ran on the recorded revision; it does not substitute for independent review or operator evidence. This disposition does not downgrade severity or claim a current exploit where the register records only an architectural concern.

## In-scope findings

| Register item | Evidence on assessed revision | Formal disposition | Evidence required to close |
|---|---|---|---|
| **QBC-MSR-001 — consensus, reorganization, replay, and monetary invariants (High/P0)** | The current-main Hardening Gates run [50412813538](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/50412813538) passed, including historical security regressions. The repository contains chain-verifier, fork/replay, and multi-node tests. | **Open release blocker.** These are project-controlled tests, not independent consensus sign-off. | Qualified consensus reviewer report on a pinned candidate; independent verifier agreement on accept/reject vectors for forks, reorg rollback/replay, restart, and issuance/supply invariants. |
| **QBC-MSR-002 — stateful signing custody and cross-process lifecycle (High/P1)** | Signer reservation, persistence, recovery, and contention regressions exist. Native LMS/XMSS ASan fuzzing passed on main in [50412813612](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/50412813612). | **Open for production custody.** Fuzz success does not establish native multi-process reserve/sign/restart or safe backup recovery. | Retained native, process-isolated lifecycle evidence for the pinned runtime and enabled mechanisms, plus independent stateful-signature/key-custody review. |
| **QBC-MSR-003 — historical XMSS-style leaf-index aliasing (High historical/P1 closure)** | Fix and regression tests are present; the historical regression gate passed on assessed main. | **Code remediation evidenced; finding remains open for independent closure.** No current exploit is asserted. | Independent inspection of bounds and all uniqueness call sites, recorded against the reviewed revision, with independent retest. |
| **QBC-MSR-004 — production cryptographic provider boundaries (High/P1)** | Provider allowlist and negative configuration tests are present; the main hardening gate passed. | **Open release blocker.** CI configuration tests do not identify and qualify the provider in an actual release artifact. | Retained release artifact identifying the loaded implementation, native library version/build and enabled mechanisms, plus independent cryptographic implementation review. |
| **QBC-MSR-005 — native LMS/XMSS FFI memory-safety assurance (High when enabled)** | ASan fuzz workflow passed on main; native profile pins and limitations are documented. | **Feature remains blocked from production enablement.** This is a conditional gate, not evidence that the optional native path is production-qualified. | Exact release-linked native build profile and accepted fuzz campaign evidence, regression for any discovered issue, and independent FFI/memory-safety review. |
| **QBC-MSR-007/008/009/010 — public migration policy, snapshot approval, RSA proof policy, source truth and recovery (High/P0–P1)** | Profile pinning, fail-closed configuration checks, claim/replay regressions, and migration threat-model tests exist. | **Public migration remains blocked.** Local tests cannot prove independent source-chain truth, enforce an unstored reviewer quorum, or establish out-of-band operator agreement. RSA migration proofs remain experimental. | Independent protocol/governance and source-chain review; auditable multi-reviewer attestations; agreed key/encoding policy and reviewed verifier; rehearsed multi-operator activation, pause, dispute, rollback and recovery evidence. |
| **QBC-MSR-016 — persistence, migration and checkpoint recovery (High before production custody/public migration)** | Storage/recovery regressions and current hardening CI provide internal evidence. | **Open production-custody blocker.** Test success is not an independent operator recovery exercise. | Fault-injection and stale-state rejection evidence on the release candidate, followed by an independently operated backup/restore and reconciliation rehearsal. |
| **QBC-MSR-017 — independent security review (High/P0)** | The independent review brief and master register record no completed external review. | **Open release blocker. No reviewer engagement or risk acceptance is recorded.** | A qualified reviewer’s report identifying revision, scope, exclusions, findings, fixes and retests; explicit owner disposition of every High/Critical item. |

## Explicitly gated features

- **QBC-MSR-011:** Value-bearing protocol v2 remains test-profile-only. Its open economic-security design gate blocks any value-bearing v2 activation.
- **QBC-MSR-014:** Beacon light-client proofs remain outside QBC consensus and migration value paths until independent vectors and review are complete.
- **QBC-MSR-015:** Untrusted-internet operation remains outside the approved deployment profile pending the register's hostile-network and operational review.
- Optional or gated status is not a severity downgrade and must be verified against release configuration before deployment.

## Release evidence workflow

The prior main run [50412811904](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/50412811904) failed before creating jobs because the workflow YAML was malformed. A repair is proposed in [PR #102](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/pull/102). Candidate commit `d996b2b832a8983de40171399e9f96ecbb0d0b74` has passed both per-runner builds, cross-runner artifact comparison, and the security-test report job in run [50418190060](https://github.com/AhmedMohammed100/quantum-resistant-blockchain/actions/runs/50418190060). The report records 425 Python tests (8 skipped), successful native signer Cargo tests, and successful Python and Rust dependency audits; the report and reproducibility artifacts were retained. These artifacts are tied to the PR candidate, not the assessed main revision. Remaining PR gates were still in progress at disposition time.

## Exit decision

Phase 1 exit requires **no unresolved High or Critical finding in the agreed core transaction, consensus, and signing scope**. At this snapshot, MSR-001, MSR-002, MSR-003, and MSR-004 still require independent evidence; production custody and deployment gates MSR-016/MSR-017 also remain open. Therefore the exit condition is **not met**. No risk has been silently accepted, and no finding is marked closed based on project-owned CI alone.

Do not mark this phase complete until the required independent artifacts are attached to the corresponding register entries and the security report workflow succeeds on the same reviewed candidate.
