# QBC Master Security Findings Register

**Original assessment snapshot:** 2026-12-14  
**Repository revision reviewed:** `9f1e08454cd5d6e79ce73bbe6c71eaa916b139ca` (main after historical regression PR #87)  
**Assessment type:** Internal evidence reconciliation. This is not an independent audit, certification, formal verification, or production-readiness determination.

This register consolidates unresolved findings and review gates recorded in the security, migration, cryptography, economics, and Beacon light-client reviews. The current Phase 1 exit disposition is recorded in [PHASE1_HIGH_FINDING_DISPOSITION_2026-12.md](PHASE1_HIGH_FINDING_DISPOSITION_2026-12.md), assessed against main revision `9bc23de9a038ea52c6018cee0949788f5a5e9141`: Phase 1 remains **NO-GO** until its required independent evidence is retained. The Phase 1 reassessment at [PHASE1_P0_P1_SECURITY_REASSESSMENT_2026-12.md](PHASE1_P0_P1_SECURITY_REASSESSMENT_2026-12.md) rechecks every P0/P1 entry against main at the revision above and newer CI evidence. It distinguishes observed implementation facts from risks that require validation. “Confirmed” means the stated behavior or historical defect is supported by repository evidence; it does not by itself mean an exploitable vulnerability is currently present.

## Severity and status definitions

| Label | Meaning |
|---|---|
| Critical | Credible path to catastrophic consensus compromise, unauthorized value creation/loss, or systemic key compromise under stated deployment assumptions. |
| High | Could undermine consensus, migration integrity, cryptographic safety, or recovery in a realistic deployment; blocks the affected production use. |
| Medium | Material operational, compatibility, or assurance gap with bounded or deployment-dependent impact. |
| Low | Documentation or assurance weakness with limited direct security impact. |
| Confirmed | Repository behavior, historical defect, or specification discrepancy is directly evidenced. Exploitability and current exposure are separately stated. |
| Suspected | A plausible defect needs a minimal reproduction or targeted validation before it is treated as confirmed. No suspected exploit is asserted without that evidence. |
| Architectural concern | A required security property or production capability is absent, out-of-band, unreviewed, or not guaranteed by the current design. |

Priority is an internal triage recommendation, not an external severity rating. “External review required” means independent expertise or operator evidence is needed before the stated acceptance criterion can be claimed.

## Open and partially mitigated findings

### QBC-MSR-001 — Consensus, reorganization, replay, and monetary invariants need independent review

- **Severity / priority:** High / P0 before value-bearing public deployment.
- **Classification / state:** Architectural concern; open review gate. No specific current exploit is asserted here.
- **Affected modules:** `qr_blockchain/service.py`, `qr_blockchain/currency.py`, `qr_blockchain/storage.py`, v0.1 and v2 consensus validation, block/reorg and transaction replay paths.
- **Potential impact:** A missed edge case could permit invalid blocks, inconsistent canonical state after reorganization, replay acceptance, or unauthorized/over-cap issuance.
- **Reproduction / validation:** Pin a release candidate. Independently derive block acceptance and state-transition rules; exercise competing forks, reorg rollback/replay, duplicate transactions, reward/migration mint paths, boundary heights, failed commits, and malformed blocks. Compare results with an independent verifier and retained CI/soak evidence.
- **Recommended remediation:** Commission independent consensus/protocol review; keep property and regression tests for every confirmed issue; document invariant-to-test coverage and ensure the independent verifier agrees on accept/reject vectors.
- **Acceptance criteria:** Reviewer signs off on a pinned revision; all high/critical findings have fixes and independent retests or explicit risk acceptance; independent verifier reproduces canonical chain/state across adversarial fork/replay cases; supply invariants hold through reorgs and restart.
- **External review required:** Yes — consensus specialist and independent verifier evidence.
- **Source evidence:** `docs/SECURITY_AUDIT_REGISTER.md`; `docs/P2_CONSENSUS_ECONOMICS_V2_REVIEW.md`.

### QBC-MSR-002 — Stateful signing custody, crash recovery, and cross-process concurrency

- **Severity / priority:** High / P1 before production custody.
- **Classification / state:** Architectural concern; partially mitigated. Reservation tokens, per-key locking, pending-state persistence, and wallet recovery handling are implemented; real native process-level lifecycle evidence remains outstanding.
- **Affected modules:** `qr_blockchain/crypto.py`, `qr_blockchain/wallet_store.py`, optional OQS LMS/XMSS adapters and native FFI.
- **Potential impact:** State rollback or concurrent use of a one-time/stateful key could reuse a leaf and compromise signatures; uncertain state might be reused after a crash or backup restore.
- **Reproduction / validation:** On a patched native liboqs build with the relevant mechanisms enabled, test reserve/sign/restart, two OS processes reserving one key, duplicate/expired reservations, native signing/export failures, SQLite commit interruption, backup restore, and recovery/retirement after uncertainty.
- **Recommended remediation:** Complete process-level native tests and a documented recovery procedure that retires uncertain state; verify locking assumptions across processes and storage failures.
- **Acceptance criteria:** Retained test evidence demonstrates no duplicate leaf allocation and no silent retry for all listed failures; restore/recovery blocks reuse until explicitly reconciled; exact native versions and enabled mechanisms are recorded.
- **External review required:** Yes — stateful-signature and key-custody review before production use.
- **Source evidence:** `docs/CRYPTO_IMPLEMENTATION_SECURITY_AUDIT_2026-11.md`; `docs/SECURITY_AUDIT_REGISTER.md`.

### QBC-MSR-003 — Historical XMSS-style leaf-index aliasing requires independent closure

- **Severity / priority:** High historical severity / P1 closure evidence.
- **Classification / state:** Confirmed historical defect; code and regression tests report it remediated. External closure remains open.
- **Affected modules:** `qr_blockchain/crypto.py`, `XMSSMerkleLamportSignatureProvider.verify`; `tests/test_crypto_verification_hardening.py`; call sites enforcing one-time-leaf uniqueness.
- **Potential impact:** Before the fix, alternate serialized indices could refer to the same one-time leaf, potentially undermining reuse tracking. The register does not claim the defect remains exploitable on current main.
- **Reproduction / validation:** Run the regression tests for index aliasing, negative/out-of-range indices, wrong authentication-path depth, malformed metadata, and valid-signature preservation; independently inspect all leaf-uniqueness call sites against current main.
- **Recommended remediation:** Preserve tests and the fix; have an independent reviewer confirm the corrected bounds and call-site use; record the reviewed revision and outcome.
- **Acceptance criteria:** Independent review confirms the fix and no bypassing call site; CI passes on the reviewed revision; finding is marked closed only with that evidence.
- **External review required:** Yes — required to close.
- **Source evidence:** `docs/SECURITY_AUDIT_REGISTER.md` (QBC-SEC-001).

### QBC-MSR-004 — Production cryptographic provider boundaries and standards claims

- **Severity / priority:** High / P1 before production signing.
- **Classification / state:** Architectural concern; open.
- **Affected modules:** `qr_blockchain/crypto.py`, provider configuration/diagnostics, Rust/native FFI, optional OQS adapters.
- **Potential impact:** Misconfiguration could select test/reference code or an unavailable/mismatched provider. The provider named `xmss_merkle_lamport_v1` is QBC's Lamport/Merkle reference construction, not RFC 8391 XMSS; overstating this could lead operators to assume unsupported properties.
- **Reproduction / validation:** Inventory every reachable production configuration and provider factory; test unsupported provider, algorithm/profile mismatch, unavailable backend, malformed initialization, and provider exception behavior; inspect release artifacts and native library identity.
- **Recommended remediation:** Fail closed on provider/profile mismatch, make production configuration reject reference/test-only providers, expose actual native runtime and enabled mechanisms, and use precise provider names/documentation. Do not claim standards compliance without evidence.
- **Acceptance criteria:** Negative tests show no insecure fallback; production-mode tests reject test/reference backends; diagnostics identify the loaded implementation and native version; independent review validates boundary behavior.
- **External review required:** Yes — independent cryptographic implementation review for production claims.
- **Source evidence:** `docs/CRYPTO_IMPLEMENTATION_SECURITY_AUDIT_2026-11.md`; `docs/HARDENING_MILESTONE_1.md`; `tests/test_mldsa65_hardening.py`.

### QBC-MSR-005 — Native stateful verification fuzzing and FFI memory-safety evidence

- **Severity / priority:** High / P1 for enabling native LMS/XMSS; Medium while paths remain unavailable/blocked.
- **Classification / state:** Architectural concern; native CI control is implemented and the main-branch run succeeded. Release-specific build evidence and external review remain outstanding.
- **Affected modules:** Rust/Python FFI, optional liboqs LMS/XMSS verification, native fuzz targets and ASan workflow.
- **Potential impact:** Malformed native inputs may cause memory-safety failures or process termination despite Python-side validation. The current deterministic malformed-input tests do not establish arbitrary native-input safety.
- **Reproduction / validation:** Run pinned patched-upstream native fuzz targets with LMS/XMSS enabled under ASan; exercise truncated/oversized keys and signatures, OID/parameter mismatch, malformed encodings, and FFI length boundaries. Retain corpus, sanitizer logs, upstream commit, compiler, and native runtime version.
- **Recommended remediation:** Keep version gates fail-closed; complete repeatable native campaigns against the intended release/build and add minimized regressions for each crash or sanitizer finding.
- **Acceptance criteria:** CI evidence identifies the exact patched upstream revision and enabled mechanisms; fuzz/ASan runs complete for the agreed duration without unresolved crashes; all discoveries have regressions and retests.
- **External review required:** Yes before enabling stateful native paths in production.
- **Source evidence:** `docs/CRYPTO_IMPLEMENTATION_SECURITY_AUDIT_2026-11.md`; native fuzz workflow and upstream target references.

### QBC-MSR-006 — ML-DSA-65 evidence does not cover all implementation assurance

- **Severity / priority:** Medium / P1 before production claims.
- **Classification / state:** Architectural concern; partially covered by ACVP signature-verification vectors, cross-implementation tests, and deterministic negative tests for malformed public/private keys, truncated inputs, mechanism mismatch, and native verifier exceptions.
- **Affected modules:** ML-DSA-65 provider initialization, key parsing, signing/verification, optional liboqs runtime, CI workflows.
- **Potential impact:** Gaps in malformed-key handling, provider initialization failures, or untested operation groups can remain despite successful signature-verification vectors. Passing vectors is not FIPS 204 certification.
- **Reproduction / validation:** Verify retained successful CI artifacts for official vectors and cross-implementation tests; test malformed public/private keys, parameter mismatch, provider-init failure, truncated/oversized inputs, and no-fallback behavior. Identify which KAT/key-generation/signing groups are and are not covered.
- **Recommended remediation:** Add targeted negative tests and broaden independent known-answer/interoperability coverage where applicable; describe precisely what each vector suite proves.
- **Acceptance criteria:** All provider failure/malformed-key cases return controlled failures; CI artifacts are reproducible and retained; release text makes no certification claim unsupported by an authority.
- **External review required:** Yes for production cryptographic assurance; external implementation comparison is required for interoperability claims.
- **Source evidence:** `docs/CRYPTO_IMPLEMENTATION_SECURITY_AUDIT_2026-11.md`; `docs/HARDENING_MILESTONE_1.md`.

### QBC-MSR-007 — Migration registry/policy agreement depends on pinned out-of-band profile operations

- **Severity / priority:** High / P0 before public migration activation.
- **Classification / state:** Architectural concern; partially mitigated by migration consensus profile v2.
- **Affected modules:** `qr_blockchain/migration_consensus.py`, `qr_blockchain/service.py`, migration snapshot/import configuration, peer handshake and `docs/MIGRATION_CONSENSUS_PROFILE_V2.md`.
- **Potential impact:** Profile v2 makes claim validation deterministic when every validator loads the same artifact and compatible code. The artifact is out-of-band and its digest is not embedded in existing v0.1 blocks; deploying divergent profile/configuration under one chain ID can cause validators to disagree.
- **Reproduction / validation:** Start independently configured nodes with matching and mismatching profile artifacts, policy, chain ID, and code; test startup, handshake rejection, import, replay, restart, and operator profile rollout/rollback. Verify all public validators pin the identical reviewed digest before activation.
- **Recommended remediation:** Treat the profile as a coordinated network parameter with signed distribution, authenticated change control, drift monitoring, and a rehearsed halt/upgrade procedure. Any on-chain commitment or later activation requires a separately specified consensus change.
- **Acceptance criteria:** A reproducible multi-operator procedure establishes one artifact digest and policy across validators; mismatch is detected before processing claims/blocks; activation and recovery exercise pass with recorded evidence.
- **External review required:** Yes — protocol/governance review before public migration.
- **Source evidence:** `docs/MIGRATION_CONSENSUS_PROFILE_V2.md`; `docs/MIGRATION_THREAT_MODEL.md` (MTH-01, MTH-05).

### QBC-MSR-008 — Snapshot signatures and reviewer quorum are not equivalent controls

- **Severity / priority:** High / P0 before public migration.
- **Classification / state:** Confirmed configuration behavior plus architectural concern; partially mitigated by public readiness checks and profile pinning.
- **Affected modules:** `qr_blockchain/config.py`, snapshot import/approval, `qr_blockchain/service.py`, migration profile builder, readiness reporting.
- **Potential impact:** Signature enforcement defaults off in the base config; a configured reviewer quorum value is not itself proof that each imported snapshot has multiple independent, retained attestations. A signature proves signer identity, not source-chain truth. Unsafe configuration or weak source provenance could approve poisoned data.
- **Reproduction / validation:** Test import with signatures disabled, empty trust list, untrusted signer, one signer against configured quorum >1, seeded local stub, and signature-valid but source-false data. `tests/test_snapshot.py` now verifies that a signed snapshot remains blocked when quorum is configured above the one-attestation schema. Confirm public production readiness blocks unsafe settings and inspect persisted artifacts for distinct reviewer identities and signed scope.
- **Recommended remediation:** Keep public readiness fail-closed; make enforced signer/quorum semantics explicit, persist reviewer attestations bound to snapshot digest and approval action, define independence/trust rotation, and independently reconcile source-chain evidence.
- **Acceptance criteria:** Unsafe imports/configurations are rejected in public mode; required quorum is enforced and auditable; provenance validation has independently checked anchors; tests cover signer rotation, revocation, and poisoned-source cases.
- **External review required:** Yes — governance, migration, and source-chain review.
- **Source evidence:** `docs/MIGRATION_THREAT_MODEL.md` (MTH-02, MTH-03); `tests/node_service_reports_tests.py`; `tests/test_snapshot.py`.

### QBC-MSR-009 — Migration RSA verifier policy and implementation review

- **Severity / priority:** High / P1 before RSA migration proofs are accepted publicly.
- **Classification / state:** Confirmed implementation fact; open assurance concern.
- **Affected modules:** `qr_blockchain/migration.py` and classical claim-verification paths.
- **Potential impact:** The in-repository RSA PKCS#1 v1.5 verifier lacks an independently demonstrated cryptographic review and an explicit accepted key-strength policy. Weak or ambiguously encoded keys could undermine migration claim authentication.
- **Reproduction / validation:** Exercise malformed DER/PEM, undersized keys, unsupported parameters, signature encodings, parser failures, and algorithm identifiers; verify controlled rejection and address binding. Confirm the accepted key-strength/encoding policy is explicit and applied consistently.
- **Recommended remediation:** Specify accepted key and encoding parameters without retroactively changing protocol behavior; use a maintained, independently reviewed crypto implementation where compatible, and gate public migration until reviewed.
- **Acceptance criteria:** Policy is documented and tested at import and claim validation; malformed input fails closed; independent cryptographic review covers implementation and compatibility.
- **External review required:** Yes.
- **Source evidence:** `docs/MIGRATION_THREAT_MODEL.md` (MTH-04).

### QBC-MSR-010 — Stateful migration source truth, pause, dispute, and recovery operations

- **Severity / priority:** High / P1 before public migration.
- **Classification / state:** Architectural concern; open operational assurance.
- **Affected modules:** migration source ingestion/snapshots, claim admission and profile-based validation, pause/quarantine/dispute controls, persistence and backup recovery.
- **Potential impact:** Profile-based block validity is deterministic, but it cannot establish that legacy-chain exports are truthful. Local pause/dispute controls do not unilaterally invalidate profile-valid blocks. Stale database restore or uncoordinated operator actions can create unsafe admissions, disputes, or inconsistent operations.
- **Reproduction / validation:** Validate source bundles against independently obtained anchors; test duplicate submissions/reorgs, concurrent claims, pause on every import/admission route, quarantine, rollback evidence, stale backup restore, and reconciliation with independent chain checkpoints.
- **Recommended remediation:** Add independently controlled provenance and audit retention; rehearse network-wide pause/upgrade/restore with named operators; reconcile restored state before reopening claims.
- **Acceptance criteria:** Adversarial migration release-gate scenarios pass on multiple independently operated nodes; source evidence and approvals are retained; recovery is checkpointed and independently verified before resumption.
- **External review required:** Yes — migration/protocol operators and legacy-chain domain expertise.
- **Source evidence:** `docs/MIGRATION_THREAT_MODEL.md`; `docs/MIGRATION_CONSENSUS_PROFILE_V2.md`.

### QBC-MSR-011 — v2 economics do not define production security incentives

- **Severity / priority:** High / P0 before value-bearing v2 deployment.
- **Classification / state:** Architectural concern; open design gate.
- **Affected modules:** v2 consensus/economics profile, fees, block admission, reward/issuance policy, validator/miner participation.
- **Potential impact:** The current conformance profile has fixed work, no post-genesis reward/issuance, and burns fees. It does not demonstrate sustainable participation, attacker cost, liveness under changing participation, or resistance to Sybil/resource attacks.
- **Reproduction / validation:** Independent economic/security analysis of adversary costs, participation, fee and block-space pricing, operating budgets, incentives, issuance, concentration, and failure conditions; model plausible low-participation and hostile scenarios.
- **Recommended remediation:** Keep the profile explicitly test-only; design and review production economics as a separate protocol proposal, then pin it in a manifest and add invariant/property tests before activation.
- **Acceptance criteria:** Named parameters and threat assumptions have independent sign-off; tests cover issuance/fees/rewards/reorgs and adversarial budget cases; no production-readiness claim relies on conformance tests alone.
- **External review required:** Yes — economic-security and consensus review.
- **Source evidence:** `docs/P2_CONSENSUS_ECONOMICS_V2_REVIEW.md` (E-1, E-4).

### QBC-MSR-012 — v2 normative difficulty rule omits the genesis exception

- **Severity / priority:** Medium / P1 before normative revision or activation.
- **Classification / state:** Confirmed specification discrepancy; correction and focused regression are proposed in the Phase 1 reassessment branch. Independent implementation agreement remains open; this is not evidence of divergent current implementation.
- **Affected files:** `docs/QBC_PROTOCOL_V2_NORMATIVE.md` block schema and `docs/QBC_PROTOCOL_V2_TESTNET_CONSENSUS.md` genesis/non-genesis rules.
- **Potential impact:** The normative field table calls difficulty positive while the test-network profile requires genesis difficulty zero. Readers or independent implementations could apply inconsistent schema validation.
- **Reproduction / validation:** Compare the normative block-field rule with test-network sections describing genesis and non-genesis difficulty; run independent schema/vector validation for both cases.
- **Recommended remediation:** In the next normative revision, state the conditional explicitly: genesis difficulty is zero; non-genesis difficulty equals the positive manifest parameter. Preserve frozen v2 behavior and vectors unless a separately reviewed protocol change is approved.
- **Acceptance criteria:** Normative and test-profile documents agree; positive/negative vectors cover genesis zero, non-genesis configured value, and invalid alternatives; independent implementation agrees.
- **External review required:** Yes — protocol reviewer before activation.
- **Source evidence:** `docs/P2_CONSENSUS_ECONOMICS_V2_REVIEW.md`; `docs/QBC_PROTOCOL_V2_TESTNET_CONSENSUS.md`.

### QBC-MSR-013 — v2 genesis-only activation is not a network migration procedure

- **Severity / priority:** Medium / P2 before any cross-network migration.
- **Classification / state:** Architectural concern; open future design gate.
- **Affected modules:** v2 manifest/activation and v0.1-to-v2 or other cross-network migration procedures.
- **Potential impact:** A genesis-bound v2 chain does not define balance migration, governance approval, replay protection across networks, reorganization handling, or coordinated operator transition.
- **Reproduction / validation:** Threat-model any proposed bridge/upgrade with snapshot provenance, value reconciliation, replay, conflicting histories, rollback, and operator coordination scenarios.
- **Recommended remediation:** Keep genesis-only activation semantics; specify a separate migration protocol and threat model before proposing a transition.
- **Acceptance criteria:** A standalone reviewed procedure and test vectors cover source/destination binding, uniqueness, value reconciliation, replay, reorg, pause, and recovery; independent operators rehearse it.
- **External review required:** Yes.
- **Source evidence:** `docs/P2_CONSENSUS_ECONOMICS_V2_REVIEW.md` (E-3).

### QBC-MSR-014 — Independent Beacon light-client vectors and operational validation are incomplete

- **Severity / priority:** High for production cross-chain use; Medium for the currently isolated optional library.
- **Classification / state:** Architectural concern; open. The feature is not called by QBC consensus or migration minting.
- **Affected modules:** Ethereum Beacon light-client implementation and `docs/ETHEREUM_BEACON_FINALITY_PROOF.md`.
- **Potential impact:** Generated regression fixtures do not demonstrate compatibility with official consensus-spec vectors across supported forks or independent clients. Without peer fetching, trusted current-slot calculation, weak-subjectivity age checks, or fork choice, callers could misuse stale or incorrectly configured checkpoints for cross-chain decisions.
- **Reproduction / validation:** Run pinned official light-client vectors across each supported stable fork and differential tests against an independent client; test fork-boundary, stale checkpoint, clock, branch, and execution-payload linkage cases.
- **Recommended remediation:** Add official vectors and differential coverage; make trust assumptions explicit in the API and deployment guide; keep isolated and opt-in until external protocol review and operational integrations are complete.
- **Acceptance criteria:** All supported-fork official vectors pass with negative cases; independent client agrees; weak-subjectivity/checkpoint and clock responsibilities have reviewed operational controls; no QBC value path consumes the proof before that gate.
- **External review required:** Yes before production cross-chain decisions.
- **Source evidence:** `docs/ETHEREUM_BEACON_FINALITY_PROOF.md`.

### QBC-MSR-015 — Peer/API hostile-network and resource-bound review

- **Severity / priority:** High before untrusted-internet deployment; Medium for controlled test networks.
- **Classification / state:** Architectural review area; open assessment, not a confirmed exploit.
- **Affected modules:** `qr_blockchain/network.py`, peer/API routes, authenticated peer frames/sessions, request parsing, rate/resource limits.
- **Potential impact:** Authentication, URL allowlist, parsing, timeout, size, concurrency, or rate-limit edge cases could enable node resource exhaustion, SSRF-like outbound access, unauthorized peer actions, or inconsistent admission.
- **Reproduction / validation:** Independent adversarial tests for malformed/oversized frames, auth replay, URL normalization and redirect/DNS cases, rate-limit backend failures, concurrent requests, timeouts, peer churn, and bounded memory/CPU under hostile workloads.
- **Recommended remediation:** Maintain strict request and response bounds, explicit outbound allowlists, fail-closed auth/rate-limit behavior, observability and soak coverage; fix and regression-test any reproduced defect.
- **Acceptance criteria:** Threat-model test suite and long-running multi-node soak pass under documented resource limits; no unresolved high-severity findings; operator controls and failure modes are documented.
- **External review required:** Yes for internet-facing production.
- **Source evidence:** `docs/SECURITY_AUDIT_REGISTER.md`; peer/API hardening and soak workflows.

### QBC-MSR-016 — Persistence, database migration, and checkpoint recovery assurance

- **Severity / priority:** High before production custody or public migration; Medium for isolated development.
- **Classification / state:** Architectural review area; open assessment, not a confirmed defect.
- **Affected modules:** `qr_blockchain/storage.py`, wallet persistence, DB migrations, chain replay and backup/restore procedures.
- **Potential impact:** Interrupted commits, stale backup restoration, schema migration errors, or unreconciled checkpoints could lose state, revive spent/consumed data, or cause a node to serve from an invalid history.
- **Reproduction / validation:** Inject process termination around commits/migrations; test restore from stale and corrupted backups; replay against independent height/hash checkpoints; verify wallet reservation recovery and chain state after restart/reorg.
- **Recommended remediation:** Define transactional recovery invariants, retain independent checkpoints/backups, and require integrity plus consensus reconciliation before serving after restore.
- **Acceptance criteria:** Fault-injection tests cover critical writes and migrations; recovery rejects stale/mismatched state and reconciles before reopening services; procedure is exercised by independent operators.
- **External review required:** Yes before production custody or public migration.
- **Source evidence:** `docs/SECURITY_AUDIT_REGISTER.md`; `docs/MIGRATION_THREAT_MODEL.md`.

### QBC-MSR-017 — Independent security review has not been completed

- **Severity / priority:** High / P0 release gate for production claims.
- **Classification / state:** Confirmed status from the review brief; open.
- **Affected scope:** Consensus/protocol, cryptography/native code, migration, economics, peer/API, operations, release evidence.
- **Potential impact:** Internal tests and reviews may miss flaws or overstate guarantees; without independent retest, high/critical fixes and release claims lack independent assurance.
- **Reproduction / validation:** Confirm reviewer engagement, scope, exact pinned revision, methods/tools, evidence package, and signed/attributable final report. Verify explicit exclusions and retests.
- **Recommended remediation:** Engage a reviewer with relevant post-quantum cryptography and consensus expertise; provide sanitized immutable evidence; track all results in this register and independently retest high/critical fixes.
- **Acceptance criteria:** Final report identifies revision, scope, exclusions, findings and retests; all unresolved risks are recorded with explicit owner and acceptance; repository wording reflects actual assurance only.
- **External review required:** Yes — this is the external-review gate.
- **Source evidence:** `docs/P2_INDEPENDENT_SECURITY_REVIEW_BRIEF.md`.

## Closed or mitigated items retained for traceability

These items are not counted as currently open findings. Reopen them only if current evidence contradicts the recorded mitigation.

| Item | Current disposition | Evidence / remaining caveat |
|---|---|---|
| Canonical supply allocation accounting (historical E-2) | Reconciled by the canonical model: genesis, emission, and migration are mintable sources; treasury, security reserve, and public goods are suballocations within genesis. | `docs/P2_CONSENSUS_ECONOMICS_V2_REVIEW.md`; preserve regression assertions in `tests/test_currency.py` and supply/consensus tests. This does not prove economic security. |
| QBC-SEC-001 code correction | Remediated in code and regression tests; only independent closure remains open as QBC-MSR-003. | `docs/SECURITY_AUDIT_REGISTER.md`, `tests/test_crypto_verification_hardening.py`. |
| liboqs stateful version floors | OQS XMSS refuses native versions below 0.16.0; LMS refuses versions below 0.17.0; runtime checks fail closed. | `docs/CRYPTO_IMPLEMENTATION_SECURITY_AUDIT_2026-11.md`. Runtime provenance and native availability still need per-release evidence. |
| Rust FFI signature length boundary | Exact algorithm-defined key and bounded signature checks are implemented and unit tested. | `docs/CRYPTO_IMPLEMENTATION_SECURITY_AUDIT_2026-11.md`; native fuzzing remains separately open as QBC-MSR-005. |
| Migration profile deterministic claim validation | Profile v2 pins registry and policy and avoids local DB/pause decisions for imported block validity when validators pin the same artifact. | `docs/MIGRATION_CONSENSUS_PROFILE_V2.md`; out-of-band coordination and source truth remain open as QBC-MSR-007/010. |

## Cross-cutting evidence and closure rules

- Keep the exact commit, dependency/runtime versions, commands, CI run links, retained artifacts, and test environment with every closure claim.
- A passing regression suite establishes only the tested behavior; it does not establish formal verification, FIPS compliance, cryptographic certification, independent review, or production readiness.
- For every confirmed defect discovered later, add a minimal reproducer, regression test, affected revisions, remediation commit, and retest result before closure.
- Update this register when a finding changes state. Do not mark “partially mitigated” as “closed” while acceptance criteria or required independent evidence remain unmet.
- No finding in this internal register should be interpreted as a claim that the project is safe for production custody or untrusted public-network use.

