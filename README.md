# Quantum-Resistant Blockchain

Quantum-Resistant Blockchain is a post-quantum-oriented blockchain node and protocol workbench for moving value from classical cryptographic systems into post-quantum-secure addresses. It combines a native capped currency, post-quantum signature provider boundaries, authenticated peer networking, persistent chain state, auditable migration snapshots, and safety tooling for stateful signing keys.

The consensus-object definition for the current protocol milestone is published
in [QBC Protocol Freeze v0.1](protocol.md).

The native asset is **Quantum Blockchain Coin (QBC)**. QBC is configured with 8 decimals, a fixed 500,000,000 QBC supply cap, capped migration issuance, and height-based block rewards.

## Quick Start

```powershell
git clone https://github.com/AhmedMohammed100/quantum-resistant-blockchain.git
cd quantum-resistant-blockchain
python -W error::ResourceWarning -m unittest discover -s tests -v
python main.py
```

Optional ML-DSA/OQS runtime path:

```powershell
python -m pip install --upgrade --requirement requirements-oqs.txt
```

Useful contributor commands:

```powershell
python -m qr_blockchain protocol
python -m qr_blockchain migration-readiness
python -m qr_blockchain migration-integrity
python -m qr_blockchain currency
python -m qr_blockchain currency-supply
python -m qr_blockchain migration-networks
python -m qr_blockchain migration-report
python -m qr_blockchain signer-consensus-boundary
python -m qr_blockchain crypto-native-boundary
python -m qr_blockchain verification-parallelism
python -m qr_blockchain tx-state-model
python -m qr_blockchain migration-finality-fraud
```

The node starts an HTTP API on `127.0.0.1:8080` by default. Runtime state is stored under `data/` unless overridden with environment variables.

The default development bind is loopback-only. Privileged POST operations
(mining, peer administration, migration administration, snapshot signing/recovery,
sync, genesis, and artifact validation) and sensitive GET operations (all
`/operations/*`, `/status`, `/wallets/status`, `/crypto/performance`, and the
signed migration economics manifest) require `Authorization: Bearer <token>`
when the node is exposed beyond loopback or when
`QR_CHAIN_DEPLOYMENT_MODE` is not `development`/`test`. Configure
`QR_CHAIN_API_AUTH_TOKEN` for those deployments. Public `GET /health` returns
only a coarse status; `GET /status` is operator-authenticated.

The public `POST /transactions` endpoint remains available for transaction
submission and is rate-limited. Non-development deployments must configure
`QR_CHAIN_TRANSACTION_RATE_LIMIT_REDIS_URL`; the endpoint fails closed with
HTTP 503 if the shared limiter is missing or unavailable. Public
`GET /blocks?start_height=0&limit=128` returns a bounded page, capped by
`QR_CHAIN_MAX_PEER_BLOCKS_PER_REQUEST`, and includes `next_start_height` when
another page may be available.

## Production deployment security gate

Environment-loaded nodes default to `QR_CHAIN_DEPLOYMENT_MODE=production`.
Set `QR_CHAIN_DEPLOYMENT_MODE=development` or `test` explicitly only for
isolated development/test environments. Production-like deployments must:

- Set `QR_CHAIN_API_AUTH_TOKEN` to a strong secret and keep privileged endpoints off the public internet where possible.
- Configure `QR_CHAIN_TRANSACTION_RATE_LIMIT_REDIS_URL` for a shared Redis-backed transaction limiter.
- Configure `QR_CHAIN_OUTBOUND_PEER_URL_ALLOWLIST` with exact IP-literal authorities, including ports (for example, `203.0.113.10:8443`), and keep `QR_CHAIN_REQUIRE_OUTBOUND_PEER_URL_ALLOWLIST=true`. Hostnames are rejected for outbound peer requests in non-development modes to avoid DNS rebinding; use stable peer IPs.
- Serve the inbound API over TLS. Direct production binds outside loopback must set `QR_CHAIN_TLS_CERT_FILE` and `QR_CHAIN_TLS_KEY_FILE`; the node rejects a public production bind when either file is missing. The server uses TLS 1.2 or newer. Keep the private key readable only by the node service account. For TLS termination at a reverse proxy, bind the node to loopback so the local HTTP hop stays private, and enforce HTTPS at the proxy.
- Use HTTPS with certificates valid for the peer IP addresses, and enforce outbound egress restrictions with host/firewall/network policy.
- Set `QR_CHAIN_ALLOWED_SIGNATURE_PROVIDERS` to the exact network-approved provider IDs, include the configured default provider, and keep the same list on every validator. The node enforces this allowlist on transfer signatures and migration destination attestations; the deterministic `native_test_pq_v1` provider is blocked in production.
- Use a supported encrypted wallet-custody provider for the deployment platform. Do not enable plaintext custody in production.

These controls reduce specific risks but do not make the experimental chain suitable
for production custody or real user funds. Keep the node behind TLS and do not send
bearer tokens over plaintext HTTP.


## Why This Matters

Most production blockchain systems still rely on ECC or RSA somewhere in their wallet, address, validator, or migration stack. A sufficiently capable quantum attacker would threaten those assumptions. This repository explores a practical transition path: keep familiar blockchain mechanics, but make migration into post-quantum-controlled addresses auditable, policy-driven, and eventually backed by standardized PQ signature libraries.

The project is not trying to fork Bitcoin, Ethereum, or another existing chain. It is building a separate chain with its own native currency and a migration layer that can cryptographically recognize ownership of supported classical source addresses.

## What It Solves

- **Post-quantum wallet direction:** wallet signing is abstracted behind provider interfaces so ML-DSA, XMSS, LMS, SPHINCS+, and other backends can be integrated without rewriting transaction validation.
- **Classical-to-PQ migration:** users can prove control of legacy ECC/RSA-style addresses and claim normalized QBC allocations into PQ destination addresses.
- **Auditable source snapshots:** migration data is imported as deterministic bundles with manifest hashes, review status, reconciliation, approval artifacts, and rollback evidence.
- **Stateful signer safety:** wallet state supports protected persistence and durable reservation coordination to avoid reusing one-time signing material.
- **Authenticated node sync:** peers use signed identities, admitted sessions, replay protection, framed requests, and chain-bound payloads.
- **Supply discipline:** QBC has a fixed 500M cap split across genesis, migration, and emissions. Treasury, security reserve, and public goods are subdivisions of genesis, not additional mintable categories.

## What Makes It Different

- **Migration-first design:** the chain treats migration as a protocol feature, not a one-off token bridge script.
- **Provider boundaries before crypto lock-in:** the repo already separates transaction logic from PQ backend selection, making real XMSS/LMS/SPHINCS+ integrations cleaner.
- **Operational review built in:** source imports can be normalized, reconciled, approved, quarantined, revoked, audited, and signed.
- **Stateful PQ signing awareness:** the wallet layer accounts for crash safety and multi-process signer coordination, which matters for XMSS/LMS-style schemes.
- **Deterministic branch handling:** competing branches are stored, validated, and selected by deterministic cumulative-work fork choice.

## Current Maturity

This repository is **production-shaped, but not production-ready for public value**.

It currently has a real service architecture, persistent storage, API/CLI surfaces, authenticated peer flows, canonical supply accounting, migration policy, and a broad test suite. It also includes real classical migration verifier paths for secp256k1 and RSA PKCS#1 v1.5 SHA-256 ownership proofs.

The remaining maturity gap is mostly around audited cryptography, network hardening, consensus economics, production operations, independent review, and long-running multi-node testing.

## PQ Signature Backends

The project now has two classes of PQ signing providers:

- **Reference providers:** in-repo software providers used for development and deterministic tests, including `xmss_merkle_lamport_v1`.
- **External library providers:** provider boundaries that load a real cryptographic runtime when installed.
- **Native boundary providers:** Rust/C-oriented package boundaries used to move signing and verification out of Python orchestration.

The first standardized stateless external target is `mldsa65_oqs_v1`, backed by Open Quantum Safe `liboqs` through the Python `oqs` bindings. It targets `ML-DSA-65`, the NIST FIPS 204 family formerly known through the CRYSTALS-Dilithium process. `Dilithium3` is treated as a compatibility alias for the same intended security level, but the preferred protocol-facing name is ML-DSA.

The first native Rust package boundary is `crates/qr_chain_native_signer`, exposed to Python through the `qr_chain_native_signer` package and registered as `native_test_pq_v1`. Its current deterministic backend is only for integration testing and ABI stabilization. Production signing must use the compiled Rust extension with a vetted PQ runtime such as liboqs or another audited implementation.

The existing XMSS, LMS/HSS, and SPHINCS+ provider boundaries remain available for hash-based and stateless PQ evolution. A node should treat a provider as usable only when `/crypto/providers` reports it as available.

See [docs/OQS_RUNTIME.md](docs/OQS_RUNTIME.md) for the pinned OQS runtime target and verification commands.

## Current Capability Stages

The latest migration-hardening work adds five production-path control surfaces:

- **Source provenance:** normalized source exports now include extractor metadata, source-chain anchors, record roots, and provenance hashes.
- **Governance gates:** migration policy now exposes dispute windows, reviewer quorum, emergency pause, blocked sources, and snapshot review state.
- **PQ runtime hardening:** the ML-DSA/OQS path has a pinned dependency file, runtime verification commands, and a hardening report for release gates.
- **Wallet claim packages:** wallets can request one package containing quote, preflight checks, claim intent hash, and exact messages to sign.
- **Adversarial simulation:** operators can run deterministic checks for duplicate claims, blocked snapshots, pool exhaustion, and claim uniqueness.

The newest project-wide hardening surfaces add:

- **Fast signature strategy:** `crypto-strategy` ranks providers and treats ML-DSA/OQS as the fast standardized lattice lane when available.
- **Runtime performance probes:** `crypto-performance` measures stateless provider keygen, signing, verification, and payload size.
- **Transaction resource policy:** `tx-resource-policy` reports PQ signature payload limits and fee-metering inputs.
- **Consensus/economics review:** `consensus-economics` highlights supply, reward, validator/miner, and fee-market design gaps.
- **Release and operations posture:** `release-provenance` and `incident-runbook` expose artifacts and response steps needed before real deployments.

The latest migration and operations pass adds:

- **Batch migration planning:** `migration-claim-batch-plan` shows which sources can be claimed now, which are blocked, and how much pool capacity remains after a planned batch.
- **Conversion risk review:** `migration-conversion-risk` summarizes source concentration by network/provider and flags pool exposure.
- **Snapshot attestation readiness:** `migration-snapshot-attestations` checks signer presence, trusted signer policy, and reviewer quorum gaps.
- **Transport readiness:** `network-transport-readiness` reports peer admission, allowlist, and encrypted-URL posture.
- **Backup evidence:** `backup-manifest` hashes chain and wallet databases and records restore order for operators.

The current project-wide completion pass adds:

- **Protocol conformance:** `protocol-conformance` checks that chain id, peer frame version, object versions, currency policy, and migration policy are all machine-readable.
- **Dispute packets:** `migration-dispute-packet` packages source, snapshot, quote, claim, and evidence hashes for a contested migration source.
- **Proof coverage:** `migration-proof-coverage` shows weak migration entries by source network and classical provider.
- **Launch preflight:** `node-preflight` combines operational, migration, crypto, transport, consensus, and backup gates.
- **Privacy redaction:** `privacy-redaction-policy` defines what can go into support bundles and what must stay private.

The engineering hardening pass adds:

- **Independent chain replay:** `qr_blockchain.chain_verifier.verify_chain` replays exported blocks without invoking `NodeService.validate_block`, checking linkage, work, transaction IDs, transfer signatures, per-height UTXO conservation, supply-category reconciliation, and state roots. Its report exposes genesis, subsidy, migration, fee, issuance, and final UTXO totals for comparison with node accounting. Migration ownership evidence and finality policy remain explicitly outside this verifier.
- **PQ performance measurements:** `benchmarks/benchmark_node.py` measures the real ML-DSA-65/OQS signing and verification path, signed transaction submission through SQLite-backed node validation, and repeated block validation. A weekly/manual GitHub workflow retains runner-specific JSON reports without imposing performance thresholds.
- **Real-PQ multi-node proof:** the extended hardening workflow runs a 60-round default soak across three independent node processes using real ML-DSA-65. Every round signs and mines a transfer, syncs both validators over authenticated peer HTTP, and checks tip convergence; the final chain is balance-checked and replayed by the independent verifier. Manual runs can set `mldsa_rounds` from 10 to 499 and retain a JSON evidence artifact. The soak is repeatable CI evidence, not a public testnet, cryptographic audit, or production-readiness claim.
- **Independent-operator soak evidence:** `independent-soak-receipt` signs one operator's 24-hour test declaration, and `independent-soak-verify` checks a bundle for distinct node signers, operator/machine declarations, shared run/policy/final-head state, and peer connectivity. The runbook is `docs/INDEPENDENT_OPERATOR_SOAK.md`. Signed declarations do not establish real-world operator or machine independence; external review and an actual private-network soak remain required.
- **Consensus state boundary:** UTXO projection and state-root helpers now live in `qr_blockchain.chain_state`, with `NodeService` compatibility methods preserved and checked against replay tests.

The newest architecture separation pass adds:

- **Signer/consensus boundary:** `Wallet` now delegates private-key operations to `LocalWalletSigner`, while `NodeService` remains responsible for validation, fork choice, policy, and storage.
- **Native crypto boundary:** `crypto-native-boundary` lists the Rust/C package targets needed for production signing and verification workers.
- **Native verification path:** consensus transaction checks now use `qr_blockchain.verification.verify_transaction_inputs`, which submits native-provider signature batches to the Rust extension when available.
- **Batch verification posture:** `verification-parallelism` keeps algorithm-specific cryptographic batch shortcuts gated behind review, while enabling a Rust worker pool for independent native-provider checks and Python fallback for other providers.
- **Migration-safe signing:** destination attestations and wallet transfers use the same signer backend, preserving stateful reservation discipline.
- **State and finality gates:** `tx-state-model`, `validator-networking`, `migration-finality-fraud`, and `adversarial-performance` expose the next production gaps as machine-readable service reports.

The current consensus and fraud-hardening pass adds:

- **Versioned UTXO state roots:** newly mined version-3 blocks commit to the post-block UTXO root while preserving version-2 hash compatibility.
- **State-root activation:** `state-root-policy` exposes the configured activation height and nodes reject missing roots after that height.
- **Coinbase maturity:** reward outputs can be held behind `QR_CHAIN_COINBASE_MATURITY_BLOCKS` before they are spendable.
- **Peer scoring:** authenticated sync records peer success/failure counts and score deltas for validator networking review.
- **Persistent challenge lifecycle:** migration disputes now move through open, evidence-submitted, resolved-valid, resolved-fraud, or expired states, with claim unlock/revocation rules.
- **Post-finality fraud recovery:** already-mined migration claims can now produce signed, tamper-evident fraud case artifacts that quarantine the source while preserving the canonical claim audit trail.
- **Migration economics hardening:** migration outputs now pass through escrow/finality states, conversion caps are policy-driven, proof claims are registry-audited, and economics changes can be signed as governance artifacts.
- **Audit and governance automation:** operators can generate formal migration-economics specs, invariant reports, quorum approvals, escrow transition intents, wallet spendability reports, and a signed full-project audit bundle.
- **Authenticated gossip:** peer networking includes transaction/block gossip endpoints, relay helpers, bad-block penalties, and peer-diversity readiness checks.
- **Load/chaos harness:** `load-chaos` runs scripted multi-node scenarios for mempool floods, fork storms, migration disputes, signer interruptions, and verification throughput.
- **Auditable hardening artifacts:** stages 7-10 now emit signed native-release provenance, soak-result evidence, database recovery manifests, and external-audit readiness packages.
- **Adversarial coverage:** tests now cover state roots, maturity enforcement, dispute quarantine, multi-input verification, gossip penalties, and load/chaos harness execution.
- **Hostile peer recovery:** process-isolated node tests inject HTTP partitions, latency, and a dropped block response, then verify retry convergence and persisted recovery after a target restart.

The native signer pass adds:

- **Rust crate boundary:** `crates/qr_chain_native_signer` defines the first native signer crate with PyO3 and optional `liboqs` feature targets.
- **Python package bridge:** `qr_chain_native_signer` loads a compiled `_native` extension when available and otherwise exposes a deterministic test backend.
- **Provider registration:** `native_test_pq_v1` is wired through the normal signature provider registry for wallet/API/test integration.
- **Production guardrail:** native extension mode fails with a precise dependency error when the Rust extension has not been built.

The current native build pass adds:

- **Rust toolchain path:** the Windows MSVC Rust toolchain is now the expected local build target for native signer work.
- **Compiled extension support:** the deterministic Rust PyO3 extension can be built with Cargo and loaded as `qr_chain_native_signer._native`.
- **liboqs Rust targets:** Rust source now includes ML-DSA, Falcon, and SPHINCS+ liboqs entry points behind the `liboqs` feature.
- **Controlled liboqs FFI:** the `oqs-sys` Windows binding issue is bypassed with a small Rust FFI layer linked to the known-good local `liboqs 0.14.0` runtime.
- **Native PQ smoke path:** ML-DSA-65, Falcon-512, and SPHINCS+-SHAKE-128f-simple now sign and verify through the Rust extension when built with `liboqs`.
- **Rust verification pool:** native-provider transaction input checks can now be submitted as batches to the Rust extension, which fans verification work across native worker threads and returns per-input pass/fail results.

## Architecture

```mermaid
flowchart TD
    Wallet["Wallet Facade"]
    Signer["Wallet Signer Boundary"]
    CLI["Operator CLI"]
    API["HTTP API"]
    Service["NodeService"]
    Verify["Consensus Verification Pool"]
    State["Transaction State Model"]
    Store["SQLite Chain Store"]
    WalletStore["Protected Wallet State Store"]
    Crypto["Signature Provider Registry"]
    Migration["Migration Snapshot + Claim Engine"]
    Peer["Authenticated Peer Protocol"]

    Wallet --> Signer
    Signer --> WalletStore
    Signer --> Crypto
    Wallet --> Service
    CLI --> Service
    API --> Service
    Service --> Verify
    Service --> State
    Service --> Store
    Service --> Crypto
    Service --> Migration
    Service --> Peer
    Verify --> Crypto
    Peer --> API
```

## Node Architecture

```mermaid
flowchart LR
    subgraph Node["QBC Node"]
        API["API Router"]
        Auth["Node Identity + Peer Auth"]
        Signer["Wallet Signer Boundary"]
        Mempool["Mempool Policy"]
        Validator["Block + Tx Validator"]
        VerifyPool["Verification Worker Pool"]
        ForkChoice["Fork Choice"]
        Currency["QBC Supply Policy"]
        Storage["SQLite Blocks / UTXOs / Peers"]
        WalletState["Wallet Key State"]
        Providers["PQ + Classical Providers"]
    end

    API --> Auth
    API --> Mempool
    API --> Signer
    Mempool --> Validator
    Validator --> VerifyPool
    Validator --> Currency
    VerifyPool --> Providers
    Validator --> Storage
    ForkChoice --> Storage
    WalletState --> Providers
    Signer --> WalletState
    Signer --> Providers
    Auth --> Providers
```

### Load And Chaos Harness

```mermaid
flowchart LR
    Harness["load-chaos Harness"]
    Nodes["Isolated Multi-Node SQLite Topology"]
    Mempool["Mempool Flood"]
    Forks["Fork Storm"]
    Disputes["Migration Challenge Lifecycle"]
    Signer["Signer Crash / Release"]
    Verify["Verification Throughput"]
    Report["Deterministic JSON Report"]

    Harness --> Nodes
    Nodes --> Mempool
    Nodes --> Forks
    Nodes --> Disputes
    Nodes --> Signer
    Nodes --> Verify
    Mempool --> Report
    Forks --> Report
    Disputes --> Report
    Signer --> Report
    Verify --> Report
```

## Migration Flow

```mermaid
sequenceDiagram
    participant Exporter as Source Chain Exporter
    participant Operator as Migration Operator
    participant Node as QBC Node
    participant User as Legacy Owner
    participant PQ as PQ Wallet

    Exporter->>Operator: Source balances and address evidence
    Operator->>Node: Normalize source export
    Node->>Node: Validate formats and build manifest
    Operator->>Node: Reconcile and approve import
    Node->>Node: Store active migration snapshot
    User->>PQ: Choose PQ destination address
    PQ->>Node: Build claim preflight
    User->>Node: Submit classical ownership proof
    PQ->>Node: Optional destination acceptance proof
    Node->>Node: Verify provider, source address, policy, pool cap
    Node->>Node: Mine migration claim
    Node-->>User: Signed migration receipt
```

## Migration Assurance Flow

```mermaid
flowchart TD
    Export["Source Export"]
    Provenance["Provenance Hash + Source Anchor"]
    Normalize["Normalize Snapshot"]
    Approve["Operator Approval + Reviewer Quorum"]
    Governance["Governance Gates"]
    Package["Wallet Claim Package"]
    Verify["Classical Proof + PQ Destination Check"]
    Sim["Adversarial Migration Checks"]
    Mine["Canonical Claim"]

    Export --> Provenance
    Provenance --> Normalize
    Normalize --> Approve
    Approve --> Governance
    Governance --> Package
    Package --> Verify
    Verify --> Sim
    Sim --> Mine
```

## PQ Signing Flow

```mermaid
sequenceDiagram
    participant Wallet
    participant Signer as LocalWalletSigner
    participant Store as Wallet State Store
    participant Provider as PQ Provider
    participant Node as Node Validator
    participant Verify as Verification Pool

    Wallet->>Signer: Request signature for address and payload
    Signer->>Store: Reserve signing material
    Store-->>Signer: Reservation id and key state
    Signer->>Provider: Sign transaction payload
    Provider-->>Signer: Public key, signature, next state
    Signer->>Store: Complete reservation with updated state
    Signer-->>Wallet: Public key and signature
    Wallet->>Node: Submit signed transaction
    Node->>Verify: Verify transaction inputs
    Verify->>Provider: Verify signatures through provider registry
    Node-->>Wallet: Accept or reject
```

## PQ Runtime Hardening Flow

```mermaid
flowchart LR
    Pin["requirements-oqs.txt"]
    OQS["liboqs-python + native liboqs"]
    Probe["ML-DSA-65 Runtime Probe"]
    Provider["mldsa65_oqs_v1 Provider"]
    Report["Crypto Hardening Report"]
    Release["Signed Release Gate"]

    Pin --> OQS
    OQS --> Probe
    Probe --> Provider
    Provider --> Report
    Report --> Release
```

## Signature Strategy Flow

```mermaid
flowchart TD
    Providers["Provider Registry"]
    Strategy["crypto-strategy"]
    Perf["crypto-performance"]
    Resource["tx-resource-policy"]
    Consensus["consensus-economics"]
    Release["release-provenance"]
    Backup["backup-manifest"]
    Preflight["node-preflight"]

    Providers --> Strategy
    Strategy --> Perf
    Perf --> Resource
    Resource --> Consensus
    Consensus --> Release
    Release --> Backup
    Backup --> Preflight
```

Fast lattice-based signatures are the practical default direction for normal user wallets because they are stateless and much faster than conservative hash-based signatures in most deployments. The tradeoff is that lattice signatures usually have larger keys/signatures than classical ECC, so the chain must meter serialized transaction size, fee policy, and block capacity carefully. Hash-based XMSS/LMS/SPHINCS+ style providers remain important as fallback and specialist lanes, especially where conservative assumptions matter more than throughput.

## Native Currency: QBC

QBC uses a fixed supply cap of 500,000,000 coins.

The mintable supply categories are:

| Mintable category | Amount |
| --- | ---: |
| Genesis allocation | 125,000,000 QBC |
| Migration pool | 200,000,000 QBC |
| Miner/validator emissions | 175,000,000 QBC |
| **Total** | **500,000,000 QBC** |

The following planning caps are suballocations within the 125,000,000 QBC genesis category. They are not extra supply categories:

| Genesis suballocation | Amount |
| --- | ---: |
| Ecosystem treasury | 75,000,000 QBC |
| Security reserve | 25,000,000 QBC |
| Public goods and liquidity | 25,000,000 QBC |
| **Genesis suballocation total** | **125,000,000 QBC** |

These suballocations describe the supply plan; current genesis validation enforces the overall genesis cap, but does not reserve individual suballocation balances or restrict which addresses receive them.

Default emission policy:

- Initial block reward: `175 QBC`
- Halving interval: `500,000` blocks
- Emission bucket cap: `175,000,000 QBC`
- Migration conversion model: `capped_pool_normalized_claims`

Migration claims do not mint unlimited 1:1 QBC against BTC, ETH, or other source balances. Source balances must be normalized by approved migration policy and draw from the capped migration pool.

## Security Model

The current security model is based on layered controls:

- **Chain-bound transactions:** signatures bind to the configured chain id to reduce cross-chain replay risk.
- **Provider-based verification:** transaction and migration signatures resolve through explicit provider registries.
- **Stateful signer coordination:** wallet state uses reservations so one-time signing material is not reused accidentally after process crashes or concurrent signing.
- **Protected key storage:** Windows deployments can protect wallet state with DPAPI; plaintext mode is explicitly development-oriented.
- **Authenticated peer exchange:** node identity, signed handshakes, admitted peer sessions, nonce replay protection, and payload digests protect peer RPCs.
- **Migration review gates:** snapshots and sources can be active, quarantined, or revoked before claims are accepted.
- **Governance pause and disputes:** operators can pause migration claims and expose dispute/reviewer windows through service reports.
- **Provenance-bound snapshots:** source exports carry deterministic provenance hashes and source-chain anchors before import.
- **Supply caps:** validation rejects blocks or claims that exceed configured QBC caps.
- **Invariant tripwires:** the service can replay canonical UTXO state, activated state roots, migration-claim uniqueness, supply caps, and signer-recovery status through `security_invariant_report()`.
- **Consolidated hardening audit:** `hardening-audit` and `/operations/hardening-audit` combine invariants, production config, preflight, migration, crypto, transport, consensus, adversarial, and backup gates into one hashed operator report.
- **Hardening stage reports:** `hardening-stages` and `/operations/hardening-stages` expose the next ten hardening tracks as machine-readable stage reports.
- **Signed consensus upgrades:** `consensus-upgrade-sign` and `consensus-upgrade-validate` turn fee, state-root, transaction-limit, provider-policy, and migration-window changes into signed, verifiable governance artifacts.
- **Production configuration gates:** `production-config` and `/operations/production-config` flag unsafe public-mode settings such as plaintext custody, demo providers, unsigned migration snapshots, and unbounded peer admission.
- **Self-verifying ingestion manifests:** migration source-export manifests are checked against normalized records, provenance hashes, snapshot roots, and their own manifest hash before approval/import.

## Threat Model

The project currently focuses on these threats:

- Quantum attacks against classical address ownership and long-lived signing keys.
- Replay of transactions or peer requests across chains, sessions, or endpoints.
- Reuse of stateful PQ signing material after crashes, concurrent signing, or stale reservations.
- Malicious or corrupted migration snapshots that overstate balances or swap source addresses.
- Duplicate migration claims, blocked-source claims, and claims outside configured windows.
- Forks or reorgs that try to produce inconsistent UTXO, migration, or supply state.
- Mempool flooding through oversized, malformed, low-fee, or duplicate transactions.
- Authenticated gossip attempts that carry invalid transactions or blocks after a peer has been admitted.
- Expired or interrupted stateful signer reservations that could otherwise reuse one-time PQ signing material.

Out of scope until later production hardening:

- DDoS-resistant public networking.
- Formal consensus security analysis.
- Slashing or validator-set economics.
- Hardware wallet integration.
- Independent cryptographic audit.
- Mainnet-grade incident response and key ceremony procedures.

## Production Readiness

Ready today:

- Local development nodes.
- API and CLI experimentation.
- Migration snapshot workflow testing.
- Provider adapter development.
- Multi-node authenticated sync experiments.
- QBC economics and supply-policy validation.
- Focused adversarial invariant checks for state roots, canonical UTXO replay, signer recovery, migration dispute finality, and authenticated gossip failure paths.

Not ready yet:

- Public mainnet value.
- Untrusted internet-scale peer networks.
- Custody of real user funds.
- Final consensus economics.
- Final audited PQ signature backend selection.
- Exchange, wallet, or validator production onboarding.

Before public value, the strongest migration gates are reproducible source-chain extraction, signed and independently reviewed migration snapshots, explicit conversion-ratio governance, broader real external-address proof coverage, and migration-specific load/reorg chaos testing.

## Run A Node

```powershell
python main.py
```

Common environment variables:

```powershell
$env:QR_CHAIN_DB_PATH = "data/chain.db"
$env:QR_CHAIN_WALLET_STATE_DB_PATH = "data/wallet_state.db"
$env:QR_CHAIN_HOST = "127.0.0.1"
$env:QR_CHAIN_PORT = "8080"
$env:QR_CHAIN_ID = "qr-chain-devnet"
$env:QR_CHAIN_NODE_ID = "node-a"
$env:QR_CHAIN_ADVERTISED_URL = "http://127.0.0.1:8080"
$env:QR_CHAIN_PEERS = "http://127.0.0.1:8081"
$env:QR_CHAIN_DEFAULT_SIGNATURE_PROVIDER = "xmss_merkle_lamport_v1"
python main.py
```

## API

Core endpoints:

- `GET /health`
- `GET /status`
- `GET /metrics`
- `GET /protocol`
- `GET /protocol/conformance`
- `GET /chain/summary`
- `GET /currency`
- `GET /currency/supply`
- `GET /crypto/providers`
- `GET /crypto/hardening`
- `GET /crypto/strategy`
- `GET /crypto/performance`
- `GET /crypto/native-boundary`
- `GET /architecture/signer-consensus`
- `GET /consensus/verification-parallelism`
- `GET /consensus/state-root-policy`
- `GET /transactions/state-model`
- `GET /transactions/resource-policy`
- `GET /consensus/economics`
- `GET /network/validator-readiness`
- `GET /network/peer-diversity`
- `GET /migration/finality-fraud`
- `GET /testing/adversarial-performance`
- `GET /testing/load-chaos`
- `GET /release/provenance`
- `GET /operations/incident-runbook`
- `GET /operations/backup-manifest`
- `GET /operations/preflight`
- `GET /operations/hardening-audit`
- `GET /operations/hardening-stages`
- `GET /operations/signed-audit-artifact`
- `GET /operations/database-durability`
- `GET /operations/native-release-provenance`
- `GET /operations/soak-result-schema`
- `GET /operations/database-recovery-manifest`
- `GET /operations/external-audit-package`
- `GET /operations/project-audit-bundle`
- `GET /operations/consensus-upgrade-manifest`
- `GET /operations/consensus-upgrade-signed`
- `GET /operations/production-config`
- `GET /privacy/redaction-policy`
- `GET /network/transport-readiness`
- `GET /blocks?start_height=0`
- `GET /blocks/{height}`
- `GET /addresses/{address}/balance`
- `POST /genesis`
- `POST /transactions`
- `POST /mine`
- `POST /sync`
- `POST /operations/native-release-provenance-validate`
- `POST /operations/soak-result-artifact`
- `POST /operations/soak-result-validate`
- `POST /operations/database-recovery-validate`
- `POST /operations/external-audit-package-validate`
- `POST /operations/project-audit-bundle-validate`
- `GET /wallet/utxo-spendability`

Migration endpoints:

- `GET /migration/policy`
- `GET /migration/governance`
- `GET /migration/adversarial`
- `GET /migration/claim-batch-plan`
- `GET /migration/conversion-risk`
- `GET /migration/escrow-finality`
- `GET /migration/conversion-guardrails`
- `GET /migration/economics-spec`
- `GET /migration/economics-invariants`
- `GET /migration/governance-quorum`
- `GET /migration/proof-registry`
- `GET /migration/economics-governance`
- `GET /migration/economics-adversarial`
- `GET /migration/proof-coverage`
- `GET /migration/snapshot-attestations`
- `GET /migration/dispute-packet`
- `GET /migration/disputes`
- `GET /migration/networks`
- `GET /migration/report`
- `GET /migration/integrity`
- `GET /migration/readiness`
- `GET /migration/snapshots`
- `GET /migration/sources`
- `GET /migration/claims/receipt`
- `GET /migration/claims/quote`
- `GET /migration/claims/status`
- `POST /migration/source-exports/normalize`
- `POST /migration/source-exports/batch-normalize`
- `POST /migration/source-exports/runbook`
- `POST /migration/source-exports/manifest-status`
- `POST /migration/source-exports/approve`
- `POST /migration/source-exports/import-plan`
- `POST /migration/source-exports/import-approved`
- `POST /migration/snapshots/export`
- `POST /migration/snapshots/sign`
- `POST /migration/snapshots/import`
- `POST /migration/snapshots/reconcile`
- `POST /migration/snapshots/status`
- `POST /migration/sources/status`
- `POST /migration/claims/preflight`
- `POST /migration/claims/quote`
- `POST /migration/claims/package`
- `POST /migration/disputes`
- `POST /migration/disputes/evidence`
- `POST /migration/disputes/resolve`
- `POST /migration/post-finality-fraud-case`
- `POST /migration/post-finality-fraud-validate`
- `POST /migration/economics-governance-validate`
- `POST /migration/governance-approval`
- `POST /migration/governance-quorum`
- `POST /migration/escrow-transition`
- `POST /migration/fraud-recovery-decision`

Peer endpoints:

- `POST /peer/handshake`
- `POST /peer/summary`
- `POST /peer/blocks`
- `POST /peer/gossip/transaction`
- `POST /peer/gossip/block`

## Operator CLI

```powershell
qr-chain migration-networks
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db protocol
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db protocol-conformance
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db crypto-hardening
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db crypto-strategy
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db crypto-performance
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db crypto-native-boundary
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db signer-consensus-boundary
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db verification-parallelism
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db state-root-policy
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db tx-state-model
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db tx-resource-policy
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db consensus-economics
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db validator-networking
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db peer-diversity
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-finality-fraud
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db adversarial-performance
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db load-chaos --scenario all
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db release-provenance
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db incident-runbook
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db backup-manifest
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db node-preflight
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db hardening-audit
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db hardening-stages
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db signed-audit-artifact
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db database-durability
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db native-release-provenance --output native-release.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db native-release-provenance-validate --input native-release.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db soak-result-artifact --result-json "{\"scenario\":\"private-soak\",\"duration_seconds\":86400,\"node_count\":3,\"passed\":true}" --output soak.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db soak-result-validate --input soak.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db database-recovery-manifest --output recovery.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db database-recovery-validate --input recovery.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db external-audit-package --output audit-package.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db external-audit-package-validate --input audit-package.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db project-audit-bundle --output audit-bundle.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db project-audit-bundle-validate --input audit-bundle.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db consensus-upgrade-manifest
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db consensus-upgrade-sign --output upgrade.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db consensus-upgrade-validate --input upgrade.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db production-config
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db privacy-redaction-policy
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db network-transport-readiness
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-governance
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-readiness
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-integrity
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-adversarial
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-claim-batch-plan
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-conversion-risk
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-escrow-finality
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-conversion-guardrails
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-economics-spec
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-economics-invariants
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-proof-registry
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-governance-quorum
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-economics-governance --output migration-economics.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-economics-governance-validate --input migration-economics.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-governance-approval --action economics_governance_change --artifact-hash hash
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-economics-adversarial
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-proof-coverage
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-snapshot-attestations
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-dispute-packet --classical-address legacy-address
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-disputes
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-dispute-open --classical-address legacy-address --reason "conflicting proof"
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-dispute-evidence --dispute-id dispute-id --evidence-json "{\"source_export_hash\":\"...\"}"
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-dispute-resolve --dispute-id dispute-id --outcome resolved_valid --resolution-note "review accepted"
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-post-finality-fraud-case --classical-address legacy-address --evidence-json "{\"source_export_hash\":\"...\"}" --output fraud-case.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-post-finality-fraud-validate --input fraud-case.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db wallet-utxo-spendability --address pq-address
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db currency
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db currency-supply
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-source-export-normalize --input source-export.json --sign --output snapshot.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-source-ingestion-import-plan --input snapshot.json --approval approval.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-source-ingestion-import-approved --input snapshot.json --approval approval.json
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-claim-quote --classical-address legacy-address
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-claim-status --classical-address legacy-address
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-claim-preflight --destination-address pq-address --classical-address legacy-address --classical-provider-id classical_claim_demo_v1 --source-network legacy-demo-ledger
qr-chain --db-path data/chain.db --wallet-state-db-path data/wallet_state.db migration-claim-package --destination-address pq-address --classical-address legacy-address --classical-provider-id classical_claim_demo_v1 --source-network legacy-demo-ledger
```

## Configuration Reference

Currency:

- `QR_CHAIN_CURRENCY_NAME`
- `QR_CHAIN_CURRENCY_SYMBOL`
- `QR_CHAIN_CURRENCY_DECIMALS`
- `QR_CHAIN_CURRENCY_BASE_UNIT`
- `QR_CHAIN_MINING_REWARD`
- `QR_CHAIN_SUBSIDY_HALVING_INTERVAL`
- `QR_CHAIN_GENESIS_SUPPLY_CAP`
- `QR_CHAIN_EMISSION_SUPPLY_CAP`
- `QR_CHAIN_MIGRATION_POOL_CAP`
- `QR_CHAIN_TREASURY_ALLOCATION_CAP`
- `QR_CHAIN_SECURITY_RESERVE_CAP`
- `QR_CHAIN_PUBLIC_GOODS_ALLOCATION_CAP`
- `QR_CHAIN_MIGRATION_CONVERSION_POLICY`
- `QR_CHAIN_REWARD_RECIPIENT_POLICY`
- `QR_CHAIN_MAX_MONEY`

Network and node:

- `QR_CHAIN_DB_PATH`
- `QR_CHAIN_HOST`
- `QR_CHAIN_PORT`
- `QR_CHAIN_DEPLOYMENT_MODE`
- `QR_CHAIN_API_AUTH_TOKEN`
- `QR_CHAIN_ID`
- `QR_CHAIN_NODE_ID`
- `QR_CHAIN_ADVERTISED_URL`
- `QR_CHAIN_PEERS`
- `QR_CHAIN_MAX_ADMITTED_PEERS`
- `QR_CHAIN_PEER_ALLOWLIST`
- `QR_CHAIN_PEER_DENYLIST`
- `QR_CHAIN_REQUIRE_PEER_ALLOWLIST`
- `QR_CHAIN_PEER_PROTOCOL_VERSION`
- `QR_CHAIN_MAX_PEER_BLOCKS_PER_REQUEST`

Wallet and providers:

- `QR_CHAIN_DEFAULT_SIGNATURE_PROVIDER`
- `QR_CHAIN_PREFERRED_SIGNATURE_PROVIDERS`
- `QR_CHAIN_ALLOWED_SIGNATURE_PROVIDERS` (consensus validation allowlist; must be identical across nodes on a network)
- `QR_CHAIN_PREFERRED_SIGNATURE_PROFILE`
- `QR_CHAIN_TARGET_SIGNATURE_SIGN_MS`
- `QR_CHAIN_MAX_SIGNATURE_PAYLOAD_BYTES`
- `QR_CHAIN_MIN_FEE_PER_KIB`
- `QR_CHAIN_MLDSA_BACKEND_MODULE`
- `QR_CHAIN_MLDSA_OQS_MECHANISM`
- `QR_CHAIN_WALLET_STATE_DB_PATH`
- `QR_CHAIN_WALLET_CUSTODY_MODE`
- `QR_CHAIN_WALLET_CUSTODY_SCOPE`
- `QR_CHAIN_WALLET_RESERVATION_TTL_SECONDS`

Migration:

- `QR_CHAIN_MIGRATION_CLAIM_START_HEIGHT`
- `QR_CHAIN_MIGRATION_CLAIM_END_HEIGHT`
- `QR_CHAIN_MIGRATION_DUAL_CONTROL_START_HEIGHT`
- `QR_CHAIN_MIGRATION_DUAL_CONTROL_END_HEIGHT`
- `QR_CHAIN_MIGRATION_DISPUTE_WINDOW_BLOCKS`
- `QR_CHAIN_MIGRATION_SNAPSHOT_REVIEWER_QUORUM`
- `QR_CHAIN_MIGRATION_EMERGENCY_PAUSE`
- `QR_CHAIN_MIGRATION_REQUIRE_SNAPSHOT_SIGNATURES`
- `QR_CHAIN_MIGRATION_ALLOWED_CLASSICAL_PROVIDERS`
- `QR_CHAIN_MIGRATION_TRUSTED_SNAPSHOT_SIGNERS`
- `QR_CHAIN_MIGRATION_TRUSTED_SNAPSHOT_NODES`

Consensus:

- `QR_CHAIN_COINBASE_MATURITY_BLOCKS`
- `QR_CHAIN_VALIDATOR_SET_POLICY`

## License

QBC is licensed under the [Apache License, Version 2.0](LICENSE).
See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules and [SECURITY.md](SECURITY.md)
for responsible vulnerability disclosure. The QBC name, logo, and other project
marks are not granted as trademarks by the software license.

## Run Tests

```powershell
python -W error::ResourceWarning -m unittest discover -s tests -v
```

## Roadmap

- Integrate audited, standards-aligned PQ backends for XMSS, LMS/HSS, SPHINCS+, and NIST-standard signature families where appropriate.
- Build reproducible Bitcoin/Ethereum source extraction pipelines for migration snapshots.
- Independently verify saved migration artifacts with `scripts/verify_migration_artifact.py`; network-specific extraction and source-chain truth checks remain open.
- Capture and cross-check Bitcoin Core UTXO evidence with `scripts/verify_bitcoin_utxo_evidence.py`; see [Bitcoin UTXO evidence](docs/MIGRATION_BITCOIN_UTXO_EVIDENCE.md) for its trust limits.
- Complete production deployment review for encrypted peer transport, rate limiting, allowlists, and peer scoring.
- Define validator/miner participation, governance, and reward distribution rules for QBC.
- Expand the process-isolated network soak with longer runs, repeated partitions and restarts, and larger real-PQ verification batches.
- Add hardware-backed or isolated signer custody options.
- Add reproducible Python wheel builds and installed-wheel compatibility checks; reproducible source archives and signed release provenance remain open.
- Expand independent replay coverage for migration proof and finality rules after their verification contracts are independently specified.
- Continue the measured `NodeService` extraction, then separate storage repositories and route groups while preserving SQLite transaction and HTTP middleware boundaries.
- Build comparable PQ, transaction, block, and multi-node soak baselines across supported CI runners before using measurements to tune limits.
- Prepare signed releases, deployment guides, and migration operator playbooks.

## Changelog

Historical implementation phases were moved to [CHANGELOG.md](CHANGELOG.md).




