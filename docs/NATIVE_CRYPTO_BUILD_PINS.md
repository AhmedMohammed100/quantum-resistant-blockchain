# Native cryptographic build pins

The machine-readable profile list is [`native-crypto-build-lock.json`](../native-crypto-build-lock.json). It records native sources separately from language bindings and records the build flags used by the CI profiles. Update the lock and the corresponding workflow together when intentionally changing a dependency or build profile.

## ML-DSA-65 CI profile

The ML-DSA runtime profile pins:

- `liboqs-python==0.16.0.2` (tag commit `64c76ad0a80d6c69f2003219eb27b253782a3d68`).
- Native `liboqs 0.16.0` (tag commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`).
- A release CMake build on `ubuntu-24.04` using GCC/G++ 13 and Ninja, shared libraries, `OQS_BUILD_ONLY_LIB=ON`, `OQS_USE_OPENSSL=OFF`, and a minimal build containing only `SIG_ml_dsa_65`. The profile enables the ML-DSA family and ML-DSA-65 explicitly. CI records the loaded native version, binding version, and complete lock profile with its cross-implementation artifact.

The binding is pinned in `requirements-oqs.txt`. CI should build the pinned native source itself and set `OQS_INSTALL_PATH` to that installation before importing `oqs`; this prevents a runner's system-wide library from silently satisfying the runtime dependency. `PYOQS_VERSION=0.16.0` remains set because the binding uses it when bootstrapping a missing library. It is not the source pin; the checkout commit is.

## Stateful ASan fuzz profile

The upstream LMS/XMSS verification fuzz workflow uses the immutable liboqs revision `5c06c8a57e28d47466925fc86e5cfe777cb999c7`, not a release tag. It builds with Clang 18, CMake/Ninja, RelWithDebInfo, AddressSanitizer and libFuzzer instrumentation, OpenSSL disabled, and LMS/XMSS stateful verification enabled. Stateful key generation stays disabled. The workflow uses Rust nightly `2026-11-15` and `cargo-fuzz 0.13.2`. This is a separate fuzz-only build profile; do not treat it as the ML-DSA runtime.

## LMS/XMSS deployment constraint

The audited Python LMS adapter fails closed below native liboqs 0.17.0; the XMSS adapter fails closed below 0.16.0. The ML-DSA CI profile is intentionally pinned at 0.16.0, which is therefore unsuitable for enabling the LMS adapter. The fuzz build is tied to a specific upstream commit for reproducibility and coverage; it is not the project's general-purpose LMS production runtime. No production LMS runtime profile is declared here.

## Rust FFI link boundary

The optional Rust signer has a `liboqs` link feature, but Cargo does not resolve or vendor the C library. `build.rs` currently accepts host-provided search paths and includes a legacy fallback. Its native runtime version and build flags are not controlled by `Cargo.lock`. The manifest labels this profile **host-provided and not release-qualified**; do not describe that build as pinned or production-ready. A follow-up must require an explicit artifact and verify its version/build metadata before enabling it for a release.

## Evidence limits

A source commit and a set of compiler/build flags identify what CI intended to build. They do not prove a release binary came from that build. Release artifacts need retained build provenance (source revision, compiler/toolchain, CMake cache/options, actual loaded `OQS_version()`, enabled mechanisms, and artifact digest). Version pinning and reproducible-build evidence are separate acceptance checks.
