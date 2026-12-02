# Changelog

All notable changes to `Ridge-Lab/moonmls` are documented in this file.

## [0.1.1] - 2026-12-02

### Fixed
- Updated `scripts/verify_release.py` to use MoonBit `1.0.0-rc1` `moon.mod` and `moon add Ridge-Lab/moonmls@<version>` for automated post-release `mooncakes.io` consumer verification in CI.

## [0.1.0] - 2026-12-02

### Added
- **Complete pure-MoonBit RFC 9420 MLS protocol stack** across 9 library packages:
  - `types`, `treemath`, `codec`, `crypto`, `secret_tree`, `key_schedule`, `framing`, `tree`, and root `Ridge-Lab/moonmls` (`Group`, `KeyPackageBundle`, `Welcome`, External Join).
- **Five RFC 9420 CipherSuites**: CS1 (`X25519/AES-128-GCM/SHA-256/Ed25519`), CS2 (`P-256/AES-128-GCM/SHA-256/ECDSA-P256`), CS3 (`X25519/ChaCha20-Poly1305/SHA-256/Ed25519`), CS4 (`X448/AES-256-GCM/SHA-512/Ed448`), and CS6 (`X448/ChaCha20-Poly1305/SHA-512/Ed448`).
- **RFC 9420 §12.4.3.2 External Join** (`Group::join_external` + `NewMemberCommit` / `ExternalInit` processing).
- **16/16 Official IETF RFC 9420 test-vector verification** (`scripts/verify_ietf_vectors.mjs`, pinned to `mlswg/mls-implementations@66e31c5155`) passing with 0 failures.
- **Security & Fault-Injection Suite**: MoonBit adversarial/PCS/atomicity unit tests (`security_test.mbt`) plus 12-case independent fault-injection verifier (`scripts/verify_faults.mjs`).
- **3 Cross-Backend Runnable Examples**: `examples/basic`, `examples/group_lifecycle`, and `examples/ciphersuites`.
- **Node.js CLI (`scripts/moonmls.mjs`)**, reproducible benchmark (`scripts/benchmark.mjs`), and unified verification harness (`scripts/verify.py`).
- **Zero-Upload Browser TreeKEM Studio (`web/`)** with interactive SVG LBBT Ratchet Tree visualizer, PCS compromise/healing simulator, replay attack tester, and RFC 9420 wire hex inspector.
