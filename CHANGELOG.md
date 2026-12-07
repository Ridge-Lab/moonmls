# Changelog

All notable changes to `Ridge-Lab/moonmls` are documented in this file.

## [0.3.3] - 2026-12-07

### Security & Validation Hardening
- Extended `Group::validate_staged_proposal_early` to also validate `Update` (sender, `leaf_node_source == Update`, fresh `encryption_key`, signature) and `Remove` (target leaf exists) atomically before committing ratchet consumption in `propose` and `stage_proposal`.
- Added explicit duplicate `ProposalRef` rejection in `Group::process_commit` (RFC 9420 §12.4.1), content-type fast-fail guards in `stage_proposal` / `process_commit`, and strict non-Member `membership_tag == None` enforcement in `framing::unprotect_public_message` (RFC 9420 §6.2).

## [0.3.2] - 2026-12-04

### Security & Atomicity Fixes
- **True atomic rollback for encrypted `PrivateMessage(Commit)` & `PrivateMessage(Proposal)`**:
  - Added read-only `framing::unprotect_private_message_peek` and switched `Group::process_commit` and `Group::stage_proposal` to authenticate encrypted handshake messages without mutating `SecretTree` until all proposal-reference, tree, key-uniqueness, and `confirmation_tag` checks succeed.
  - If an encrypted Commit arrives before a referenced Proposal (or fails any validation), zero state — including ratchet generations in `SecretTree` — is consumed, so retrying the same encrypted Commit after staging the missing Proposal succeeds cleanly and replaces the epoch's `SecretTree`.
  - Hardened `Group::commit`, `Group::propose_update`, and `Group::decrypt_application` so failed calls or misrouted `PrivateMessage` content types never burn handshake ratchets or pollute `pending_update_privs`.
  - Added end-to-end rollback-and-retry tests in `security_test.mbt` (21/21 MoonBit tests) and `fault-15` in `scripts/verify_faults.mjs` (16/16 fault-injection tests).

## [0.3.1] - 2026-12-03

### Security Hardening
- **Cross-member `KeyPackage` replay protection (`consumed_enc_keys`)**: Seeded `Group.consumed_enc_keys` from all leaves present in the RatchetTree on `create`, `join_from_welcome`, and `join_external`, and recorded every committed `Add`/`Update`/`UpdatePath` leaf `encryption_key`. Even a member who joined via `Welcome` alongside another peer now rejects replaying that peer's old `KeyPackage` after removing them, while still permitting rejoin with a genuinely fresh `KeyPackage`.

## [0.3.0] - 2026-12-03

### Security — Key Uniqueness, Duplicate-Join Rejection & Proposal Validation (RFC 9420 §7.3, §12.1, §12.2)
- **Full-tree key uniqueness (`RatchetTree::verify_key_uniqueness`)**: Enforces globally distinct `encryption_key` across all non-blank leaves and parents and distinct `signature_key` across all non-blank leaves on `join_from_welcome`, `join_external`, `commit`, and `process_commit`.
- **Single-use `KeyPackage` & duplicate-join rejection**: Tracks `consumed_kp_refs` and `consumed_init_keys` on `Group` and validates every `Add` proposal in `propose`, `stage_proposal`, and `apply_proposals`, rejecting duplicate `KeyPackage`s within the same Commit, across epochs, and even after member removal, as well as `init_key` / `encryption_key` / `signature_key` collisions.
- **RFC 9420 §12.2 proposal-list conflict rules**: Rejects duplicate `Update`/`Remove` targeting the same leaf in a Commit, simultaneous `Update` + `Remove` on the same leaf, committer self-`Update` / self-`Remove`, duplicate `PreSharedKeyID`, multiple `GroupContextExtensions`, `Update` with non-`Update` source or unchanged `encryption_key`, and `KeyPackage` lifetimes with `not_before > not_after`.
- **Runnable example & verification**: Added `examples/join_validation` (normal join vs. cross-epoch, same-commit, and post-removal duplicate-join rejection), expanded `security_test.mbt` (20/20 MoonBit tests across all targets), and added `fault-13` / `fault-14` (15/15 fault-injection tests).

## [0.2.1] - 2026-12-03

### Security & Reliability
- **Atomic `PrivateMessage` ratchet consumption**: Added read-only `SecretTree::peek_key_nonce_for_generation` and updated `framing::unprotect_private_message` to authenticate AEAD ciphertext, all-zero padding, and `FramedContentTBS` signature *before* committing generation consumption and root/parent secret erasure, preventing tampered packets from burning legitimate message generations (DoS) while preserving immediate post-authentication Forward Secrecy.
- Synchronized scope version references in `docs/RFC9420_CONFORMANCE.md`.

## [0.2.0] - 2026-12-03

### Security & Forward Secrecy Hardening (RFC 9420 §9.2, §16.4)
- **Eliminated epoch root secret retention on `Group`**: Introduced `key_schedule::ActiveEpochSecrets` (which structurally omits `encryption_secret`, `epoch_secret`, `joiner_secret`, `welcome_secret`, and `confirmation_key`) and migrated `Group.secrets` from `EpochSecrets` to `ActiveEpochSecrets`. After initializing an epoch's `SecretTree`, transient epoch root secrets are discarded via `EpochSecrets::into_active()` so consumed message keys can never be reconstructed from live `Group` state.
- **Single-use `KeyPackageBundle.init_priv` erasure (RFC 9420 §16.4)**: `Group::join_from_welcome` immediately erases `kp_bundle.init_priv` on successful join and rejects reuse of an already-consumed `KeyPackageBundle`.
- **Sliding-window out-of-order key eviction (RFC 9420 §9.2)**: `HashRatchet::key_nonce_for_generation` prunes expired unreceived keys outside `max_forward_distance`.
- **Blanked TreeKEM parent private-key erasure**: `RatchetTree::process_update_path` removes any retained private keys for parent nodes blanked in the updated tree.
- **Bounded `resumption_psks` retention**: Bounded historical `resumption_psks` on `Group` to a 64-epoch sliding window (`MAX_RETAINED_RESUMPTION_PSKS`).
- **Forward Secrecy Audit API & Verification**: Added `Group::forward_secrecy_audit()`, `SecretTree::{has_root_secret, has_node_secret, retained_node_count, out_of_order_count, next_generation}`, white-box state-inspection tests (`fs_wbtest.mbt`), single-use `KeyPackage` & root-erasure security tests (`security_test.mbt`), fault-injection `fault-12` (`scripts/verify_faults.mjs`), and live FS status indicator in the Browser TreeKEM Studio (`web/`).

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
