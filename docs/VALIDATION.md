# Validation, Defect Discovery, Fault Injection, and Benchmarks

`Ridge-Lab/moonmls` is verified across four independent layers, orchestrated by a single reproducible entry point (`scripts/verify.py`) that records a deterministic SHA-256 source fingerprint and writes per-step logs and `summary.json` under `work/verification/<timestamp>-<profile>/`.

## 1. Official IETF RFC 9420 Interoperability (`16 / 16` Suites)

Run via:
```bash
node scripts/verify_ietf_vectors.mjs --fetch --profile quick
# Or run all 55 TreeKEM vectors (CS1/2/3/4/6) in addition to the other 15 suites:
node scripts/verify_ietf_vectors.mjs --fetch --treekem-suites 1,2,3,4,6
```

Vectors are fetched on demand from `mlswg/mls-implementations` pinned at commit `66e31c515528f7e69c4ad440fcedb733f4b0bf33` into gitignored `work/ietf-vectors/`. Every single assertion executes inside compiled MoonBit (`bridge/vectors.mbt`), not JavaScript.

**Verified run (`profile=quick`, Node.js v24, JS backend):**
- **16 / 16 suites passing** (`622` vectors passed, `0` failed, `130` skipped for unsupported CS5/CS7)
- `messages.json`: **300 / 300** (5,100 wire struct roundtrips across all 17 RFC 9420 types in 114 ms)
- `passive-client-random.json`: **200 consecutive randomized multi-member epochs** matching RFC 9420 `epoch_authenticator` byte-for-byte
- `tree-validation.json`: **70 / 70** across CS1, CS2, CS3, CS4, CS6
- `passive-client-welcome.json` (**40 / 40**) + `passive-client-handling-commit.json` (**65 / 65**)

### Real Protocol Defect Caught and Fixed via Independent IETF Vectors

During initial testing against `key-schedule.json` and `welcome.json`, every cipher suite passed `joiner_secret`, `welcome_secret`, and `init_secret`, yet failed `confirmation_tag` verification.
- **Root cause**: `key_schedule/key_schedule.mbt` derived `confirmation_key` with label `"confirmation"` instead of the exact RFC 9420 §8 label `"confirm"`.
- **Why unit tests alone did not catch it**: Self-consistent roundtrip tests between our own sender and receiver both used `"confirmation"`, so they agreed with each other while disagreeing with RFC 9420.
- **Fix & verification**: Corrected the label to `"confirm"` in commit `28d251a`, immediately turning `key-schedule.json`, `welcome.json`, `passive-client-welcome.json`, `passive-client-handling-commit.json`, and `passive-client-random.json` 100% green.

## 2. Security Audit Fixes, Adversarial Tests & Fault-Injection (`16 / 16` + 10 MoonBit Tests)

### Real Security Defects Caught During Review and Fixed (`0.2.0` -> `0.3.2`)
1. **Forward Secrecy (`0.2.0` / `0.2.1`)**:
   - Replaced `Group.secrets` with `key_schedule::ActiveEpochSecrets` (`EpochSecrets::into_active()`), structurally excluding `encryption_secret`, `epoch_secret`, `joiner_secret`, `welcome_secret`, and `confirmation_key` from live `Group` state.
   - Enforced single-use `KeyPackageBundle.init_priv` erasure on `join_from_welcome` (RFC 9420 §16.4), sliding-window pruning of expired out-of-order ratchet keys (RFC 9420 §9.2), blanked parent private-key cleanup, and authenticate-before-consume `PrivateMessage` decryption (`peek_key_nonce_for_generation`).
2. **Member Join Key Uniqueness & Duplicate-Join Rejection (`0.3.0` / `0.3.1`)**:
   - Added `RatchetTree::verify_key_uniqueness` (RFC 9420 §7.3), `consumed_kp_refs` / `consumed_init_keys` / cross-member `consumed_enc_keys` single-use tracking on `Group`, and RFC 9420 §12.2 proposal-list conflict rules.
   - Directly verified via `examples/join_validation`, `security_test.mbt`, and `verify_faults.mjs` (`fault-13` / `fault-14`).
3. **Encrypted Commit & Proposal Rollback Atomicity (`0.3.2`)**:
   - Added read-only `framing::unprotect_private_message_peek` so `Group::process_commit` and `Group::stage_proposal` do not consume any `SecretTree` ratchet generation until all proposal references, tree validations, and `confirmation_tag` checks succeed.
   - Directly verified in `security_test.mbt` (both same-sender and cross-sender out-of-order encrypted Commit -> fail missing proposal -> stage proposal -> retry same encrypted Commit succeeds) and `verify_faults.mjs` (`fault-15`).

1. **Multi-target MoonBit security & white-box FS suite (`security_test.mbt` + `fs_wbtest.mbt` + `secret_tree_test.mbt`)** runs natively on `js`, `wasm`, `wasm-gc`, and `native`:
   - White-box proof that `Group.secrets` retains only `ActiveEpochSecrets` and erases SecretTree root, ancestor, and leaf secrets immediately on message consumption
   - Single-use `KeyPackageBundle.init_priv` erasure on `join_from_welcome` (rejecting Welcome replay)
   - Key uniqueness & duplicate-join rejection (same-commit duplicate Add, cross-epoch re-Add, post-removal & cross-member KeyPackage replay, duplicate signature/encryption/init keys, inverted lifetimes, duplicate Removes)
   - Encrypted Commit & Proposal rollback atomicity (missing referenced proposal does not burn ratchet keys; retry succeeds after staging proposal; misrouted messages do not burn keys)
   - Sliding-window eviction of expired unreceived out-of-order ratchet keys
   - Tampered `PrivateMessage` ciphertext, AAD, and `encrypted_sender_data` rejection without burning the legitimate generation
   - Atomic state preservation when `process_commit` rejects a tampered `confirmation_tag`
   - Post-Compromise Security (PCS): pre-join stolen epoch-1 state cannot decrypt epoch-2 traffic or process the victim's own `UpdatePath` commit after key rotation
   - RFC 9420 §10.1 rejection of `KeyPackage` with `init_key == encryption_key`
   - Rejection of tampered `RatchetTree` `parent_hash`
2. **Independent fault-injection harness (`scripts/verify_faults.mjs`)**: **16 / 16** passing (`0` failed), covering baseline validity, intra-epoch FS root erasure (`fault-12`), duplicate & post-removal KeyPackage rejection (`fault-13`/`fault-14`), encrypted Commit missing-proposal rollback & retry (`fault-15`), plus 11 injected wire/AEAD/replay/PCS/eviction/varint faults.

## 3. Reproducible Performance & TreeKEM Scaling Benchmark

Measured with `node scripts/benchmark.mjs` (compiled MoonBit JS backend on Node.js; `native` and `wasm-gc` run substantially faster):

| Benchmark | Metric | Throughput / Size |
| --- | ---: | --- |
| `keygen` CS1 (`X25519/AES-128-GCM/Ed25519`) | 45.2 ms/op | 22.1 ops/s |
| `keygen` CS2 (`P-256/AES-128-GCM/ECDSA-P256`) | 104.8 ms/op | 9.5 ops/s |
| `keygen` CS3 (`X25519/ChaCha20-Poly1305/Ed25519`) | 41.8 ms/op | 24.0 ops/s |
| `keygen` CS4 (`X448/AES-256-GCM/Ed448`) | 167.7 ms/op | 6.0 ops/s |
| `keygen` CS6 (`X448/ChaCha20-Poly1305/Ed448`) | 168.0 ms/op | 6.0 ops/s |
| TreeKEM `Update` (CS1, `N = 2` members) | 67.3 ms/commit | Ratchet tree: 419 B |
| TreeKEM `Update` (CS1, `N = 8` members) | 140.2 ms/commit | Ratchet tree: 1,641 B |
| TreeKEM `Update` (CS1, `N = 32` members) | 406.3 ms/commit | Ratchet tree: 6,143 B |
| TreeKEM `Update` (CS1, `N = 64` members) | 808.2 ms/commit | Ratchet tree: 12,035 B |
| `PrivateMessage` encrypt (CS1, 256 B payload) | 12.4 ms/op | 80.5 ops/s (408 B wire) |
| `PrivateMessage` decrypt (CS1, 256 B payload) | 10.0 ms/op | 99.5 ops/s |
| `PrivateMessage` encrypt (CS3, 256 B payload) | 11.7 ms/op | 85.7 ops/s (408 B wire) |
| `PrivateMessage` decrypt (CS3, 256 B payload) | 10.3 ms/op | 97.1 ops/s |

## 4. Harness Failure-Propagation Self-Tests

`scripts/verify_harness_test.py` proves that `scripts/verify.py` never masks failures: an injected failing step returns a non-zero exit code and writes `passed: false` with the exact exit code and 64-hex-character `source_sha256` to `summary.json`.
