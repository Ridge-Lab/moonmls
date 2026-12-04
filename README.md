# Ridge-Lab/moonmls

**Pure MoonBit IETF MLS (RFC 9420) End-to-End Encrypted Group Messaging Protocol Engine**

`moonmls` is a zero-C, multi-target (`wasm-gc`, `wasm`, `js`, `native`) MoonBit implementation of the IETF Messaging Layer Security standard (**RFC 9420**), delivering asynchronous group key agreement with **O(log N) TreeKEM**, **Forward Secrecy (FS)**, and **Post-Compromise Security (PCS)** across five standard cipher suites (`CS1`, `CS2`, `CS3`, `CS4`, `CS6`).

- **Package**: [`Ridge-Lab/moonmls`](https://mooncakes.io/docs/Ridge-Lab/moonmls) (MIT)
- **Interactive Browser Demo**: [TreeKEM Studio (GitHub Pages)](https://ridge-lab.github.io/moonmls/) — 100% client-side, zero uploads
- **RFC 9420 Interoperability**: **16 / 16** official IETF `mlswg/mls-implementations` test-vector suites passing (`622` vectors verified in default CI profile, `0` failures; including `passive-client-random.json` 200-epoch randomized multi-member trace and `messages.json` 5,100 canonical wire roundtrips)
- **Toolchain**: MoonBit `>= 1.0.0-rc1` (verified on `moonc v1.0.0-rc1+3c0520448`)

---

## Why `moonmls`?

An ecosystem audit of all **4,201** packages indexed on `mooncakes.io` on 2026-12-02 confirmed **zero** RFC 9420 MLS protocol engines existed for MoonBit (see [docs/ECOSYSTEM.md](docs/ECOSYSTEM.md)). Rather than re-implementing low-level cryptographic primitives, `moonmls` builds cleanly on [`cc06b/mooncry`](https://mooncakes.io/docs/cc06b/mooncry) (Apache-2.0) and implements the entire RFC 9420 protocol stack from scratch in idiomatic MoonBit:

- **LBBT Tree Math** (`treemath`): Left-Balanced Binary Tree indexing, `direct_path`, `copath`, `common_ancestor`, power-of-2 normalization (RFC 9420 Appendix C)
- **Strict TLS Wire Codec** (`codec`): Canonical TLS Presentation Language serializer/deserializer enforcing RFC 9420 §2.1.2 minimal QUIC varints (rejects non-minimal encodings and forbidden 8-byte prefixes)
- **CipherSuite Crypto** (`crypto`): `ExpandWithLabel`, `DeriveSecret`, `DeriveTreeSecret`, `RefHash`, `SignWithLabel`/`VerifyWithLabel` (Ed25519, Ed448, strict ASN.1 DER ECDSA P-256), RFC 9180 HPKE `EncryptWithLabel`/`DecryptWithLabel`, AEAD Seal/Open
- **Secret Tree & Forward Secrecy** (`secret_tree` + `ActiveEpochSecrets`): Lazy node derivation with immediate root & parent secret erasure, sliding-window out-of-order decryption with replay rejection, single-use `KeyPackage.init_priv` erasure, and type-level exclusion of epoch root secrets (`encryption_secret`, `epoch_secret`, `joiner_secret`, `welcome_secret`, `confirmation_key`) from live `Group` state (RFC 9420 §9.2, §16.4)
- **Key Schedule & PSK Chain** (`key_schedule`): Epoch secret advancement, External & Resumption PSKs, Confirmed & Interim Transcript Hashes, `MLS-Exporter`, External HPKE key pair derivation (RFC 9420 §8)
- **Message Framing** (`framing`): `PublicMessage` (with `membership_tag`, forbidding Application payloads) and `PrivateMessage` (with `reuse_guard` XOR, zero-padding enforcement, SenderData AEAD) (RFC 9420 §6)
- **Ratchet Tree & TreeKEM** (`tree`): Tree hash, parent-hash validation (§7.9.2), leaf signature verification, `Add`/`Update`/`Remove` with right-half blank truncation, `filtered_direct_path`, `UpdatePath` creation & processing (RFC 9420 §7)
- **Stateful Group Engine** (root `Ridge-Lab/moonmls`): `Group::create`, `generate_key_package` / `verify_key_package`, `Group::join_from_welcome`, `Group::join_external` (§12.4.3.2 External Commit), `propose` / `propose_update` / `stage_proposal`, `commit` / `process_commit` (with atomic state rollback on invalid commits), `encrypt_application` / `decrypt_application`, `export_secret`

---

## Supported Cipher Suites & Scope Boundaries

| ID | RFC 9420 CipherSuite | KEM | AEAD | Hash | Signature | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `0x0001` | `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` | X25519 | AES-128-GCM | SHA-256 | Ed25519 | Supported & IETF verified |
| `0x0002` | `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` | P-256 | AES-128-GCM | SHA-256 | ECDSA-P256 | Supported & IETF verified |
| `0x0003` | `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` | X25519 | ChaCha20-Poly1305 | SHA-256 | Ed25519 | Supported & IETF verified |
| `0x0004` | `MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448` | X448 | AES-256-GCM | SHA-512 | Ed448 | Supported & IETF verified |
| `0x0006` | `MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448` | X448 | ChaCha20-Poly1305 | SHA-512 | Ed448 | Supported & IETF verified |
| `0x0005` | `MLS_256_DHKEMP521_AES256GCM_SHA512_P521` | P-521 | AES-256-GCM | SHA-512 | ECDSA-P521 | Out of scope (`mooncry` lacks P-521) |
| `0x0007` | `MLS_256_DHKEMP384_AES256GCM_SHA384_P384` | P-384 | AES-256-GCM | SHA-384 | ECDSA-P384 | Out of scope (`mooncry` lacks P-384) |

Additional explicit scope boundaries (see [docs/RFC9420_CONFORMANCE.md](docs/RFC9420_CONFORMANCE.md)):
- **Implemented MVP Security Semantics**:
  - Intra-epoch & inter-epoch Forward Secrecy (`ActiveEpochSecrets` excludes all epoch root secrets from `Group`; `SecretTree` erases root/parent/leaf secrets after authenticated message consumption; `KeyPackageBundle.init_priv` is single-use and erased on Welcome join).
  - Post-Compromise Security via TreeKEM `UpdatePath` key rotation and blanked parent key cleanup.
  - Member join key uniqueness & duplicate/replay rejection (RFC 9420 §7.3, §12.1.1, §12.2: unique `encryption_key` across all nodes, unique `signature_key` across all leaves, distinct `init_key`, rejection of duplicate/replayed `KeyPackage`s in the same Commit, across epochs, and after removal).
  - Atomic `Commit`, `stage_proposal`, and `PrivateMessage` transitions: encrypted Commits and Proposals are authenticated read-only before committing any ratchet mutation (so an encrypted Commit missing a referenced Proposal never burns message keys and cleanly succeeds on retry once the Proposal is staged); tampered ciphertexts do not burn ratchet generations.
- **Explicitly Out of Scope / Unimplemented in Current MVP (`0.3.2`)**:
  - CipherSuites `0x0005` (P-521) and `0x0007` (P-384) (`cc06b/mooncry@0.95.0` lacks P-384/P-521 curves).
  - Wall-clock `KeyPackage` lifetime expiration checks (we unconditionally enforce `not_before <= not_after`; host applications must compare against wall-clock time).
  - `X509` certificate chain PKI validation and application-level identity uniqueness policies (e.g., whether one user credential may have multiple devices with distinct keys).
  - `ReInit` migration orchestration, `Branch`, and `Sender::External` external proposal policy hooks (wire codecs are supported; state-machine orchestration is future work).
  - Built-in CSPRNG & hardware side-channel certification: core APIs accept explicit caller-supplied seed/reuse-guard bytes for cross-target determinism; production callers MUST pass CSPRNG entropy.

---

## Installation

Add `Ridge-Lab/moonmls` to your MoonBit project:

```bash
moon update
moon add Ridge-Lab/moonmls
```

Import the root package and types in your `moon.pkg`:

```
import {
  "Ridge-Lab/moonmls",
  "Ridge-Lab/moonmls/types",
}
```

---

## Quick Start (MoonBit)

```moonbit
let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519

// 1. Alice creates a new group (Epoch 0)
let alice = @moonmls.Group::create(suite, b"team-room", b"alice", alice_seed)

// 2. Bob publishes a signed KeyPackage
let bob_kp = @moonmls.generate_key_package(suite, b"bob", bob_seed)

// 3. Alice adds Bob in Epoch 1 and sends him the Welcome
let c1 = alice.commit(
  inline_proposals=[Add(bob_kp.key_package)],
  commit_leaf_seed,
  commit_hpke_seed,
)
let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp)

// 4. End-to-end encrypted messaging (PrivateMessage)
let wire = alice.encrypt_application(b"Hello Bob over RFC 9420!")
let dec = bob.decrypt_application(wire)
assert_eq(dec.plaintext, b"Hello Bob over RFC 9420!")
```

---

## Runnable Examples & Verified Outputs

Run all three cross-backend examples directly with `moon run`:

### 1. Minimal 2-member E2EE (`examples/basic`)

```bash
moon run --target wasm-gc examples/basic
```

Exact output:
```text
MoonMLS basic: epoch=1, members=2, wire=179 bytes
Verified epoch_authenticator=1441b383ffd8a864c4cc6f1311df32ee5255309e32f3dea8481d478e11738aaf
Decrypted 37 bytes from leaf 0 gen 0
```

### 2. Full 5-member Multi-Epoch Lifecycle (`examples/group_lifecycle`)

Demonstrates `Group::create`, `Add` + `Welcome`, out-of-order decryption, replay rejection, `Update` (PCS), `External PSK`, `Remove`, `External Join` (§12.4.3.2), and `MLS-Exporter`:

```bash
moon run --target wasm-gc examples/group_lifecycle
```

Exact output:
```text
MoonMLS lifecycle: CS3 epoch=4, active_members=4, exporter=24b0ff199d5c034d2149bf2b0b9fb7c7
```

### 3. All 5 Supported CipherSuites (`examples/ciphersuites`)

```bash
moon run --target wasm-gc examples/ciphersuites
```

Exact output:
```text
PASS CS1 (X25519/AES128GCM/SHA256/Ed25519): auth=273a7cebc996a7ec...
PASS CS2 (P256/AES128GCM/SHA256/ECDSA-P256): auth=1e8a11eee04fb577...
PASS CS3 (X25519/ChaCha20Poly1305/SHA256/Ed25519): auth=276cbcc7135c00ca...
PASS CS4 (X448/AES256GCM/SHA512/Ed448): auth=387316e907084acd...
PASS CS6 (X448/ChaCha20Poly1305/SHA512/Ed448): auth=a7f959520da006e2...
```

### 4. Normal Join vs. Duplicate/Replayed KeyPackage Rejection (`examples/join_validation`)

```bash
moon run --target wasm-gc examples/join_validation
```

Exact output:
```text
CASE 1 [NORMAL JOIN]   input=Add(bob, kpref=330edf87ac5e2ad3...) -> OK: epoch=1, members=2, bob_leaf=1, init_priv_erased=true
CASE 2 [DUP CROSS-EP]  input=Add(bob, same kpref) -> REJECTED: duplicate or replayed KeyPackage rejected (RFC 9420 §12.1.1 / §12.2) (state unchanged: epoch=1, members=2)
CASE 3 [DUP IN-COMMIT] input=[Add(carol), Add(carol)] -> REJECTED: duplicate or replayed KeyPackage rejected (RFC 9420 §12.1.1 / §12.2) (state unchanged: epoch=1, members=2)
CASE 4 [POST-REMOVE]   input=Remove(bob) then Add(old bob_kp) -> REJECTED: duplicate or replayed KeyPackage rejected (RFC 9420 §12.1.1 / §12.2) (state unchanged: epoch=2, members=1)
```

---

## Node.js CLI & Browser TreeKEM Studio

Build the JS bridge once (`moon build --target js --release`), then run the CLI or local Browser Studio:

```bash
# Interactive RFC 9420 CLI demo (Add, E2EE, PCS Update, External Commit, Exporter)
node scripts/moonmls.mjs demo --suite 1

# Generate a KeyPackage
node scripts/moonmls.mjs keygen --identity alice --suite 3

# Inspect any RFC 9420 MLSMessage wire hex
node scripts/moonmls.mjs inspect <hex>

# Build and serve the zero-upload Browser TreeKEM Studio (http://127.0.0.1:4173/)
npm run web:build
npm run web:serve
```

---

## IETF RFC 9420 Conformance & Verification

Every verification check is reproducible through a single entry point (`scripts/verify.py`):

```bash
# Quick profile: fmt, check --target all, unit/FS/security tests, 4 examples, CLI, 16 fault-injection tests, web build & Studio tests
python scripts/verify.py --profile quick --targets js wasm wasm-gc

# Full profile: adds all 16 official IETF RFC 9420 test-vector suites (auto-fetched at pinned SHA) + benchmarks + moon package check
python scripts/verify.py --profile full --targets js wasm wasm-gc --fetch-ietf
```

### Official IETF Test-Vector Summary (`mlswg/mls-implementations` @ `66e31c5155`)

| Suite | Passed | Failed | Skipped (CS5/7) | Coverage |
| --- | ---: | ---: | ---: | --- |
| `tree-math.json` | 10 | 0 | 0 | LBBT math for tree sizes 1..255 |
| `deserialization.json` | 14 | 0 | 0 | Minimal QUIC varint & rejection rules |
| `crypto-basics.json` | 5 | 0 | 2 | RefHash, ExpandWithLabel, DeriveSecret, DeriveTreeSecret, Sign/Encrypt |
| `secret-tree.json` | 15 | 0 | 6 | Handshake/Application ratchets & sender_data keys |
| `key-schedule.json` | 5 | 0 | 2 | Multi-epoch Key Schedule & Exporter |
| `psk_secret.json` | 55 | 0 | 22 | PSK secret extraction & chaining |
| `transcript-hashes.json` | 5 | 0 | 2 | Confirmed & Interim Transcript Hashes |
| `message-protection.json` | 5 | 0 | 2 | PublicMessage & PrivateMessage protection/unprotection |
| `welcome.json` | 5 | 0 | 2 | Welcome decrypt & GroupInfo verification |
| `tree-operations.json` | 5 | 0 | 0 | Add / Update / Remove tree mutations |
| `tree-validation.json` | 70 | 0 | 28 | Resolution, tree hashes, parent hashes, leaf signatures |
| `treekem.json` | 22 *(55 full)* | 0 | 22 | UpdatePath creation & processing across tree topologies |
| `messages.json` | 300 | 0 | 0 | 5,100 canonical wire struct roundtrips (all 17 types) |
| `passive-client-welcome.json` | 40 | 0 | 16 | End-to-end passive Welcome joins (with & without PSK) |
| `passive-client-handling-commit.json` | 65 | 0 | 26 | End-to-end passive Commit processing (Proposals, UpdatePath, External) |
| `passive-client-random.json` | 1 | 0 | 0 | **200 consecutive randomized multi-member epochs** |
| **Total (16 / 16 suites)** | **622** | **0** | **130** | **100% pass rate on all supported suites** |

---

## Documentation Index

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Package dependency DAG, module boundaries, and cryptographic state machine
- [docs/API.md](docs/API.md) — Complete MoonBit & JS bridge API reference
- [docs/RFC9420_CONFORMANCE.md](docs/RFC9420_CONFORMANCE.md) — Section-by-section RFC 9420 compliance matrix & scope boundaries
- [docs/VALIDATION.md](docs/VALIDATION.md) — IETF test vectors, real bug discovered via vectors, 12 adversarial fault-injection tests, and O(log N) benchmarks
- [docs/ECOSYSTEM.md](docs/ECOSYSTEM.md) — Dated `mooncakes.io` catalog audit (4,201 modules) & positioning vs existing crypto libraries
- [THIRD_PARTY.md](THIRD_PARTY.md) — Dependency licenses, bundled notices, and development disclosure
- [CONTRIBUTING.md](CONTRIBUTING.md) & [CHANGELOG.md](CHANGELOG.md)

## License

Licensed under the [MIT License](LICENSE). Third-party dependency notices are documented in [THIRD_PARTY.md](THIRD_PARTY.md).
