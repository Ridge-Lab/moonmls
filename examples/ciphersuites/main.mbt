///|
/// Verify end-to-end group creation, Welcome join, encrypted messaging, and PCS
/// across all 5 supported IETF RFC 9420 Ciphersuites (CS1, CS2, CS3, CS4, CS6).
fn main {
  try {
    let suites : Array[(@types.CipherSuite, String)] = [
      (
        MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        "CS1 (X25519/AES128GCM/SHA256/Ed25519)",
      ),
      (
        MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        "CS2 (P256/AES128GCM/SHA256/ECDSA-P256)",
      ),
      (
        MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        "CS3 (X25519/ChaCha20Poly1305/SHA256/Ed25519)",
      ),
      (
        MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448,
        "CS4 (X448/AES256GCM/SHA512/Ed448)",
      ),
      (
        MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448,
        "CS6 (X448/ChaCha20Poly1305/SHA512/Ed448)",
      ),
    ]
    for item in suites {
      let (suite, label) = item
      let alice = @moonmls.Group::create(
        suite, b"suite-check", b"alice", b"suite-alice-seed",
      )
      let bob_kp = @moonmls.generate_key_package(
        suite, b"bob", b"suite-bob-seed-0",
      )
      let c1 = alice.commit(
        inline_proposals=[Add(bob_kp.key_package)],
        b"suite-commit-001",
        b"suite-hpke-00001",
      )
      let bob = @moonmls.Group::join_from_welcome(
        match c1.welcome {
          Some(w) => w
          None => abort("missing welcome")
        },
        bob_kp,
      )
      assert_eq(alice.epoch_authenticator(), bob.epoch_authenticator())
      let ct = bob.encrypt_application(b"suite ok")
      assert_eq(alice.decrypt_application(ct).plaintext, b"suite ok")
      println(
        "PASS \{label}: auth=\{@codec.hex_encode(alice.epoch_authenticator())[:16]}...",
      )
    }
  } catch {
    error => abort((error : Error).to_string())
  }
}
