///|
test "CS1..CS6 crypto basics roundtrip: sign, verify, encrypt, decrypt, AEAD" {
  let suites : Array[@types.CipherSuite] = [
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
    MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448,
    MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448,
  ]
  for suite in suites {
    let sig_len = match suite {
      MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
      | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => 57
      _ => 32
    }
    let seed = @crypto.deterministic_bytes(suite, b"seed-sig", "sig", sig_len)
    let pub_key = @crypto.signature_public_key(suite, seed)
    let sig = @crypto.sign_with_label(suite, seed, "LeafNodeTBS", b"hello mls")
    assert_true(
      @crypto.verify_with_label(
        suite, pub_key, "LeafNodeTBS", b"hello mls", sig,
      ),
    )
    assert_false(
      @crypto.verify_with_label(
        suite, pub_key, "LeafNodeTBS", b"tampered!", sig,
      ),
    )

    let ikm = @crypto.deterministic_bytes(
      suite,
      b"seed-kem",
      "kem",
      suite.kem_secret_len(),
    )
    let (sk, pk) = @crypto.kem_derive_key_pair(suite, ikm)
    assert_eq(@crypto.kem_public_key_from_private(suite, sk), pk)
    let eph = @crypto.deterministic_bytes(
      suite,
      b"seed-eph",
      "eph",
      suite.kem_secret_len(),
    )
    let ct = @crypto.encrypt_with_label(
      suite, pk, "UpdatePathNode", b"ctx", b"secret-payload", eph,
    )
    let pt = @crypto.decrypt_with_label(
      suite,
      sk,
      "UpdatePathNode",
      b"ctx",
      ct.kem_output,
      ct.ciphertext,
    )
    assert_eq(pt, b"secret-payload")

    let aead_key = @crypto.deterministic_bytes(
      suite,
      b"aead-k",
      "k",
      suite.aead_key_len(),
    )
    let aead_nonce = @crypto.deterministic_bytes(suite, b"aead-n", "n", 12)
    let ct_aead = @crypto.aead_seal(suite, aead_key, aead_nonce, b"aad", b"msg")
    assert_eq(
      @crypto.aead_open(suite, aead_key, aead_nonce, b"aad", ct_aead),
      b"msg",
    )
  }
}
