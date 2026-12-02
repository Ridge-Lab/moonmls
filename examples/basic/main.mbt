///|
/// Minimal 2-member RFC 9420 MLS end-to-end encrypted messaging example.
fn main {
  try {
    let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    let alice = @moonmls.Group::create(
      suite, b"moonmls-basic", b"alice", b"alice-seed-00001",
    )
    let bob_bundle = @moonmls.generate_key_package(
      suite, b"bob", b"bob-seed-0000002",
    )
    let commit_res = alice.commit(
      inline_proposals=[Add(bob_bundle.key_package)],
      b"commit-seed-0001",
      b"hpke-seed-000001",
    )
    let welcome = match commit_res.welcome {
      Some(w) => w
      None => abort("expected Welcome message")
    }
    let bob = @moonmls.Group::join_from_welcome(welcome, bob_bundle)
    assert_eq(alice.epoch_authenticator(), bob.epoch_authenticator())

    let wire = @codec.encode_mls_message(
      alice.encrypt_application(
        b"Hello Bob, protected by RFC 9420 MLS!",
        reuse_guard=b"\x10\x20\x30\x40",
      ),
    )
    let decrypted = bob.decrypt_application(@codec.decode_mls_message(wire))
    println(
      "MoonMLS basic: epoch=\{alice.epoch()}, members=\{alice.member_count()}, wire=\{wire.length()} bytes",
    )
    println(
      "Verified epoch_authenticator=\{@codec.hex_encode(alice.epoch_authenticator())}",
    )
    println(
      "Decrypted \{decrypted.plaintext.length()} bytes from leaf \{decrypted.sender_leaf} gen \{decrypted.generation}",
    )
  } catch {
    error => abort((error : Error).to_string())
  }
}
