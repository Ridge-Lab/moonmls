///|
test "secret tree supports out-of-order decryption and enforces forward secrecy against replay" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let enc_secret = @crypto.deterministic_bytes(suite, b"enc", "root", 32)
  let sender_tree = @secret_tree.SecretTree::new(suite, enc_secret, 4U)
  let recv_tree = @secret_tree.SecretTree::new(suite, enc_secret, 4U)

  let g0 = sender_tree.next_key_nonce(2U, Application)
  let g1 = sender_tree.next_key_nonce(2U, Application)
  let g2 = sender_tree.next_key_nonce(2U, Application)
  assert_eq(g0.generation, 0U)
  assert_eq(g1.generation, 1U)
  assert_eq(g2.generation, 2U)

  // Receive out of order: gen 2, then gen 0, then gen 1
  assert_eq(recv_tree.key_nonce_for_generation(2U, Application, 2U), g2)
  assert_eq(recv_tree.key_nonce_for_generation(2U, Application, 0U), g0)
  assert_eq(recv_tree.key_nonce_for_generation(2U, Application, 1U), g1)

  // Replaying any consumed generation MUST fail (forward secrecy).
  let replayed = try {
    ignore(recv_tree.key_nonce_for_generation(2U, Application, 0U))
    false
  } catch {
    _ => true
  }
  assert_true(replayed)

  // Handshake and application ratchets are independent.
  let hs0 = sender_tree.next_key_nonce(2U, Proposal)
  assert_eq(hs0.generation, 0U)
  assert_eq(recv_tree.key_nonce_for_generation(2U, Proposal, 0U), hs0)
}
