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

///|
test "secret tree erases root and ancestor secrets on first message and prunes expired out-of-order window" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let enc_secret = @crypto.deterministic_bytes(suite, b"enc-fs", "root", 32)
  // 4-leaf tree: nodes 0..6, root = 3, leaf 0 = node 0, parent(0) = 1.
  let tree = @secret_tree.SecretTree::new(
    suite,
    enc_secret,
    4U,
    max_forward_distance=4U,
  )
  assert_true(tree.has_root_secret())
  assert_eq(tree.retained_node_count(), 1)

  // Consume generation 0 on leaf 0: root (3), parent (1), and leaf (0) MUST all be erased!
  ignore(tree.next_key_nonce(0U, Application))
  assert_false(tree.has_root_secret())
  assert_false(tree.has_node_secret(3U))
  assert_false(tree.has_node_secret(1U))
  assert_false(tree.has_node_secret(0U))
  // Only disjoint sibling subtrees remain (node 2 for leaf 1, node 5 for leaves 2..3).
  assert_true(tree.has_node_secret(2U))
  assert_true(tree.has_node_secret(5U))
  assert_eq(tree.retained_node_count(), 2)
  assert_eq(tree.out_of_order_count(), 0)
  assert_eq(tree.next_generation(0U, Application), Some(1U))

  // Advance with skipped messages (gen 4, then gen 8) -> sliding window of 4 prunes gen 1..4!
  ignore(tree.key_nonce_for_generation(0U, Application, 4U))
  assert_eq(tree.out_of_order_count(), 3) // gens 1, 2, 3 buffered
  ignore(tree.key_nonce_for_generation(0U, Application, 8U))
  // next_generation = 9, min_keep = 9 - 4 = 5 -> gens 1, 2, 3 MUST be evicted; only 5, 6, 7 remain.
  assert_eq(tree.out_of_order_count(), 3)
  let expired_rejected = try {
    ignore(tree.key_nonce_for_generation(0U, Application, 1U))
    false
  } catch {
    _ => true
  }
  assert_true(expired_rejected)
}
