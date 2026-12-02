///|
test "key schedule advances deterministically across epochs with PSK and exporter" {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let init0 = @crypto.deterministic_bytes(suite, b"init0", "init", 32)
  let commit0 = @crypto.deterministic_bytes(suite, b"commit0", "commit", 32)
  let psk_id : @types.PreSharedKeyID = {
    psk: External(b"external-psk-1"),
    psk_nonce: @crypto.deterministic_bytes(suite, b"nonce", "psk", 32),
  }
  let psk_val = @crypto.deterministic_bytes(suite, b"psk-val", "psk", 32)
  let psk_secret = @key_schedule.compute_psk_secret(suite, [(psk_id, psk_val)])
  let ctx : @types.GroupContext = {
    version: @types.PROTOCOL_VERSION_MLS10,
    cipher_suite: suite.to_u16(),
    group_id: b"group-alpha",
    epoch: 1UL,
    tree_hash: @crypto.zeros(32),
    confirmed_transcript_hash: @crypto.zeros(32),
    extensions: [],
  }
  let ctx_bytes = @codec.encode_group_context_bytes(ctx)
  let ep = @key_schedule.EpochSecrets::advance(
    suite, init0, commit0, psk_secret, ctx_bytes,
  )
  let ep_joiner = @key_schedule.EpochSecrets::from_joiner_secret(
    suite,
    ep.joiner_secret,
    psk_secret,
    ctx_bytes,
  )
  assert_eq(ep, ep_joiner)
  let exp1 = ep.export_secret("app-key", b"session-42", 32)
  let exp2 = ep_joiner.export_secret("app-key", b"session-42", 32)
  assert_eq(exp1, exp2)
  assert_eq(exp1.length(), 32)
  let (_, ext_pub) = ep.external_key_pair()
  assert_eq(ext_pub.length(), 32)
}
