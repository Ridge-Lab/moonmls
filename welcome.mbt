///|
/// RFC 9420 §12.4.3.1 Welcome decryption and GroupInfo verification.

///|
pub struct DecryptedWelcome {
  group_secrets : @types.GroupSecrets
  group_info : @types.GroupInfo
  psk_secret : Bytes
}

///|
/// Decrypt a Welcome message using the joiner's KeyPackage, `init_priv`, and
/// a lookup callback for any referenced PreSharedKeyIDs.
pub fn decrypt_welcome(
  suite : @types.CipherSuite,
  welcome : @types.Welcome,
  kp : @types.KeyPackage,
  init_priv : Bytes,
  lookup_psk : (@types.PreSharedKeyID) -> Bytes raise @types.MlsError,
) -> DecryptedWelcome raise @types.MlsError {
  if welcome.cipher_suite != suite.to_u16() {
    raise @types.MlsError("Welcome cipher suite mismatch")
  }
  let my_ref = key_package_ref(suite, kp)
  let mut matched : @types.EncryptedGroupSecrets? = None
  for entry in welcome.secrets {
    if @crypto.constant_time_eq(entry.new_member, my_ref) {
      matched = Some(entry)
      break
    }
  }
  let egs = match matched {
    Some(e) => e
    None =>
      raise @types.MlsError(
        "Welcome contains no EncryptedGroupSecrets for this KeyPackage",
      )
  }
  let gs_bytes = @crypto.decrypt_with_label(
    suite,
    init_priv,
    "Welcome",
    welcome.encrypted_group_info,
    egs.encrypted_group_secrets.kem_output,
    egs.encrypted_group_secrets.ciphertext,
  )
  let group_secrets = @codec.decode_group_secrets(gs_bytes)
  let resolved_psks : Array[(@types.PreSharedKeyID, Bytes)] = []
  for psk_id in group_secrets.psks {
    resolved_psks.push((psk_id, lookup_psk(psk_id)))
  }
  let psk_secret = @key_schedule.compute_psk_secret(suite, resolved_psks)
  let member_secret = @crypto.hkdf_extract(
    suite,
    group_secrets.joiner_secret,
    psk_secret,
  )
  let welcome_secret = @crypto.derive_secret(suite, member_secret, "welcome")
  let (w_key, w_nonce) = @key_schedule.welcome_key_nonce(suite, welcome_secret)
  let gi_bytes = @crypto.aead_open(
    suite,
    w_key,
    w_nonce,
    b"",
    welcome.encrypted_group_info,
  )
  let r = @codec.Reader::new(gi_bytes)
  let group_info = @codec.decode_group_info(r)
  r.ensure_eof()
  { group_secrets, group_info, psk_secret, }
}

///|
/// Verify GroupInfo signature (using `signer_pub`) and confirmation_tag against
/// the derived EpochSecrets. Returns the verified `EpochSecrets`.
pub fn verify_group_info(
  suite : @types.CipherSuite,
  group_info : @types.GroupInfo,
  signer_pub : Bytes,
  joiner_secret : Bytes,
  psk_secret : Bytes,
) -> @key_schedule.EpochSecrets raise @types.MlsError {
  let gi_tbs = @codec.encode_group_info_tbs(group_info)
  if !@crypto.verify_with_label(
      suite,
      signer_pub,
      "GroupInfoTBS",
      gi_tbs,
      group_info.signature,
    ) {
    raise @types.MlsError("GroupInfo signature verification failed")
  }
  let ctx_bytes = @codec.encode_group_context_bytes(group_info.group_context)
  let secrets = @key_schedule.EpochSecrets::from_joiner_secret(
    suite, joiner_secret, psk_secret, ctx_bytes,
  )
  let expected_tag = @key_schedule.compute_confirmation_tag(
    suite,
    secrets.confirmation_key,
    group_info.group_context.confirmed_transcript_hash,
  )
  if !@crypto.constant_time_eq(expected_tag, group_info.confirmation_tag) {
    raise @types.MlsError("GroupInfo confirmation_tag verification failed")
  }
  secrets
}

///|
/// Extract an embedded `ratchet_tree` extension (ExtensionType = 2) if present.
pub fn extract_ratchet_tree_extension(
  extensions : Array[@types.Extension],
) -> @tree.RatchetTree? raise @types.MlsError {
  for ext in extensions {
    if ext.extension_type == @types.EXT_RATCHET_TREE {
      return Some(@tree.RatchetTree::decode(ext.extension_data))
    }
  }
  None
}
