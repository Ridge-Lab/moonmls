///|
/// RFC 9420 §10 KeyPackage generation, validation, and reference hashing.

///|
/// A newly generated KeyPackage together with its corresponding private keys.
/// Per RFC 9420 §16.4, `init_priv` is single-use and automatically erased by
/// `Group::join_from_welcome` once consumed.
pub(all) struct KeyPackageBundle {
  key_package : @types.KeyPackage
  mut init_priv : Bytes
  encryption_priv : Bytes
  signature_priv : Bytes
}

///|
/// Return `true` if `init_priv` has already been consumed and erased.
pub fn KeyPackageBundle::is_init_priv_erased(self : KeyPackageBundle) -> Bool {
  self.init_priv.length() == 0
}

///|
/// Clone a `KeyPackageBundle` (useful in tests simulating a pre-erasure compromise).
pub fn KeyPackageBundle::copy(self : KeyPackageBundle) -> KeyPackageBundle {
  {
    key_package: self.key_package,
    init_priv: self.init_priv,
    encryption_priv: self.encryption_priv,
    signature_priv: self.signature_priv,
  }
}

///|
fn sig_seed_len(suite : @types.CipherSuite) -> Int32 {
  match suite {
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => 57
    _ => 32
  }
}

///|
/// Generate a fresh, signed RFC 9420 §10 KeyPackage and its private key bundle.
/// `seed` should be 32+ bytes of CSPRNG entropy in production (deterministic for tests).
pub fn generate_key_package(
  suite : @types.CipherSuite,
  identity : Bytes,
  seed : Bytes,
  not_before~ : UInt64 = 0UL,
  not_after~ : UInt64 = 4102444800UL,
  extensions~ : Array[@types.Extension] = [],
) -> KeyPackageBundle raise @types.MlsError {
  if seed.length() < 16 {
    raise @types.MlsError("key package seed must be at least 16 bytes")
  }
  let sig_priv = @crypto.deterministic_bytes(
    suite,
    seed,
    "kp-sig",
    sig_seed_len(suite),
  )
  let sig_pub = @crypto.signature_public_key(suite, sig_priv)
  let enc_ikm = @crypto.deterministic_bytes(
    suite,
    seed,
    "kp-enc",
    suite.kem_secret_len(),
  )
  let (enc_priv, enc_pub) = @crypto.kem_derive_key_pair(suite, enc_ikm)
  let init_ikm = @crypto.deterministic_bytes(
    suite,
    seed,
    "kp-init",
    suite.kem_secret_len(),
  )
  let (init_priv, init_pub) = @crypto.kem_derive_key_pair(suite, init_ikm)

  let unsigned_leaf : @types.LeafNode = {
    encryption_key: enc_pub,
    signature_key: sig_pub,
    credential: Basic(identity),
    capabilities: @types.Capabilities::default_for(suite),
    leaf_node_source: KeyPackage({ not_before, not_after, }),
    extensions: [],
    signature: b"",
  }
  let leaf_tbs = @codec.encode_leaf_node_tbs(unsigned_leaf, None, None)
  let leaf_sig = @crypto.sign_with_label(
    suite, sig_priv, "LeafNodeTBS", leaf_tbs,
  )
  let leaf_node : @types.LeafNode = { ..unsigned_leaf, signature: leaf_sig, }

  let unsigned_kp : @types.KeyPackage = {
    version: @types.PROTOCOL_VERSION_MLS10,
    cipher_suite: suite.to_u16(),
    init_key: init_pub,
    leaf_node,
    extensions,
    signature: b"",
  }
  let kp_tbs = @codec.encode_key_package_tbs(unsigned_kp)
  let kp_sig = @crypto.sign_with_label(suite, sig_priv, "KeyPackageTBS", kp_tbs)
  let key_package : @types.KeyPackage = { ..unsigned_kp, signature: kp_sig, }
  {
    key_package,
    init_priv,
    encryption_priv: enc_priv,
    signature_priv: sig_priv,
  }
}

///|
/// RFC 9420 §10.1 Validate a KeyPackage's version, ciphersuite, key distinctness,
/// LeafNode signature, and KeyPackage signature.
pub fn verify_key_package(
  suite : @types.CipherSuite,
  kp : @types.KeyPackage,
) -> Unit raise @types.MlsError {
  if kp.version != @types.PROTOCOL_VERSION_MLS10 {
    raise @types.MlsError("unsupported KeyPackage protocol version")
  }
  if kp.cipher_suite != suite.to_u16() {
    raise @types.MlsError("KeyPackage cipher suite mismatch")
  }
  if @crypto.constant_time_eq(kp.init_key, kp.leaf_node.encryption_key) {
    raise @types.MlsError(
      "KeyPackage init_key must be distinct from leaf encryption_key (RFC 9420 §10.1)",
    )
  }
  match kp.leaf_node.leaf_node_source {
    KeyPackage(lt) =>
      if lt.not_before > lt.not_after {
        raise @types.MlsError(
          "KeyPackage lifetime not_before exceeds not_after (RFC 9420 §7.3)",
        )
      }
    _ =>
      raise @types.MlsError(
        "KeyPackage leaf_node_source must be key_package (1)",
      )
  }
  @tree.verify_leaf_signature(suite, kp.leaf_node, None, None)
  let kp_tbs = @codec.encode_key_package_tbs(kp)
  if !@crypto.verify_with_label(
      suite,
      kp.leaf_node.signature_key,
      "KeyPackageTBS",
      kp_tbs,
      kp.signature,
    ) {
    raise @types.MlsError("KeyPackage signature verification failed")
  }
}

///|
/// RFC 9420 §5.2 KeyPackageRef = RefHash("MLS 1.0 KeyPackage Reference", encode(KeyPackage)).
pub fn key_package_ref(
  suite : @types.CipherSuite,
  kp : @types.KeyPackage,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  @codec.encode_key_package(w, kp)
  @crypto.ref_hash(suite, "MLS 1.0 KeyPackage Reference", w.to_bytes())
}

///|
/// RFC 9420 §5.2 ProposalRef = RefHash("MLS 1.0 Proposal Reference", encode(AuthenticatedContent)).
pub fn proposal_ref(
  suite : @types.CipherSuite,
  ac : @types.AuthenticatedContent,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  @codec.encode_authenticated_content(w, ac)
  @crypto.ref_hash(suite, "MLS 1.0 Proposal Reference", w.to_bytes())
}

///|
/// Encode a KeyPackage inside an RFC 9420 MLSMessage envelope.
pub fn KeyPackageBundle::encode_message(
  self : KeyPackageBundle,
) -> Bytes raise @types.MlsError {
  @codec.encode_mls_message(@types.MLSMessage::KeyPackage(self.key_package))
}
