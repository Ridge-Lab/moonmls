///|
/// RFC 9420 §5 CipherSuite cryptographic operations built on cc06b/mooncry.
/// Supports CS1, CS2, CS3, CS4, and CS6 across native, wasm, wasm-gc, and js.

///|
pub fn hpke_suite(suite : @types.CipherSuite) -> @mooncry.HpkeSuite {
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 =>
      @mooncry.hpke_x25519_hkdf_sha256_aes128gcm
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256 =>
      @mooncry.hpke_p256_hkdf_sha256_aes128gcm
    MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 =>
      @mooncry.hpke_x25519_hkdf_sha256_chacha20poly1305
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 =>
      @mooncry.hpke_x448_hkdf_sha512_aes256gcm
    MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 =>
      @mooncry.hpke_x448_hkdf_sha512_chacha20poly1305
  }
}

///|
/// Constant-time byte equality comparison.
pub fn constant_time_eq(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i = 0; i < a.length(); i = i + 1 {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
/// Bytewise XOR of two equal-length byte strings.
pub fn xor_bytes(a : Bytes, b : Bytes) -> Bytes raise @types.MlsError {
  if a.length() != b.length() {
    raise @types.MlsError("xor_bytes length mismatch")
  }
  Bytes::from_array(
    Array::makei(a.length(), i => (a[i].to_int() ^ b[i].to_int()).to_byte())[:],
  )
}

///|
/// Zero byte vector of length `n`.
pub fn zeros(n : Int32) -> Bytes {
  Bytes::from_array(Array::make(n, b'\x00')[:])
}

///|
/// Concatenate two byte strings.
pub fn concat(a : Bytes, b : Bytes) -> Bytes {
  let out = Array::make(a.length() + b.length(), b'\x00')
  for i = 0; i < a.length(); i = i + 1 {
    out[i] = a[i]
  }
  for i = 0; i < b.length(); i = i + 1 {
    out[a.length() + i] = b[i]
  }
  Bytes::from_array(out[:])
}

///|
/// Slice `data[start..start+len]`.
pub fn slice_bytes(
  data : Bytes,
  start : Int32,
  len : Int32,
) -> Bytes raise @types.MlsError {
  if start < 0 || len < 0 || start + len > data.length() {
    raise @types.MlsError("slice_bytes out of bounds")
  }
  Bytes::from_array(Array::makei(len, i => data[start + i])[:])
}

///|
/// Hash(data) using the ciphersuite's hash algorithm (SHA-256 or SHA-512).
pub fn hash(suite : @types.CipherSuite, data : Bytes) -> Bytes {
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMP256_AES128GCM_SHA256_P256
    | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 =>
      @mooncry.sha256(data)
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => @mooncry.sha512(data)
  }
}

///|
/// MAC(key, data) using HMAC-SHA256 or HMAC-SHA512.
pub fn mac(suite : @types.CipherSuite, key : Bytes, data : Bytes) -> Bytes {
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMP256_AES128GCM_SHA256_P256
    | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 =>
      @mooncry.hmac_sha256(key, data)
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 =>
      @mooncry.hmac_sha512(key, data)
  }
}

///|
pub fn verify_mac(
  suite : @types.CipherSuite,
  key : Bytes,
  data : Bytes,
  tag : Bytes,
) -> Bool {
  constant_time_eq(mac(suite, key, data), tag)
}

///|
/// RFC 5869 HKDF-Extract(salt, ikm). Empty salt defaults to Nh zero bytes.
pub fn hkdf_extract(
  suite : @types.CipherSuite,
  salt : Bytes,
  ikm : Bytes,
) -> Bytes {
  let effective_salt = if salt.length() == 0 {
    zeros(suite.hash_len())
  } else {
    salt
  }
  mac(suite, effective_salt, ikm)
}

///|
/// RFC 5869 HKDF-Expand(prk, info, length).
pub fn hkdf_expand(
  suite : @types.CipherSuite,
  prk : Bytes,
  info : Bytes,
  length : Int32,
) -> Bytes raise @types.MlsError {
  let nh = suite.hash_len()
  if length < 0 || length > 255 * nh {
    raise @types.MlsError("HKDF-Expand length out of range: \{length}")
  }
  if length == 0 {
    return b""
  }
  let n = (length + nh - 1) / nh
  let out : Array[Byte] = []
  let mut t = b""
  for i = 1; i <= n; i = i + 1 {
    let w = @codec.Writer::new()
    w.write_raw(t)
    w.write_raw(info)
    w.write_u8(i.to_byte())
    t = mac(suite, prk, w.to_bytes())
    for j = 0; j < t.length() && out.length() < length; j = j + 1 {
      out.push(t[j])
    }
  }
  Bytes::from_array(out[:])
}

///|
/// RFC 9420 §8 ExpandWithLabel(Secret, Label, Context, Length).
pub fn expand_with_label(
  suite : @types.CipherSuite,
  secret : Bytes,
  label : String,
  context : Bytes,
  length : Int32,
) -> Bytes raise @types.MlsError {
  if length < 0 || length > 65535 {
    raise @types.MlsError("ExpandWithLabel length out of u16 range: \{length}")
  }
  let w = @codec.Writer::new()
  w.write_u16(length.reinterpret_as_uint())
  w.write_vlbytes(@codec.ascii_bytes("MLS 1.0 " + label))
  w.write_vlbytes(context)
  hkdf_expand(suite, secret, w.to_bytes(), length)
}

///|
/// RFC 9420 §8 DeriveSecret(Secret, Label) = ExpandWithLabel(Secret, Label, "", Nh).
pub fn derive_secret(
  suite : @types.CipherSuite,
  secret : Bytes,
  label : String,
) -> Bytes raise @types.MlsError {
  expand_with_label(suite, secret, label, b"", suite.hash_len())
}

///|
/// RFC 9420 §9.1 DeriveTreeSecret(Secret, Label, Generation, Length).
pub fn derive_tree_secret(
  suite : @types.CipherSuite,
  secret : Bytes,
  label : String,
  generation : UInt32,
  length : Int32,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  w.write_u32(generation)
  expand_with_label(suite, secret, label, w.to_bytes(), length)
}

///|
/// RFC 9420 §5.2 RefHash(label, value).
pub fn ref_hash(
  suite : @types.CipherSuite,
  label : String,
  value : Bytes,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  w.write_vlbytes(@codec.ascii_bytes(label))
  w.write_vlbytes(value)
  hash(suite, w.to_bytes())
}

///|
/// RFC 9420 §5.1.2 SignContent encoding for SignWithLabel / VerifyWithLabel.
fn encode_sign_content(
  label : String,
  content : Bytes,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  w.write_vlbytes(@codec.ascii_bytes("MLS 1.0 " + label))
  w.write_vlbytes(content)
  w.to_bytes()
}

///|
/// Derive the signature public key corresponding to a signature private key.
pub fn signature_public_key(
  suite : @types.CipherSuite,
  priv_key : Bytes,
) -> Bytes raise @types.MlsError {
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
      let seed = if priv_key.length() == 64 {
        slice_bytes(priv_key, 0, 32)
      } else if priv_key.length() == 32 {
        priv_key
      } else {
        raise @types.MlsError("Ed25519 private key must be 32 or 64 bytes")
      }
      @mooncry.ed25519_public_key(seed)
    }
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => {
      if priv_key.length() != 32 {
        raise @types.MlsError("P-256 private key must be 32 bytes")
      }
      @mooncry.ecdsa_p256_public_key(priv_key)
    }
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => {
      let seed = if priv_key.length() == 114 {
        slice_bytes(priv_key, 0, 57)
      } else if priv_key.length() == 57 {
        priv_key
      } else {
        raise @types.MlsError("Ed448 private key must be 57 or 114 bytes")
      }
      @mooncry.ed448_public_key(seed)
    }
  }
}

///|
/// RFC 9420 §5.1.2 SignWithLabel(SignKey, Label, Content).
pub fn sign_with_label(
  suite : @types.CipherSuite,
  priv_key : Bytes,
  label : String,
  content : Bytes,
) -> Bytes raise @types.MlsError {
  let msg = encode_sign_content(label, content)
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
      let seed = if priv_key.length() == 64 {
        slice_bytes(priv_key, 0, 32)
      } else if priv_key.length() == 32 {
        priv_key
      } else {
        raise @types.MlsError("Ed25519 private key must be 32 or 64 bytes")
      }
      @mooncry.ed25519_sign(seed, msg)
    }
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => {
      if priv_key.length() != 32 {
        raise @types.MlsError("P-256 private key must be 32 bytes")
      }
      let raw = @mooncry.ecdsa_p256_sign(priv_key, msg)
      ecdsa_raw64_to_der(raw)
    }
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => {
      let seed = if priv_key.length() == 114 {
        slice_bytes(priv_key, 0, 57)
      } else if priv_key.length() == 57 {
        priv_key
      } else {
        raise @types.MlsError("Ed448 private key must be 57 or 114 bytes")
      }
      @mooncry.ed448_sign(seed, msg)
    }
  }
}

///|
/// RFC 9420 §5.1.2 VerifyWithLabel(VerifKey, Label, Content, Signature).
pub fn verify_with_label(
  suite : @types.CipherSuite,
  pub_key : Bytes,
  label : String,
  content : Bytes,
  signature : Bytes,
) -> Bool raise @types.MlsError {
  let msg = encode_sign_content(label, content)
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
      if pub_key.length() != 32 || signature.length() != 64 {
        return false
      }
      @mooncry.ed25519_verify(pub_key, msg, signature)
    }
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => {
      if pub_key.length() != 65 {
        return false
      }
      let raw = ecdsa_der_to_raw64(signature) catch { _ => return false }
      @mooncry.ecdsa_p256_verify(pub_key, msg, raw)
    }
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => {
      if pub_key.length() != 57 || signature.length() != 114 {
        return false
      }
      @mooncry.ed448_verify(pub_key, msg, signature)
    }
  }
}

///|
/// RFC 9180 KEM.DeriveKeyPair(ikm) -> (private_key, public_key).
pub fn kem_derive_key_pair(
  suite : @types.CipherSuite,
  ikm : Bytes,
) -> (Bytes, Bytes) {
  let kp = @mooncry.hpke_derive_key_pair(hpke_suite(suite), ikm)
  (kp.sk, kp.pk)
}

///|
/// Compute the HPKE KEM public key corresponding to a raw private key.
pub fn kem_public_key_from_private(
  suite : @types.CipherSuite,
  sk : Bytes,
) -> Bytes raise @types.MlsError {
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
      if sk.length() != 32 {
        raise @types.MlsError("X25519 private key must be 32 bytes")
      }
      @mooncry.x25519_public_key(sk)
    }
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => {
      if sk.length() != 32 {
        raise @types.MlsError("P-256 KEM private key must be 32 bytes")
      }
      @mooncry.ecdsa_p256_public_key(sk)
    }
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => {
      if sk.length() != 56 {
        raise @types.MlsError("X448 private key must be 56 bytes")
      }
      @mooncry.x448_public_key(sk)
    }
  }
}

///|
fn encode_encrypt_context(
  label : String,
  context : Bytes,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  w.write_vlbytes(@codec.ascii_bytes("MLS 1.0 " + label))
  w.write_vlbytes(context)
  w.to_bytes()
}

///|
/// RFC 9420 §5.1.3 EncryptWithLabel(PublicKey, Label, Context, Plaintext).
/// Takes explicit ephemeral `ikm_e` for deterministic/reproducible encryption.
pub fn encrypt_with_label(
  suite : @types.CipherSuite,
  pub_key : Bytes,
  label : String,
  context : Bytes,
  plaintext : Bytes,
  ikm_e : Bytes,
) -> @types.HPKECiphertext raise @types.MlsError {
  let info = encode_encrypt_context(label, context)
  match
    @mooncry.hpke_setup_s_or(
      hpke_suite(suite),
      0,
      pub_key,
      ikm_e,
      info,
      b"",
      b"",
      b"",
    ) {
    Err(msg) => raise @types.MlsError("EncryptWithLabel setup failed: " + msg)
    Ok((kem_output, ctx)) => {
      let ciphertext = @mooncry.hpke_seal(ctx, b"", plaintext)
      { kem_output, ciphertext, }
    }
  }
}

///|
/// RFC 9420 §5.1.3 DecryptWithLabel(PrivateKey, Label, Context, KemOutput, Ciphertext).
pub fn decrypt_with_label(
  suite : @types.CipherSuite,
  priv_key : Bytes,
  label : String,
  context : Bytes,
  kem_output : Bytes,
  ciphertext : Bytes,
) -> Bytes raise @types.MlsError {
  let pub_key = kem_public_key_from_private(suite, priv_key)
  let info = encode_encrypt_context(label, context)
  match
    @mooncry.hpke_setup_r_or(
      hpke_suite(suite),
      0,
      priv_key,
      pub_key,
      kem_output,
      info,
      b"",
      b"",
      b"",
    ) {
    Err(msg) => raise @types.MlsError("DecryptWithLabel setup failed: " + msg)
    Ok(ctx) =>
      match @mooncry.hpke_open(ctx, b"", ciphertext) {
        Err(msg) =>
          raise @types.MlsError("DecryptWithLabel open failed: " + msg)
        Ok(pt) => pt
      }
  }
}

///|
/// HPKE Export for ExternalInit (RFC 9420 §12.1.8.1).
pub fn hpke_export_base_s(
  suite : @types.CipherSuite,
  pub_key : Bytes,
  ikm_e : Bytes,
  exporter_context : Bytes,
  len : Int32,
) -> (Bytes, Bytes) raise @types.MlsError {
  match
    @mooncry.hpke_setup_s_or(
      hpke_suite(suite),
      0,
      pub_key,
      ikm_e,
      b"",
      b"",
      b"",
      b"",
    ) {
    Err(msg) => raise @types.MlsError("HPKE export sender setup failed: " + msg)
    Ok((kem_output, ctx)) =>
      (kem_output, @mooncry.hpke_export(ctx, exporter_context, len))
  }
}

///|
pub fn hpke_export_base_r(
  suite : @types.CipherSuite,
  priv_key : Bytes,
  kem_output : Bytes,
  exporter_context : Bytes,
  len : Int32,
) -> Bytes raise @types.MlsError {
  let pub_key = kem_public_key_from_private(suite, priv_key)
  match
    @mooncry.hpke_setup_r_or(
      hpke_suite(suite),
      0,
      priv_key,
      pub_key,
      kem_output,
      b"",
      b"",
      b"",
      b"",
    ) {
    Err(msg) =>
      raise @types.MlsError("HPKE export receiver setup failed: " + msg)
    Ok(ctx) => @mooncry.hpke_export(ctx, exporter_context, len)
  }
}

///|
/// AEAD Seal (ciphertext || 16-byte tag) for PrivateMessage and Welcome.
pub fn aead_seal(
  suite : @types.CipherSuite,
  key : Bytes,
  nonce : Bytes,
  aad : Bytes,
  plaintext : Bytes,
) -> Bytes raise @types.MlsError {
  if key.length() != suite.aead_key_len() {
    raise @types.MlsError("invalid AEAD key length")
  }
  if nonce.length() != suite.aead_nonce_len() {
    raise @types.MlsError("invalid AEAD nonce length")
  }
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMP256_AES128GCM_SHA256_P256
    | MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 => {
      let res = @mooncry.aes_gcm_encrypt(plaintext, key, nonce, aad)
      concat(res.ct, res.tag)
    }
    MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 =>
      @mooncry.chacha20_poly1305_encrypt(key, nonce, aad, plaintext)
  }
}

///|
/// AEAD Open (expects ciphertext || 16-byte tag).
pub fn aead_open(
  suite : @types.CipherSuite,
  key : Bytes,
  nonce : Bytes,
  aad : Bytes,
  ciphertext_and_tag : Bytes,
) -> Bytes raise @types.MlsError {
  if key.length() != suite.aead_key_len() {
    raise @types.MlsError("invalid AEAD key length")
  }
  if nonce.length() != suite.aead_nonce_len() {
    raise @types.MlsError("invalid AEAD nonce length")
  }
  if ciphertext_and_tag.length() < 16 {
    raise @types.MlsError("AEAD ciphertext shorter than 16-byte tag")
  }
  match suite {
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    | MLS_128_DHKEMP256_AES128GCM_SHA256_P256
    | MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 => {
      let ct_len = ciphertext_and_tag.length() - 16
      let ct = slice_bytes(ciphertext_and_tag, 0, ct_len)
      let tag = slice_bytes(ciphertext_and_tag, ct_len, 16)
      match @mooncry.aes_gcm_decrypt(ct, key, nonce, aad, tag) {
        Ok(pt) => pt
        Err(msg) =>
          raise @types.MlsError("AES-GCM authentication failed: " + msg)
      }
    }
    MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
    | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 =>
      match
        @mooncry.chacha20_poly1305_decrypt_or(
          key, nonce, aad, ciphertext_and_tag,
        ) {
        Ok(pt) => pt
        Err(msg) =>
          raise @types.MlsError(
            "ChaCha20-Poly1305 authentication failed: " + msg,
          )
      }
  }
}

///|
/// Deterministic domain-separated byte generator for reproducible testing and
/// caller-seeded entropy expansion (production callers pass CSPRNG seeds).
pub fn deterministic_bytes(
  suite : @types.CipherSuite,
  seed : Bytes,
  label : String,
  length : Int32,
) -> Bytes raise @types.MlsError {
  let prk = hkdf_extract(suite, @codec.ascii_bytes("MoonMLS-DRBG"), seed)
  expand_with_label(suite, prk, label, b"", length)
}
