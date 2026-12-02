///|
/// Strict ASN.1 DER encoder and decoder for ECDSA P-256 (r, s) signatures
/// required by RFC 9420 §5.1.2 for CS2 (`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`).

///|
fn encode_der_uint32b(val : Bytes) -> Array[Byte] {
  let mut start = 0
  while start < val.length() - 1 && val[start] == b'\x00' {
    start = start + 1
  }
  let need_pad = (val[start].to_int() & 0x80) != 0
  let body_len = val.length() - start + (if need_pad { 1 } else { 0 })
  let out : Array[Byte] = [b'\x02', body_len.to_byte()]
  if need_pad {
    out.push(b'\x00')
  }
  for i = start; i < val.length(); i = i + 1 {
    out.push(val[i])
  }
  out
}

///|
/// Convert raw 64-byte `r || s` ECDSA P-256 signature to canonical ASN.1 DER.
pub fn ecdsa_raw64_to_der(raw : Bytes) -> Bytes raise @types.MlsError {
  if raw.length() != 64 {
    raise @types.MlsError("expected 64-byte raw ECDSA P-256 signature")
  }
  let r_bytes = Bytes::from_array(Array::makei(32, i => raw[i])[:])
  let s_bytes = Bytes::from_array(Array::makei(32, i => raw[32 + i])[:])
  let r_der = encode_der_uint32b(r_bytes)
  let s_der = encode_der_uint32b(s_bytes)
  let seq_len = r_der.length() + s_der.length()
  let out : Array[Byte] = [b'\x30', seq_len.to_byte()]
  out.append(r_der)
  out.append(s_der)
  Bytes::from_array(out[:])
}

///|
fn read_der_int_32(
  der : Bytes,
  pos : Int32,
) -> (Array[Byte], Int32) raise @types.MlsError {
  if pos + 2 > der.length() || der[pos] != b'\x02' {
    raise @types.MlsError("invalid ASN.1 DER integer tag in ECDSA signature")
  }
  let len = der[pos + 1].to_int()
  if len <= 0 || pos + 2 + len > der.length() {
    raise @types.MlsError("invalid ASN.1 DER integer length in ECDSA signature")
  }
  let start = pos + 2
  // Negative ASN.1 integer is invalid for unsigned r/s.
  if (der[start].to_int() & 0x80) != 0 {
    raise @types.MlsError("negative integer in ECDSA DER signature")
  }
  // Reject non-minimal leading zero bytes.
  if len > 1 && der[start] == b'\x00' && (der[start + 1].to_int() & 0x80) == 0 {
    raise @types.MlsError("non-minimal leading zero in ECDSA DER integer")
  }
  let mut val_start = start
  let mut val_len = len
  if der[val_start] == b'\x00' && val_len > 1 {
    val_start = val_start + 1
    val_len = val_len - 1
  }
  if val_len > 32 {
    raise @types.MlsError("ECDSA P-256 integer exceeds 32 bytes")
  }
  let out = Array::make(32, b'\x00')
  let offset = 32 - val_len
  for i = 0; i < val_len; i = i + 1 {
    out[offset + i] = der[val_start + i]
  }
  (out, start + len)
}

///|
/// Convert canonical ASN.1 DER ECDSA P-256 signature to raw 64-byte `r || s`.
pub fn ecdsa_der_to_raw64(der : Bytes) -> Bytes raise @types.MlsError {
  if der.length() < 8 || der[0] != b'\x30' {
    raise @types.MlsError("invalid ASN.1 DER SEQUENCE tag in ECDSA signature")
  }
  let seq_len = der[1].to_int()
  if seq_len + 2 != der.length() {
    raise @types.MlsError(
      "invalid ASN.1 DER SEQUENCE length in ECDSA signature",
    )
  }
  let (r, pos1) = read_der_int_32(der, 2)
  let (s, pos2) = read_der_int_32(der, pos1)
  if pos2 != der.length() {
    raise @types.MlsError("trailing bytes in ASN.1 DER ECDSA signature")
  }
  let raw : Array[Byte] = []
  raw.append(r)
  raw.append(s)
  Bytes::from_array(raw[:])
}
