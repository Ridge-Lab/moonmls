///|
/// RFC 9420 §2 TLS Presentation Language wire writer and strict canonical reader.
/// Enforces RFC 9420 §2.1.2 minimal variable-length integer encoding (max 2^30 - 1).

///|
pub const MAX_VL_LEN : Int32 = 1073741823 // 2^30 - 1

///|
pub struct Writer {
  buf : Array[Byte]
}

///|
pub fn Writer::new() -> Writer {
  { buf: [], }
}

///|
pub fn Writer::to_bytes(self : Writer) -> Bytes {
  Bytes::from_array(self.buf[:])
}

///|
pub fn Writer::write_u8(self : Writer, v : Byte) -> Unit {
  self.buf.push(v)
}

///|
pub fn Writer::write_u16(self : Writer, v : UInt32) -> Unit {
  self.buf.push(((v >> 8) & 0xFFU).to_byte())
  self.buf.push((v & 0xFFU).to_byte())
}

///|
pub fn Writer::write_u32(self : Writer, v : UInt32) -> Unit {
  self.buf.push(((v >> 24) & 0xFFU).to_byte())
  self.buf.push(((v >> 16) & 0xFFU).to_byte())
  self.buf.push(((v >> 8) & 0xFFU).to_byte())
  self.buf.push((v & 0xFFU).to_byte())
}

///|
pub fn Writer::write_u64(self : Writer, v : UInt64) -> Unit {
  self.buf.push(((v >> 56) & 0xFFUL).to_byte())
  self.buf.push(((v >> 48) & 0xFFUL).to_byte())
  self.buf.push(((v >> 40) & 0xFFUL).to_byte())
  self.buf.push(((v >> 32) & 0xFFUL).to_byte())
  self.buf.push(((v >> 24) & 0xFFUL).to_byte())
  self.buf.push(((v >> 16) & 0xFFUL).to_byte())
  self.buf.push(((v >> 8) & 0xFFUL).to_byte())
  self.buf.push((v & 0xFFUL).to_byte())
}

///|
pub fn Writer::write_raw(self : Writer, data : Bytes) -> Unit {
  for i = 0; i < data.length(); i = i + 1 {
    self.buf.push(data[i])
  }
}

///|
/// Write RFC 9420 §2.1.2 minimal variable-length integer prefix.
pub fn Writer::write_vl_len(
  self : Writer,
  len : Int32,
) -> Unit raise @types.MlsError {
  if len < 0 || len > MAX_VL_LEN {
    raise @types.MlsError("variable-length prefix out of range: \{len}")
  }
  let u = len.reinterpret_as_uint()
  if len < 64 {
    self.buf.push(u.to_byte())
  } else if len < 16384 {
    self.buf.push((((u >> 8) & 0x3FU) | 0x40U).to_byte())
    self.buf.push((u & 0xFFU).to_byte())
  } else {
    self.buf.push((((u >> 24) & 0x3FU) | 0x80U).to_byte())
    self.buf.push(((u >> 16) & 0xFFU).to_byte())
    self.buf.push(((u >> 8) & 0xFFU).to_byte())
    self.buf.push((u & 0xFFU).to_byte())
  }
}

///|
pub fn Writer::write_vlbytes(
  self : Writer,
  data : Bytes,
) -> Unit raise @types.MlsError {
  self.write_vl_len(data.length())
  self.write_raw(data)
}

///|
pub fn Writer::write_vl_vec(
  self : Writer,
  body : (Writer) -> Unit raise @types.MlsError,
) -> Unit raise @types.MlsError {
  let sub = Writer::new()
  body(sub)
  self.write_vlbytes(sub.to_bytes())
}

///|
pub fn[T] Writer::write_optional(
  self : Writer,
  value : T?,
  encode_fn : (Writer, T) -> Unit raise @types.MlsError,
) -> Unit raise @types.MlsError {
  match value {
    None => self.write_u8(b'\x00')
    Some(v) => {
      self.write_u8(b'\x01')
      encode_fn(self, v)
    }
  }
}

///|
pub struct Reader {
  data : Bytes
  mut pos : Int32
}

///|
pub fn Reader::new(data : Bytes) -> Reader {
  { data, pos: 0, }
}

///|
pub fn Reader::remaining(self : Reader) -> Int32 {
  self.data.length() - self.pos
}

///|
pub fn Reader::is_eof(self : Reader) -> Bool {
  self.pos == self.data.length()
}

///|
pub fn Reader::ensure_eof(self : Reader) -> Unit raise @types.MlsError {
  if self.pos != self.data.length() {
    raise @types.MlsError(
      "unexpected trailing bytes: \{self.remaining()} bytes left",
    )
  }
}

///|
pub fn Reader::read_u8(self : Reader) -> Byte raise @types.MlsError {
  if self.remaining() < 1 {
    raise @types.MlsError("unexpected EOF reading u8")
  }
  let b = self.data[self.pos]
  self.pos = self.pos + 1
  b
}

///|
pub fn Reader::read_u16(self : Reader) -> UInt32 raise @types.MlsError {
  if self.remaining() < 2 {
    raise @types.MlsError("unexpected EOF reading u16")
  }
  let v = (self.data[self.pos].to_uint() << 8) |
    self.data[self.pos + 1].to_uint()
  self.pos = self.pos + 2
  v
}

///|
pub fn Reader::read_u32(self : Reader) -> UInt32 raise @types.MlsError {
  if self.remaining() < 4 {
    raise @types.MlsError("unexpected EOF reading u32")
  }
  let v = (self.data[self.pos].to_uint() << 24) |
    (self.data[self.pos + 1].to_uint() << 16) |
    (self.data[self.pos + 2].to_uint() << 8) |
    self.data[self.pos + 3].to_uint()
  self.pos = self.pos + 4
  v
}

///|
pub fn Reader::read_u64(self : Reader) -> UInt64 raise @types.MlsError {
  if self.remaining() < 8 {
    raise @types.MlsError("unexpected EOF reading u64")
  }
  let mut v = 0UL
  for i = 0; i < 8; i = i + 1 {
    v = (v << 8) | self.data[self.pos + i].to_int().to_uint64()
  }
  self.pos = self.pos + 8
  v
}

///|
pub fn Reader::read_fixed(
  self : Reader,
  len : Int32,
) -> Bytes raise @types.MlsError {
  if len < 0 || self.remaining() < len {
    raise @types.MlsError("unexpected EOF reading \{len} bytes")
  }
  let out = Array::makei(len, i => self.data[self.pos + i])
  self.pos = self.pos + len
  Bytes::from_array(out[:])
}

///|
pub fn Reader::read_rest(self : Reader) -> Bytes {
  let len = self.remaining()
  let out = Array::makei(len, i => self.data[self.pos + i])
  self.pos = self.data.length()
  Bytes::from_array(out[:])
}

///|
/// Read RFC 9420 §2.1.2 minimal variable-length integer prefix.
/// Rejects 8-byte encodings (prefix 0b11) and non-minimal encodings.
pub fn Reader::read_vl_len(self : Reader) -> Int32 raise @types.MlsError {
  let first = self.read_u8().to_uint()
  let prefix = first >> 6
  match prefix {
    0U => (first & 0x3FU).reinterpret_as_int()
    1U => {
      let b1 = self.read_u8().to_uint()
      let v = ((first & 0x3FU) << 8) | b1
      if v < 64U {
        raise @types.MlsError("non-minimal 2-byte variable-length encoding")
      }
      v.reinterpret_as_int()
    }
    2U => {
      let b1 = self.read_u8().to_uint()
      let b2 = self.read_u8().to_uint()
      let b3 = self.read_u8().to_uint()
      let v = ((first & 0x3FU) << 24) | (b1 << 16) | (b2 << 8) | b3
      if v < 16384U {
        raise @types.MlsError("non-minimal 4-byte variable-length encoding")
      }
      v.reinterpret_as_int()
    }
    _ =>
      raise @types.MlsError("8-byte variable-length prefix is forbidden in MLS")
  }
}

///|
pub fn Reader::read_vlbytes(self : Reader) -> Bytes raise @types.MlsError {
  let len = self.read_vl_len()
  self.read_fixed(len)
}

///|
pub fn[T] Reader::read_vl_vec(
  self : Reader,
  decode_item : (Reader) -> T raise @types.MlsError,
) -> Array[T] raise @types.MlsError {
  let raw = self.read_vlbytes()
  let sub = Reader::new(raw)
  let items : Array[T] = []
  while !sub.is_eof() {
    items.push(decode_item(sub))
  }
  items
}

///|
pub fn[T] Reader::read_optional(
  self : Reader,
  decode_fn : (Reader) -> T raise @types.MlsError,
) -> T? raise @types.MlsError {
  match self.read_u8() {
    b'\x00' => None
    b'\x01' => Some(decode_fn(self))
    other =>
      raise @types.MlsError("invalid optional presence byte: \{other.to_int()}")
  }
}

///|
/// Hex decoding helper for test vectors, CLI, and JSON bridge.
pub fn hex_decode(hex : String) -> Bytes raise @types.MlsError {
  let len = hex.length()
  if len % 2 != 0 {
    raise @types.MlsError("hex string must have even length")
  }
  let out : Array[Byte] = Array::make(len / 2, b'\x00')
  fn nibble(code : Int32) -> Int32 raise @types.MlsError {
    if code >= 48 && code <= 57 {
      code - 48
    } else if code >= 97 && code <= 102 {
      code - 87
    } else if code >= 65 && code <= 70 {
      code - 55
    } else {
      raise @types.MlsError("invalid hex character code: \{code}")
    }
  }
  for i = 0; i < len / 2; i = i + 1 {
    let hi = nibble(hex[i * 2].to_int())
    let lo = nibble(hex[i * 2 + 1].to_int())
    out[i] = ((hi << 4) | lo).to_byte()
  }
  Bytes::from_array(out[:])
}

///|
/// Lowercase hex encoding helper.
pub fn hex_encode(data : Bytes) -> String {
  let digits = "0123456789abcdef"
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let b = data[i].to_int()
    buf.write_char(digits[(b >> 4) & 0xF].unsafe_to_char())
    buf.write_char(digits[b & 0xF].unsafe_to_char())
  }
  buf.to_string()
}

///|
/// Encode an ASCII string into raw UTF-8/ASCII bytes (for RFC 9420 labels).
pub fn ascii_bytes(s : String) -> Bytes {
  let out = Array::makei(s.length(), i => s[i].to_int().to_byte())
  Bytes::from_array(out[:])
}
