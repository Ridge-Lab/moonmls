///|
test "IETF deserialization.json variable-length integer vectors" {
  let cases : Array[(String, Int32)] = [
    ("00", 0),
    ("0d", 13),
    ("36", 54),
    ("3f", 63),
    ("4040", 64),
    ("40ff", 255),
    ("4185", 389),
    ("4aaa", 2730),
    ("4fff", 4095),
    ("7fff", 16383),
    ("80004000", 16384),
    ("8000beef", 48879),
    ("8000dead", 57005),
    ("bfffffff", 1073741823),
  ]
  for item in cases {
    let (hex, expected) = item
    let bytes = @codec.hex_decode(hex)
    let r = @codec.Reader::new(bytes)
    assert_eq(r.read_vl_len(), expected)
    r.ensure_eof()
    let w = @codec.Writer::new()
    w.write_vl_len(expected)
    assert_eq(@codec.hex_encode(w.to_bytes()), hex)
  }
}

///|
test "rejects non-minimal and 8-byte variable-length encodings" {
  for bad in ["4000", "403f", "80000000", "80003fff", "c000000000000001"] {
    let r = @codec.Reader::new(@codec.hex_decode(bad))
    let rejected = try {
      ignore(r.read_vl_len())
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
}
