///|
test "bridge session lifecycle and wire inspection work across all backends" {
  let seed_a = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  let seed_b = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
  let seed_c = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"

  let alice = @bridge.session_create(1, "room-42", "alice", seed_a)
  let bob_kp_json = @bridge.gen_key_package_json(1, "bob", seed_b)
  let bob_kp_obj = match @json.parse(bob_kp_json) {
    Object(m) => m
    _ => fail("expected json object")
  }
  let bob_kp_hex = match bob_kp_obj.get("key_package_hex") {
    Some(String(s)) => s
    _ => fail("missing key_package_hex")
  }
  let add_res = @bridge.session_commit_add(alice, bob_kp_hex, seed_c)
  let add_obj = match @json.parse(add_res) {
    Object(m) => m
    _ => fail("expected json object")
  }
  let welcome_hex = match add_obj.get("welcome_hex") {
    Some(String(s)) => s
    _ => fail("missing welcome_hex")
  }
  let bob = @bridge.session_join_welcome(welcome_hex, bob_kp_json)

  let enc = @bridge.session_encrypt(
    alice, "hello from bridge", "hdr", "aabbccdd",
  )
  let enc_obj = match @json.parse(enc) {
    Object(m) => m
    _ => fail("expected json object")
  }
  let wire_hex = match enc_obj.get("wire_hex") {
    Some(String(s)) => s
    _ => fail("missing wire_hex")
  }
  let dec = @bridge.session_decrypt(bob, wire_hex)
  match @json.parse(dec) {
    Object(m) => {
      assert_eq(m.get("ok"), Some(Json::boolean(true)))
      assert_eq(m.get("plaintext"), Some(Json::string("hello from bridge")))
    }
    _ => fail("expected decrypted json object")
  }
  match @json.parse(@bridge.inspect_mls_message(wire_hex)) {
    Object(m) => {
      assert_eq(m.get("ok"), Some(Json::boolean(true)))
      assert_eq(m.get("wire_format"), Some(Json::string("mls_private_message")))
    }
    _ => fail("expected inspect json object")
  }
}
