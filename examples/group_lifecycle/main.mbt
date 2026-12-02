///|
/// 5-member multi-epoch RFC 9420 lifecycle: Add, Welcome, Out-of-order E2EE,
/// Replay Rejection, Update (Post-Compromise Security), External PSK, Remove,
/// External Join (GroupInfo), and MLS-Exporter.
fn main {
  try {
    let suite = @types.CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
    let alice = @moonmls.Group::create(
      suite, b"engineering-sync", b"alice", b"seed-alice-10001",
    )
    let bob_kp = @moonmls.generate_key_package(
      suite, b"bob", b"seed-bob-1000002",
    )
    let carol_kp = @moonmls.generate_key_package(
      suite, b"carol", b"seed-carol-10003",
    )
    let dave_kp = @moonmls.generate_key_package(
      suite, b"dave", b"seed-dave-100004",
    )

    // Epoch 1: Add Bob, Carol, Dave in one Commit.
    let c1 = alice.commit(
      inline_proposals=[
        Add(bob_kp.key_package),
        Add(carol_kp.key_package),
        Add(dave_kp.key_package),
      ],
      b"ls-ep1-000000001",
      b"hp-ep1-000000001",
    )
    let w1 = match c1.welcome {
      Some(w) => w
      None => abort("missing welcome")
    }
    let bob = @moonmls.Group::join_from_welcome(w1, bob_kp)
    let carol = @moonmls.Group::join_from_welcome(w1, carol_kp)
    let dave = @moonmls.Group::join_from_welcome(w1, dave_kp)

    // Epoch 2: Bob proposes Update (PCS) + External PSK committed by Carol.
    let psk = @crypto.deterministic_bytes(suite, b"org-psk", "psk", 32)
    alice.register_external_psk(b"psk-2026", psk)
    bob.register_external_psk(b"psk-2026", psk)
    carol.register_external_psk(b"psk-2026", psk)
    dave.register_external_psk(b"psk-2026", psk)
    let (upd, _) = bob.propose_update(b"bob-pcs-seed-002", encrypted=true)
    ignore(alice.stage_proposal(upd))
    ignore(carol.stage_proposal(upd))
    ignore(dave.stage_proposal(upd))
    let psk_id : @types.PreSharedKeyID = {
      psk: External(b"psk-2026"),
      psk_nonce: b"nonce-2026-000000000000000000000",
    }
    let c2 = carol.commit(
      inline_proposals=[PreSharedKey(psk_id)],
      b"ls-ep2-000000002",
      b"hp-ep2-000000002",
      encrypted=true,
    )
    alice.process_commit(c2.commit_message)
    bob.process_commit(c2.commit_message)
    dave.process_commit(c2.commit_message)

    // Epoch 3: Remove Dave; Eve joins via RFC 9420 External Commit in Epoch 4.
    let c3 = bob.commit(
      inline_proposals=[Remove(dave.leaf_index())],
      b"ls-ep3-000000003",
      b"hp-ep3-000000003",
    )
    alice.process_commit(c3.commit_message)
    carol.process_commit(c3.commit_message)

    let (eve, ext_commit) = @moonmls.Group::join_external(
      c3.group_info,
      b"eve",
      b"seed-eve-1000005",
      b"ls-ep4-000000004",
      b"hp-ep4-000000004",
    )
    alice.process_commit(ext_commit)
    bob.process_commit(ext_commit)
    carol.process_commit(ext_commit)

    assert_eq(alice.epoch_authenticator(), eve.epoch_authenticator())
    assert_eq(
      bob.export_secret("media-key", b"call-1", 32),
      eve.export_secret("media-key", b"call-1", 32),
    )

    let msg = eve.encrypt_application(b"external-join verified")
    assert_eq(
      alice.decrypt_application(msg).plaintext,
      b"external-join verified",
    )
    let replay_blocked = try {
      ignore(alice.decrypt_application(msg))
      false
    } catch {
      _ => true
    }
    assert_true(replay_blocked)

    println(
      "MoonMLS lifecycle: CS3 epoch=\{eve.epoch()}, active_members=\{eve.member_count()}, exporter=\{@codec.hex_encode(eve.export_secret("media-key", b"call-1", 16))}",
    )
  } catch {
    error => abort((error : Error).to_string())
  }
}
