///|
/// Runnable demonstration of normal member join vs. duplicate/replayed KeyPackage
/// rejection and key-uniqueness enforcement (RFC 9420 §7.3, §12.1.1, §12.2).
fn main {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite, b"join-val-room", b"alice", b"jv-seed-alice-01",
  ) catch {
    @types.MlsError(m) => abort(m)
  }
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"jv-seed-bob-0002") catch {
    @types.MlsError(m) => abort(m)
  }
  let bob_kpref = @codec.hex_encode(
    @moonmls.key_package_ref(suite, bob_kp.key_package) catch {
      @types.MlsError(m) => abort(m)
    },
  )

  // Case 1: Normal join with fresh KeyPackage succeeds.
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"jv-commit-000001",
    b"jv-hpke-00000001",
  ) catch {
    @types.MlsError(m) => abort(m)
  }
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp) catch {
    @types.MlsError(m) => abort(m)
  }
  println(
    "CASE 1 [NORMAL JOIN]   input=Add(bob, kpref=\{bob_kpref.unsafe_substring(start=0, end=16)}...) -> OK: epoch=\{alice.epoch()}, members=\{alice.member_count()}, bob_leaf=\{bob.leaf_index()}, init_priv_erased=\{bob_kp.is_init_priv_erased()}",
  )

  // Case 2: Duplicate join of the same KeyPackage in a subsequent Commit is REJECTED.
  let dup_err = try {
    ignore(
      alice.commit(
        inline_proposals=[Add(bob_kp.key_package)],
        b"jv-commit-000002",
        b"jv-hpke-00000002",
      ),
    )
    abort("expected duplicate KeyPackage rejection")
  } catch {
    @types.MlsError(m) => m
  }
  println(
    "CASE 2 [DUP CROSS-EP]  input=Add(bob, same kpref) -> REJECTED: \{dup_err} (state unchanged: epoch=\{alice.epoch()}, members=\{alice.member_count()})",
  )

  // Case 3: Duplicate join of the same fresh KeyPackage twice in one Commit is REJECTED.
  let carol_kp = @moonmls.generate_key_package(
    suite, b"carol", b"jv-seed-carol-03",
  ) catch {
    @types.MlsError(m) => abort(m)
  }
  let same_commit_err = try {
    ignore(
      alice.commit(
        inline_proposals=[Add(carol_kp.key_package), Add(carol_kp.key_package)],
        b"jv-commit-000003",
        b"jv-hpke-00000003",
      ),
    )
    abort("expected same-commit duplicate rejection")
  } catch {
    @types.MlsError(m) => m
  }
  println(
    "CASE 3 [DUP IN-COMMIT] input=[Add(carol), Add(carol)] -> REJECTED: \{same_commit_err} (state unchanged: epoch=\{alice.epoch()}, members=\{alice.member_count()})",
  )

  // Case 4: Remove Bob, then attempt to replay Bob's old KeyPackage -> STILL REJECTED!
  ignore(
    alice.commit(
      inline_proposals=[Remove(1U)],
      b"jv-commit-000004",
      b"jv-hpke-00000004",
    ) catch {
      @types.MlsError(m) => abort(m)
    },
  )
  let replay_err = try {
    ignore(
      alice.commit(
        inline_proposals=[Add(bob_kp.key_package)],
        b"jv-commit-000005",
        b"jv-hpke-00000005",
      ),
    )
    abort("expected post-removal KeyPackage replay rejection")
  } catch {
    @types.MlsError(m) => m
  }
  println(
    "CASE 4 [POST-REMOVE]   input=Remove(bob) then Add(old bob_kp) -> REJECTED: \{replay_err} (state unchanged: epoch=\{alice.epoch()}, members=\{alice.member_count()})",
  )
}
