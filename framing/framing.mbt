///|
/// RFC 9420 §6 Message Framing & Protection: PublicMessage and PrivateMessage.

///|
/// RFC 9420 §6.2 Compute membership_tag for a Member PublicMessage.
pub fn compute_membership_tag(
  suite : @types.CipherSuite,
  membership_key : Bytes,
  content : @types.FramedContent,
  auth : @types.FramedContentAuthData,
  context : @types.GroupContext,
) -> Bytes raise @types.MlsError {
  let tbs = @codec.encode_framed_content_tbs(
    @types.WireFormat::PublicMessage,
    content,
    Some(context),
  )
  let w = @codec.Writer::new()
  w.write_raw(tbs)
  @codec.encode_framed_content_auth_data(w, auth, content.body.content_type())
  @crypto.mac(suite, membership_key, w.to_bytes())
}

///|
/// Protect a Proposal or Commit as a signed RFC 9420 §6.2 PublicMessage.
/// Application messages MUST NOT be sent as PublicMessage (RFC 9420 §6.2).
pub fn protect_public_message(
  suite : @types.CipherSuite,
  content : @types.FramedContent,
  context : @types.GroupContext?,
  signature_priv : Bytes,
  membership_key : Bytes?,
  confirmation_tag : Bytes?,
) -> @types.PublicMessage raise @types.MlsError {
  match content.body {
    Application(_) =>
      raise @types.MlsError(
        "application data MUST NOT be sent as a PublicMessage (RFC 9420 §6.2)",
      )
    _ => ()
  }
  let tbs = @codec.encode_framed_content_tbs(
    @types.WireFormat::PublicMessage,
    content,
    context,
  )
  let signature = @crypto.sign_with_label(
    suite, signature_priv, "FramedContentTBS", tbs,
  )
  let auth : @types.FramedContentAuthData = { signature, confirmation_tag, }
  let membership_tag : Bytes? = match content.sender {
    Member(_) =>
      match (membership_key, context) {
        (Some(mk), Some(ctx)) =>
          Some(compute_membership_tag(suite, mk, content, auth, ctx))
        _ =>
          raise @types.MlsError(
            "Member PublicMessage requires membership_key and GroupContext",
          )
      }
    External(_) | NewMemberProposal | NewMemberCommit => None
  }
  { content, auth, membership_tag, }
}

///|
/// Verify a PublicMessage's membership_tag (if Member) and signature.
/// Rejects Application content in PublicMessage per RFC 9420 §6.2.
pub fn unprotect_public_message(
  suite : @types.CipherSuite,
  msg : @types.PublicMessage,
  context : @types.GroupContext?,
  signature_pub : Bytes,
  membership_key : Bytes?,
) -> @types.AuthenticatedContent raise @types.MlsError {
  match msg.content.body {
    Application(_) =>
      raise @types.MlsError(
        "application data is forbidden in PublicMessage (RFC 9420 §6.2)",
      )
    _ => ()
  }
  match msg.content.sender {
    Member(_) =>
      match (msg.membership_tag, membership_key, context) {
        (Some(tag), Some(mk), Some(ctx)) => {
          let expected = compute_membership_tag(
            suite,
            mk,
            msg.content,
            msg.auth,
            ctx,
          )
          if !@crypto.constant_time_eq(expected, tag) {
            raise @types.MlsError(
              "PublicMessage membership_tag verification failed",
            )
          }
        }
        _ =>
          raise @types.MlsError(
            "Member PublicMessage requires membership_tag, membership_key, and GroupContext",
          )
      }
    External(_) | NewMemberProposal | NewMemberCommit =>
      if msg.membership_tag is Some(_) {
        raise @types.MlsError(
          "non-Member PublicMessage MUST NOT carry a membership_tag (RFC 9420 §6.2)",
        )
      }
  }
  let tbs = @codec.encode_framed_content_tbs(
    @types.WireFormat::PublicMessage,
    msg.content,
    context,
  )
  if !@crypto.verify_with_label(
      suite,
      signature_pub,
      "FramedContentTBS",
      tbs,
      msg.auth.signature,
    ) {
    raise @types.MlsError("PublicMessage signature verification failed")
  }
  {
    wire_format: @types.WireFormat::PublicMessage,
    content: msg.content,
    auth: msg.auth,
  }
}

///|
fn encode_private_content_aad(
  group_id : Bytes,
  epoch : UInt64,
  content_type : @types.ContentType,
  authenticated_data : Bytes,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  w.write_vlbytes(group_id)
  w.write_u64(epoch)
  w.write_u8(content_type.to_u8())
  w.write_vlbytes(authenticated_data)
  w.to_bytes()
}

///|
fn encode_sender_data_aad(
  group_id : Bytes,
  epoch : UInt64,
  content_type : @types.ContentType,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  w.write_vlbytes(group_id)
  w.write_u64(epoch)
  w.write_u8(content_type.to_u8())
  w.to_bytes()
}

///|
/// XOR the first 4 bytes of `nonce` with the 4-byte `reuse_guard` (RFC 9420 §6.3.1).
pub fn apply_reuse_guard(
  nonce : Bytes,
  reuse_guard : Bytes,
) -> Bytes raise @types.MlsError {
  if nonce.length() < 4 || reuse_guard.length() != 4 {
    raise @types.MlsError("invalid nonce or reuse_guard length")
  }
  let out = Array::makei(nonce.length(), i => {
    if i < 4 {
      (nonce[i].to_int() ^ reuse_guard[i].to_int()).to_byte()
    } else {
      nonce[i]
    }
  })
  Bytes::from_array(out[:])
}

///|
/// Protect a Member FramedContent as an encrypted RFC 9420 §6.3 PrivateMessage.
pub fn protect_private_message(
  suite : @types.CipherSuite,
  content : @types.FramedContent,
  context : @types.GroupContext,
  signature_priv : Bytes,
  secret_tree : @secret_tree.SecretTree,
  sender_data_secret : Bytes,
  reuse_guard : Bytes,
  confirmation_tag : Bytes?,
  padding_len~ : Int32 = 0,
) -> @types.PrivateMessage raise @types.MlsError {
  let leaf_index = match content.sender {
    Member(idx) => idx
    _ => raise @types.MlsError("PrivateMessage sender must be a Member")
  }
  if reuse_guard.length() != 4 {
    raise @types.MlsError("reuse_guard must be 4 bytes")
  }
  if padding_len < 0 {
    raise @types.MlsError("padding_len must be non-negative")
  }
  let tbs = @codec.encode_framed_content_tbs(
    @types.WireFormat::PrivateMessage,
    content,
    Some(context),
  )
  let signature = @crypto.sign_with_label(
    suite, signature_priv, "FramedContentTBS", tbs,
  )
  let auth : @types.FramedContentAuthData = { signature, confirmation_tag, }
  let ct = content.body.content_type()
  let kn = secret_tree.next_key_nonce(leaf_index, ct)
  let guarded_nonce = apply_reuse_guard(kn.nonce, reuse_guard)

  let pt_w = @codec.Writer::new()
  @codec.encode_framed_content_body(pt_w, content.body)
  @codec.encode_framed_content_auth_data(pt_w, auth, ct)
  for i = 0; i < padding_len; i = i + 1 {
    pt_w.write_u8(b'\x00')
  }
  let content_aad = encode_private_content_aad(
    content.group_id,
    content.epoch,
    ct,
    content.authenticated_data,
  )
  let ciphertext = @crypto.aead_seal(
    suite,
    kn.key,
    guarded_nonce,
    content_aad,
    pt_w.to_bytes(),
  )
  let (sd_key, sd_nonce) = @secret_tree.sender_data_key_nonce(
    suite, sender_data_secret, ciphertext,
  )
  let sd_bytes = @codec.encode_sender_data({
    leaf_index,
    generation: kn.generation,
    reuse_guard,
  })
  let sd_aad = encode_sender_data_aad(content.group_id, content.epoch, ct)
  let encrypted_sender_data = @crypto.aead_seal(
    suite, sd_key, sd_nonce, sd_aad, sd_bytes,
  )
  {
    group_id: content.group_id,
    epoch: content.epoch,
    content_type: ct,
    authenticated_data: content.authenticated_data,
    encrypted_sender_data,
    ciphertext,
  }
}

///|
/// Authenticate and decrypt an encrypted RFC 9420 §6.3 PrivateMessage WITHOUT mutating
/// `secret_tree` (read-only peek). Callers implementing multi-step atomic transitions
/// (such as `Group::process_commit` or `Group::stage_proposal`) MUST either replace
/// the epoch's `SecretTree` on commit or call `secret_tree.key_nonce_for_generation(...)`
/// once all higher-level checks succeed, preserving both rollback atomicity and Forward Secrecy.
pub fn unprotect_private_message_peek(
  suite : @types.CipherSuite,
  msg : @types.PrivateMessage,
  context : @types.GroupContext,
  secret_tree : @secret_tree.SecretTree,
  sender_data_secret : Bytes,
  lookup_sig_pub : (UInt32) -> Bytes raise @types.MlsError,
) -> (@types.AuthenticatedContent, @types.SenderData) raise @types.MlsError {
  let (sd_key, sd_nonce) = @secret_tree.sender_data_key_nonce(
    suite,
    sender_data_secret,
    msg.ciphertext,
  )
  let sd_aad = encode_sender_data_aad(msg.group_id, msg.epoch, msg.content_type)
  let sd_plain = @crypto.aead_open(
    suite,
    sd_key,
    sd_nonce,
    sd_aad,
    msg.encrypted_sender_data,
  )
  let sender_data = @codec.decode_sender_data(sd_plain)
  // Peek candidate key/nonce without mutating SecretTree until AEAD, zero-padding,
  // and FramedContentTBS signature ALL verify.
  let kn = secret_tree.peek_key_nonce_for_generation(
    sender_data.leaf_index,
    msg.content_type,
    sender_data.generation,
  )
  let guarded_nonce = apply_reuse_guard(kn.nonce, sender_data.reuse_guard)
  let content_aad = encode_private_content_aad(
    msg.group_id,
    msg.epoch,
    msg.content_type,
    msg.authenticated_data,
  )
  let plain = @crypto.aead_open(
    suite,
    kn.key,
    guarded_nonce,
    content_aad,
    msg.ciphertext,
  )
  let r = @codec.Reader::new(plain)
  let body = @codec.decode_framed_content_body(r, msg.content_type)
  let auth = @codec.decode_framed_content_auth_data(r, msg.content_type)
  // RFC 9420 §6.3.1: every remaining padding byte MUST be 0x00.
  while !r.is_eof() {
    if r.read_u8() != b'\x00' {
      raise @types.MlsError("non-zero byte in PrivateMessageContent padding")
    }
  }
  let content : @types.FramedContent = {
    group_id: msg.group_id,
    epoch: msg.epoch,
    sender: @types.Sender::Member(sender_data.leaf_index),
    authenticated_data: msg.authenticated_data,
    body,
  }
  let sig_pub = lookup_sig_pub(sender_data.leaf_index)
  let tbs = @codec.encode_framed_content_tbs(
    @types.WireFormat::PrivateMessage,
    content,
    Some(context),
  )
  if !@crypto.verify_with_label(
      suite,
      sig_pub,
      "FramedContentTBS",
      tbs,
      auth.signature,
    ) {
    raise @types.MlsError("PrivateMessage signature verification failed")
  }
  (
    { wire_format: @types.WireFormat::PrivateMessage, content, auth, },
    sender_data,
  )
}

///|
/// Unprotect an encrypted RFC 9420 §6.3 PrivateMessage and commit ratchet erasure.
/// `lookup_sig_pub` resolves the sender's `leaf_index` to its signature public key.
/// Verifies sender_data AEAD, content AEAD, all-zero padding, and FramedContentTBS signature
/// before committing consumption & root/parent/generation erasure in `secret_tree`.
pub fn unprotect_private_message(
  suite : @types.CipherSuite,
  msg : @types.PrivateMessage,
  context : @types.GroupContext,
  secret_tree : @secret_tree.SecretTree,
  sender_data_secret : Bytes,
  lookup_sig_pub : (UInt32) -> Bytes raise @types.MlsError,
) -> (@types.AuthenticatedContent, @types.SenderData) raise @types.MlsError {
  let (ac, sender_data) = unprotect_private_message_peek(
    suite, msg, context, secret_tree, sender_data_secret, lookup_sig_pub,
  )
  // Authentication succeeded: commit consumption & erase root/parent/generation secrets (RFC 9420 §9.2).
  ignore(
    secret_tree.key_nonce_for_generation(
      sender_data.leaf_index,
      msg.content_type,
      sender_data.generation,
    ),
  )
  (ac, sender_data)
}
