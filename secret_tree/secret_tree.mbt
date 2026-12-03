///|
/// RFC 9420 §9 Secret Tree, Hash Ratchets, Out-of-Order Tolerance, and Forward Secrecy.

///|
pub const DEFAULT_MAX_FORWARD_DISTANCE : UInt32 = 1000U

///|
/// Derived per-message AEAD key and base nonce for a specific generation.
#derive(Eq, Debug)
pub(all) struct RatchetKeyNonce {
  key : Bytes
  nonce : Bytes
  generation : UInt32
}

///|
/// Stateful hash ratchet for a single leaf and channel (handshake or application).
/// Consumed generations are erased to enforce forward secrecy and prevent replay.
pub struct HashRatchet {
  suite : @types.CipherSuite
  mut secret : Bytes
  mut next_generation : UInt32
  out_of_order : Map[UInt32, RatchetKeyNonce]
  max_forward_distance : UInt32
}

///|
pub fn HashRatchet::new(
  suite : @types.CipherSuite,
  initial_secret : Bytes,
  max_forward_distance~ : UInt32 = DEFAULT_MAX_FORWARD_DISTANCE,
) -> HashRatchet {
  {
    suite,
    secret: initial_secret,
    next_generation: 0U,
    out_of_order: {},
    max_forward_distance,
  }
}

///|
pub fn HashRatchet::next_generation(self : HashRatchet) -> UInt32 {
  self.next_generation
}

///|
fn HashRatchet::step(
  self : HashRatchet,
) -> RatchetKeyNonce raise @types.MlsError {
  let gen = self.next_generation
  let nonce = @crypto.derive_tree_secret(
    self.suite,
    self.secret,
    "nonce",
    gen,
    self.suite.aead_nonce_len(),
  )
  let key = @crypto.derive_tree_secret(
    self.suite,
    self.secret,
    "key",
    gen,
    self.suite.aead_key_len(),
  )
  let next_secret = @crypto.derive_tree_secret(
    self.suite,
    self.secret,
    "secret",
    gen,
    self.suite.hash_len(),
  )
  self.secret = next_secret
  self.next_generation = gen + 1U
  { key, nonce, generation: gen, }
}

///|
/// Advance the ratchet by one generation for sending the next message.
pub fn HashRatchet::next_key_nonce(
  self : HashRatchet,
) -> RatchetKeyNonce raise @types.MlsError {
  self.step()
}

///|
/// Obtain and consume the key/nonce for a specific `generation` (supporting
/// bounded out-of-order delivery while rejecting replayed/expired generations).
pub fn HashRatchet::key_nonce_for_generation(
  self : HashRatchet,
  generation : UInt32,
) -> RatchetKeyNonce raise @types.MlsError {
  if generation < self.next_generation {
    match self.out_of_order.get(generation) {
      Some(kn) => {
        self.out_of_order.remove(generation)
        return kn
      }
      None =>
        raise @types.MlsError(
          "ratchet generation \{generation} already consumed or expired",
        )
    }
  }
  let distance = generation - self.next_generation
  if distance > self.max_forward_distance {
    raise @types.MlsError(
      "ratchet generation \{generation} exceeds max forward distance \{self.max_forward_distance}",
    )
  }
  while self.next_generation < generation {
    let skipped = self.step()
    self.out_of_order[skipped.generation] = skipped
  }
  let res = self.step()
  // Prune any unreceived cached keys outside the sliding retention window (RFC 9420 §9.2).
  if self.next_generation > self.max_forward_distance {
    let min_keep = self.next_generation - self.max_forward_distance
    let stale : Array[UInt32] = []
    for k, _ in self.out_of_order {
      if k < min_keep {
        stale.push(k)
      }
    }
    for k in stale {
      self.out_of_order.remove(k)
    }
  }
  res
}

///|
/// Pure read-only lookup of the key/nonce for `generation` without mutating
/// this ratchet (used by AEAD/signature verification before committing erasure).
pub fn HashRatchet::peek_key_nonce_for_generation(
  self : HashRatchet,
  generation : UInt32,
) -> RatchetKeyNonce raise @types.MlsError {
  if generation < self.next_generation {
    match self.out_of_order.get(generation) {
      Some(kn) => return kn
      None =>
        raise @types.MlsError(
          "ratchet generation \{generation} already consumed or expired",
        )
    }
  }
  let distance = generation - self.next_generation
  if distance > self.max_forward_distance {
    raise @types.MlsError(
      "ratchet generation \{generation} exceeds max forward distance \{self.max_forward_distance}",
    )
  }
  let mut cur_sec = self.secret
  let mut cur_gen = self.next_generation
  while cur_gen < generation {
    cur_sec = @crypto.derive_tree_secret(
      self.suite,
      cur_sec,
      "secret",
      cur_gen,
      self.suite.hash_len(),
    )
    cur_gen = cur_gen + 1U
  }
  let nonce = @crypto.derive_tree_secret(
    self.suite,
    cur_sec,
    "nonce",
    cur_gen,
    self.suite.aead_nonce_len(),
  )
  let key = @crypto.derive_tree_secret(
    self.suite,
    cur_sec,
    "key",
    cur_gen,
    self.suite.aead_key_len(),
  )
  { key, nonce, generation: cur_gen, }
}

///|
/// Return the number of unconsumed out-of-order keys currently buffered by this ratchet.
pub fn HashRatchet::out_of_order_count(self : HashRatchet) -> Int32 {
  self.out_of_order.length()
}

///|
/// RFC 9420 §9 Secret Tree rooted at an epoch's `encryption_secret`.
/// Node secrets are lazily derived on demand and erased once both children are
/// derived (or once a leaf splits into handshake/application ratchets).
pub struct SecretTree {
  suite : @types.CipherSuite
  n_leaves : UInt32
  nodes : Array[Bytes?]
  handshake_ratchets : Array[HashRatchet?]
  application_ratchets : Array[HashRatchet?]
  max_forward_distance : UInt32
}

///|
pub fn SecretTree::new(
  suite : @types.CipherSuite,
  encryption_secret : Bytes,
  n_leaves : UInt32,
  max_forward_distance~ : UInt32 = DEFAULT_MAX_FORWARD_DISTANCE,
) -> SecretTree raise @types.MlsError {
  if n_leaves == 0U {
    raise @types.MlsError("secret tree requires at least 1 leaf")
  }
  let full_leaves = @treemath.full_tree_leaves(n_leaves)
  let width = @treemath.node_width(full_leaves).reinterpret_as_int()
  let nodes : Array[Bytes?] = Array::make(width, None)
  let r = @treemath.root(full_leaves).reinterpret_as_int()
  nodes[r] = Some(encryption_secret)
  let n_int = full_leaves.reinterpret_as_int()
  {
    suite,
    n_leaves: full_leaves,
    nodes,
    handshake_ratchets: Array::make(n_int, None),
    application_ratchets: Array::make(n_int, None),
    max_forward_distance,
  }
}

///|
fn SecretTree::derive_node_secret(
  self : SecretTree,
  node : UInt32,
) -> Bytes raise @types.MlsError {
  let idx = node.reinterpret_as_int()
  match self.nodes[idx] {
    Some(sec) => sec
    None =>
      match @treemath.parent(node, self.n_leaves) {
        None => raise @types.MlsError("secret tree root secret missing")
        Some(p) => {
          let parent_sec = self.derive_node_secret(p)
          let left_node = match @treemath.left(p) {
            Some(l) => l
            None => raise @types.MlsError("internal tree math error")
          }
          let right_node = match @treemath.right(p, self.n_leaves) {
            Some(r) => r
            None => raise @types.MlsError("internal tree math error")
          }
          let left_sec = @crypto.expand_with_label(
            self.suite,
            parent_sec,
            "tree",
            b"left",
            self.suite.hash_len(),
          )
          let right_sec = @crypto.expand_with_label(
            self.suite,
            parent_sec,
            "tree",
            b"right",
            self.suite.hash_len(),
          )
          self.nodes[left_node.reinterpret_as_int()] = Some(left_sec)
          self.nodes[right_node.reinterpret_as_int()] = Some(right_sec)
          // Erase parent secret after splitting to preserve forward secrecy.
          self.nodes[p.reinterpret_as_int()] = None
          if node == left_node {
            left_sec
          } else {
            right_sec
          }
        }
      }
  }
}

///|
fn SecretTree::ensure_leaf_ratchets(
  self : SecretTree,
  leaf_index : UInt32,
) -> Unit raise @types.MlsError {
  let li = leaf_index.reinterpret_as_int()
  if li < 0 || leaf_index >= self.n_leaves {
    raise @types.MlsError("leaf index \{leaf_index} out of bounds")
  }
  match self.handshake_ratchets[li] {
    Some(_) => ()
    None => {
      let node = @treemath.leaf_to_node(leaf_index)
      let leaf_sec = self.derive_node_secret(node)
      let hs_sec = @crypto.expand_with_label(
        self.suite,
        leaf_sec,
        "handshake",
        b"",
        self.suite.hash_len(),
      )
      let app_sec = @crypto.expand_with_label(
        self.suite,
        leaf_sec,
        "application",
        b"",
        self.suite.hash_len(),
      )
      self.nodes[node.reinterpret_as_int()] = None
      self.handshake_ratchets[li] = Some(
        HashRatchet::new(
          self.suite,
          hs_sec,
          max_forward_distance=self.max_forward_distance,
        ),
      )
      self.application_ratchets[li] = Some(
        HashRatchet::new(
          self.suite,
          app_sec,
          max_forward_distance=self.max_forward_distance,
        ),
      )
    }
  }
}

///|
fn SecretTree::get_ratchet(
  self : SecretTree,
  leaf_index : UInt32,
  content_type : @types.ContentType,
) -> HashRatchet raise @types.MlsError {
  self.ensure_leaf_ratchets(leaf_index)
  let li = leaf_index.reinterpret_as_int()
  let opt = match content_type {
    Application => self.application_ratchets[li]
    Proposal | Commit => self.handshake_ratchets[li]
  }
  match opt {
    Some(r) => r
    None => raise @types.MlsError("ratchet initialization failed")
  }
}

///|
/// Consume the next sending key/nonce for `(leaf_index, content_type)`.
pub fn SecretTree::next_key_nonce(
  self : SecretTree,
  leaf_index : UInt32,
  content_type : @types.ContentType,
) -> RatchetKeyNonce raise @types.MlsError {
  self.get_ratchet(leaf_index, content_type).next_key_nonce()
}

///|
fn SecretTree::peek_node_secret(
  self : SecretTree,
  node : UInt32,
) -> Bytes raise @types.MlsError {
  let idx = node.reinterpret_as_int()
  match self.nodes[idx] {
    Some(sec) => sec
    None =>
      match @treemath.parent(node, self.n_leaves) {
        None => raise @types.MlsError("secret tree root secret missing")
        Some(p) => {
          let parent_sec = self.peek_node_secret(p)
          let left_node = match @treemath.left(p) {
            Some(l) => l
            None => raise @types.MlsError("internal tree math error")
          }
          let label = if node == left_node { b"left" } else { b"right" }
          @crypto.expand_with_label(
            self.suite,
            parent_sec,
            "tree",
            label,
            self.suite.hash_len(),
          )
        }
      }
  }
}

///|
/// Pure read-only lookup of the receiving key/nonce for `(leaf_index, content_type, generation)`
/// without mutating tree nodes or advancing ratchets. Call `key_nonce_for_generation`
/// immediately after message authentication succeeds to commit forward-secret erasure.
pub fn SecretTree::peek_key_nonce_for_generation(
  self : SecretTree,
  leaf_index : UInt32,
  content_type : @types.ContentType,
  generation : UInt32,
) -> RatchetKeyNonce raise @types.MlsError {
  let li = leaf_index.reinterpret_as_int()
  if li < 0 || leaf_index >= self.n_leaves {
    raise @types.MlsError("leaf index \{leaf_index} out of bounds")
  }
  let existing = match content_type {
    Application => self.application_ratchets[li]
    Proposal | Commit => self.handshake_ratchets[li]
  }
  match existing {
    Some(r) => r.peek_key_nonce_for_generation(generation)
    None => {
      let leaf_sec = self.peek_node_secret(@treemath.leaf_to_node(leaf_index))
      let label = match content_type {
        Application => "application"
        Proposal | Commit => "handshake"
      }
      let init_sec = @crypto.expand_with_label(
        self.suite,
        leaf_sec,
        label,
        b"",
        self.suite.hash_len(),
      )
      HashRatchet::new(
        self.suite,
        init_sec,
        max_forward_distance=self.max_forward_distance,
      ).peek_key_nonce_for_generation(generation)
    }
  }
}

///|
/// Consume the receiving key/nonce for `(leaf_index, content_type, generation)`.
pub fn SecretTree::key_nonce_for_generation(
  self : SecretTree,
  leaf_index : UInt32,
  content_type : @types.ContentType,
  generation : UInt32,
) -> RatchetKeyNonce raise @types.MlsError {
  self
  .get_ratchet(leaf_index, content_type)
  .key_nonce_for_generation(generation)
}

///|
/// Forward-secrecy introspection: returns `true` iff the SecretTree root node
/// (`encryption_secret`) is still stored (before the first message is sent/received).
pub fn SecretTree::has_root_secret(self : SecretTree) -> Bool {
  let r = (@treemath.root(self.n_leaves) catch { _ => return false }).reinterpret_as_int()
  self.nodes[r] is Some(_)
}

///|
/// Forward-secrecy introspection: returns `true` iff `node` still holds a secret.
pub fn SecretTree::has_node_secret(self : SecretTree, node : UInt32) -> Bool {
  let idx = node.reinterpret_as_int()
  if idx < 0 || idx >= self.nodes.length() {
    false
  } else {
    self.nodes[idx] is Some(_)
  }
}

///|
/// Count how many tree nodes currently hold unsplit intermediate secrets.
pub fn SecretTree::retained_node_count(self : SecretTree) -> Int32 {
  let mut count = 0
  for item in self.nodes {
    if item is Some(_) {
      count = count + 1
    }
  }
  count
}

///|
/// Count total buffered unconsumed out-of-order message keys across all leaf ratchets.
pub fn SecretTree::out_of_order_count(self : SecretTree) -> Int32 {
  let mut count = 0
  for r in self.handshake_ratchets {
    match r {
      Some(hr) => count = count + hr.out_of_order_count()
      None => ()
    }
  }
  for r in self.application_ratchets {
    match r {
      Some(hr) => count = count + hr.out_of_order_count()
      None => ()
    }
  }
  count
}

///|
/// Inspect the current next generation of an initialized leaf ratchet (without advancing it).
pub fn SecretTree::next_generation(
  self : SecretTree,
  leaf_index : UInt32,
  content_type : @types.ContentType,
) -> UInt32? {
  let li = leaf_index.reinterpret_as_int()
  if li < 0 || leaf_index >= self.n_leaves {
    return None
  }
  let opt = match content_type {
    Application => self.application_ratchets[li]
    Proposal | Commit => self.handshake_ratchets[li]
  }
  match opt {
    Some(r) => Some(r.next_generation())
    None => None
  }
}

///|
/// RFC 9420 §6.3.2 sender_data_key and sender_data_nonce derivation.
pub fn sender_data_key_nonce(
  suite : @types.CipherSuite,
  sender_data_secret : Bytes,
  ciphertext : Bytes,
) -> (Bytes, Bytes) raise @types.MlsError {
  let sample_len = if ciphertext.length() < suite.hash_len() {
    ciphertext.length()
  } else {
    suite.hash_len()
  }
  let sample = @crypto.slice_bytes(ciphertext, 0, sample_len)
  let key = @crypto.expand_with_label(
    suite,
    sender_data_secret,
    "key",
    sample,
    suite.aead_key_len(),
  )
  let nonce = @crypto.expand_with_label(
    suite,
    sender_data_secret,
    "nonce",
    sample,
    suite.aead_nonce_len(),
  )
  (key, nonce)
}
