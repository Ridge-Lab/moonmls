///|
/// RFC 9420 §7 Ratchet Tree: resolution, tree hash, parent hash verification,
/// leaf signature verification, and Add/Update/Remove tree operations.

///|
pub struct RatchetTree {
  nodes : Array[@types.TreeNode?]
}

///|
/// Construct a RatchetTree from raw decoded nodes, extending with trailing blanks
/// to the full power-of-2 binary tree size required by RFC 9420 §7.1.
pub fn RatchetTree::from_nodes(
  raw : Array[@types.TreeNode?],
) -> RatchetTree raise @types.MlsError {
  if raw.length() == 0 {
    raise @types.MlsError("ratchet tree cannot be empty")
  }
  let min_leaves = ((raw.length() + 1) / 2).reinterpret_as_uint()
  let full_leaves = @treemath.full_tree_leaves(min_leaves)
  let width = @treemath.node_width(full_leaves).reinterpret_as_int()
  let nodes : Array[@types.TreeNode?] = Array::make(width, None)
  for i = 0; i < raw.length(); i = i + 1 {
    nodes[i] = raw[i]
  }
  { nodes, }
}

///|
/// Create a single-member RatchetTree containing one initial LeafNode.
pub fn RatchetTree::new_single(leaf : @types.LeafNode) -> RatchetTree {
  { nodes: [Some(Leaf(leaf))], }
}

///|
pub fn RatchetTree::copy(self : RatchetTree) -> RatchetTree {
  let out : Array[@types.TreeNode?] = Array::makei(self.nodes.length(), i => {
    match self.nodes[i] {
      None => None
      Some(Leaf(l)) => Some(Leaf(l))
      Some(Parent(p)) =>
        Some(
          Parent({
            encryption_key: p.encryption_key,
            parent_hash: p.parent_hash,
            unmerged_leaves: p.unmerged_leaves.copy(),
          }),
        )
    }
  })
  { nodes: out, }
}

///|
pub fn RatchetTree::n_nodes(self : RatchetTree) -> UInt32 {
  self.nodes.length().reinterpret_as_uint()
}

///|
pub fn RatchetTree::n_leaves(self : RatchetTree) -> UInt32 {
  ((self.nodes.length() + 1) / 2).reinterpret_as_uint()
}

///|
pub fn RatchetTree::node_at(
  self : RatchetTree,
  node : UInt32,
) -> @types.TreeNode? {
  let idx = node.reinterpret_as_int()
  if idx < 0 || idx >= self.nodes.length() {
    None
  } else {
    self.nodes[idx]
  }
}

///|
pub fn RatchetTree::leaf_at(
  self : RatchetTree,
  leaf_index : UInt32,
) -> @types.LeafNode? {
  match self.node_at(@treemath.leaf_to_node(leaf_index)) {
    Some(Leaf(l)) => Some(l)
    _ => None
  }
}

///|
/// Return the trimmed node array (no trailing blanks) for RFC 9420 §12.4.3.3 serialization.
pub fn RatchetTree::to_truncated_nodes(
  self : RatchetTree,
) -> Array[@types.TreeNode?] {
  let mut end = self.nodes.length()
  while end > 0 && self.nodes[end - 1] is None {
    end = end - 1
  }
  Array::makei(end, i => self.nodes[i])
}

///|
pub fn RatchetTree::encode(self : RatchetTree) -> Bytes raise @types.MlsError {
  @codec.encode_ratchet_tree(self.to_truncated_nodes())
}

///|
pub fn RatchetTree::decode(data : Bytes) -> RatchetTree raise @types.MlsError {
  RatchetTree::from_nodes(@codec.decode_ratchet_tree(data))
}

///|
/// RFC 9420 §7.4 Resolution of a node in the ratchet tree.
pub fn RatchetTree::resolution(
  self : RatchetTree,
  node : UInt32,
) -> Array[UInt32] raise @types.MlsError {
  let out : Array[UInt32] = []
  self.collect_resolution(node, out)
  out
}

///|
fn RatchetTree::collect_resolution(
  self : RatchetTree,
  node : UInt32,
  out : Array[UInt32],
) -> Unit raise @types.MlsError {
  match self.node_at(node) {
    Some(Leaf(_)) => out.push(node)
    Some(Parent(p)) => {
      out.push(node)
      for ul in p.unmerged_leaves {
        out.push(@treemath.leaf_to_node(ul))
      }
    }
    None =>
      if !@treemath.is_leaf(node) {
        match @treemath.left(node) {
          Some(l) => self.collect_resolution(l, out)
          None => ()
        }
        match @treemath.right(node, self.n_leaves()) {
          Some(r) => self.collect_resolution(r, out)
          None => ()
        }
      }
  }
}

///|
fn array_contains_uint(arr : Array[UInt32], target : UInt32) -> Bool {
  for x in arr {
    if x == target {
      return true
    }
  }
  false
}

///|
/// RFC 9420 §7.8 Compute the tree hash of `node`, optionally excluding `excluded_leaves`
/// (used for computing `original_sibling_tree_hash` in parent-hash verification).
pub fn RatchetTree::node_tree_hash_excluding(
  self : RatchetTree,
  suite : @types.CipherSuite,
  node : UInt32,
  excluded_leaves : Array[UInt32],
) -> Bytes raise @types.MlsError {
  if @treemath.is_leaf(node) {
    let leaf_index = match @treemath.node_to_leaf(node) {
      Some(li) => li
      None => raise @types.MlsError("expected leaf node")
    }
    let w = @codec.Writer::new()
    w.write_u8(b'\x01')
    w.write_u32(leaf_index)
    let opt_leaf : @types.LeafNode? = if array_contains_uint(
        excluded_leaves, leaf_index,
      ) {
      None
    } else {
      match self.node_at(node) {
        Some(Leaf(l)) => Some(l)
        None => None
        Some(Parent(_)) =>
          raise @types.MlsError("parent node at leaf index \{node}")
      }
    }
    w.write_optional(opt_leaf, @codec.encode_leaf_node)
    @crypto.hash(suite, w.to_bytes())
  } else {
    let left_node = match @treemath.left(node) {
      Some(l) => l
      None => raise @types.MlsError("missing left child")
    }
    let right_node = match @treemath.right(node, self.n_leaves()) {
      Some(r) => r
      None => raise @types.MlsError("missing right child")
    }
    let left_hash = self.node_tree_hash_excluding(
      suite, left_node, excluded_leaves,
    )
    let right_hash = self.node_tree_hash_excluding(
      suite, right_node, excluded_leaves,
    )
    let opt_parent : @types.ParentNode? = match self.node_at(node) {
      None => None
      Some(Parent(p)) => {
        let filtered_unmerged : Array[UInt32] = []
        for ul in p.unmerged_leaves {
          if !array_contains_uint(excluded_leaves, ul) {
            filtered_unmerged.push(ul)
          }
        }
        Some({
          encryption_key: p.encryption_key,
          parent_hash: p.parent_hash,
          unmerged_leaves: filtered_unmerged,
        })
      }
      Some(Leaf(_)) =>
        raise @types.MlsError("leaf node at parent index \{node}")
    }
    let w = @codec.Writer::new()
    w.write_u8(b'\x02')
    w.write_optional(opt_parent, @codec.encode_parent_node)
    w.write_vlbytes(left_hash)
    w.write_vlbytes(right_hash)
    @crypto.hash(suite, w.to_bytes())
  }
}

///|
/// RFC 9420 §7.8 Tree hash of a specific node.
pub fn RatchetTree::node_tree_hash(
  self : RatchetTree,
  suite : @types.CipherSuite,
  node : UInt32,
) -> Bytes raise @types.MlsError {
  self.node_tree_hash_excluding(suite, node, [])
}

///|
/// RFC 9420 §7.8 Root tree hash of the ratchet tree.
pub fn RatchetTree::tree_hash(
  self : RatchetTree,
  suite : @types.CipherSuite,
) -> Bytes raise @types.MlsError {
  self.node_tree_hash(suite, @treemath.root(self.n_leaves()))
}

///|
/// RFC 9420 §7.9 Compute ParentHash = Hash(ParentHashInput).
pub fn compute_parent_hash(
  suite : @types.CipherSuite,
  encryption_key : Bytes,
  parent_hash : Bytes,
  original_sibling_tree_hash : Bytes,
) -> Bytes raise @types.MlsError {
  let w = @codec.Writer::new()
  w.write_vlbytes(encryption_key)
  w.write_vlbytes(parent_hash)
  w.write_vlbytes(original_sibling_tree_hash)
  @crypto.hash(suite, w.to_bytes())
}

///|
fn RatchetTree::node_parent_hash(self : RatchetTree, node : UInt32) -> Bytes? {
  match self.node_at(node) {
    Some(Parent(p)) => Some(p.parent_hash)
    Some(Leaf(l)) =>
      match l.leaf_node_source {
        Commit(ph) => Some(ph)
        _ => None
      }
    None => None
  }
}

///|
/// RFC 9420 §7.9.2 Check if parent node `p_node` is parent-hash valid for child `child`
/// (with sibling `sibling`).
fn RatchetTree::is_parent_hash_valid_for_child(
  self : RatchetTree,
  suite : @types.CipherSuite,
  p : @types.ParentNode,
  child : UInt32,
  sibling : UInt32,
) -> Bool raise @types.MlsError {
  let sibling_hash = self.node_tree_hash_excluding(
    suite,
    sibling,
    p.unmerged_leaves,
  )
  let expected_ph = compute_parent_hash(
    suite,
    p.encryption_key,
    p.parent_hash,
    sibling_hash,
  )
  let child_res = self.resolution(child)
  for d in child_res {
    // Exclude unmerged leaves of P from the original child resolution.
    let excluded = match @treemath.node_to_leaf(d) {
      Some(li) => array_contains_uint(p.unmerged_leaves, li)
      None => false
    }
    if !excluded {
      match self.node_parent_hash(d) {
        Some(ph) => if @crypto.constant_time_eq(ph, expected_ph) { return true }
        None => ()
      }
    }
  }
  false
}

///|
/// RFC 9420 §7.9.2 Verify parent-hash integrity of every non-blank parent node in the tree.
pub fn RatchetTree::verify_parent_hashes(
  self : RatchetTree,
  suite : @types.CipherSuite,
) -> Unit raise @types.MlsError {
  let n = self.n_leaves()
  for i = 0; i < self.nodes.length(); i = i + 1 {
    let idx = i.reinterpret_as_uint()
    match self.nodes[i] {
      Some(Parent(p)) => {
        if @treemath.is_leaf(idx) {
          raise @types.MlsError("ParentNode found at leaf index \{idx}")
        }
        let l = match @treemath.left(idx) {
          Some(v) => v
          None => raise @types.MlsError("missing left child")
        }
        let r = match @treemath.right(idx, n) {
          Some(v) => v
          None => raise @types.MlsError("missing right child")
        }
        let valid_left = self.is_parent_hash_valid_for_child(suite, p, l, r)
        let valid_right = self.is_parent_hash_valid_for_child(suite, p, r, l)
        let count = (if valid_left { 1 } else { 0 }) +
          (if valid_right { 1 } else { 0 })
        if count != 1 {
          raise @types.MlsError(
            "parent hash verification failed at node \{idx} (valid children = \{count})",
          )
        }
      }
      Some(Leaf(_)) =>
        if !@treemath.is_leaf(idx) {
          raise @types.MlsError("LeafNode found at parent index \{idx}")
        }
      None => ()
    }
  }
}

///|
/// RFC 9420 §7.2 Verify the signature on a single LeafNode.
pub fn verify_leaf_signature(
  suite : @types.CipherSuite,
  leaf : @types.LeafNode,
  group_id : Bytes?,
  leaf_index : UInt32?,
) -> Unit raise @types.MlsError {
  let tbs = @codec.encode_leaf_node_tbs(leaf, group_id, leaf_index)
  if !@crypto.verify_with_label(
      suite,
      leaf.signature_key,
      "LeafNodeTBS",
      tbs,
      leaf.signature,
    ) {
    raise @types.MlsError("LeafNode signature verification failed")
  }
}

///|
/// Verify signatures on all non-blank leaves in the tree (RFC 9420 §7.2 / §12.4.3.1).
pub fn RatchetTree::verify_all_leaf_signatures(
  self : RatchetTree,
  suite : @types.CipherSuite,
  group_id : Bytes,
) -> Unit raise @types.MlsError {
  let n = self.n_leaves().reinterpret_as_int()
  for li = 0; li < n; li = li + 1 {
    let u = li.reinterpret_as_uint()
    match self.leaf_at(u) {
      Some(leaf) => verify_leaf_signature(suite, leaf, Some(group_id), Some(u))
      None => ()
    }
  }
}

///|
/// Return `true` iff any non-blank node (Leaf or Parent) in this tree holds `key` as its `encryption_key`.
pub fn RatchetTree::contains_encryption_key(
  self : RatchetTree,
  key : Bytes,
) -> Bool {
  for item in self.nodes {
    match item {
      Some(Leaf(l)) =>
        if @crypto.constant_time_eq(l.encryption_key, key) {
          return true
        }
      Some(Parent(p)) =>
        if @crypto.constant_time_eq(p.encryption_key, key) {
          return true
        }
      None => ()
    }
  }
  false
}

///|
/// Return `true` iff any non-blank LeafNode in this tree holds `key` as its `signature_key`.
pub fn RatchetTree::contains_signature_key(
  self : RatchetTree,
  key : Bytes,
) -> Bool {
  let n = self.n_leaves().reinterpret_as_int()
  for li = 0; li < n; li = li + 1 {
    match self.leaf_at(li.reinterpret_as_uint()) {
      Some(l) =>
        if @crypto.constant_time_eq(l.signature_key, key) {
          return true
        }
      None => ()
    }
  }
  false
}

///|
/// RFC 9420 §7.3 Verify key uniqueness across the entire RatchetTree:
/// - Every non-blank node (Leaf or Parent) has a distinct, non-empty `encryption_key`.
/// - Every non-blank LeafNode has a distinct, non-empty `signature_key`.
pub fn RatchetTree::verify_key_uniqueness(
  self : RatchetTree,
) -> Unit raise @types.MlsError {
  let enc_keys : Map[Bytes, UInt32] = Map([])
  let sig_keys : Map[Bytes, UInt32] = Map([])
  for i = 0; i < self.nodes.length(); i = i + 1 {
    let node_idx = i.reinterpret_as_uint()
    match self.nodes[i] {
      None => ()
      Some(Parent(p)) => {
        if p.encryption_key.length() == 0 {
          raise @types.MlsError(
            "empty parent encryption_key at node \{node_idx}",
          )
        }
        match enc_keys.get(p.encryption_key) {
          Some(prev) =>
            raise @types.MlsError(
              "duplicate encryption_key at nodes \{prev} and \{node_idx} (RFC 9420 §7.3)",
            )
          None => enc_keys[p.encryption_key] = node_idx
        }
      }
      Some(Leaf(l)) => {
        if l.encryption_key.length() == 0 {
          raise @types.MlsError("empty leaf encryption_key at node \{node_idx}")
        }
        if l.signature_key.length() == 0 {
          raise @types.MlsError("empty leaf signature_key at node \{node_idx}")
        }
        match enc_keys.get(l.encryption_key) {
          Some(prev) =>
            raise @types.MlsError(
              "duplicate encryption_key at nodes \{prev} and \{node_idx} (RFC 9420 §7.3)",
            )
          None => enc_keys[l.encryption_key] = node_idx
        }
        match sig_keys.get(l.signature_key) {
          Some(prev) =>
            raise @types.MlsError(
              "duplicate leaf signature_key at nodes \{prev} and \{node_idx} (RFC 9420 §7.3)",
            )
          None => sig_keys[l.signature_key] = node_idx
        }
      }
    }
  }
}

///|
/// RFC 9420 §12.1.1 Apply an Add proposal's LeafNode to the tree, returning the assigned leaf index.
pub fn RatchetTree::add_leaf(
  self : RatchetTree,
  leaf : @types.LeafNode,
) -> UInt32 raise @types.MlsError {
  let n = self.n_leaves().reinterpret_as_int()
  let mut free_leaf = -1
  for li = 0; li < n; li = li + 1 {
    if self.nodes[li * 2] is None {
      free_leaf = li
      break
    }
  }
  let assigned = if free_leaf >= 0 {
    free_leaf.reinterpret_as_uint()
  } else {
    // Double the tree width: new width = 2 * old_width + 1.
    let old_len = self.nodes.length()
    for i = 0; i < old_len + 1; i = i + 1 {
      self.nodes.push(None)
    }
    n.reinterpret_as_uint()
  }
  let node_idx = @treemath.leaf_to_node(assigned)
  self.nodes[node_idx.reinterpret_as_int()] = Some(Leaf(leaf))
  let dp = @treemath.direct_path(node_idx, self.n_leaves())
  for p in dp {
    let pi = p.reinterpret_as_int()
    match self.nodes[pi] {
      Some(Parent(pn)) => {
        pn.unmerged_leaves.push(assigned)
        self.nodes[pi] = Some(Parent(pn))
      }
      _ => ()
    }
  }
  assigned
}

///|
/// RFC 9420 §12.1.2 Apply an Update proposal from `sender_leaf`: replace leaf & blank direct path.
pub fn RatchetTree::update_leaf(
  self : RatchetTree,
  sender_leaf : UInt32,
  new_leaf : @types.LeafNode,
) -> Unit raise @types.MlsError {
  if sender_leaf >= self.n_leaves() {
    raise @types.MlsError("update leaf index \{sender_leaf} out of range")
  }
  let node_idx = @treemath.leaf_to_node(sender_leaf)
  self.nodes[node_idx.reinterpret_as_int()] = Some(Leaf(new_leaf))
  for p in @treemath.direct_path(node_idx, self.n_leaves()) {
    self.nodes[p.reinterpret_as_int()] = None
  }
}

///|
/// RFC 9420 §12.1.3 Apply a Remove proposal: blank leaf + direct path, then shrink right-blank halves.
pub fn RatchetTree::remove_leaf(
  self : RatchetTree,
  removed_leaf : UInt32,
) -> Unit raise @types.MlsError {
  if removed_leaf >= self.n_leaves() {
    raise @types.MlsError("remove leaf index \{removed_leaf} out of range")
  }
  let node_idx = @treemath.leaf_to_node(removed_leaf)
  self.nodes[node_idx.reinterpret_as_int()] = None
  for p in @treemath.direct_path(node_idx, self.n_leaves()) {
    self.nodes[p.reinterpret_as_int()] = None
  }
  // Truncate trailing empty right halves while n_leaves > 1.
  while self.n_leaves() > 1U {
    let half_leaves = self.n_leaves() >> 1
    let half_width = @treemath.node_width(half_leaves).reinterpret_as_int()
    let mut right_blank = true
    for i = half_width; i < self.nodes.length(); i = i + 1 {
      if self.nodes[i] is Some(_) {
        right_blank = false
        break
      }
    }
    if right_blank {
      while self.nodes.length() > half_width {
        ignore(self.nodes.pop())
      }
    } else {
      break
    }
  }
}

///|
/// RFC 9420 §4.1.2 Filtered direct path of `leaf_index`: returns array of `(parent_node, copath_node)`
/// for every parent whose copath resolution is non-empty.
pub fn RatchetTree::filtered_direct_path(
  self : RatchetTree,
  leaf_index : UInt32,
) -> Array[(UInt32, UInt32)] raise @types.MlsError {
  let node_idx = @treemath.leaf_to_node(leaf_index)
  let dp = @treemath.direct_path(node_idx, self.n_leaves())
  let cp = @treemath.copath(node_idx, self.n_leaves())
  let out : Array[(UInt32, UInt32)] = []
  for i = 0; i < dp.length(); i = i + 1 {
    let res = self.resolution(cp[i])
    if res.length() > 0 {
      out.push((dp[i], cp[i]))
    }
  }
  out
}

///|
/// Lookup the HPKE encryption public key of a non-blank node (Leaf or Parent).
pub fn RatchetTree::node_encryption_key(
  self : RatchetTree,
  node : UInt32,
) -> Bytes raise @types.MlsError {
  match self.node_at(node) {
    Some(Leaf(l)) => l.encryption_key
    Some(Parent(p)) => p.encryption_key
    None => raise @types.MlsError("blank node \{node} has no encryption key")
  }
}

///|
/// Lookup the signature public key of a non-blank LeafNode.
pub fn RatchetTree::leaf_signature_key(
  self : RatchetTree,
  leaf_index : UInt32,
) -> Bytes raise @types.MlsError {
  match self.leaf_at(leaf_index) {
    Some(l) => l.signature_key
    None =>
      raise @types.MlsError("blank leaf \{leaf_index} has no signature key")
  }
}
