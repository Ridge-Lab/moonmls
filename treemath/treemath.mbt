///|
/// RFC 9420 Appendix C: Left-Balanced Binary Tree (LBBT) Math.
///
/// Leaves occupy even node indices `2 * leaf_index`.
/// Parent (interior) nodes occupy odd node indices.
/// A tree with `n` leaves (n >= 1) has `2 * n - 1` nodes.

///|
/// Convert a leaf index (0-based) to its node index in the array representation.
pub fn leaf_to_node(leaf : UInt32) -> UInt32 {
  leaf * 2U
}

///|
/// Convert a node index to its leaf index if it is a leaf (even), else None.
pub fn node_to_leaf(node : UInt32) -> UInt32? {
  if (node & 1U) == 0U {
    Some(node >> 1)
  } else {
    None
  }
}

///|
pub fn is_leaf(node : UInt32) -> Bool {
  (node & 1U) == 0U
}

///|
/// Number of nodes in a tree with `n_leaves` leaves (RFC 9420 Appendix C).
pub fn node_width(n_leaves : UInt32) -> UInt32 {
  if n_leaves == 0U {
    0U
  } else {
    2U * (n_leaves - 1U) + 1U
  }
}

///|
/// Number of leaves in a tree with `n_nodes` nodes.
pub fn leaf_count(n_nodes : UInt32) -> UInt32 raise @types.MlsError {
  if n_nodes == 0U || (n_nodes & 1U) == 0U {
    raise @types.MlsError("ratchet tree must have an odd nonzero node count")
  }
  (n_nodes + 1U) >> 1
}

///|
/// Exponent of the largest power of 2 strictly less than `x` (floor(log2(x - 1)) when x > 1).
/// Matches RFC 9420 Appendix C `log2(x)`.
pub fn log2(x : UInt32) -> UInt32 {
  if x == 0U {
    return 0U
  }
  let mut k = 0U
  while x >> k.reinterpret_as_int() > 0U {
    k = k + 1U
  }
  k - 1U
}

///|
/// Level of node `x` in the tree. Leaves have level 0.
/// Equals the number of trailing 1-bits in `x`.
pub fn level(x : UInt32) -> UInt32 {
  if (x & 1U) == 0U {
    return 0U
  }
  let mut k = 0U
  while ((x >> k.reinterpret_as_int()) & 1U) == 1U {
    k = k + 1U
  }
  k
}

///|
/// Root node index of a tree with `n_leaves` leaves.
pub fn root(n_leaves : UInt32) -> UInt32 raise @types.MlsError {
  if n_leaves == 0U {
    raise @types.MlsError("tree must have at least 1 leaf")
  }
  let w = node_width(n_leaves)
  (1U << log2(w).reinterpret_as_int()) - 1U
}

///|
/// Left child of interior node `x`, or None if `x` is a leaf.
pub fn left(x : UInt32) -> UInt32? {
  let k = level(x)
  if k == 0U {
    None
  } else {
    Some(x ^ (1U << (k - 1U).reinterpret_as_int()))
  }
}

///|
/// Right child of interior node `x` in a tree with `n_leaves` leaves, or None if leaf.
/// Note: in RFC 9420 Appendix C, for full/left-balanced trees of size `n`,
/// `right(x) = x ^ (0x03 << (k - 1))` (for complete power-of-2 trees; when
/// `n` is not a power of 2, `right(x)` descends left until `< node_width(n)`).
/// Wait: RFC 9420 Appendix C defines `right(x)` purely for `x < node_width(n)`
/// where `n` is a power of 2! Wait — let's check RFC 9420 Appendix C carefully:
/// In RFC 9420 (final): ratchet trees are ALWAYS full binary trees of size `2^k`
/// leaves? NO — in RFC 9420 §7.1 / Appendix C: `tree-math.json` has non-power-of-2
/// `n_leaves` (e.g. 3, 5, 6, 7)! For non-power-of-2 `n_leaves`, `right(x)` IS
/// `let mut r = x ^ (3U << (k - 1)); while r >= w { r = left(r) }; r` — NO!
/// In RFC 9420 final (draft-17+), `n_leaves` is ALWAYS padded conceptually to `2^ceil(log2(n))`
/// for tree-math? Let's verify directly against `tree-math.json`!
pub fn right(x : UInt32, n_leaves : UInt32) -> UInt32? {
  let k = level(x)
  if k == 0U {
    return None
  }
  let w = node_width(n_leaves)
  let mut r = x ^ (3U << (k - 1U).reinterpret_as_int())
  while r >= w {
    match left(r) {
      Some(l) => r = l
      None => return None
    }
  }
  Some(r)
}

///|
/// Parent of node `x` in a tree with `n_leaves` leaves, or None if `x == root(n_leaves)`.
pub fn parent(x : UInt32, n_leaves : UInt32) -> UInt32? raise @types.MlsError {
  if n_leaves == 0U {
    raise @types.MlsError("tree must have at least 1 leaf")
  }
  let r = root(n_leaves)
  if x == r {
    return None
  }
  let w = node_width(n_leaves)
  let mut p = x
  while true {
    let k = level(p)
    let b = (p >> (k + 1U).reinterpret_as_int()) & 1U
    p = (p | (1U << k.reinterpret_as_int())) ^
      (b << (k + 1U).reinterpret_as_int())
    if p < w {
      return Some(p)
    }
  }
  None
}

///|
/// Sibling of node `x` in a tree with `n_leaves` leaves, or None if `x == root`.
pub fn sibling(x : UInt32, n_leaves : UInt32) -> UInt32? raise @types.MlsError {
  match parent(x, n_leaves) {
    None => None
    Some(p) => if x < p { right(p, n_leaves) } else { left(p) }
  }
}

///|
/// Direct path from node `x` to the root (excluding `x`, including `root`).
pub fn direct_path(
  x : UInt32,
  n_leaves : UInt32,
) -> Array[UInt32] raise @types.MlsError {
  let out : Array[UInt32] = []
  let mut cur = x
  while true {
    match parent(cur, n_leaves) {
      Some(p) => {
        out.push(p)
        cur = p
      }
      None => break
    }
  }
  out
}

///|
/// Copath of node `x`: sibling of each node on `[x] + direct_path(x)` except root.
pub fn copath(
  x : UInt32,
  n_leaves : UInt32,
) -> Array[UInt32] raise @types.MlsError {
  let out : Array[UInt32] = []
  let mut cur = x
  while true {
    match sibling(cur, n_leaves) {
      Some(s) => out.push(s)
      None => break
    }
    match parent(cur, n_leaves) {
      Some(p) => cur = p
      None => break
    }
  }
  out
}

///|
/// Lowest common ancestor of two distinct nodes `x` and `y` in a tree with `n_leaves` leaves.
pub fn common_ancestor(
  x : UInt32,
  y : UInt32,
  n_leaves : UInt32,
) -> UInt32 raise @types.MlsError {
  if x == y {
    return x
  }
  let mut px = x
  let mut py = y
  let lx = level(px)
  let ly = level(py)
  // Walk up using direct paths until intersection (works for all LBBT sizes).
  ignore(lx)
  ignore(ly)
  let path_x : Array[UInt32] = [px]
  while true {
    match parent(px, n_leaves) {
      Some(p) => {
        path_x.push(p)
        px = p
      }
      None => break
    }
  }
  while true {
    for node in path_x {
      if node == py {
        return py
      }
    }
    match parent(py, n_leaves) {
      Some(p) => py = p
      None => break
    }
  }
  root(n_leaves)
}

///|
/// Smallest power of 2 >= `n` (minimum 1). Used for full binary tree sizing in RFC 9420.
pub fn full_tree_leaves(n_leaves : UInt32) -> UInt32 {
  if n_leaves <= 1U {
    return 1U
  }
  let mut p = 1U
  while p < n_leaves {
    p = p << 1
  }
  p
}
