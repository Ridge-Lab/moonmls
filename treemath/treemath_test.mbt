///|
test "tree-math matches RFC 9420 Appendix C for 1, 2, 4, 8 leaves" {
  assert_eq(@treemath.node_width(1U), 1U)
  assert_eq(@treemath.root(1U), 0U)
  assert_eq(@treemath.left(0U), None)
  assert_eq(@treemath.right(0U, 1U), None)
  assert_eq(@treemath.parent(0U, 1U), None)
  assert_eq(@treemath.sibling(0U, 1U), None)

  assert_eq(@treemath.node_width(2U), 3U)
  assert_eq(@treemath.root(2U), 1U)
  assert_eq(@treemath.left(1U), Some(0U))
  assert_eq(@treemath.right(1U, 2U), Some(2U))
  assert_eq(@treemath.parent(0U, 2U), Some(1U))
  assert_eq(@treemath.sibling(0U, 2U), Some(2U))
  assert_eq(@treemath.sibling(2U, 2U), Some(0U))

  assert_eq(@treemath.node_width(8U), 15U)
  assert_eq(@treemath.root(8U), 7U)
  let expected_left : Array[UInt32?] = [
    None,
    Some(0U),
    None,
    Some(1U),
    None,
    Some(4U),
    None,
    Some(3U),
    None,
    Some(8U),
    None,
    Some(9U),
    None,
    Some(12U),
    None,
  ]
  let expected_right : Array[UInt32?] = [
    None,
    Some(2U),
    None,
    Some(5U),
    None,
    Some(6U),
    None,
    Some(11U),
    None,
    Some(10U),
    None,
    Some(13U),
    None,
    Some(14U),
    None,
  ]
  let expected_parent : Array[UInt32?] = [
    Some(1U),
    Some(3U),
    Some(1U),
    Some(7U),
    Some(5U),
    Some(3U),
    Some(5U),
    None,
    Some(9U),
    Some(11U),
    Some(9U),
    Some(7U),
    Some(13U),
    Some(11U),
    Some(13U),
  ]
  let expected_sibling : Array[UInt32?] = [
    Some(2U),
    Some(5U),
    Some(0U),
    Some(11U),
    Some(6U),
    Some(1U),
    Some(4U),
    None,
    Some(10U),
    Some(13U),
    Some(8U),
    Some(3U),
    Some(14U),
    Some(9U),
    Some(12U),
  ]
  for i = 0; i < 15; i = i + 1 {
    let x = i.reinterpret_as_uint()
    assert_eq(@treemath.left(x), expected_left[i])
    assert_eq(@treemath.right(x, 8U), expected_right[i])
    assert_eq(@treemath.parent(x, 8U), expected_parent[i])
    assert_eq(@treemath.sibling(x, 8U), expected_sibling[i])
  }
  assert_eq(@treemath.direct_path(0U, 8U), [1U, 3U, 7U])
  assert_eq(@treemath.copath(0U, 8U), [2U, 5U, 11U])
  assert_eq(@treemath.common_ancestor(0U, 6U, 8U), 3U)
  assert_eq(@treemath.common_ancestor(2U, 12U, 8U), 7U)
}
