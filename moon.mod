name = "Ridge-Lab/moonmls"

version = "0.2.1"

readme = "README.md"

repository = "https://github.com/Ridge-Lab/moonmls"

license = "MIT"

keywords = [
  "mls",
  "rfc9420",
  "e2ee",
  "treekem",
  "hpke",
  "crypto",
  "messaging",
  "security",
]

description = "Pure MoonBit IETF MLS (RFC 9420) end-to-end encrypted group messaging protocol engine: TreeKEM, Secret Tree, Key Schedule, framing, and stateful Group API."

preferred_target = "wasm-gc"

import {
  "cc06b/mooncry@0.95.0",
}
