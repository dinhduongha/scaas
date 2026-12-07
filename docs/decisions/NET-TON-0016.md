### NET-TON-0016 — Node checks GRAM domain at every door
- old: R10-14(node) · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0016 · superseded-by: —

**Rule.** The node checks the TON Connect domain at every door.
**Why.** `SignedOp` is an ordinary message anyone can send, so a `signData` signature collected by a phishing page ran without passing the ERP; requiring a named relayer was rejected because it kills the open relay and the mesh.
**Cost if wrong.** Pinning the domain on chain means a portal domain change needs a new master and new wallet addresses, accepted because domain binding is TON Connect's anti-phishing layer.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 239.
