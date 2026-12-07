### NET-NEAR-0018 — NEAR: native UA kind 0x0017 near-account
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0018 · superseded-by: —

**Rule.** Native kind `0x0017 near-account` in `kinds.json` and every reproducer (Solidity `UAKinds`, `ua.js`, `ua-rs`,
`ua-py`, `ua-go`, `ua-cs`), member flag false; `msig` (kind 288) on NEAR (controller call, owner: the controller chooses).
The `UAKinds` change alters EVM bytecode, so it ran forge at the four sets, the size gate and `docs_check` (not the
full pqz-core gate): 1482 / 1482 / 1480 / 1473 passed, then 1484 / 1484 / 1482 / 1475 after the rebase; `UARegistry`
+108 B. Named and implicit ids cannot collide (a 64-hex id is always implicit; a collision needs a sha256 preimage);
like the other 32-byte natives the id is kind-free. The deployed SCaaS testnet `UARegistry` (7622) learns the kind at
its next reset. Status: BUILT (`824e97af`, `8c7ce176`; the OZ nested `lib/` remap fix `a01357a9` cherry-picked first).
**Why.** A NEAR account as holder or msig member needs a kind; the contract cannot read access keys, so the member
counts as the predecessor.
**Cost if wrong.** A kind renumbering regenerates `kinds.json` and every reproducer.
**Source.** spec §0, §3.3, §8; near-algorand Task 2 report.
