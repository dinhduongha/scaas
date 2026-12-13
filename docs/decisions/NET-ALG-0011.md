### NET-ALG-0011 — Algorand DEX: stateless and atomic, carried auths
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0011 · superseded-by: —

**Rule.** Pre-flight ruling 3: the DEX app is the caller of the token legs via inner calls from `settle` (CTR-DEX-0009
needs the DEX as caller); "one group" = the relayer's outer group. Task 14 pre-flight and choices (controller
2026-10-29): inner `mtx_trade` calls inside `settle` (no escrow, pending or refund: NEAR's failed-counter-leg issue does
not exist here); Order parity (relayer-bound, fill-or-kill, the full `sell_amount` each side), keyed (holder, lane,
nonce), ARC-4 88 B; `mtx_trade` only when the caller app address == `op.to` == `op.relayer` (no open mode) and takes
no receiver argument (four inner token calls per settle; a permanent 0-balance DEX box per token, 28,500 µALGO);
`settle`'s seventh argument `mbr: uint64[4]`; an empty auth = the next `carry(byte[])` call (needed for a 3-member
passkey msig leg, 2,738 B > 2,048); cancel op 14 / invalidate op 15 via `verify_key`, value legs via `verify`; events
`Matched(settle_id, token_a, token_b, leg_a, leg_b)` + token `OrderFilled` / `OrderCancelled` / `NoncesInvalidated`;
the DEX does not re-check what the token checks; update / delete / opt-in refused. Rulings m1 (the carry scan starts
at `Txn.group_index + 1`), m2 (two carried msig-3 legs pinned 35,000 / 49), n1 (`filled` cannot tell open from
cancelled: read the `o` box), n2 (the node books `Matched` only from the configured DEX). Status: BUILT (`bddf9110`,
`a89df505`; router id check `23c8530a`).
**Why.** Algorand settles both legs synchronously in one call: the EVM shape (README §11 item 1).
**Cost if wrong.** A passkey-msig leg needs a carry call per leg (group size).
**Source.** near-algorand Task 14 report (choices 1–12), review; ledger rulings T14.
