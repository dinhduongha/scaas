### NET-ALG-0012 — Algorand router: one atomic group, target sent by a keyless executor LogicSig
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0012 · superseded-by: —

**Rule.** Atomicity: an atomic group, no escrow (the owner left the best option to the controller → controller call); the target
call is sent by a keyless executor LogicSig, never the lane (controller call, owner: the controller chooses). Task 15
pre-flight and choices (controller 2026-10-29): group `[MBR → router]? … [MBR → target]? [target, sender = executor]
[router.relay] [carries…]`; relayer-bound DEX orders through the router are checked against the sender of `relay` at
`group_index + 1` (router id fixed at DEX creation); the executor approves only an `ApplicationCall` NoOp followed by
`relay` on its router; the router refuses the `add_key_native` selector and checks exists, NoOp, ≠ router, sender ==
executor, payee ≠ executor; salt = `op.extra`; `RelayFeePaid` carries the token and target app ids; `RELAY_COST`
1,000 via `ensure_budget`; a static proof that no approval sets `RekeyTo` / `CloseRemainderTo` / `AssetCloseTo` in an
inner transaction; a test-only RelayTarget fixture. Ruling m1: the relay-sender rule is on the DEX only; token,
account and mandate ops via the router need relayer zero (NEAR parity; front-runnable by direct submission, a
relayer-only grief); the token has no router id though spec §4.1 says so. m3: the OnCompletion NoOp check stays (the
sole guard if the executor ever had a key). m2: surviving mutants accepted as defence in depth. Status: BUILT
(`22296ddc`, `23c8530a`).
**Why.** A failing target, router or pay rejects the whole group: CTR-MTX-0016 with no residual.
**Cost if wrong.** A router id in every app would close the grief (an optional later design, TODO.md).
**Source.** spec §0, §4.8; near-algorand Task 15 report (choices 1–11), review.
