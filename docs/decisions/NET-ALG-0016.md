### NET-ALG-0016 — Algorand adapter: job fields, ids, quote
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0016 · superseded-by: —

**Rule.** Task 17 implementer choices (recorded, controller 2026-10-29, owner may override): no refund on Algorand ⇒
`op_consumed` for every job kind; the DEX pair / leg checks are not replicated (atomic settle + exact simulate); the MBR
parts are signed settle arguments; no escrow; resend term 0; NEAR's lessons on same-token balance, unopened origins
and failing wrappers covered by the exact-group simulate; router config `params.relayfee_app` (`relay_fee.router`
refused); `relay_fee.min_microalgo_value`; `relay_fee.targets = { app id = [method sigs] }` by ARC-4 selector (an app
of the deployment or `add_key_native` is a startup error); network = genesis hash base64, chain key
`algorand:<b64>`; `params.algod_token_env`; addresses (58-char) or decimal app ids; job fields as algorand.md §8; tx id
`0x` + hex txid; `log_index` depth first; fee per byte max(min fee, `fee` × the widest signed size); the lane funding
rule; `key_sets` one record per token. Status: BUILT (`b35de637`, `b872a831`).
**Why.** One shape with the other adapters; algod simulate is exact, so the node checks only what simulate cannot.
**Cost if wrong.** A field rename is a client and ERP connector change.
**Source.** near-algorand Task 17 report (choices 1–16).
Change (2026-12-26, controller call; owner: no, the owner may override; status: SPECIFIED, no code): **a pool error is not an outcome** ([NODE-LANE-0026](NODE-LANE-0026.md)). The group stays valid until its `LastValid` and may sit in another node's pool, so the job stays `broadcast` until a round past `LastValid` is read, and the lane box read at that round then decides; a confirmed group is the outcome as before. As built a pool error is `Reverted`, never requeued.
