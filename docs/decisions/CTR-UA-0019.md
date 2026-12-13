### CTR-UA-0019 — UAMetaTransaction has its own typehash in the token domain
- old: R309, UA:Q11 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/accounts.md#CTR-UA-0019 · superseded-by: —

**Why.** `UAMetaTransaction` has its own struct and typehash because `from` is `bytes32`; it is signed in the token's one salted domain (version `"1"`, `chainUid` the implementation's immutable) and keeps explicit shapes (transfer, `pay`, `unwrap`), since a `bytes32` sender cannot run a self-call.
**Cost if wrong.** Clients build two struct shapes; a separate domain version would add a second salt source.
**Source.** `history/specs/2026-10-06-universal-account-design.md:255`, `history/specs/2026-10-06-universal-account-design.md:1410`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-9, §7 (CTR-UA-0019 row).
Change (2026-10-08): both UA structs (`UAMetaTransaction`, `UAMetaTransfer`) share the token domain; the split is CTR-UA-0026. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G8, §3 GC-9.
Change (owner 2026-11-04, `ua*` / `mtx*` merge; status: SPECIFIED, not built): "the registry … 0 = the ledger is off: every `ua*` reverts `UALedgerOff`" is reversed by [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030) (spec row R9): the UA structs are the token's signed structs for every merged operation, and at `registry() == 0` only a derived side reverts `UALedgerOff`; a call whose every side is native runs. The Rule text and `contracts/accounts.md` are rewritten by the build.
