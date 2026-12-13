### NET-SOR-0007 — DEX jobs carry two auth entries
- old: R8-5 · status: current · owner: no · date: 2026-10-03 · normative: networks/soroban.md#NET-SOR-0007 · superseded-by: —

**Rule.** A relayed DEX job carries two auth entries.
**Why.** `settle` needs both the maker's and the taker's `require_auth`, while a `signed_op` job carried only one signature.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 141.
Change (2026-11-02, branch `ua8-soroban` B9a review, after N2): a DEX `settle` is a `ua_metatx` job with named `args`, its native legs in `op.auth`; `signed_op`'s `extra.auth` stays and `extra.call` is gone.
