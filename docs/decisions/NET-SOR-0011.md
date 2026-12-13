### NET-SOR-0011 — TTL extension and RestoreFootprint retry
- old: R8-11 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0011 · superseded-by: —

**Rule.** Entries in daily use extend their TTL, and an archived footprint is restored by the lane and retried.
**Why.** Only `save` and `set_payee` extended TTLs, so an account in daily use was archived about 60 days after its last key change and a payee 60 days after it was allowed; a `restorePreamble` from simulation killed the job.
**Cost if wrong.** Payments from an archived account or to an archived payee die as dead jobs.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 233.
Change (2026-10-31, branch `ua-soroban` T9): the node's restore half is **built** (a simulation that restores archived entries is accepted within `params.max_deposit_per_job`; NET-SOR-0023); the UA entries and the mandate and DEX instances extend their TTL on use (NET-SOR-0022).
Change (2026-12-03, owner, the `soroban-ua-gaps` round; status: BUILT on branch `soroban-ua-gaps`, UNAUDITED): `SmartKeyAccount.__check_auth` extends the account instance (30 / 60 days, as `save`) after a good signature; a test pins that `mtx_mandate_pay` extends `Key::Payee` through its read. The end-to-end archive ⇒ restore ⇒ `mined` test stays SPECIFIED. An account deployed before this round has no upgrade and extends only on a key change.
