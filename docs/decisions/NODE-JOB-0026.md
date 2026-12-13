### NODE-JOB-0026 — The factory's token and DEX creations are relayable node rows; the config is named, the node encodes initArgs
- old: — · status: current · owner: yes · date: 2026-11-12 · normative: node/job-api.md#NODE-JOB-0026 · superseded-by: —

**Rule.** The router's `mtxCreateToken` and `mtxCreateDex` are node rows of kind `gov_router`, relayable at fee 0 like every state-changing `mtx*`. The job names the creation's config field by field (`args.config`: `IFactoryToken.TokenConfig` or `ISCaaSDex.DexConfig`, a wrapped kind's legs at most 8); the node ABI-encodes it as the factory's `initArgs` and fills the signed `initHash = keccak256(initArgs)`, refusing a job's own `initHash` (`BAD_PAYLOAD`). `mtxCreateInstance`: as it stood here, no row; superseded for that entry by [NODE-JOB-0027](../node/job-api.md#NODE-JOB-0027). **UNAUDITED.**

**Status.** BUILT (branch `ua-mtx-fix2-node`: `typed.rs` rows and the `init!` plan token, `guard.rs` `NOT_ROWS`; tests `typed::tests::creation_rows_encode_the_named_config`, `guard::tests::allow_lists_equal_the_selector_audit_both_directions` (router allow-list 51 -> 53), e2e `router_creations_signed_by_an_eoa`; 5 node mutants killed). Known answer (Fable recheck 2 P3-7): `smartcontracts/vectors/factory/create_config.json`, checked against `IFactoryToken.TokenConfig` and `ISCaaSDex.DexConfig` by forge `CreateConfigKat.t.sol`, read by the node and `clientkeys`; a struct change in Solidity fails there until the vector, the node's `NESTED` rows and the clients follow.

**Why.** Every state-changing `mtx*` is relayable; the explicit-parameters rule keeps a packed config out of node JSON, so the node rebuilds the bytes the factory takes from named fields.

**Cost if wrong.** Without the rows a creator with no gas could not create; with a hex `initArgs` the node would relay a bundle it cannot read.

**Source.** Owner 2026-11-12: the three creations without a node row: build them; rule "every state-changing `mtx*` is relayable, fee 0 too".
