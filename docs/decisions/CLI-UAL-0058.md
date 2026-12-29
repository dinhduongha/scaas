<a id="CLI-UAL-0058"></a>
### CLI-UAL-0058 — The reference readers check `--registry` against the token's `ChainEnv` (owner 2026-11-08)
- old: — · status: current · owner: yes · date: 2026-11-08 · normative: decisions/CLI-UAL-0058.md#CLI-UAL-0058 · superseded-by: —

**Rule.** `pqz-read` and `zether-read-balance` read the token's code at the read block (`eth_getCode`) and take its `ChainEnv`
at the fixed offsets of a clone of a chain-neutral release (the 45-byte EIP-1167 proxy, then `chainUid ‖ registry ‖ govRouter ‖
smartKeyAccountImpl ‖ hedera ‖ nDeps ‖ deps ‖ nParams ‖ params`, chain-neutral spec §2, the layout `create3_kat.json` pins): a
code that is not exactly such a clone is refused (requirement 5), a `--registry` other than the env's `registry` is refused
(requirement 6), each with the readers' one refusal, before any key is used.
**Why.** Owner 2026-11-08, closing the stated residual "`--registry` unchecked against the token's registry": since the
chain-neutral releases the registry is in the token's code env, readable at one block like any word.
**Status.** BUILT: `ua-rs` `factory::clone_env` (`tests/factory.rs` `chain_env_kat_rows`), `pqz-read`, `zether-read-balance`
(`clone_registry_is_the_kat_layout`); the `anvil` tests write real clones with their env. UNAUDITED.
**Source.** owner 2026-11-08; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T20b.
