<a id="CLI-PQC-0032"></a>
### CLI-PQC-0032 — A flat session on a chain with a per-transaction gas cap holds at most 64 member keys
- old: — · status: current · owner: yes · date: 2026-12-01 · normative: decisions/CLI-PQC-0032.md#CLI-PQC-0032 · superseded-by: —

**Rule.** A flat PqChat session (`groupMode` 0) created on a chain with a per-transaction gas cap (EIP-7825; the chain
profile's `tx_gas_cap`, or a lowered `Limits::max_regular_gas`) holds at most 64 member keys: the measured range of the SDK's
`app_3 createSession` row (`measured_max` 64). Above it there is no row, the line is not extrapolated (M18) and the whole
estimate is held as regular (the EIP-8037 gas ruling's safe side), so the SDK refuses the creation with `GasAboveTxCap` at prepare, before anything is
signed or sent. A larger group is a tree session (`groupMode` 1), created small and grown by commits. The row is not measured
past 64 members.
**Status.** BUILT (the refusal: `clients/scaas-sdk/tests/app_core.rs`
`a_count_above_the_measured_range_is_refused_on_a_capped_chain`, the row's figure at 64, `GasAboveTxCap` at 65); docs
[pqchat-core](../clients/pqchat-core.md), [scaas-sdk](../clients/scaas-sdk.md). UNAUDITED.
**Why.** Measuring the row further or extrapolating it would change the gas rows' rules for one call; a tree session already
serves large groups.
**Cost if wrong.** A flat group of 65 keys or more cannot be created on a capped chain (the SCaaS testnet has the cap); it is
made as a tree session instead.
**Source.** owner ruling 2026-12-01 on the user-profiles re-review row C-1-open (option (c): state the limit).

Change (owner 2026-12-01, option (a) on the tree-creation question of the same re-review; owner: yes; status: BUILT on
branch `user-profiles-w7`, UNAUDITED): a tree session's creation and each piece of a tree commit are quoted from the chain's
measured tree rows (`PqTreeGas`: the creation per member key, admin and signer kind; the plan's figure per piece), regular
and state apart, through the SDK's `AppCore::prepare_app_call_measured`: the regular bound is the rows' regular part plus
the estimate's excess over the figure, not the whole estimate held as regular. No rule changes and nothing new is measured.
Before it, a 2-key tree creation on anvil with the 2^24 cap (estimate 22,211,252 gas, about 7.5 M of it regular by the forge
rows) was refused `GasAboveTxCap` at prepare (`TreeTooLarge`). With it, this entry's "a larger group is a tree session" holds
on a capped chain without the ML-DSA precompile: the creation takes up to 35 member keys on a 200 M block, 11 on a 60 M block
(the reference rows, an ML-DSA-65 creator on the cached path), and commits grow the group. Tests: `tests/chain_tree.rs` (anvil
`--enable-tx-gas-limit`), `clients/scaas-sdk/tests/app_core.rs` `prepare_app_call_takes_the_rows_regular_bound`.

Change (owner 2026-12-01, option (a) on the fourth re-review's R4-C-2, a flat rekey's ceiling on a capped chain; owner: yes;
status: BUILT on branch `user-profiles-w7`, UNAUDITED): the SDK's reference table has an `app_3 rekey` row, derived by the
gas generator (`clients/scaas-sdk/gas/generate.py`, the input list's `derived`, `--check`) from the forge rows already pinned
in `test/pqchat/PqChatGas.t.sol` (rekeys carrying every wrap at 2, 4 and 20 member keys and two more at 2; `addWraps` at 1 and
10 wraps); nothing new is measured. It is counted by member keys and wraps: all of the call's regular gas on the member keys
(146,000 + 129,087 a key, the forge test's slack of 500 included), a wrap's state the smallest per-wrap slope measured
(2,680,560) and a member key's state the rest of the rekey's slope, so a rekey carrying fewer wraps than member keys is at or
under the row; a plain rekey (the same UAs): an admin rekey that adds a UA also indexes it (up to two new slots, 195,840 state a UA), which no pinned point covers, so such a rekey may pass the row by that much; the 50 % margin and the estimate check (B-1) carry it, nothing lands under-funded (the fifth re-review's B-1); the line is held to 64 member keys, this entry's bound, past the 20 measured. A flat rekey's quote takes the
row's regular part (`prepare_app_call` with the record's signer, as `createSession`), not the whole estimate held as
regular: before it a flat rekey on a capped chain fitted at most 14 member keys. With it a flat session of up to 64 member
keys is rekeyed under the 2^24 regular cap by a signer with a light verify (the row's regular part 8,407,568 at 64, before
the verify, the calldata and the 50 % margin), its state against the block (the record with as many wraps as fit, the rest
by `addWraps`); a heavy verify takes its share (an ML-DSA-65 signer on the registry's cached path, 6.1 M: about 33 member
keys on a chain whose gas table has that cached-path verify row; without one the rekey's quote falls back to the whole estimate held as regular (ARCH-POS-0033), at most 14 member keys (the fifth re-review's X-2)). Tests: `clients/pqchat-core/tests/chain_session.rs` `chain_twenty_members_in_chunks` (anvil `--enable-tx-gas-limit`:
the 20-member rekey, refused before, lands with 13 wraps beside its record), `clients/scaas-sdk/src/op/gas.rs`
`rekey_quote_takes_the_rows_regular_part`, `clients/scaas-sdk/gas/test_generate.py`.
