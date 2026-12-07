<a id="CLI-SDK-0036"></a>
### CLI-SDK-0036 — An app core signs a record only after the user's confirm
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-SDK-0036.md#CLI-SDK-0036 · superseded-by: —

**Rule.** An app core (`pqchat-core`, `pqvault-core`, a third party's) builds the typed record and its quote (from the record's
sizes and the SDK's gas rows) for the review, and calls the SDK's signing entry for that record only on the user's confirm of
that review; a review the user leaves produces no signature call. The simulation follows the signature, as today. A PqChat
message keeps [CLI-PQC-0004](../clients/pqchat-core.md#CLI-PQC-0004)'s form: the user's send is its confirm. A test per core: a review
left makes zero signing calls, its confirmed twin one.
**Status.** BUILT for `pqvault-core`, UNAUDITED: every write returns a `Prepared` (the unsigned record, its wraps, the SDK's
`AppCore::quote_app_call` quote from the gas rows), `PqVault::confirm` makes its one signing call and then the signed record's
`prepare_app_call`; `tests/devices.rs` `nothing_is_signed_before_the_confirm` counts zero signing calls for each write's
dropped review and one for its confirmed twin. BUILT for `pqchat-core` too (branch `pqchat-core-confirm`, UNAUDITED; the gap
found in `scaas-tui`'s plan work closed): every write but a message (a session, an epoch, a leave, a removal, a tree creation,
a tree commit path or path-less, a tree exit, the six topic records) returns a `Prepared` (the SDK's review of the record, the
`quote_app_call` quote of the payer's call, none for a relayed topic write or a tree commit, whose cost is its plan);
`PqChat::confirm` makes its one signing call through the chain port; tests counting the port's signing calls over every write
kind: `tests/session.rs` and `tests/topics.rs` `nothing_is_signed_before_the_confirm` /
`topic_writes_sign_after_confirm_relayed_by_default`, `tests/tree_scenarios.rs` (the tree exits), `tests/chain_tree.rs` (a
creation and a commit on a local chain). [CLI-PQC-0021](../clients/pqchat-core.md#CLI-PQC-0021).
**Why.** A signature made before the confirm exists whether or not the user agrees; a relayer or a bug may then submit it.
**Cost if wrong.** A signed record the user declined, valid on chain.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, F4: sign after the user's confirm, everywhere, PqVault included; [public topics note](../research/2026-11-27-public-topics-ui.md) §8 G6; [PqVault UI note](../research/2026-11-27-pqvault-ui.md) §8 row 23, §9 G16.
