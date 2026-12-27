<a id="CLI-PQC-0033"></a>
### CLI-PQC-0033 — The user chooses the chain of a PqChat session and the chain of its messages; the same chain by default; a test chain as any other; on EVM a message is in contract state or SSTORE2
- old: — · status: current · owner: yes · date: 2026-12-27 · normative: decisions/CLI-PQC-0033.md#CLI-PQC-0033 · superseded-by: —

**Rule.** The user chooses the chain of the session (keys, members, epochs) and the chain of its messages. The default
is the same chain for both. Either may be a test chain: that is the user's choice, and a client neither forces a
long-lived chain nor questions the choice; messages kept on a test chain may go with that chain, which is accepted. On
EVM a message is kept in contract state or in SSTORE2, never only in calldata or in a log. Coin for the fees on the
chosen chains is the user's own matter, and no text warns of a lack of it.
**Status.** SPECIFIED, nothing built.
**Why.** The session's home lists its stores inside the encrypted `sealedInfo` and a reader checks every envelope
against the session, so the store's chain is not trusted for who wrote what and may be any chain the user can pay on.
**Cost if wrong.** A client that keeps a message only in a log, where a new device cannot read it from state; or one
that puts a question between the user and a test chain.
**Source.** Owner direction 2026-12-26 (the user chooses the session's chain and the store's chain, the same by default, test chains included; state or SSTORE2 only; no warning about coin); [research](../research/2026-12-26-pqchat-session-and-store-chains.md) §1; [spec](../superpowers/specs/2026-12-27-gas-fee-accounts-chat-chains.md) §4. The means: [CLI-PQC-0034](CLI-PQC-0034.md).
