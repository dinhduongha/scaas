### CLI-PQC-0030 — Owner rulings for `pqchat-core`, 2026-11-17
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: decisions/CLI-PQC-0030.md#CLI-PQC-0030 · superseded-by: —

**Rule.** The owner's rulings as stated (on the Source line), with the rule that carries each. (1) `pqchat-core` depends on `scaas-sdk` like any app core; the SDK has no chat module (CLI-PQC-0001; recorded for the SDK in CTR-CHAT-0001's and CLI-SDK-0014's Changes on branch `scaas-sdk`). (2) Chat (b): ordinary Matrix chat in the default app build, PqChat in the `scaas` build; one matrix-rust-sdk stack, one client, one login; `pqchat-core` takes the app's live Matrix client as its transport and store and sends envelopes as `net.scaas.pqchat.v1` events (CLI-PQC-0005). (3) In scaas-app, `pqchat-core` is the Cargo feature `pqchat` of `app-core-rust` (CLI-PQC-0001). (4) A real-crypto client e2e in the `pqchat-core` plan (CLI-PQC-0012). Earlier rulings it follows, unchanged: recovery from state alone, the 2-person chat first, spam filtered by clients (2026-11-10, CTR-CHAT-0014); consent in clients (D5).
**Status.** SPECIFIED.
**Why.** One place for the round's rulings, each with the rule that carries it.
**Cost if wrong.** A ruling restated from memory with a changed meaning.
**Source.** owner 2026-11-17, relayed by the coordinator: pqchat-core's dependency reversed the same way too; chat option (b), as proposed; the scaas-app contract's section 12 (as proposed, write it into the scaas-app contract); put the e2e into the pqchat-core plan; [spec](../superpowers/specs/2026-11-17-pqchat-core.md) §1.

Change (owner 2026-11-17; status: SPECIFIED): **O11 (a)**: the authorship of session, epoch, leave and removal records rests on the contract's check read through trusted reads (state keeps only their `sigHash`); keeping their signature bytes in state is asked for the next `PqChat` release (b). **O12 (a)**: rooms bound to a PqChat session carry their PQ-encrypted envelopes without Megolm, so the seed and the chain alone recover the history; ordinary Matrix rooms keep Megolm.


Change (owner 2026-11-17, option (b) as proposed, written into the pqchat-core spec; status: PLANNED, not in this round): **O13 (b)**: an optional per-session passphrase, off by default, for sensitive 1:1 sessions: the message keys of an epoch come from `HKDF(epoch key ‖ Argon2id(passphrase, salt))`, the flag and salt inside `sealedInfo`, so the seed alone opens no message of that session; a new UA-7 protocol version with vectors in clientkeys first and its own review; no contract change.
