### CLI-PQC-0021 — `pqchat-core`'s sign after confirm, relayed topic writes, window sorts and the pinned `contentHash`: the client's calls
- old: — · status: current · owner: no · date: 2026-11-28 · normative: clients/pqchat-core.md#CLI-PQC-0021 · superseded-by: —

**Rule.** (Summary; normative [pqchat-core.md](../clients/pqchat-core.md#CLI-PQC-0021).) Controller calls under the owner's rulings
[CLI-SDK-0036](CLI-SDK-0036.md) and [CLI-PQC-0018](CLI-PQC-0018.md): every write returns `Prepared<W>`; `PqChat::confirm` checks what must
hold before the signature (a creation binds its Matrix room and accepts the session there, so a dropped review leaves no
binding), signs once through the chain port and builds the output; a record write's confirm touches no network, its call is
`dispatch` (relayed, or the payer's call; `dispatch_paid` for a relay no gateway queued); `Confirmed::within_review` is
CLI-PQV-0018's rule, `false` without a reviewed payer quote (a relayed write, a tree commit). Only the six topic records are
relayed; a port without gateways is `RelayUnavailable`. The sorts: Top `up − down`, Controversial `min · log2(up + down) /
max` in Q32 integer arithmetic (Reddit's `(up + down)^(min/max)` order without a platform `pow`), Best the Wilson lower bound
at z = 1.2816 with `+ − × ÷ √` on `f64` only, ties by the lower list index; Top and Controversial over the newest 256 ids
against the snapshot, Best over the first 256; a repeated id ranked once; a row folds when `down ≥ up + threshold`, the
threshold the caller's (`None`: no fold). A pinned `contentHash` is compared with the typed digest of each version rebuilt by
the SDK (`pqchat_entry_hash` for version 1, `pqchat_edit_hash` after), the newest 64 versions read: a match names its version,
none equal is `HashMismatch` when every version was read, else `HashUnchecked`. After the review of 2026-11-28: a topic
record's `seq` or `version` from trusted reads; a rekey's slot and a path-less `try` checked (the `try` reserved) before the
signature; a creation's room bound after it; the relay's outcome names each refusal.
**Status.** BUILT on branch `pqchat-core-confirm`, UNAUDITED (tests named in the normative section).
**Why.** The owner's rulings left the API shape, the sort arithmetic and the bound of the version scan open; a `pow` or `exp`
of a platform's libm is not correctly rounded, so two clients could order a near-tie apart.
**Cost if wrong.** A front-end that cannot follow the API; two clients that order one feed differently; a reader that reads
an unbounded number of versions a node claims.
**Source.** Controller calls 2026-11-28 under the owner rulings of 2026-11-27 (CLI-SDK-0036, CLI-PQC-0018).

**Change (controller call 2026-12-31, the review of `scaas-tui` of that day; owner: no, the owner may override; BUILT, UNAUDITED).** Where the next `addWraps` of a record starts is read from contract state at home (the wraps in state from the first with none missing, the last of them final, else `EpochNotFinal`), never from the process's own count. That holds within one process (a dismissed review, a call that never landed or landed late, a gap); across a restart it is PLANNED: the record and its wraps are in memory only, and the user makes a new rekey from the same parent, which the contract takes since an incomplete child holds no slot. The text: [pqchat-core.md](../clients/pqchat-core.md#wraps-from-state).

Change (2027-01-01; owner: no, a controller call under the owner's ruling of that day on CTR-CHAT-0011, the owner may override; status: SPECIFIED, not built, UNAUDITED): a send in a flat session is refused `NotMember` before anything is sealed or signed when the sender's `leftIn` or `removedIn` flag is set at home on the epoch in use; a reader drops nothing. The text: [clients/pqchat-core.md#gone-member-post](../clients/pqchat-core.md#gone-member-post).
Change (2027-01-01; controller call; owner: no, the owner may override; status: BUILT, UNAUDITED): the refusal of a gone member's flat send is `SessionEnded` with the last epoch and the reason, as the code answers it, before a counter is taken and on every store; old, the line above said `NotMember`, SPECIFIED. The contract's refusal stays `PqChatNotMember`.
