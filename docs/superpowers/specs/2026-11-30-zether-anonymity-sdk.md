# Zether anonymity: the SDK layer

**Status:** SPECIFIED; nothing built; **UNAUDITED**. One layer of the Zether anonymity design, split by layer (owner
2026-12-01); the overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings,
security, the privacy table (§12), the vectors, the node (§13) and the open questions. Rule ids and section numbers are
the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-22's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Consumes (the layer below):** [`ua-rs`](2026-11-30-zether-anonymity-ua-rs.md)'s derivations, recovery (ZAP-53),
  proving, signing and sealing (ZAP-74 … ZAP-76); the [contract](2026-11-30-zether-anonymity-contract.md)'s entries,
  views, ordered pages, errors (§5, ZAP-66), the payment KEM record (ZAP-54) and its gas figures (§10) through
  `scaas-rpc`; the node's job API and gateway as their client.
- **Offers (the layers above):** the calls of ZAP-77 with their named refusals, the note states and records of ZAP-78,
  quotes, events by subscription.
- **Build when:** the `ua-rs` layer is merged (ZAP-71).

## 12. Wallet privacy (part of §12; SPECIFIED)

<a id="ZAP-52"></a>**ZAP-52 — Wallet privacy rules:** prove against the newest root (an old root narrows the set and, as a habit, fingerprints a wallet); use
the relayers' public fee schedule (an odd fee links); submit through a relayer, never the user's own account; a payer
learns the payee's `a` for that address index, so a payee gives each payer a fresh index (ZAP-53). Further rules (spec
review E-10): **amounts** — a full public withdraw (`w + fee = v`) of a hidden deposit links to it for anyone who knows
`v` (the payer of a delivered note; the auditor under `FULL` even with the auditor link off), so the wallet prefers the
hidden-amount withdraw, else rounds or splits public amounts and warns before a full one; **expiry** — `validUntilBlock`
is taken from a fixed set of offsets from the current block, never a free value; **recipient** — the wallet warns on a
recipient linked to the depositor (the depositor UA itself on the `ZETHER` leg, a public account the depositor funded):
it undoes the hop. Stated leaks: the relayer sees recipient, leg, amount and the sender's network address before anyone
else; a delivery record present or absent marks a deposit as a payment or a self-deposit (a self-deposit may carry a
dummy record at ≈ 2.7 M state gas, payload and its slot, a wallet option, not a rule).

## 13. Scanning and the wallet (part of §13; SPECIFIED)

<a id="ZAP-56"></a>**ZAP-56 — Scanning and reads** (wallet and auditor). **Integrity** (spec review E-3, A-14): delivery records, leaves,
roots, deposit and spend records feed a decryption and the acceptance of a payment, so they follow ARCH-POS-15's rule
for reads that feed a decryption (named or default nodes, or discovered nodes only under the majority option with at
least three); the wallet recomputes the root from the leaf pages and accepts only against a root of `poolRoots()` read
that way. **Privacy** (Codex ALL-1; spec review A-14 closed only the path): a node sees every read, and majority
agreement gives integrity, not query privacy. So a wallet's and an auditor's pool reads are whole ordered pages from
position 0 or the reader's last position (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, and the root
rings), plus reads keyed by the reader's own UA (its Zether account and its own transfer records `R`, `poolNonce(ua)`,
its payment KEM versions, ZAP-54), which name only what the node already sees the reader to be. It sends no read keyed
by a value of its notes: no `poolNullifier`, `poolDeposit`, `poolCredit` or `poolAuditorLink` with a nullifier, label,
leaf or change index of its own, and no page chosen around its own position; matching (leaves, labels, nullifiers,
hidden credits by `Y_rcpt`, auditor records) is local. The auditor reads the labels from the `poolDeposits` pages and
each withdraw's `(cA, dA, cCp, keyEpoch)` from the `poolSpends` pages (ZAP-40). Building an entry reads nothing keyed
either (Codex RR-3): a ragequit takes the depositor and the payout source from the label's deposit record in the
scanned `poolDeposits` pages, and the leaf index, the opening and the stored leaf from the selected live note of the
locally rebuilt line (ZAP-53 (2), the `poolSpends` and `poolLeaves` pages): a deposit's unspent note sits at the
record's `leafIndex`, a change note at the preceding spend's `changeIndex`, never at the record's `leafIndex` (Codex
R2-2: the deposit position with the current opening fails the stored-leaf check, the original opening hits a spent
nullifier); a withdraw takes its path from the leaf pages. **Checkpoints** (Codex RR-4): pages are
append-only except `excluded`, which an exclusion flips in place behind any cursor, possibly with count and note root
unchanged. So a wallet's or auditor's checkpoint (its last position per list) is bound to the block it was read at
(number and hash) and to `assocEpoch`; every incremental read runs at one block, under ARCH-POS-15; when `assocEpoch`
moved, the reader rereads the `poolDeposits` pages from position 0 at one block and accepts them only when the
association tree they give equals that block's association root (ZAP-12); a checkpoint whose block is no longer
canonical is discarded and the reader resumes from its last canonical one. **Test:** a fresh wallet (ZAP-53's recovery
test) and a fresh auditor recover against a node that serves no logs and records every request; the test fails if a
request carries a nullifier, label, leaf or change index of the recovered notes outside a whole page; the trace
continues through preparing and cancelling a ragequit, of a deposit's note and of a change note (RR-3), and a
change-note ragequit built from the live note's index and opening lands, verifies and pays its remaining value
(R2-2). Checkpoint
vectors (RR-4): an exclusion behind the cursor with no deposit after it, the note shown excluded on the next scan; a
checkpoint on a block reorganised away discarded.
**Per delivery record** from the last position: decapsulate with each own `zether-pool` payment KEM version and open;
take the sealed `k` and accept only if the leaf rebuilt with `a_k` of that `k` **and the UA and version of the key that
opened the record** (ZAP-53) equals `leaves[leafIndex]`. The pairing is cryptographic, not remembered (spec review R-6,
replacing E-4's request-log quarantine): a note made for an `a_k` learned from one request and delivered under another
key version fails the leaf check and is dropped, with no device log, so a reinstall changes nothing (spec review E-4's
linking stays closed). Residual, informational: a past payer can still send dust under the pair it was given; the
label check below covers what is shown. A note whose nullifier is in the spend pages is followed to its change leaf as
ZAP-53 (2) (spec review A-6) and dropped only when no leaf matches. **Before showing** a received note the wallet checks
its label in the pages it already holds (under `CHAIN_DERIVED` not `excluded` in the `poolDeposits` pages; under
`NAMED_ASP` ZAP-26's spendability against the ASP window, not only its newest root) and shows that the note's exit
depends on that label (spec review E-5); under `CREATOR` it shows the note as revocable by the label's depositor until
withdrawn (ZAP-33). Failures drop silently. ≈ one hybrid decapsulation per record and version (tens of microseconds;
10^6 records ≈ 30–60 s of one core, after which the scan is incremental [estimate, PQZ note §7.3]).

<a id="ZAP-59"></a>**ZAP-59 — Wallet.** Shows what each step reveals (§12) before signing; never submits a withdraw from the user's own
account; sets `passed = 1` on a `CREATOR` deposit for another owner and writes its creator memo; under `CREATOR` shows a
received note as revocable by the label's depositor until withdrawn, never as settled money, names that depositor and,
while the token is paused, says the depositor can still revoke it and the payee cannot withdraw (spec review E-1, A-17,
R2-5); warns before a deposit for another owner under `NAMED_ASP` that an
exclusion locks it unless both cooperate (ZAP-46); keeps pool notes in the device vault with the balance cache rules of
CTR-ZTH-19 / -24 (key `chainId:ua:token` plus the pool).

<a id="ZAP-60"></a>**ZAP-60 — The 30-root window's liveness.** A withdraw lands only if at most 29 inserts happen between its root and its
inclusion; 30 cheap pool operations (≈ 30 × 3.18 M regular [estimate from measured]; one zero-value note reused for
ever, ≈ 96 M gas per expiry round) expire every proof in flight. **Honest load alone** (spec review E-7; ruling 10 not
reopened): withdraws fail without any attacker once the pool sees more than `30 / (t_prove + t_queue + t_incl)`
inserts per second; at a 60 M block and ≈ 3.2 M per insert a block holds ≈ 18, so the window is under two full blocks,
and on a short block time a phone's proving time alone may exceed it. The ceiling is stated per prover target once
ZAP-48's proving times exist; each exclusion voids every association proof in flight as well. The SDK proves against
the newest root and re-proves on `POOL_ROOT_STALE`; a relayer orders a queued withdraw before newer inserts of its own
lane (ZAP-57); nothing on chain is added.

## 22. The SDK's calls, records and quotes (SPECIFIED)

<a id="ZAP-77"></a>**ZAP-77 — One call per step.** The calls live in the SDK's `confidential` module
([CLI-SDK-01](../../clients/scaas-sdk.md#CLI-SDK-01)), each an operation that is quoted, confirmed, written ahead and
sent ([CLI-SDK-09](../../clients/scaas-sdk.md#CLI-SDK-09)) and ends only on chain facts
([CLI-SDK-18](../../clients/scaas-sdk.md#CLI-SDK-18)). Inputs are named fields; secrets stay in `ua-rs` (ZAP-74). The
contract's errors reach the caller under their own names ([CLI-SDK-13](../../clients/scaas-sdk.md#CLI-SDK-13)); the SDK
pre-checks nothing the contract enforces, and refuses on its own, with zero sends, only what no contract can see:

| Step | Call | Inputs | Output | The SDK's own refusals |
|---|---|---|---|---|
| payment request | `zether_anon_request` | token, own UA, payment KEM version, `k` | the request's named fields (ZAP-55) | `KemKeyNotOwn` (ZAP-53's same-seed check) |
| hidden deposit | `zether_anon_deposit_hidden` | token, amount, payee (a request, or none for self), relayer and fee schedule (paid as `t.beneficiaryUA`) | the label and the leaf index | `AnonRequestForeign` (chain word or token, ZAP-55), `KemHashMismatch` (ZAP-54), `AnonBlockTooSmall` (regular + state over the profile's block, ZAP-48) |
| public deposit | `zether_anon_deposit_public` | token, denomination, payee | the label and the leaf index | the same; `AnonSignerUnfit` (a depositor kind whose verify the gas table puts over 2^24, ZAP-17) |
| withdraw | `zether_anon_withdraw` | token, note, leg (`PUBLIC` or `ZETHER`), recipient, amount, relayer and fee schedule, under `CREATOR` an in-pool payee's request | operation | `AnonRequestForeign`, `KemHashMismatch` |
| hidden-amount withdraw | `zether_anon_withdraw_hidden` | token, note, recipient Zether UA, amount, relayer and fee schedule | operation | the same |
| ragequit | `zether_anon_ragequit`; the cooperative exit (ZAP-22) as `zether_anon_ragequit_prove` (the owner: a proof over the statement digest, handed to the depositor) and `zether_anon_ragequit_sign` (the depositor) | token, note or label; the handed proof | operation | `HandoffMismatch` (a handed proof for another label, note or statement) |
| scanning | `zether_anon_scan`, `zether_anon_notes` | token | notes and their states (ZAP-78) | — |
| a replacement opening | `zether_anon_import_opening` (payee), `zether_anon_resend_opening` (payer) | token, the opening or the delivery's position | the merged note; the bytes for any off-chain channel | `OpeningRefused` (local only, ZAP-54) |
| payment KEM version | `zether_anon_publish_kem` | own UA, version | operation (ZAP-54) | — |
| issuer and ASP | `admin::zether_anon_exclude`, `admin::zether_anon_set_asp_root` | token, label, `ref` (the siblings from state); root and `seq` | operation (direct, or the router's `mtxZetherPoolExclude`) | — |
| auditor | `zether_anon_audit_scan` | token | deposit and payout amounts, each withdraw's label under the link (ZAP-40), the hidden credits' copies (ZAP-13) | — |

<a id="ZAP-78"></a>**ZAP-78 — Records, reads and quotes.** **Kept** in the open profile's sealed store, never in clear:
each note with its line (ZAP-53's recovery), the labels and deposit records it holds, the checkpoints of ZAP-56,
replacement openings (the vault, outside seed-only recovery, ZAP-54) and unrequested notes, apart. **Note states** shown
by `zether_anon_notes`: spendable; spendable using an older root, at risk; excluded, or no verified witness, with its exit
(ZAP-26); revocable (`CREATOR`, by the named depositor); locked for another owner under an exclusion, with the
cooperative exit (ZAP-46). **Reads** go through `scaas-rpc` with its node list
([ARCH-POS-15](../../decisions.md#ARCH-POS-15)): every read that feeds a decryption, an acceptance or a recovery under the
decryption-read rule ([CLI-SDK-10](../../clients/scaas-sdk.md#CLI-SDK-10), ZAP-56), whole ordered pages and reads keyed
by the reader's own UA only; writes send the same signed bytes to every gateway chosen. The reference string (ZAP-48:
16,387 G1 powers) is downloaded once per release and checked against its pinned hash before the facade uses it.
**Quotes** take the chain profile's gas rows for the entry and variant of ZAP-80 (regular and state apart,
[ARCH-POS-33](../../decisions.md#ARCH-POS-33)) by CLI-SDK-09's gas-table rule; with no measured row, CLI-SDK-09's
estimate rule, never a figure in SDK code, the quote naming its source. Events by subscription
([CLI-SDK-11](../../clients/scaas-sdk.md#CLI-SDK-11)): a deposit landed, a note received, revoked or excluded, a withdraw
landed or re-proved after `POOL_ROOT_STALE` (ZAP-60).
