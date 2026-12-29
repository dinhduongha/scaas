# Zether anonymity: the SDK layer

**Status:** partly BUILT on branch `zether-pool-l4-build` ([CLI-SDK-0039](../../clients/scaas-sdk.md#CLI-SDK-0039) says what); **UNAUDITED**. One layer of the Zether anonymity design, split by layer (owner
2026-12-01); the overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings,
security, the privacy table (§12), the vectors, the node (§13) and the open questions. Rule ids and section numbers are
the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Consumes (the layer below):** [`ua-rs`](2026-11-30-zether-anonymity-ua-rs.md)'s derivations, recovery (ZAP-0053),
  proving, signing, sealing, the reading calls (`zetherPoolLinkRead` among them) and the public tree calls
  (controller call 68) (ZAP-0074 … ZAP-0076); the [contract](2026-11-30-zether-anonymity-contract.md)'s entries,
  views, ordered pages, errors (§5, ZAP-0066), the payment KEM record (ZAP-0054) and its gas figures (§10) through
  `scaas-rpc`; the node's gateway (`POST /v1/op`, [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), controller call
  65) as its client.
- **Offers (the layers above):** the calls of ZAP-0077 with their named refusals, the note states and records of ZAP-0078,
  quotes, events by subscription.
- **Build when:** the `ua-rs` layer is merged (ZAP-0071).

## 12. Wallet privacy (part of §12; SPECIFIED)

<a id="ZAP-0052"></a>**ZAP-0052 — Wallet privacy rules:** prove against the newest root (an old root narrows the set and, as a habit, fingerprints a wallet); use
the relayers' public fee schedule (an odd fee links); submit through a relayer by default, a self-relay only as ZAP-0059 allows (the user's explicit choice after the display names the link; owner 2026-12-02); a payer
learns the payee's `a` for that address index, so a payee gives each payer a fresh index (ZAP-0053). Further rules (spec
review E-10): **amounts** — a full public withdraw (`w + fee = v`) of a hidden deposit links to it for anyone who knows
`v` (the payer of a delivered note; the auditor under `FULL` even with the auditor link off), so the wallet prefers the
hidden-amount withdraw, else rounds or splits public amounts and warns before a full one; **expiry** — `validUntilBlock`
is taken from a fixed set of offsets from the current block, never a free value; **recipient** — the wallet warns on a
recipient linked to the depositor (the depositor UA itself on the `ZETHER` leg, a public account the depositor funded):
it undoes the hop. Stated leaks: the relayer sees recipient, leg, amount and the sender's network address before anyone
else; a delivery record present or absent marks a deposit as a payment or a self-deposit (a self-deposit may carry a
dummy record at ≈ 2.7 M state gas, payload and its slot, a wallet option, not a rule).

**Change (owner 2026-12-09).** (a) **Expiry:** the set of `validUntilBlock` offsets is a value of the SDK's
configuration (`Limits`), not a constant of this spec; the SDK takes a withdraw's `validUntilBlock`, of either kind,
from that set only. Its default is the owner's, given before the withdraw's task is built. (b) **Public amounts:** the SDK warns before a full public
withdraw and takes the amount the caller gives; it neither rounds nor splits, and the choice is the caller's.
(c) **The dummy delivery record:** both deposit calls of ZAP-0077 take a named input the caller sets; when it is set
on a self-deposit, the SDK writes the dummy record. It stays an option, not a rule. The record is `ua-rs`'s to build
(ZAP-0074's dummy delivery record: a real encapsulation to a key drawn and discarded, no marker; Codex L3L4 D-8,
E-11), never bytes the SDK or its caller fills in.

**Change (owner 2026-12-24).** The default set of `validUntilBlock` offsets is {256, 1024, 4096} blocks; a chain
profile may override it.

**Change (pre-merge review of L4, 2026-12-25; owner: no).** (a) **Which entries the set binds:** the two withdraws. Both
deposits, the ragequit, the cooperative exit and the ASP root take the block their caller gives: each names its signer in
clear, so a free value links nothing the entry does not show already. (b) **What the recipient warning compares:** the
depositor's UA alone, on either kind of leg. The rule's other case, "a public account the depositor funded", is not
detected (the SDK reads no history to find it); an app that knows the account says so itself.

## 13. Scanning and the wallet (part of §13; SPECIFIED)

<a id="ZAP-0056"></a>**ZAP-0056 — Scanning and reads** (wallet and auditor). **Integrity** (spec review E-3, A-14): delivery records, leaves,
roots, deposit and spend records feed a decryption and the acceptance of a payment, so they follow ARCH-POS-0015's rule
for reads that feed a decryption (named or default nodes, or discovered nodes only under the majority option with at
least three); the wallet recomputes the root from the leaf pages and accepts only against a root of `poolRoots()` read
that way. The note tree's root, the association root and an ASP list's root are computed by `ua-rs`'s public tree
calls (ZAP-0076, controller call 68), never by SDK code. **Which block** (controller call 66, review Z-2): every read
that feeds a scan, an acceptance, a recovery or anything shown as a balance is made at one **final** block
([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010): storage words, not views, review R2-Z-4), so a note is shown as received only from final blocks (a read longer than the
node serves that block: the Change of 2026-12-23 below); the
proof's roots alone are read at the **head**, both of them (the note root and, with association, the association
root: the contract checks each against its own window, ZAP-0020 (4), so call 66 reads as covering both; Codex L3L4
E-8): the leaf pages from the wallet's last final checkpoint to the head and the newest root of `poolRoots()` there,
the root recomputed from them and checked against it; under `CHAIN_DERIVED` the `poolDeposits` pages from that
checkpoint to the head (from position 0 when `assocEpoch` at the head is not the checkpoint's), the association tree
rebuilt and checked against the newest root of `poolAssocRoots()` there; under `NAMED_ASP` the ring `poolAspRoots()`
at the head, a list the wallet holds serving as the witness when it rebuilds a root of that ring. None of these head
reads is fed to a decapsulation or shown: acceptances, note states and balances stay the final scan's. So a finality
lag longer than the association window (more than 29 deposits, or ASP posts, between the final block and the head)
does not stop a withdraw; a label with no association witness at the head (excluded there, or in no held list that
rebuilds a ring root) is not proved for, and the note's state is shown (ZAP-0078). The 30-root window and the chain refuse a stale or reorganised root (`UnknownRoot`, the node's
`POOL_ROOT_STALE`), and on that refusal the SDK rebuilds the proof against the newest root (ZAP-0060). **Privacy** (Codex ALL-1; spec review A-14 closed only the path): a node sees every read, and majority
agreement gives integrity, not query privacy. So a wallet's and an auditor's pool reads are whole ordered pages from
position 0 or the reader's last position (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, and the root
rings), plus reads keyed by the reader's own UA (its Zether account and its own transfer records `R`, `poolNonce(ua)`,
its payment KEM versions, ZAP-0054), which name only what the node already sees the reader to be. It sends no read keyed
by a value of its notes: no `poolNullifier`, `poolDeposit`, `poolCredit` or `poolAuditorLink` with a nullifier, label,
leaf or change index of its own, and no page chosen around its own position; matching (leaves, labels, nullifiers,
hidden credits by `Y_rcpt`, auditor records) is local. The auditor reads the labels from the `poolDeposits` pages and
each withdraw's `(cA, dA, cCp, keyEpoch)` and any hidden credit `R_w` with its own `keyEpoch` from the
`poolSpends` pages (ZAP-0040, ZAP-0013), and every hidden deposit's `R` by its `entryRef`, including its epoch.
It reads the token key words for all those epochs. The ordered deposit supplies the
`depositor`, `sendCounter` and `entryRef` for the facade's location check (ZAP-0010, ZAP-0074). The scan needs no logs, sender history search
or current sender counter. It collects the same words before local recovery regardless of the result
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The auditor follows the
[stateless scan and per-record refusal rule](../../decisions/ARCH-POS-0031.md#zether-auditor-scan).
Building an entry reads nothing keyed
either (Codex RR-3): a ragequit takes the depositor and the payout source from the label's deposit record in the
scanned `poolDeposits` pages, and the leaf index, the opening and the stored leaf from the selected live note of the
locally rebuilt line (ZAP-0053 (2), the `poolSpends` and `poolLeaves` pages): a deposit's unspent note sits at the
record's `leafIndex`, a change note at the preceding spend's `changeIndex`, never at the record's `leafIndex` (Codex
R2-2: the deposit position with the current opening fails the stored-leaf check, the original opening hits a spent
nullifier); a withdraw takes its path from the leaf pages. **Nothing secret of the destination** (controller call
64 as restated by the owner 2026-12-02; owner: yes): the payer reads no secret key material keyed by the payee;
public data keyed by the payee (its `kemPk`, a published request, registry records) may be read, since a lookup
proves no payment and a wallet may read many UAs' receiving data, cache it and spread its reads over its node list.
On an off-chain request the payer takes the payee's payment KEM key from the request itself (`kemPk`, the canonical
1,601 B key, a fixed-length named field of ZAP-0076's wire form) and refuses one whose `keccak256` is not the request's
`kemPkHash` (`KemHashMismatch`); the key's match to the payee's registry record is the issuing wallet's check (ZAP-0053's
same-seed check), and the request's integrity covers `kemPk` as it covers the recipient UA it names. **Paying by UA
alone** (owner 2026-12-02): with no request in hand the payer reads the payee's published request and key (ZAP-0054:
what `paymentRequestLatest(payee, 1, token)` and `paymentKemAt(payee, 1, kemVersion)` return, as storage words and SSTORE2 code at the pinned layout, each record with its stored signature, the payment KEM record's pointer list with its length word bounded before any piece is read, controller call 106) under the decryption-read rule, refuses a token with none
published (`AnonRequestNone`, zero sends), verifies both records itself as ZAP-0054's payer rule states (both digests
rebuilt from the words read, both signatures checked under the registration's whole key data whose hash is the
payee's UA, in `requirePortable`'s form, a quorum needing an ERC-1271 member refused; an `msig` payee, at any structure
version, and a payee whose quorum uses an `msig` member only under the majority option with at least three nodes; any
failure `AnonRequestUnverified`, zero sends; with three or more nodes every such read under the majority option, as
defence in depth; controller calls 79, 93, 94, reviews R4-X-1, R5-F-1, R5-U-1), builds the request form with the chain word of the registry read and the token asked, and runs
the same checks (`KemHashMismatch` against the key record's stored hash and, when the published request's `kemPkHash`
is non-zero, against it: a request that names key A is never paid with another key of that version, zero sends,
[ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash), owner 2026-12-13, Codex L3L4 D-2; `AnonRequestForeign` when that form is used for another
chain word or token; review R3-C-2). The signatures authenticate the records without proving publication or recency.
A lying node can withhold the request, serve an earlier genuine one or present a genuine signed record that
never landed. Both substitutions still pay the payee's signed address (ZAP-0054, call 79). For a group UA whose request
leaves `kemPkHash` zero, ZAP-0054's stated limit remains (the other key of that version served beside it: the note
undeliverable, not stolen), and the SDK adds no condition of its own for such a payee. A
hidden-amount withdraw takes the recipient's Zether key `Y_rcpt` from the recipient with its UA (an input): the
contract reads `Y_rcpt` itself (ZAP-0062 (2)) and a wrong key fails the credit's Σ (`BadCreditSigma`); the prover refuses a mismatched recipient pair locally first (ZAP-0065), under its own name
(Codex L3L4 C-12): the prover's input refusal for the pair reaches the caller as `AnonRecipientKeyMismatch`, zero sends
(round-2 review Z-13), so the SDK checks nothing more. So on an off-chain request an RPC node learns no depositor → payee link a deposit's chain record does
not show, and the reads that prepare a withdraw name no recipient; a payment by UA alone shows the node a lookup of the payee,
which the owner accepts. This is a claim about reads only (Codex full read of 2026-12-14, C-6): the relayer sees the
recipient before anyone else (ZAP-0052), and on a self-relay the endpoint that simulates and takes the transaction sees
it before inclusion, for an attempt that reverts too (ZAP-0059's display names that link).
**Checkpoints** (Codex RR-4): pages are
append-only except `excluded`, which an exclusion flips in place behind any cursor, possibly with count and note root
unchanged. A wallet's checkpoint (its last position per list) is bound to the final block it was read at
(number and hash) and to `assocEpoch`; every incremental read runs at one final block, under ARCH-POS-0015; when `assocEpoch`
moved, the reader rereads the `poolDeposits` pages from position 0 at one block and accepts them only when the
association tree they give equals that block's association root (ZAP-0012); a checkpoint whose block is no longer
canonical is discarded and the reader rereads from position 0 (owner 2026-12-22; owner: yes; ZAP-0078's Change of
that day: this replaces "resumes from its last canonical one"), and with the checkpoint go the notes, lines
and spend states read under it; a kept `ρ` or replacement opening of the box (ZAP-0078) is used again only after
`ua-rs` matched it to the canonical leaf at its index (ZAP-0074; Codex L3L4 E-10). **Test:** a fresh wallet (ZAP-0053's recovery
test) and a fresh auditor recover against a node that serves no logs and records every request; the test fails if a
request carries a nullifier, label, leaf or change index of the recovered notes outside a whole page; the trace
continues through preparing and cancelling a ragequit, of a deposit's note and of a change note (RR-3), and a
change-note ragequit built from the live note's index and opening lands, verifies and pays its remaining value
(R2-2). Checkpoint
vectors (RR-4): an exclusion behind the cursor with no deposit after it, the note shown excluded on the next scan; a
checkpoint on a block reorganised away discarded, and a replacement opening imported on such a block whose index then
holds another leaf kept, marked unused, its note not shown (Codex L3L4 E-10; owner 2026-12-22, ZAP-0078: an imported
opening is never deleted).
**Delivery coverage.** Apply [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-coverage)
to the family-1 keys verified under ZAP-0087. The [replay read policy](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)
covers both prior and new `poolDeliveries` pages, all their SSTORE2 records and the canonical leaves, deposits
and spends used with them. Merge with scanned and imported notes by
`(pool, leafIndex)` before counting or reporting them. Watching continues under an unconfirmed version.
**Test.** A named node omits version 2 while serving genuine pages with deliveries for versions 1 and 2.
After a restart, fail over to an honest node with the same final block. A shared incoming handle and a full
handle each recover both deliveries exactly once, as on a fresh scan, with their own tier's display and
issuance restrictions. Repeat after an interruption during replay. No read singles out a matching record.
Restart from the single-source cache with strict majority enabled on three nodes. Keep the block hash and
list counts fixed. Require a fresh whole read including the delivery code before opening. With agreement
only on the registry and no whole-read majority, refuse replay and leave coverage unchanged.
Repeat with the first node also returning a same-length substitution in version 1's SSTORE2 record.
Its failed opening advances version 1's coverage. At the same pointer and note root the majority
returns the genuine bytes and both versions. Recover both notes exactly once, as on a fresh scan.
**Per delivery record** try each verified `zether-pool` payment KEM version whose retained prefix ends before
this record. Decapsulate, open and take the sealed `k` and accept only if the leaf rebuilt with `a_k` of that `k` **and the UA and version of the key that
opened the record** (ZAP-0053) equals `leaves[leafIndex]`. The pairing is cryptographic, not remembered (spec review R-6,
replacing E-4's request-log quarantine): a note made for an `a_k` learned from one request and delivered under another
key version fails the leaf check and is dropped, with no device log, so a reinstall changes nothing (spec review E-4's
linking stays closed). Residual, informational: a past payer can still send dust under the pair it was given; the
label check below covers what is shown. On a handle that returns the nullifier, a note whose nullifier is in the spend
pages is followed to its change leaf as ZAP-0053 (2) (spec review A-6) and dropped only when no leaf matches; on an
incoming handle, which returns none, the note stays receipt-only (ZAP-0078; Codex U-4, controller call 147 of the PQZ
anonymity spec's §17). **Before showing** a received note the wallet checks
its label in the pages it already holds (under `CHAIN_DERIVED` not `excluded` in the `poolDeposits` pages; under
`NAMED_ASP` ZAP-0026's spendability against the ASP window, not only its newest root) and shows that the note's exit
depends on that label (spec review E-5); under `CREATOR` it shows the note as revocable by the label's depositor until
withdrawn (ZAP-0033). Failures drop silently. ≈ one hybrid decapsulation per record and version (tens of microseconds;
10^6 records ≈ 30–60 s of one core per version [estimate, PQZ note §7.3]). A newly usable version incurs
this cost for the full history. An existing version incurs it for the invalidated suffix and new records.
**Change (spec fix 2026-12-22; owner: no): the versions a scan tries.** "Each verified `zether-pool` payment KEM
version" above is every family-1 version the scanned UA has published, never version 1 alone. At the scan's final
block the reader reads the UA's version list as storage words (`UAStore`'s `payKemList[ua][1]`: the length word,
held to ZAP-0087's count of versions before any element is read, then one word per version in publication order)
and each listed version's `payKemHash` word. The read is keyed by the reader's own UA (a view handle: the UA it
watches, ZAP-0087). It decides which keys the scan tries, so it is a read that feeds a decryption and
[ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)'s decryption-read rule binds it as it binds the delivery pages: a
node that leaves a version out hides that version's deliveries, with no fault shown, until a read under that rule
lists it, and coverage being per version the version is then scanned from its start. A version is tried when the hash of the key the handle holds or derives for it equals that
word (ZAP-0053's same-seed check); a version of another seed (another member of a group UA) is skipped, with no
fault; coverage is kept per version as above. A list longer than the bound refuses the scan (`Argument`, nothing
read past the length word) for every handle of that UA: on a group UA, where each member's seed may publish
versions, for every member (a stated limit; the registry bounds no count). A scan that tries version 1 alone misses a delivery under a
dedicated version and is not this rule. **The layout pin** (ZAP-0054's "pinned layout"): the `UAStore` rows
`ua-rs` reads as words (the payment KEM record at 27, its hash at 28, the version list at 29, the published
requests at 30, and the registration rows the payer's verification reads) are rows of
`smartcontracts/evm/test/v2/layout/namespaces.json`, under an entry for the registry's `UAStore.Layout` at slot
0, written and checked by a forge test as the token namespaces are, and `ua-rs`'s layout constants are checked
against that file. `test/ua/UAStoreLayout.t.sol` pins them for Solidity alone. PLANNED until those rows exist.
Tests: versions 1 and 2 published and a delivery under 2: found by a scan whose caller names no version; a list
longer than the bound refused before any element is read, a list at the bound scanned (the control); a listed
version of another seed skipped, the own ones tried; a node that leaves version 2 out of the list: under the
majority option the delivery under 2 found, the trace showing the list read under the decryption-read rule; that
node alone under the default mode (the control, re-review R5): the delivery not found and no fault shown, the
stated limit.
Mutants: only the list's first version tried, killed by the first case; the list's elements read before its
length is checked, killed by the second. The payment-memo envelope of the
[Zether tax note](../../research/2026-12-22-zether-tax.md) (research, no rule) would reuse this payment KEM record
under a label of its own; nothing here changes for it. PQP-0092's Change of this day is the PQZ pool's.
**`NAMED_ASP` lists** (review Z-6): the SDK fetches none; its caller (the app layer) hands it each posted root's leaf
list as bytes with the size limit it sets (ZAP-0026's "size limit the wallet sets"; one form: records of
`u32be(position) ‖ Fr32be(label)`, 36 B each, no header; a length that is not a multiple of 36, a label `≥ r` or a
duplicate position is `AspListRefused`; flat, so there is no depth to bound; Codex L3L4 B-10), and the SDK reads the list within
that limit before parsing, parses it by ZAP-0026's bounds, rebuilds its root through the facade's tree call (sparse: its work follows the record
count, whatever position a record names, ZAP-0076; Codex full read of 2026-12-14, C-5) and uses it
only when that root is one of `poolAspRoots()` read at the scan's final block (for the note's state; a proof's
`aspRoot` is matched against the ring at the head, above); a list whose root is in the ring at the head only is
kept for proving alone (at most 30 such lists, each within the caller's size limit), never for a note's state, and
dropped once its root leaves the head ring (round-2 review Z-7); any other list is dropped
(`AspListRefused`, local, nothing sent), each note then classified by ZAP-0026 over the verified lists that remain (an
older verified list that includes the label keeps it spendable using an older root; Codex L3L4 B-11).

**Change (controller 2026-12-23; owner: no, the owner may override): a history longer than one read** (one rule
for both pools; [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s Change of this day is the PQZ pool's; revised
the same day after the Codex reading of the batch, W1-1 to W1-3). A reader never refuses an honest history for its
length.
(1) **Runs, and a newer pin.** A list is read in runs of one fixed size at one pinned final block. When the source
no longer serves that block, the reader keeps the runs already read, pins a newer final block and goes on from
where it stopped. **A newer pin is an incremental read from the older one**: the retained runs stand where a
checkpoint's pages stand, uncommitted, and every rule of an incremental read applies between the two pins.
Nothing is committed (no checkpoint, no coverage, no kept page, no note, no state, no balance) before the whole is
checked **at the last pinned block**.
(2) **What a retained page holds at the later pin, page by page** (from `ZetherPoolStore` and the pool's two
libraries). *Leaf pages:* a leaf is written once; the pages are proven by the note root at the last pin and need
nothing more. *Delivery pages* (`leafIndex`, the pointer and the code it points to) and *spend pages* (the
nullifier, its record, `withdrawMemos`, the credit and the auditor link) are written once with their entry and
never again; no root proves them (3). *Deposit pages:* the record is written once but for one field, `excluded`,
and every exclusion moves `assocEpoch` (`exclude` → `_assocZero`); so retained deposit pages hold at the later pin
when `assocEpoch` there is the one they were read under, and are read again from position 0 when it is not, the
association tree they give checked against that block's association root. *No list:* the counters, the root
rings with their windows, `assocEpoch`, `aspSeq`, the pause word and the registry records are words that are
overwritten; they are accepted from the last pin only (an earlier pin's values, `assocEpoch` and the cursors
among them, serve the comparison between pins).
(3) **Inputs no root proves** (deliveries with their pointed-to code, spend records). An earlier pin's bytes
count at the last pin only with the evidence [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)
asks for: authenticated local records that bind the exact bytes to the chain, the pool, the final block hash of
the pin they were read at and the sources that returned them, those sources being the same eligible source, or
the same strict majority, that serves the last pin under the current read policy. A long read's pins count as one
read **for replay evidence only**, and only on this condition: each bounded RPC read keeps its own pin and its own
deadline ([CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005)), the same agreeing majority covering every
retained run. Under the majority option the reader therefore asks each later bounded read of the long read for
the same agreeing group, by CLI-RPC-0005; only when no group of the earlier agreement can serve does the restart
below apply. Where it cannot be shown (another source after a failover, a changed
policy, a record missing after a restart), those pages are read again under the replay policy before any coverage
advances. A final block is never undone, but a lying or broken node may say so: when the newer block does not hold
the older block's runs as its prefix (a count below what was read, a root the kept leaves do not lead to), the
read restarts from position 0.
(4) **A run of deliveries is dropped only when its trials are complete.** The registry list of the scanned UA is
read before the first trial, with the evidence of (3) in hand before any decapsulation, and a run is dropped only
after every trial that accepted list requires has been made on it. The list is read again at the last pin. If a
version appeared in between, its missing trials are made on whole pages in order from its coverage's start, read
again, whatever matched before; no coverage of a version advances past a page not tried under it.
(5) **Nothing of the wallet in the trace.** The new pin, the reads made under it, which pages are read again and
the size of a run are fixed by the call, the reader's checkpoint, the public state and the reader's UA; they do
not depend on what the wallet holds.
(6) **Progress.** The final pass, the reads that must all be answered at the last pin, is: the words of (2)'s last
item, the registry list, and the tail each list gained since the pin before. It is bounded by what the chain
appended during one pin's life and is small against a pin's life; a reread of the deposit pages after a moved
`assocEpoch` is itself a long read under this rule and restarts only at another exclusion (a stated limit).
**A source counts as failed** when it cannot serve the final pass, when it cannot serve one run at a pin, or when
the outstanding work under it has not shrunk over three consecutive pins. The outstanding work is the public
counts at the pin less the reader's list cursors, plus every public reread range less its own cursor (the replay
of a newly listed version of (4), the deposit pages after a moved `assocEpoch`): public numbers alone, the same
whatever the wallet holds. A failed source is left for the next one of the list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), with the restart and evidence rules of (3). With none left
the scan ends by the reading layer's own refusal, `EndpointAllFailed`
([CLI-RPC-0004](../../clients/scaas-rpc.md#CLI-RPC-0004), `EndpointNoMajority` under the majority option,
[CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005)), nothing committed, the checkpoint and the store as they were.
(7) **Memory** is one run plus what the store keeps by rule (the leaf and spend pages below the checkpoint,
ZAP-0078) and (3)'s evidence records. What a dropped run opened is kept, uncommitted, until the whole is checked.

**Change (pre-merge review of L4, 2026-12-25; owner: no, the owner may override): requests before trials, small runs.**
BUILT on branch `zether-pool-l4-build`. (a) **Every request of a call is sent before anything is tried**
([ZAP-0078](#ZAP-0078), "nor the time it sends them"): the runs, the final pass, under `NAMED_ASP` the window at the head,
and a withdraw's roots at the head. The first decapsulation, match or read of a kept entry comes after the last answer, so
the time between two requests tells nothing of what a run held. This replaces, for the Zether pool, (4)'s order (a run
tried and then dropped) and (7)'s memory: the runs since the checkpoint are held in memory until the whole is read, about
2 KB a delivery record. A first scan of a very large pool needs that memory; keeping the runs in the store until then is
PLANNED. What stands of (4): no coverage of a version passes a page not tried under it. **One exception, a resend**
(`zether_anon_resend_opening`; re-review ZL4-fix-2): before its requests it reads from the store the payment kept under the
note its caller named, with the lines and the kept pages that find that payment (the note's label, the leaf at its position).
They are the call's input. Its requests are a scan's, sent after those reads, and neither they nor their order depend on what
the reads held; from its first request on, the call is a scan. (b) **A run is 512 leaves** with
their records (it was 4,096, read one word after another: at a usual round trip an honest node could not answer one within a
strict majority's 60 s).
Within a run the reads go out 32 at a time, each group waited for whole, so their number and order are a function of the
public state alone and never of how fast an answer came. A stated limit (re-review ZL4-fix-5): a run's requests follow its
records, 5 for a public deposit's leaf and about 60 for a hidden one's (its entry is read in words), and the ragequits between
two changes all fall into one run, 3 requests each, with no bound of their own. So a run of hidden deposits (about 2^15
requests in about 2^10 round trips) or of many ragequits may need more than `rpc_read_timeout_ms` under `strict_majority`.
The source then fails that run as (6) says: a wait of [ARCH-POS-0047](../../decisions/ARCH-POS-0047.md)'s kind, with no
loss, no leak and no wrong value. (c) **An operation's state** (ZAP-0077 "When an operation ends"; re-review ZL4-fix-3,
ZL4-fix-4, N-3) is told from every deposit and spend record since the operation's prepare, and for a withdraw every delivery
record since it, read in runs of the same bound, each a read of its own. The first run starts at the positions the prepare
read, each later one where the run before ended, 512 records of each list further or at that list's end: never at the ordinal
of the operation's own nullifier, label or leaf, and no request is chosen by where its record lies. Nothing is matched
before the last run is answered, and the records of every run are held until then: an operation whose record is not among
those read so far is neither absent nor ended, and a withdraw's delivery record counts in whichever run it came, before its
spend record's or after. Under
`strict_majority` a result other than landed or still live rests on a read at `finalized`
([CLI-RPC-0009](../../clients/scaas-rpc.md#CLI-RPC-0009)): that read starts at the prepare's positions again and uses no
record read at the profile's block. A stated cost: every look reads all the records since the prepare again, so it grows with
what the pool appended since. Tests: `a_look_asks_the_same_wherever_the_record_is`,
`a_delivery_read_before_its_spend_is_kept`, `a_failed_withdraw_is_read_whole_at_the_finalized_block`. (d) **Progress.** (6)'s third cause of a failed source, three pins without progress, is what the Zether pool's reader
does. [ARCH-POS-0047](../../decisions/ARCH-POS-0047.md) (owner 2026-12-23) says a long read judges no progress and stops
after a budget of pins; it takes precedence, and the reader follows it once a read stopped at the budget can keep its runs
for the next scan (PLANNED: today nothing is kept before the whole is checked, so a budget would refuse a long history for
ever). Until then the difference is a source left early for the next one, a wait of ARCH-POS-0047's kind.
(e) **The evidence kept** ([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-coverage)'s "authenticated evidence",
(3) above; re-review ZL4-fix-6). It is one chain over all the delivery records tried, in their order: for each record the
keccak256 of the value before it, the record's ordinal, its leaf index and the keccak256 of its pointed-to bytes. The chain
names no block, so the same records give the same values in whatever runs they are read. The sealed checkpoint keeps the
chain's value after the last record and where each version's covered prefix ends: at most one value a version and one more,
whatever the pool's length, and none per run. The checkpoint itself names its final block and the sources of its reads. A
read holds every one of its runs to the kept values, as one chain from the kept value at its start (from none at position
0), before any trial is skipped. At the first value that differs no version is covered past the last kept value that agreed,
which may lie runs before the changed record: more trials are made again, none is skipped. Tests:
`records_behind_the_checkpoint_come_in_runs`, `bytes_changed_in_an_earlier_run_are_tried_again`.

<a id="ZAP-0059"></a>**ZAP-0059 — Wallet.** Shows what each step reveals (§12) before signing; submits a withdraw through a relayer's gateway door by default ([NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), controller
call 65); a self-relay (the user's own account as sender, either withdraw, the generic `resend` of
[CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009) included) is allowed on the user's explicit choice, after the
display shows what it links: the sender account is public, so it ties that account to the withdrawal (owner
2026-12-02, replacing review Z-4's refusal; ZAP-0084 lets anyone send); sets `passed = 1` on a `CREATOR` deposit for another owner and writes its creator memo; under `CREATOR` shows a
received note as revocable by the label's depositor until withdrawn, never as settled money, names that depositor and,
while the token is paused, says the depositor can still revoke it while it holds the note's live opening (always on the `passed = 1` path,
ZAP-0033; Codex L3L4 E-13) and the payee cannot withdraw (spec review E-1, A-17,
R2-5); warns before a deposit for another owner under `NAMED_ASP` that an
exclusion locks it unless both cooperate (ZAP-0046); keeps pool notes in the open profile's sealed store (ZAP-0078; review
Z-11) with the balance cache rules of CTR-ZTH-0019 / -0024, keyed `chainUid:ua:token` plus the pool (`chainUid`, since two
chains may share a chain id). **Another relayer** (review Z-5): a withdraw's `ctx` binds its `relayer` and `fee`
(ZAP-0019, ZAP-0061) and a hidden deposit's transfer pays `t.beneficiaryUA`, and a node sends only a job that pays it
(ZAP-0057), so the same bytes are refused by every other relayer; on a refusal or a timeout the SDK builds again for the
next relayer of its list (a withdraw: `ctx` bound to that relayer and its fee, a new proof; a hidden deposit: re-signed
at the same `sendCounter` with a fresh `t.salt`, ZAP-0053's `ρ` rule), each new fee shown and confirmed again unless the
first confirmation covered the whole relayer list at one fee (review R2-Z-1); every such build, and a re-proof on a
stale root (ZAP-0060), hands the proving call the in-pool payee's terms and the request the user confirmed, kept with
the operation, never ones taken again from its caller, so a request its caller replaces between two attempts is not
read, and a request that reaches the proving call other than the confirmed terms is `Argument` at
ZAP-0075's comparison, with no proof and no send (Codex fix re-read of 2026-12-14, Z-1; re-read 3, Z-6); with an in-pool transfer the fee changes
what the change's payee receives (`v − w − fee`: a note of 100 with a payout of 30 leaves 68 at a fee of 2 and 65 at
5), so a confirmation of another fee shows that amount beside the fee, and every earlier attempt's while it is still live (re-review 8, Z-26), the build at that fee handing the proving call the kept five terms with that fee's amount, never the earlier one (ZAP-0075; fix re-read 4, Z-13), unless the operation carries the payer's **chosen change** `q`: a change payee's off-chain request paid through passed change ([QR §3](2026-11-28-qr-payloads.md#payment-requests) "Requested output", [CLI-QR-0002](../../decisions/CLI-QR-0002.md)), whose `q` the withdraw takes as its own input beside the request and the payout and keeps with the operation; then every build, the first and each attempt for another relayer or on a stale root, hands the proving call `q`, never the residual of its fee, and a build whose `v − w − fee` differs from `q` is `Argument` before any proof, with zero sends, until the payer explicitly chooses a new amount or a payout that leaves `q`, the revision quoted and confirmed again with both outputs and the fee (re-review 4, Z-16); the revision is an input of that re-confirmation of the kept operation (the step that confirms a new fee, [CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)), made through the shared call `Op::revise` ([lifecycle §5](2026-12-08-confidential-op-lifecycle.md#5-calls-by-state); re-review 7, L6-15), and replaces the kept `q` or `w`, never a new withdraw call, for an operation none of whose jobs has read `dead`, so every attempt on the note stays in one operation and every earlier attempt still live after a timeout is shown, with its outputs and fee, beside the revised one (re-review 5, Opus Z-18; re-review 8, Z-26); once a job of the operation has read `dead`, the SDK builds no further attempt of it ([ZAP-0060](#ZAP-0060)), and the revised `q` or `w` are inputs of the caller's new withdraw call, a new operation, the earlier attempt still shown live, under its own group id (re-review 6, Opus Z-20; re-review 7, Z-24). The landed result reports the amounts (the payout `w`, the fee and the change payee's amount) of the attempt that ZAP-0077's landed facts match (its `fee` together with the kind-1 `amount` or the kind-3 credit record and `wMemo`, the change leaf and its delivery record), never an attempt picked by the `fee` alone, since two attempts may share a fee (ZAP-0077;
Codex L3L4 E-12; re-review 7, Z-23). Within one operation (its retries, rebuilds and revisions before any job has read
`dead`) the SDK keeps every attempt as that operation until one
lands or each expires at its block bound (one nullifier, one counter: at most one lands), the earlier attempt shown as
still live. A relayer-bound entry is never sent as the same bytes to another gateway (the exception to ZAP-0078's write
rule).

**Status of "another relayer" (2026-12-25).** For a withdraw: BUILT (`zether_anon_withdraw_next`, `Op::revise`). For a hidden
deposit: PLANNED. Today the caller makes a new `zether_anon_deposit_hidden` call with the next relayer: the build takes the
same `sendCounter` and a fresh salt, so on chain at most one of the two lands and the other reads `consumed`; but it is an
operation of its own, not an attempt of the first, and its review does not list the first as still live.

<a id="own-account"></a>**The own account** (ZAP-0059's self-relay, in full; controller call 2026-12-27, from the
owner's rule of 2026-12-02 and from the rule that a relayer may refuse or delay and never holds funds; owner: no, the
owner may override; status BUILT, UNAUDITED, by the [L6 plan](../plans/2026-12-09-zether-anonymity-l6.md)'s Task
26). Every pool entry that makes an operation has two paths: a gateway by default, and the user's own native account
on the user's explicit choice. The contract takes each entry from any account: none reads its sender, a signed entry's
authority is its signature and an unsigned one's its proof (ZAP-0084), and a withdraw's `relayer` is the fee's payee
alone.

**What holds as built** (`fcf2217a4`). A public deposit, a ragequit and an ASP root go only to a gateway that lists
them. A ragequit, the depositor's half of the cooperative exit and an ASP root read that listing in their prepare: where
no gateway lists the entry they are `SubmitPathNone` there, before any path is named. Where one does, and for every public
deposit, the own account is quoted and then refused at the submit. A withdraw of either form, a taxed payment
and a hidden deposit are built only for a gateway, so with no gateway that serves the pool each is
`SubmitPathNone` before anything is built; the own account may send a withdraw that was built for a gateway
(`Op::submit_linked`, `Op::resend_linked`), and those bytes still pay that relayer its fee. So a wallet none of whose
gateways serves the pool can neither enter nor leave it. Nothing of a hidden deposit is locked by that: the units stay
in the holder's Zether balance. A note is: its depositor cannot ragequit, and a received note, which only its
depositor's signature exits, stays in the pool until some gateway serves it. That is what a relayer must not be able
to do, and the rule below ends it for every entry.

- **The choice** is the user's, made for one operation, and names the account that sends. It is never a default: a
  path that leaves the choice to the SDK (`SubmitPath::Auto`) never resolves to the own account for a pool entry. With
  no gateway that takes the entry and no own account chosen the answer stays `SubmitPathNone`, zero sends, nothing
  proved, and its detail names the two ways (a gateway that lists the entry; the own account, chosen). The SDK never
  goes from one path to the other by itself: after `SubmitPathNone`, `NoFreeRelayer`, a gateway's refusal or a timeout
  the own account sends only on a new choice.
- **What is shown, and when.** The review names the sending account and what the chain shows beside it for good: for
  a withdraw of either form and either leg and for a taxed payment, the withdrawal (its nullifier, its payout, for a
  taxed payment the purchase and its seller); for a hidden deposit, the depositor's Zether UA and the deposit; for a
  public deposit, a ragequit and an ASP root, the entry's signer (the depositor, the label's depositor, the ASP). The
  confirmation that names that account is asked apart from the review's own for every withdraw, taxed payment and
  hidden deposit, and for a public deposit, a ragequit or an ASP root whose signer is not the sending account's native
  id (a derived UA, a group); where the signer is that id the entry names the account already and the review's confirm
  stands. Without it, or with one that names another account: `ConfirmationMissing`, zero sends. It comes before
  anything is signed, and for an entry built for its path (a withdraw, a taxed payment, a hidden deposit) before the
  scan opens anything and before anything is proved; a ragequit's proof binds no path and leaves the device only after
  it.
- **What every own-account review says** (SPECIFIED; controller call 2026-12-28, from the review of the PQZ pool's
  twin rule; owner: no, the owner may override; built for both pools by the PQZ pool's
  [L6 plan](../plans/2026-12-09-pqz-anonymity-l6.md), Task 27). Beside the lines above: the account's other transactions
  stand beside this one for good, and an account that sends both a deposit and the withdrawal of its note ties the two
  through itself, so the pool hides nothing for that note. Where the wallet's own operation records hold a deposit
  into the token's pool sent by this account (for a deposit's review, a withdrawal), the review says so and names
  them. Those records alone are read, never a node, so a restored wallet shows the general line alone.
- **What is built.** A withdraw, either form and either leg: `relayer = 0` and `fee = 0`, which the contract takes
  (ZAP-0020 (2)). The own account's id as `relayer` would bind nothing here, since `relayer` binds no sender; the PQZ
  pool names its own address because its contract checks the sender (PQP-0026). A taxed payment: the same, with no
  hidden fee leg (`F = 0`, the fee words 0, ZPX-0011 (2)); the choice is among what the review shows, so its word
  covers it and a build under a word given for another path is `TaxReadUnconfirmed`. A hidden deposit:
  `t.beneficiaryUA = 0`, which pays no inner fee ([CTR-ZTH-0005](../../decisions/CTR-ZTH-0005.md)'s Change of
  2026-12-08). A public deposit, a ragequit and an ASP root: the bytes
  a gateway would get. No gateway is asked: an own-account operation reads no announce, names no relayer and posts
  nothing, so a wallet with no gateway in its chain profile builds and sends it.
- **What a copy can do.** The bytes hold nothing of their sender, so whoever sees the pending transaction may send
  the same call first. It cannot change it: a withdraw's payout, change, delivery and fee of 0 are under its proof
  (`ctx`, ZAP-0019), a signed entry's fields under its signature, and there is no fee to take. Landed by another
  account the call has the same effect; the user's transaction then fails on the spent nullifier or the used nonce and
  costs its gas, and the operation ends landed on the chain's facts ("When an operation ends" below), whoever sent it.
  The failed transaction still shows the account beside the call: the link the user confirmed stands either way.
- **Attempts.** `zether_anon_withdraw_next` offers the own account beside the next gateway, also where every gateway
  holds a job (`NoFreeRelayer`), always as the user's choice: a new proof at `relayer = 0`, `fee = 0` in the same
  operation (one nullifier, at most one lands), the earlier attempts that may still land shown. A fee of 0 is another
  fee of "Another relayer" above: with an in-pool transfer the change payee's amount is shown again, and with a chosen
  change `q` the build is `Argument` until `Op::revise`. A later attempt through a gateway carries the same nullifier,
  so its review says that this gateway can tie its client to the own account's attempt. A taxed payment's retry is its
  two calls under the same payment id with the own account chosen; a hidden deposit's next attempt is a new call, as
  the status above has it.
- **An own-account attempt while an earlier one may still land** (SPECIFIED; the same call and task). Its review says:
  that attempt's relayer can land it first and take its fee; the account's transaction then fails on the spent
  nullifier, costs its gas and still shows the account beside the call; and the block after which that attempt can no
  longer land, since waiting for it at a final block avoids both. It says too, waiting or not, that a gateway given
  any attempt of this operation knows its nullifier and so ties its client to the account. Tests and mutants: (5) and
  (10) of the PQZ pool's ["The own account"](2026-11-30-pqz-anonymity-sdk.md#own-account), which run for this pool
  too.
- **`resend`** of an own-account attempt is the same bytes from the same or another own account. Another own account
  sends on the confirmation that names it (`Op::resend_linked`). The account that already sent a withdraw built for a
  gateway is asked nothing a second time: the link was confirmed for that account at its first send
  (`Op::submit_linked`), and a resend ties no other account to the withdrawal, so the generic `Op::resend` sends it; a
  confirmation given with it is still checked, and one that names another account is `ConfirmationMissing` (controller
  call 2026-12-27; owner: no, the owner may override; BUILT, `pool_door::resent_by`, test
  `self_relay_holds_its_gateway_while_it_may_land`). A withdraw, a taxed payment or a hidden deposit built for the own
  account is never posted to a gateway (`Argument`, as every entry built for no gateway): a gateway's attempt is a
  rebuild. The three fee-0 entries keep CLI-SDK-0009's `resend` to a gateway that lists them. A withdraw built for a
  gateway and sent by the own account stays as built; its review says that the fee still goes to that relayer.
- **A ragequit or an ASP root given to a gateway, resent by the own account** (SPECIFIED; controller call 2026-12-28;
  owner: no, the owner may override; the PQZ pool's L6 plan, Task 27, one form for both pools). It goes through the
  linked resend on the confirmation that names the account (none where the entry's signer is that account's native
  id, as above), a new choice and never a fallback; as built at `2977dd645` it is `Argument`
  (`pool_door::resent_by`: a fee-0 entry with no payer). The review of that resend, and of a withdraw
  built for a gateway that the own account sends, says that the gateway may still land the entry first: the account's
  transaction then fails, costs its gas and still shows the account beside the call. A hidden deposit built for a
  gateway stays `Argument`: its bytes pay that gateway.
- **Gas.** [CLI-SDK-0042](../../decisions/CLI-SDK-0042.md) holds as on the gateway path, on the row of the entry's
  shape at a fee of 0, before the scan opens anything; a taxed payment keeps ZPX-0014. Without a row the proof is made
  and the own account's quote decides as for every self-relay: the two caps as CLI-SDK-0009 holds them,
  `FeeAboveCap` on the native cost, `PayerDelegated`, and with no figure from any source `GasUnquoted`, zero sends
  ("Quotes" in ZAP-0077).
- **The quote and the submit agree.** For every pool entry and every path they give one answer: what the quote prices
  the submit takes, and what the submit refuses the quote refuses under the same name.

**Tests** (required properties; a local chain; "no gateway" is a chain profile that lists none, and every case counts
the sends, the proofs and the requests of its trace). (1) No gateway, the own account chosen and confirmed: a public
deposit, a hidden deposit, a withdraw on each leg, a hidden-amount withdraw, a ragequit, an ASP root and a taxed
payment each land; the trace holds no announce read and no post; the landed withdraw records `relayer = 0` and
`fee = 0`, the taxed payment no fee leg, the hidden deposit no inner fee; among them a note received from another
wallet is withdrawn. (2) No gateway and no choice, for each of the eight: `SubmitPathNone`, zero sends, zero proofs,
the detail naming the two ways; the same with `SubmitPath::Auto` and a payer; after `NoFreeRelayer` and after a
gateway's refusal, no send from the own account without a new choice. (3) The own account without its confirmation,
and with one naming another account: `ConfirmationMissing`, zero sends, and for a withdraw, a taxed payment and a
hidden deposit zero proofs and the pool's pages not read; a public deposit whose depositor is the sending account's
native id is sent on the review's confirm alone, the control; one by a derived UA and one by a group are asked. (4) A
third account sends the pending call first: the same payout to the same recipient, nothing to the third account, the
user's transaction failed, the operation landed. (5) After a gateway's attempt that timed out and may still land, the
own account chosen through `zether_anon_withdraw_next`: one operation, two attempts, at most one lands; with a chosen
change `q` that a fee of 0 does not leave, `Argument` and zero proofs. (6) `resend` of an own-account withdraw from a
second own account on its confirmation: sent; to a gateway: `Argument`, zero posts. (7) Every pool entry on each path:
the quote and the submit answer alike, an own-account ragequit among them. (8) No row and no figure: `GasUnquoted`,
zero sends; a row above a cap: `GasAboveTxCap` before the scan. Mutants, one change each: the own account taken where
`SubmitPath::Auto` names a payer; taken after `SubmitPathNone`; the confirmation not asked; an announce read on the
own-account path; a non-zero relayer, fee or beneficiary in an own-account build; the quote accepting what the submit
refuses.

<a id="ZAP-0060"></a>**ZAP-0060 — The 30-root window's liveness.** A withdraw lands only if at most 29 inserts happen between its root and its
inclusion; 30 cheap pool operations (≈ 30 × 3.18 M regular [estimate from measured]; one zero-value note reused for
ever, ≈ 96 M gas per expiry round) expire every proof in flight. **Honest load alone** (spec review E-7; ruling 10 not
reopened): withdraws fail without any attacker once the pool sees more than `30 / (t_prove + t_queue + t_incl)`
inserts per second; at a 60 M block and ≈ 3.56 M regular plus state per steady withdraw (L2 §10) a block holds at most 16 [estimate;
the measured row replaces it; Codex L3L4 B-20], so the window is under two full blocks,
and on a short block time a phone's proving time alone may exceed it. The ceiling is stated per prover target once
ZAP-0048's proving times exist; each exclusion voids every association proof in flight as well. The proof's roots are
read at the head (ZAP-0056, controller call 66), so the chain's finality lag adds no term to the ceiling. The SDK proves
against the newest roots. **A stale-root answer** (Codex L3L4 B-5, C-8): the gateway answers `POOL_ROOT_STALE` for
`UnknownRoot` and for `UnknownAspRoot` alike ([NODE-GW-0003](../../node/gateway.md#NODE-GW-0003)), so on that answer,
and on either contract error of a self-relay, the SDK reads both windows at the head (the whole `poolRoots()` ring
and, with association, `poolAssocRoots()` with `assocEpoch`, or `poolAspRoots()`). Both still hold the proof's roots:
the answer is that relayer's refusal (ZAP-0059's next relayer; review Z-8). The note root is gone: it re-proves against
the newest. The association root is gone: it rebuilds the association witness at the head (ZAP-0056) and re-proves, or,
when the label has no witness there, proves nothing more. **Proving stops; the operation does not end** (Codex L3L4
B-2): an attempt already handed to a relayer can still land (an ASP may post its root again, and an exclusion can
return an earlier association root, [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)), so it stays live until it
lands, is consumed or expires (ZAP-0077), with the note's state (ZAP-0078) shown beside it. **Where another attempt
goes** (Codex L3L4 E-9): it is another attempt of the same operation (ZAP-0059: all kept until one lands or each
expires). The SDK builds an attempt only for a relayer of its list that holds no live job of this operation (what a
gateway answers a post while it holds one is the node's rule,
[ZAP-0090](2026-12-08-zether-anonymity-node.md#ZAP-0090); fix re-read 6, Z-R29), the next such relayer of the list
(ZAP-0059), bound to that relayer and its fee, and sends it when it is built; it posts nothing to a relayer that holds one. An
attempt sent from an own account holds its relayer only while its own transaction can still land: once that one
was refused at its simulation and never sent, is final and failed, or was replaced, and the gateway was never
given the job or holds none of it, the relayer is free again (review rows S-10, S-12; as built, `22c22bdef`, UNAUDITED).
Where transactions of the attempt went out from more than one own account, that holds for each of them: the row
keeps one record per such account with the highest nonce it sent, written right before the broadcast, and the
relayer is free only when every recorded nonce is past at a final block, read no later than the row's own
state, or at the row's block bound; the row's own words on its last transaction then decide nothing; a row
with no record, on the self path and still `signed`, an imported one too, holds its relayer until its first send,
unless its last simulation was refused
([the lifecycle's §4](2026-12-08-confidential-op-lifecycle.md#4-steps), "A pool row names every own
account that sent it"; review row S-13; BUILT, UNAUDITED). With no such
relayer (one relayer; two or more, each holding a job) it builds nothing, and `Op::revise` answers `NoFreeRelayer` with
zero proofs and posts ([lifecycle §5](2026-12-08-confidential-op-lifecycle.md#5-calls-by-state); re-review 8, Z-25). **No attempt is
proved ahead and held unsent** (the part of controller call 306 that stands, replacing 305; fix re-read 2 of
2026-12-14, Z-R11, Z-R12): a proved attempt is a Ready row, which `resume` sends
([the lifecycle's §5](2026-12-08-confidential-op-lifecycle.md)), and the roots read now may be gone when the job
ends. The wait is for an admitted job only: an intake refusal (`POOL_ROOT_STALE` among them) queues nothing and
leaves no job ([NODE-GW-0003](../../node/gateway.md#NODE-GW-0003)). **But the relayer was given the attempt, and
holds it while it can still land, whatever it answered** (controller call 2026-12-28, correcting "so the next
attempt goes to the same relayer at once" of round-2 review Z-6; owner: no, the owner may override; BUILT,
`pool_withdraw.rs` `Group::free`, UNAUDITED; one rule with the PQZ pool, PQP-0093). A refusal is the gateway's
word: it has the bytes, and any account can send them while both of the proof's roots are in the head's windows
and the attempt's last block has not passed. So after an intake refusal the same relayer is taken again at once
only where that proof can no longer land: a root of it has left the window, the stale-root case above, which is
then a re-proof for the same relayer. With both roots still held the refusal is the relayer's own (ZAP-0059): the
next attempt goes to the next relayer of the list, and that relayer is free again when the refused attempt has
expired at its last block or a root of it has left the window; with no other, `NoFreeRelayer`. What a second
attempt would give the relayer that refused: no new link, since the nullifier is the one it has, but a second
landable proof and, where the fee moved, the choice between two fees; and its refusals would decide how often the
wallet proves for it. A stated limit: an association root that left the window can be posted again
([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)), so a freed relayer may hold two attempts that can land; one
nullifier, at most one does. The hidden withdraw and the taxed payment take the same rule by the same code (the
taxed payment's attempt also holds its relayer after a revert, while it may still land, OPL-0010).
**A job read `dead` ends the SDK's work on that attempt** (controller call 308, replacing call 307's build after a
`dead` job, call 306's reading of one and the rule of the Codex full read's B-23; fix re-read 4 of 2026-12-14, Z-R20
to Z-R22; the mechanism's review did not converge in four rounds, so it is removed). Whatever the job's error
(`POOL_REPROVE`, "expired before submit", a contract error by name;
[NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)) and whether or not the wallet read the job `queued` before,
the SDK proves nothing and posts nothing because of it, reads no cause from it and takes no relayer as free by it;
and once a job of an operation has read `dead`, the SDK builds no further attempt of that operation by itself (the
rule above and ZAP-0059's next relayer are for an operation none of whose jobs has read `dead`). The status stays a
hint ([ZAP-0091](2026-12-08-zether-anonymity-node.md#ZAP-0091)): it ends no row and no operation. Each attempt's row
ends by ZAP-0077's facts alone (landed, consumed, expired at its own block bound), an attempt held by another
relayer can still land, and the operation expires when each of its attempts has. The SDK reports the operation's
state (ZAP-0077, with the note's, ZAP-0078) and beside it the job's status and error as the gateway gave them.
**A new attempt starts only when the caller calls the withdraw again.** That call is a new operation and a first
submission: built from state read then, shown and confirmed as any first submission, refused as one (a spent note
among them); the one nullifier lets at most one of all the attempts land. The SDK posts it and passes on the gateway's
answer. What its `intent_id` is, and what a post under an id the gateway already holds is answered, are the node's
rules alone ([ZAP-0090](2026-12-08-zether-anonymity-node.md#ZAP-0090)) and are restated nowhere here (controller
call 309; fix re-read 5, Z-R23, Z-R24, Z-R26).
Tests: one relayer whose admitted job reads `queued` under `POOL_ROOT_STALE`, the note root out of the ring: no
proof and no post while that job is queued, with and without a restart and a `resume` between two polls; two
relayers, each holding a job of the operation: the same; two relayers, one free, the control: one proof, bound to
the free one and sent at once, no post to the other; a mutant that proves while every relayer of the list holds a
job killed by the proof counts (one that reads the list's length alone, by the two-relayer case). A job read `dead`:
zero proofs and zero posts, the counts unchanged after the same terminal job is polled again and after a restart
and a `resume`, over the error (`POOL_REPROVE`, "expired before submit"), the job read `queued` before or never,
the state (the note root out of the ring; both roots still held) and the list (one relayer; a second one free; a
second one holding a live job); the result names the operation's state and the job's error. With no attempt
landed, the dead attempt's row is live until its block bound and expired after it, and the caller's second call is
the control: one proof and one post, a first submission. With the second relayer's job landed, the operation is
landed and the caller's second call is refused for the spent note: zero proofs and zero posts (fix re-read 5,
Z-R27). **The withdraw request names the note's position** (controller call 2026-12-27 on review row S1-02 of the
PQZ L4 round's PR 2, the same class here; owner: no, the owner may override; BUILT): the live note's position as the note list showed it (`ZetherAnonNote.position`), a required
field of the first call of `zether_anon_withdraw` and of `zether_anon_withdraw_hidden`. The first call compares it
with the line's live note before any proof; a difference is the refusal of a spent note, `Argument`, zero proofs
and zero posts. Reason: once a withdraw of the note landed and was scanned, the line's live note is its change, and
the same first call repeated would pay a second time out of it. Test: the same first call twice, the first landed
and scanned in between: `Argument`, zero proofs; the control names the position the list shows then.
A mutant that builds an attempt when a job reads
`dead` killed by the zero counts. A relayer orders
a queued withdraw before newer inserts of its own lane (ZAP-0057); nothing on chain is added.

## 22. The SDK's calls, records and quotes (BUILT, except where a row says otherwise)

<a id="ZAP-0077"></a>**ZAP-0077 — One call per step.** The calls live in the SDK's `confidential` module
([CLI-SDK-0001](../../clients/scaas-sdk.md#CLI-SDK-0001)) under its feature `zether-anon` (review Z-11: a build without it
has none of these calls), which takes the SDK's `zether` feature; `ua-rs`'s `zether` feature already carries the pool
crate and its second arkworks major (ZAP-0074), so an app with plain Zether carries that crate too, a stated cost. Each
call is an operation that is quoted, confirmed, written ahead and sent ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009))
and ends only on chain facts ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018), as the pool has them: below). Every
pool entry is a direct call (ZAP-0084); its path is a relayer's gateway door (`POST /v1/op`,
[NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), controller call 65), as ZAP-0052 asks (the exclusion excepted: a governance action, its row; Codex L3L4 B-12); a public deposit, a ragequit
or an ASP root (fee 0) goes to a gateway whose announce lists it in `fee0_entries`
([ZAP-0089](2026-12-08-zether-anonymity-node.md#ZAP-0089); its signature checked before any proof work, ZAP-0120);
when none of the wallet's gateways lists it and the user chose no own account, the operation is refused
`SubmitPathNone` ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)) with zero sends. The user's own account
sends an entry only on the user's choice, by ZAP-0059's rule ["The own account"](#own-account) (BUILT). Inputs are
named fields; secrets stay in `ua-rs` (ZAP-0074). The contract's errors reach the caller under their own names
([CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)); the SDK pre-checks nothing the contract enforces, and refuses on
its own, with zero sends, only what no contract can see, and the one pre-check below the table (a public destination).
Every row is held to CLI-SDK-0009's two gas caps as every
operation is (review Z-9): regular gas over the per-transaction cap (a depositor kind whose verify the gas table puts
over 2^24, ZAP-0017) or regular + state over the block (ZAP-0048) is `GasAboveTxCap`, no name of the pool's own. The
regular gas held to the cap is the chain's own `max(floor, standard)` with no margin (BUILT, UNAUDITED;
[CLI-SDK-0009](../../decisions/CLI-SDK-0009.md)'s Change of 2026-12-27; before it, the floor plus the execution with
the half margin on top).

| Step | Call | Inputs | Output | The SDK's own refusals |
|---|---|---|---|---|
| payment request (spend handle or either view key, ZAP-0087) | `zether_anon_request` | token, own UA, payment KEM version, `k` (optional; omitted, the `k` one above every `k` of that version this store issued and every `k` of that version a scanned note used, so a restore never issues a paid `k` again; an explicit `k` is the caller's choice, used as given; Codex L3L4 C-7, round-2 review Z-3) | the request's named fields (ZAP-0055), the payment KEM key `kemPk` among them (controller call 64) | `KemKeyNotOwn` (ZAP-0053's same-seed check), `KemVersionDedicated` (a version dedicated to another token, or another version for a token with a dedicated one; on a per-version view handle, a token that none of its carried entries dedicates to its version, decided from the carried entries before any read, nothing issued and no `k` taken; ZAP-0087 and its Change of 2026-12-14, owner: yes), `KemDedicationsUnconfirmed` (a wallet restored from the seed before the user confirms the dedications, or any handle under a version first seen outside the versions its sealed store knows and not yet confirmed there; ZAP-0087, controller calls 71, 76, 81; on a shared or a full view handle, every request while the registry lists a version that neither the handle's `knownVersions` nor a carried entry names, decided from the issuance's own read of `paymentKemVersions`, nothing issued and no `k` taken, until a new export is imported, the confirm call not lifting it; ZAP-0087's second Change of 2026-12-14, owner: yes, controller call 297), `ViewKeyCheckUnconfirmed` (an imported view handle whose `check` the user has not yet confirmed equal to the value the exporting device showed; ZAP-0087, verdict Z-1), `Argument` (`k = 0`, or `k` more than 20 above the highest `k` of that version a scanned note used: ZAP-0053's gap limit; C-7); after a restore the issued set is empty, so an unpaid `k` can be issued again (ZAP-0087's stated limit). Tests (Z-3): a restore after a paid request: the default `k` above the paid one; after an unpaid request only: that `k` may be issued again (the stated limit) |
| dedications (ZAP-0087, controller calls 76, 81) | `zether_anon_dedications_confirm` (the spend handle or a view handle) | own UA, the entries (`chainUid`, token, version each; an empty list is a valid answer; at most 1,024, controller call 82) | the entries shown; on the spend handle they are then added to the sealed store (ZAP-0078) for versions not yet confirmed, the versions the registry lists that no entry names being shared; on a view handle nothing is kept and no version's status changes (ZAP-0087's definition of the confirm call; fix re-read 4, Z-10) | `Argument` (an entry naming a version the registry does not list for the UA, or, on a per-version handle, another version; an entry that contradicts one the handle holds; a list with two versions for one `(chainUid, token)` or one version for two tokens of one chain; more than 1,024 entries; reviews R4-S-1, R4-U-1) |
| published request (owner 2026-12-02, ZAP-0054) | `zether_anon_publish_request` (the spend handle: it signs), `zether_anon_published_request` (anyone: the read) | token, own UA, payment KEM version, `k` (`seq` from the token's current count; `kemPkHash` the own key's hash by default, an option of the call leaves it zero, ZAP-0054, owner 2026-12-13); for the read, the payee UA and token | operation (the registry's `setPaymentRequest`, fee 0 allowed; a standalone registry write, which no gateway route takes (controller call 304, replacing 303): the SDK self-relays it from a native payer to `holderOf(ua)` (CLI-SDK-0009, CTR-UA-0065) and with no payer sends nothing, `SubmitPathNone`; a record signed with `ua-rs` is public data that anyone lands, a server-side client as the job API's plain `registry` row, [NODE-GW-0003](../../node/gateway.md#ua-standalone-writes)); the signed record kept as pending in the sealed store until it lands or is dead (the token's count passed its `seq`), its display saying that anyone may land a pending one (controller call 80, review R4-C-1); for the read the request's named fields, verified (ZAP-0054's payer rule), its chain word the registry's and its token the one asked | as `zether_anon_request`'s (a token's dedication covers its published request, controller call 74); for the read `AnonRequestNone` (none published), `AnonRequestUnverified` (a record or key whose signature does not verify under the UA's key data, or an `msig` structure not tied to the id without the majority option; controller call 79), `KemHashMismatch` |
| hidden deposit | `zether_anon_deposit_hidden` | token, amount, payee (a request, a payee UA whose published request the SDK reads and verifies, ZAP-0056, or none for self), relayer (from its announce, ZAP-0089: `t.beneficiaryUA` is the native id of its `fee_recipient`); apply [CTR-ZTH-0005](../../contracts/zether.md#CTR-ZTH-0005) to each candidate before proving. The inner fee is zero for a zero beneficiary (unset recipient) and `confidentialFee()` otherwise. Skip a gateway if `fee_min.deposit_hidden` is missing or exceeds that fee (Codex L3L4 B-13, C-13); `auditor` (the nested transfer's `ZetherAuditorChoice` of `scaas-sdk.md`: absent, the token's mode decides; `Omit` on `FULL` and `Include` on `NONE` are `Argument`; Codex L3L4 A-6, B-3, C-3) | operation; the label at preparation, the leaf index from the landed deposit record (Codex L3L4 B-16) | `AnonRequestForeign` (chain word or token, ZAP-0055), `KemHashMismatch` (the request's `kemPk` against its `kemPkHash`, ZAP-0056), `AnonRequestNone` (a payee UA with none published), `AnonRequestUnverified` (a published request that does not verify, ZAP-0054) |
| public deposit | `zether_anon_deposit_public` | token, denomination, payee (as the hidden deposit's: a request, a payee UA alone, or none for self; review R4-X-3); for an `msig` or a `bls12381-multi` group, what its builder's wallet made (`group`, the row "a group's deposit, proposed"), and for an `msig` the builder's `attestation` | operation; the label at preparation, the leaf index from the landed deposit record (Codex L3L4 B-16) | the hidden deposit's: `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified` |
| withdraw | `zether_anon_withdraw` | token, note with the position the note list showed for it (required, ZAP-0060), leg (`PUBLIC` or `ZETHER`), recipient, amount, relayer and fee schedule (the fee at or above that gateway's `fee_min.withdraw`, [ZAP-0089](2026-12-08-zether-anonymity-node.md#ZAP-0089)), under `CREATOR` an in-pool payee's request and, when the payer chose the amount that payee receives, the chosen change `q` (ZAP-0059's chosen change) | operation | `ReceiverUnregistered` (a public destination, below the table; SPECIFIED); `AnonRequestForeign`, `KemHashMismatch`; a self-relay only after the confirmation that names the link (ZAP-0059) |
| hidden-amount withdraw | `zether_anon_withdraw_hidden` | token, note with the position the note list showed for it (required, ZAP-0060), recipient Zether UA with its key `Y_rcpt` (from the recipient, ZAP-0056), amount, relayer and fee schedule (the fee at or above that gateway's `fee_min.withdraw_hidden`, this entry's own minimum, chosen by entry before the confirmation and the proof: ZAP-0089, controller call 302, Codex full read of 2026-12-14, B-21), `auditorCopy` (read under `OPTIONAL` only: the user's choice, included by default as PQZ's pool always carries it, PQP-0035; under `FULL` the copy is always built, under `NONE` never; Fable F9-7), under `CREATOR` an optional change payee's request (an in-pool transfer of the change, `x = 1`, ZAP-0033: the change owner and its delivery and creator memo built from it; it may name another UA than the credit's recipient; Codex U-16, controller call 152) and, when the payer chose the amount that payee receives, the chosen change `q` (ZAP-0059's chosen change) | operation | the same (the change payee's request checked as the withdraw's); `AnonRecipientKeyMismatch` (`Y_rcpt` not the recipient UA's key, the prover's refusal, ZAP-0065) |
| ragequit | `zether_anon_ragequit`; the cooperative exit (ZAP-0022) as `zether_anon_ragequit_prove` (the owner: a proof over the statement digest, handed to the depositor) and `zether_anon_ragequit_sign` (the depositor) | token, note or label, and for `zether_anon_ragequit` the note's value as the person confirmed it (ZAP-0075; BUILT, `bb2ac1fbd`: that value alone goes to the proof and to the signature's shown terms, so `ua-rs` compares it with the scanned note's and never the note with itself; another value than the note's is `Argument`, nothing proved); for `…_prove` the two shown terms, the label's depositor and the note's value (ZAP-0075); for `…_sign` the handoff | operation; `…_prove` returns the handoff: the public ragequit fields it proved over (`label`, `leafIndex`, `amount`, `nullifier`, `validUntilBlock`) and the proof, its fixed length checked, so a depositor's wallet sharing no private state with the owner's builds the entry from it (Codex T-7) | `HandoffMismatch` (`…_sign`, before it signs: a `label` whose record's depositor is not the signing UA, `leafIndex ≥ nextIndex`, a spent nullifier or one `≥ r`, an `amount` other than the value the depositor confirmed, a `validUntilBlock` already passed, or a proof of another length or failing locally against the statement rebuilt from these fields and the stored leaf, the local verifier (`ua-rs`'s `poolVerifyRagequit`, ZAP-0074; controller call 154) applying the contract's proof-byte checks of ZAP-0036 first: every evaluation and scalar `< r`, every point's encoding, curve and subgroup checks, the identity refused; Codex U-2, controller call 145) |
| scanning | `zether_anon_scan`, `zether_anon_notes` | token; under `NAMED_ASP` each posted root's leaf list from the caller, with its size limit (ZAP-0056) | notes and their states (ZAP-0078) | `AspListRefused` (local, the list dropped, ZAP-0056) |
| a replacement opening | `zether_anon_import_opening` (payee), `zether_anon_resend_opening` (payer: of a deposit for another owner or, under `CREATOR`, of a withdraw of either form with an in-pool transfer, whose delivery is its change's, at the landed record's `changeIndex`; the payee's `kemPk` from the payment request the payer kept with the deposit's record or with that operation, never read again, call 64; the opening rebuilt and matched to the canonical leaf by `ua-rs`, ZAP-0076's "What the payer resends"; review R2-Z-3; Codex full read of 2026-12-14, A-1, B-25, C-3) | token, the opening or the delivery's position | the merged note; the bytes for any off-chain channel | `OpeningRefused` (local only, ZAP-0054) |
| payment KEM version | `zether_anon_publish_kem` | own UA, version and, on the user's choice, the token it is dedicated to (ZAP-0087) | operation (on a UA without version 1, version 1 first, as the first-receive row below; round-2 review Z-4) (ZAP-0054; the registry's `setPaymentKemKey`, a standalone registry write, sent as the published request's row above states); when that token has a published or a pending request, its republication under the version (one `setPaymentRequest`, confirmed by the user), sent once the version's record has landed (final by the chain's rule), shown as pending until it lands; the [payment notice](../../decisions/ARCH-POS-0031.md#late-dedication-notice) shows the latest published version or, at count zero, that payment by UA is unavailable (`AnonRequestNone`), and warns about any signed pending request even if republication is declined or fails (controller calls 77, 80, 84) | `KemVersionDedicated` on a conflict under [ZAP-0087](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0087). Before publishing or reusing a held version for a dedication, check the sealed dedications and every registry the wallet uses for this UA and family 1. A new dedication needs an unused version. Reuse requires the same dedication, with every chain and token pair shown and explicitly chosen for a common dedication across chains. A conflict issues nothing and sends nothing |
| payment KEM at UA registration (owner 2026-12-02; owner: yes; ZAP-0054, one row for both families) | the account module's registration (`prepare_register`), its `RegisterAttrs` gaining `payment_kem: { zether_pool: bool, pqz_pool: bool }`, both `true` by default (private receiving is on by default; the user may switch either off; the record depends on no token, so no token of the chain is read) | the unsigned registration `review_register` built from the key's registration inputs and the user approved (the next row), and nothing else | the registration with one `UAPaymentKemAttr` per family left on (version 1, the shared version, its own signature by `ua-rs`; the families are those the registry's `paymentKemFamilies()` lists, a family it does not list left out and registered at first receive; a registry without the view, of a release before the payment KEM record, is refused `RegistryReleaseUnsupported`, zero sends, controller call 98; a `PaymentKemFamily` refusal at a write's simulation refuses that write, nothing of it sent, and the new review, the family no longer listed, registers without the entry, left to the first receive; controller call 90, as read since 2026-12-13: a signed write is never rebuilt; an `msig` and the group-key kinds `0x0110`–`0x0113` and `0x0121` carry none by default and register at first receive on the group's explicit choice, after ZAP-0053's custody terms are shown, controller call 87), quoted by ZAP-0054's auto-split: one transaction, or the entries taken out first, then the proof, sent as `register`, then `storePqzPop` when the proof left too, then one `setPaymentKemKey` per entry, each step held to the same (on a chain without the `mldsa65` precompile an `mldsa65` registration with both families always splits by the regular cap, 2^24, controller call 92), the entries kept in `sdk.state` until their write lands and resumed after a restart, the hedged `pqzPop` kept with them, by chain uid and UA (ZAP-0054 as ruled; [CLI-SDK-0030](../../decisions/CLI-SDK-0030.md)'s Change of 2026-12-13 on the fee sources, (5); round-12 reread P12-3; the next row's unsigned registration, not yet signed, is in memory only): after a stop or a restart the registration resumes from what is kept, never from a second proof, each write quoted and confirmed again and none sent on its own (round-10 reread P10-5; round-11 rereads P11-1, P11-2, Z11-1); after `register`, or on `UAAlreadyRegistered`, a carried entry missing from `paymentKemAt` is sent as `setPaymentKemKey` with its signature (a front-run without it); a UA registered from a registration blob (a sponsored registration: the receiver's blob, sent by the sender) carries none, the blob's `v: 1` omitting `paymentKems`, its wallet sending `setPaymentKemKey` itself at first receive, controller call 108 | `GasAboveTxCap`, `GasAboveBlockShare` (a step that does not fit, nothing sent); `RegistryReleaseUnsupported` (a registry without `paymentKemFamilies()`, zero sends); `PreparedUnknown` (a value this SDK's `review_register` did not return, or one signed already: nothing signed) |
| the registration built unsigned, reviewed, then signed (owner 2026-12-13: the user sees the review and the quote first, then decides to sign; round-3 rereads Z3-1, P3-1; round-5 rereads Z5-1, Z5-2, Z5-6, P5-1, P5-2, P5-5; round-6 rereads Z6-1, Z6-3, Z6-4, Z6-5, P6-2, P6-3, P6-4; round-7 rereads Z7-1 to Z7-4, P7-1 to P7-5; round-8 rereads Z8-1 to Z8-4, P8-1 to P8-3, P8-5; round-9 rereads Z9-1 to Z9-5, P9-1 to P9-6; round-10 rereads Z10-1 to Z10-4, P10-1 to P10-5; round-11 rereads Z11-1 to Z11-4, P11-1 to P11-5; round-12 rereads Z12-1 to Z12-3, P12-1 to P12-3; one row for both families) | the account module's `review_register`: it builds and proves; it signs nothing and sends nothing | the registration's inputs (the key, the chain, the payer, `RegisterAttrs` with `payment_kem`) | **the unsigned registration**, an opaque value the SDK keeps in memory only (one built outside it is `PreparedUnknown`, [CLI-SDK-0008](../../clients/scaas-sdk.md#CLI-SDK-0008); dropped by its caller, it is gone). It holds the exact payload of every write the registration takes, in the order they must land, each complete but for the UA's signatures: each `cacheExpandedKey` part not stored yet (an ML-DSA key on a registry that caches it), `register` with the PQZ key's proof (a passkey registers by `registerWebAuthn`, which is meant wherever this row says `register`: its PoP is one WebAuthn assertion, made through the `Authenticator`; a stored key row, a passkey's or a secure element's, carries no PQZ key and no chat KEM key ([CLI-SDK-0030](../../decisions/CLI-SDK-0030.md) T2) and carries its payment KEM entries like any kind that signs `uaMessage`, both families by default, each record's signature one more assertion (ZAP-0075's registration row); round-7 rereads Z7-4, P7-2; round-8 reread Z8-4), or `storePqzPop` after it when the proof leaves by ZAP-0054's auto-split, `setKemKey` for a hash-committed chat KEM key, and one `setPaymentKemKey` per payment KEM entry the auto-split takes out; for a UA registered already, only what it misses. The fields are `ua-rs`'s `registration_build` (ZAP-0076): the PQZ key's hedged proof is made here, once (proving needs no signature), and each payment KEM record is built unsigned. Each write carries its review rows (every named field, `pqzPopHash` among them; ZAP-0075's registration row: per family carried the family, version 1 and `kemPkHash`; each family left on that `paymentKemFamilies()` does not list, named as left out and registered at first receive) and its quote from the gas table ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009)'s, which makes no signature: the gas limit, its regular part and the largest cost), sized with each signature at its kind's length. The split is decided here and not again: with a cache part pending the proof goes in `storePqzPop` ([CLI-SDK-0030](../../decisions/CLI-SDK-0030.md) T1), otherwise it is decided from those figures and the chain's limits. Its reads are public (the UA's registration, cache parts and KEM commit, `paymentKemFamilies()`, the chain's limits and fee figures). **Review, then sign.** A client shows every write's rows and quote, in order, and asks ([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002)); refused, it drops the value: nothing was signed and nothing is sent. Approved, `prepare_register` takes that value and nothing else and signs, through `ua-rs`, exactly its fields and only what its writes carry: the PoP over `registrationDigest` (`registration_sign`) only when `register` is among them, one record signature under `PURPOSE_PAYMENT_KEM` per `setPaymentKemKey` or entry (a value without `register`, a registered UA that misses a payment KEM record, signs each record by the record's own signature, ZAP-0074's payment KEM version row, and does not call `registration_sign`, so no PoP is made; round-7 reread P7-3), and none for `cacheExpandedKey`, `storePqzPop` and the version-0 `setKemKey`, whose signature the contract requires empty; a value of such writes alone is returned with no signature made. After a restart the payment KEM entries kept signed in `sdk.state` and the kept hedged `pqzPop` are the value's, taken by `review_register` as they are: `prepare_register` places a kept entry's signature unchanged and signs only what is missing and was never signed (round-12 rereads Z12-2, P12-2). The writes returned are the value's payloads with those signatures placed, every other byte equal, the proof included. It reads no chain state, builds no payload, makes no proof and compares nothing, so the digest signed is the one reviewed; a value is signed once (again: `PreparedUnknown`). Round 3's `Register.plan` and `RegisterPlanMismatch` are withdrawn. **A chain that moved since the review** needs no check at signing: a payload the chain now refuses (a family no longer listed, `PaymentKemFamily`; a UA registered meanwhile, `UAAlreadyRegistered`; a limit lowered) is refused by its own write's unsigned call at that write's quote (`quote_registry_write`), before its send, where that call reaches the check (every check the contract makes before the signature's: `UAAlreadyRegistered`, the attributes, `setPaymentKemKey`'s family and version), nothing of that write sent; a check the contract makes after the signature's (in `register`: the PQZ key's proof and owner, a payment KEM entry's family) is not seen before the confirmation, since no signed call leaves the device before it (below): the sender's simulation after the confirmation refuses it, nothing is sent from this device, the endpoint has seen the signed write, and no later write is quoted; a write that lands reverted all the same (the chain moved after that simulation) is shown as sent and reverted, by its operation id and never as not sent, and no later write is quoted (round-8 reread P8-5); the client starts a new review, which gives what the UA still misses. A cache part or a proof stored meanwhile is no refusal, since `cacheExpandedKey` and `storePqzPop` return without a change for what is stored: the write's own landed read (the part's pointer, the stored proof), made again at its send quote, finds it landed, so no transaction is made, the write is shown as landed and the next write is quoted. **The sends.** The signed writes are sent in order, each quoted when the one before it has landed (its estimate reverts before) and confirmed on its own with that quote ([CLI-TUI-0008](../../clients/scaas-tui.md#CLI-TUI-0008) (1): a new quote is a new review). **Nothing signed leaves before the user confirms sending that write** (owner 2026-12-13, [CLI-SDK-0030](../../decisions/CLI-SDK-0030.md)'s Changes of that date, the last a wording fix of the one before; round-6 reread Z6-1; round-7 rereads Z7-1, Z7-2, P7-1, P7-5; round-8 rereads Z8-1, P8-1): `register` is sender-free and portable and `setPaymentKemKey` checks the UA's signature alone, so an endpoint that saw signed calldata could land the write after the user refused it. No request made for a write before its confirmation carries a signature. Each carries its unsigned payload: `pop` and every entry's or record's `sig` hold a placeholder, fresh random bytes drawn for each field of each request and never fixed, repeated or shared between two fields (round-8 rereads Z8-2, P8-2), of the signature's length in the signer's own format (the raw `pop`, the `signature` member of a record's `UASig`): the longest the signer can produce for the kind, the same at the review and at every send quote, taken from the signer's own cap in code and from no vector and no gas table row (a WebAuthn assertion: 1,248 bytes, the canonical encoding at `WEBAUTHN_MAX_ASSERTION`, `authData` and `clientDataJSON` 1,024 bytes together, `clients/ua-rs/src/wallet/webauthn.rs:19`, encoded at `:75-82` as four head words, then each of the two fields with its length word and its padding to a word; the cap is checked on the authenticator's answer, after it signed: a longer answer is refused, `WebAuthnTooLong` in `ua-rs` and `AuthenticatorRefused` from the SDK's external signer, no write built from it and nothing sent; round-10 rereads Z10-2, P10-2; round-11 rereads Z11-2, P11-4). It is never the gas table's `sig_bytes`, which is the ABI-padded size of a whole `UASig` (P-256: 128 against a 64-byte signature; round-9 rereads Z9-2, P9-2). The placeholder only lets the refusal check run, and no L1 data fee the chain charges beside the signed gas limit and fee fields (a fee on the compressed transaction: an `OpStack` chain profile's) is derived from its bytes. A chain's own estimate over the unsigned bytes that ends inside the signed gas limit or fee fields (an `InEstimate` gas component) stays as its chain profile states it, and a `Linea` chain profile makes no fee request of its own for the registration (round-12 rereads Z12-1, P12-1); the one table of where each chain profile's quote comes from is in [CLI-SDK-0030](../../decisions/CLI-SDK-0030.md)'s Change of 2026-12-13 on the fee sources (round-10 rereads Z10-3, P10-1). **On an `OpStack` chain profile the L1 data fee of every write of the registration is a bound computed from its length** ([CLI-SDK-0030](../../decisions/CLI-SDK-0030.md)'s Change of 2026-12-13 on the fee bound, the one place of its formula, and its Change on the fee sources after it; round-9 rereads Z9-1, P9-1): where the oracle is on Fjord no `getL1Fee` read is made for a write, with a UA signature field or without one: the payer's own signature also changes what the envelope compresses to, so a fee read over the unsigned envelope can be below the signed transaction's; an oracle not on Fjord keeps its `getL1Fee` over N bytes of `0xff`, which carries no byte of the write (CLI-SDK-0030's Change of 2026-12-13 on the fee sources, (1) and its table; round-10 reread Z10-1; round-11 rereads Z11-3, P11-3). The fee is the bound of (2) of the Change on the fee bound, which holds the formula: the oracle's own cost for the largest FastLZ output of any signed transaction of the envelope's length N, the signature fields at the lengths above (an oracle not on Fjord: for N non-zero bytes), so it is at or above the signed transaction's fee whatever its bytes; the oracle's `getL1FeeUpperBound` at the plain length N is not such a bound. For `cacheExpandedKey`, `storePqzPop` and the version-0 `setKemKey` the unsigned call is the real call: its refusals and its estimate, the quote max(estimate, table) as built. For `register`, `registerWebAuthn` and `setPaymentKemKey` it is a refusal check only: the expected signature revert passes (`register` and `registerWebAuthn`: the kind's, `UAPoP`; `setPaymentKemKey`: `UAUnauthorized(ua)`, only when the write's target is the holder `holderOf(ua)` answers on the line, the read the SDK already makes), any other error is the refusal shown, and the quote is the gas table's figure, held to both caps. `setPaymentKemKey` is a key write: its target is the generation that holds the UA's record ([CTR-UA-0065](../../contracts/accounts.md#CTR-UA-0065)), for a UA this value registers the registration's target; `isRegistered` also answers for a predecessor's record, and a generation that does not hold the record refuses the write with the same `UAUnauthorized(ua)` whatever the signature, so that read does not pass the check (round-7 rereads Z7-3, P7-4). **After the confirmation** the shared sender works as for every operation ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009), the one place of that rule: the signed row written ahead, simulated, then broadcast; a restart and `resend` take the same path), with the gas limit and the fee fields of the confirmed quote, so the holder never pays more than confirmed, and there is no second quote. A simulation refused there (`SimRefused`: a revert, that of a check after the signature's among them, or more gas than the confirmed limit, a gas table figure below the real cost) sends nothing from this device. The stop detail names the refused operation by its id and `InFlight { SimRefused }`: the sender keeps its signed row and only the user's `resend` sends it again, while the later writes, never handed to the sender, are not sent: their pending payment KEM entries, with their signatures, and the hedged `pqzPop` stay in `sdk.state` until their write lands (ZAP-0054's row, as ruled; signed calldata kept on the device and not sent is not what the ruling of 2026-12-13 forbids), and after the stop, a restart or that `resend` the registration resumes from them, `storePqzPop` with the kept proof and never a second one, each write quoted and confirmed again and none sent on its own (round-9 reread P9-6; round-10 reread P10-5; round-11 rereads P11-1, P11-2, Z11-1). It says that the endpoint has seen the signed write only when the write carries a signature (`register`, `registerWebAuthn`, `setPaymentKemKey`); a `cacheExpandedKey` part, `storePqzPop` and the `setKemKey` fill carry none and get no such line (round-9 reread Z9-5). The state shown after a send is the SDK's (`op/follow.rs`): the record present at the final block on a decisive read (the first endpoint when it is not a discovered one, or the strict majority, as for every operation) is `Landed` whoever sent it, also when the payer's own transaction reverted because another sender landed the same write first (`UAAlreadyRegistered`), and only `Landed` lets the next write be quoted: a record that only a later endpoint of the list reports leaves the write in flight, asked again (round-10 reread Z10-4). `Reverted` is shown, as sent and reverted and by the operation id, only when the record is absent on a decisive read from the source that gave the payer's failed receipt, at a final block at or after the receipt's; a record read at an earlier final block decides nothing, since another sender's write may have landed between the two reads, and the write stays in flight until that read is made (ARCH-POS-0015; CLI-SDK-0030's Change of 2026-12-13 on the fee sources, (4)). `Consumed` is reported exactly as built, with no block condition: the payer's transaction replaced, its nonce spent by another one (`TxState::Replaced`, which carries no block), and the record absent on the decisive read (round-11 reread Z11-4; round-12 reread Z12-3). `op/follow.rs` reads the record and the receipt apart today, each at its own final block, and is edited for this (round-10 reread P10-4; round-8 reread P8-5; round-9 rereads Z9-4, P9-5). Round 5's estimate after the confirmation and its second quote stay withdrawn. **On a `Linea` chain profile** every write of the registration is quoted as on a chain profile without an L1 fee, and no `linea_estimateGas` request is made for it. Its fee fields are a bid: one below what the sequencer asks for the signed bytes leaves the send rejected or not included, never a charge above the confirmed quote. The chain profile stays `draft` until a registration quoted so is seen included on Linea Sepolia. No kind is disabled on Linea ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md); [CLI-SDK-0033](../../decisions/CLI-SDK-0033.md) (170), the one place of this rule; round-12 rereads Z12-1, P12-1: the probe of rounds 8 to 11 is withdrawn). The expected revert, for a placeholder drawn at random, is pinned by a forge test for every kind `register` and `registerWebAuthn` take before the SDK relies on it; `registerMsig` is not a write of this value; the ruling covers the `msig` writes all the same (the Change of 2026-12-23 below). A client that stops at a write says which signatures were made (the registration's PoP, when `register` was among the writes; the number of payment KEM records, and "no payment KEM record was signed" when the registration carries none, a registry that lists no family included; "nothing was signed" when the value's writes carried no signature), which writes were sent, by operation id and SDK state, and that the later writes, never handed to the sender, were dropped; a write refused at the sender's simulation is named by its operation id as kept, with the line that the endpoint has seen its signed calldata when it carries a signature, a write sent and reverted as sent, with its operation id and the state `Reverted`. Tests, on the fake chain with a counting signer and a prover whose two runs give two proofs: after `review_register` the signature count and the send count are zero (`prepare_register` after it, the count the PoP plus the entries, as the control); each write `prepare_register` returns equals the reviewed payload outside the signature bytes, `pqzPopHash` and the proof byte-equal, the prover's run count and the request record unchanged across the call; the reviewed writes and their order, each in its own case: one missing cache part (`cacheExpandedKey` first), a hash-committed KEM key (`setKemKey`), a split (`storePqzPop`, each `setPaymentKemKey`), a registered UA missing its KEM fill (the fill alone), with one `register` as the control; every write quoted, and a missing gas table row `GasUnquoted` with zero signatures; a family the registry does not list shown as left out (a listed one as the control), and with no family listed no entry built and one signature made; a value signed twice, and one of another SDK instance, `PreparedUnknown` with the signature count unchanged; the chain moved after the review, each in its own case (a family the registry stops listing, its entry a split's `setPaymentKemKey`; the UA registered by another sender): the affected write refused before its send, zero sends of it, the unchanged chain landing every write as the control; a cache part stored meanwhile, and a proof stored meanwhile, on a fake chain with the contract's own no-op: zero sends of that write, it shown as landed, the next write quoted; a value of the KEM fill alone, and one of `storePqzPop` alone: the signature count zero and the detail "nothing was signed" (one `register`, counted, as the control); a registration that fits by the table with one cache part missing reviewed as `cacheExpandedKey`, `register` without the proof, `storePqzPop` (fully cached: one `register`, the control); the fake chain recording every request, no request made before a write's confirmation carries a signature byte, for a write that lands, one answered `n` and one refused, at the first send, at a restart from a signed row and at `resend`, each signature field of those requests holding a placeholder of the length ruled above (P-256: 64 bytes in `pop` and in a record's `signature`, the gas table's 128-byte `sig_bytes` row the red case; a WebAuthn assertion: 1,248 bytes at the review and at the send quote of a shorter assertion, N equal at both, a length read from a vector shorter than the cap or from a gas table row the red case; an authenticator's answer above the signer's cap: refused, zero sends, one at the cap sent as the control) (the sender's simulation and the broadcast after the confirmation carrying the signatures, the transaction at the confirmed gas limit, the control); a simulation refused after the confirmation, once by a revert and once by gas above the confirmed limit: zero broadcasts, the state `SimRefused` and the line that the endpoint has seen the signed write (a write refused before its confirmation: no such line, the control), the refused operation named by its id, its row kept and `resend` broadcasting it, the later writes not sent; after that refusal a restart, then `resend` landing the write: the pending entries and the proof still in `sdk.state` (a store emptied at the stop: the red case), zero sends of a later write until it is confirmed, then the same state as the unsplit registration (a later write sent after the restart without a confirmation: the red case); after `register` landed and a restart, `storePqzPop` carrying the kept proof's bytes when the call brings a second, different proof (the second proof sent: the red case; nothing kept and a second proof, `RegistrationPopInvalid`: the control); a kept signed entry sent as `setPaymentKemKey` with its kept signature's bytes, the signer's call count unchanged across `prepare_register` (the signer asked again for it: the red case; an entry never signed, one call: the control); the same UA split on two chain profiles of one chain id and two chain uids (the vectors' `chainuid/chain_uid.json` rows) and each restarted: each `storePqzPop` carries its own chain's proof and both registrations complete (the proofs kept by the UA alone or by the chain id, the first chain's `RegistrationPopInvalid`: the red case; one chain alone: the control); a restart before `register` lands with one entry kept signed and one never signed: `prepare_register` makes the PoP and one record signature, counted apart, none for the kept entry, placed with its kept bytes (the kept entry signed again: the red case; no entry kept, the PoP and both record signatures: the control; round-13 reread Z13-2); a `setKemKey` fill refused the same way: no such line and "nothing was signed"; the payer's transaction final and failed with the record present, landed by another sender: `Landed`, the next write quoted (the record absent: `Reverted`, the control); the record absent at the first read's final block, then landed by another sender before the block of the payer's failed receipt, finality advancing between the two reads: never `Reverted`, and `Landed` at the next decisive read (the record absent at a final block at or after the receipt's: `Reverted`, the control); the record reported only by a later endpoint of the list: in flight, no next write quoted (reported by the first endpoint: `Landed`, the control); the payer's transaction replaced with the record absent: `Consumed`, no later write quoted (the record present: `Landed`, the control); a registration quoted with two signature fields of one length: no bytes repeated between the two placeholders, nor between two quotes of it (one placeholder in both fields: the red case); on an `OpStack` chain profile whose fake oracle runs op-geth's `FlzCompressLen` and the Fjord cost, an ML-DSA `register`: the quoted L1 fee at or above the fake's fee of the signed transaction with the real signature, with the signature field all zero bytes and with it fresh random bytes, no `getL1Fee` request carrying the placeholders (the oracle's bound at the plain length N, exceeded by the real and the random signature: the red case), and an oracle not on Fjord: the fee of N bytes of `0xff` at or above the three (a read over an envelope holding zero bytes, below: the red case); a `cacheExpandedKey` part, which carries no UA signature: the quoted L1 fee at or above the fake's fee of the payer-signed transaction and no `getL1Fee` request made for it (the fake's `getL1Fee` over its unsigned envelope, below that fee, with a cost cap between the two: the red case); one `register` on each of an `OpStack`, an `InEstimate` and a `Linea` chain profile: and one `cacheExpandedKey` part whose estimate is above the table's figure: the fee requests recorded are that chain profile's cell in CLI-SDK-0030's table and no other (on Fjord a `getL1Fee` request, not on Fjord a `getL1Fee` request carrying a byte other than `0xff`, an `InEstimate` `register` quoted without its read, an `InEstimate` L1 component added to the part's estimate, a `linea_estimateGas` request made for a write of the registration: the red cases; an operation outside the registration asking it on that chain profile, CLI-SDK-0033 (140): the control); `register`'s unsigned call reverting with its kind's expected error quoted at the table's figure, any other revert shown as the refusal with zero sends; a passkey's registration reviewed as `registerWebAuthn` with zero `Authenticator` calls at the review and at the quote, and after the approval one for the PoP and one per payment KEM entry (both families listed: three; both switched off: one, the control), a secure-element row's `register` with the same counts; on a line of two generations, a generation-1 UA through the bound generation 2: `setPaymentKemKey` built for generation 1 and its `UAUnauthorized(ua)` passed (the control), a target other than the holder the refusal, zero sends; a registered UA missing only a payment KEM record: one record signature and no PoP (an unregistered UA, the PoP and the entry, the control); a family unlisted after the review and carried in `register`: refused by the sender's simulation after the confirmation, zero broadcasts, no later write quoted (the same family as a split's `setPaymentKemKey`: refused at its quote, before any signature leaves, the control); a family unlisted after that simulation: one send, shown as sent and reverted by its operation id, no later write quoted; a forge test pinning, for every kind `register` and `registerWebAuthn` take, the revert of the entry with a placeholder drawn at random as `pop` (a fuzz test at the kind's longest length in the signer's format; the same arguments with the PoP registered, the control) and of `setPaymentKemKey` with such a placeholder as `sig` (signed: stored, the control), and `setPaymentKemKey` signed for a UA a predecessor holds sent to the later generation: `UAUnauthorized(ua)` (sent to the holder: stored, the control) | `WalletLocked`, `Argument`, `FeatureMissing`, `RegistryReleaseUnsupported`, `GasAboveTxCap`, `GasAboveBlockShare`, each as the built registration's; `GasUnquoted` (a write without a gas table row: no quote can be shown before the signature); each with zero signatures and zero sends |
| first receive (owner 2026-12-02; ZAP-0054) | `zether_anon_request`, `zether_anon_publish_request` and `zether_anon_publish_kem` on a UA whose family-1 version 1 is not registered (absent from `paymentKemAt` for `(ua, 1, 1)`: registered without it, from a registration blob included, or an older UA; a dedicated version published first does not count, round-2 review Z-4) | as the call's own | before any send check the sealed store for a conflict with shared version 1 and apply the payment KEM row's dedication check to the requested dedication, including a record already held. Then version 1's `setPaymentKemKey` (the shared version, the payment KEM version's ZAP-0075 row confirmed), final by the chain's rule; then, for a call that names or publishes a dedicated version, that version's `setPaymentKemKey` once version 1's has landed, sent only when `paymentKemAt` holds no record of that version (a version already registered is never sent again: the registry refuses a used version, `UAKemVersion`; the class of the PQZ fix re-read's P-2); then only the request the call names, under its version, once that version's record has landed or is the one already held (ZAP-0053's issuance check reads it): a user who wants the token on its own key from the first request calls `zether_anon_publish_kem` with the token first and requests under that version, so no shared-version address is issued for it (Codex L3L4 E-7). For an `msig` or a group-key UA (`0x0110`–`0x0113`, `0x0121`) only on the group's explicit choice, ZAP-0053's custody terms shown before any participant signs the record (controller call 87, review R5-X-3). Tests (Z-4): a first `zether_anon_request` and a first `zether_anon_publish_request` each under a dedicated version on a UA with no version: version 1 registered first, then the dedicated one, and only the dedicated request issued; the same on a UA that already has version 1: no second version-1 send; on a UA that holds version 7 alone, dedicated to the token, with no published or pending request (re-read 3, Z-8): each of the three calls sends version 1's record as its only `setPaymentKemKey`; `zether_anon_request` and `zether_anon_publish_request` then issue under the held record of 7; `zether_anon_publish_kem` of that same dedication issues no request and republishes none (none was published or pending), a `zether_anon_request` under 7 after it issued as the control (each red when 7 is sent again: `UAKemVersion`); the republication, on a fixture of its own (fix re-read 4, Z-11: the registry takes a request only under a published version, `UAPaymentRequestVersion`, so the version-7-only UA can hold none under 1; fix re-read 5, Z-17): a UA that holds versions 1 and 7, a request for the token published under 1 before the dedication: `zether_anon_publish_kem` of the token's dedication to 7 sends no `setPaymentKemKey` and one republication under 7 | on a view handle `AnonTierRefused` (it signs nothing), on a conflicting dedication `KemVersionDedicated`, zero sends |
| group custody (ZAP-0053, ZAP-0074; review X-6) | `zether_anon_custody_attest` (the building member), `zether_anon_custody_check` (each cosigner, before it approves the group's public deposit, KEM version or published request) | the `msig`, the role (1 the deposit, 2 the family-1 KEM record, 3 a published family-1 request) and the record's named fields, never its digest alone (role 1 the prepared deposit: its signed struct, the payee's request or none, and its delivery, ZAP-0053; round-2 review Z-5; the attestation binds that payee, and the check rebuilds role 1's record with the payee the cosigner is shown, ZAP-0053's "Role 1 binds the payee", controller call 298; `ua-rs` rebuilds the digest and attests only a record this seed built, ZAP-0053; Codex L3L4 E-2); for the check, the record asked to be approved and the attestation | the `ZetherPoolCustody` attestation; the attesting member, shown with who can spend, recover and ragequit (ZAP-0053); a role-2 attestation the cosigner approves is kept in its sealed store (ZAP-0078) | `CustodyAttestationRefused` (it does not verify under the member's key (a UA member's registered key, a native member's address, ZAP-0053), names no member of that `msig`, or carries another digest than the one asked (ZAP-0053's vector; review R2-X-3), for role 1 the payee shown to the cosigner included (a request replaced in the proposal alone; Codex full read of 2026-12-14, C-1), or for role 3 names another member than the role-2 attestation this cosigner kept for the version (reviews R3-X-2, R4-X-2), a kept attestation whose digest is not the registered record's counting as none kept (Codex L3L4 E-3); the cosigner approves nothing); `Argument` from `ua-rs` for an attest call over a record this seed did not build, nothing signed (E-2); with no kept role-2 attestation for the version, "the version's member is not verified" and no approval by default (controller call 83) |
| a group's deposit, proposed (ZAP-0053; controller calls 2026-12-27, the owner may override) | `zether_anon_deposit_propose` (the building member of an `msig`, or the building participant of a `bls12381-multi` group: the two group kinds the SDK signs for) | the group, token, denomination, payee (as the public deposit's); on a `bls12381-multi` group how the builder calls itself, at most 64 printed characters | the built deposit's public fields, returned after the builder's outgoing record is sealed (ZAP-0078): `nonce` (the depositor's `poolNonce` at the build), `right_pair`, `salt`, `delivery` (`kemScheme`, `kemCt`, `sealedNote`, `creatorMemo`), `label`, `leaf` and, on a `bls12381-multi` group, `builder`. They hold no opening and no secret: `right_pair`, `salt`, `label`, `leaf` and `delivery` are the words the chain shows once the deposit lands, so before that whoever holds them can link the group to the coming deposit. The salt and the delivery are random at each build, so no other device can rebuild the deposit from its inputs: every signer, the builder included, prepares from those fields with `zether_anon_deposit_public`. Each signer derives the leaf and the label from the public fields itself, by a `ua-rs` derivation that takes no secret. An `msig`'s builder attests the deposit under role 1 (the group-custody row). A `bls12381-multi` group has no member key on chain and so no attestation: each participant's review shows ZAP-0053's terms (the builder's seed alone holds the note's opening and alone withdraws a deposit for the group itself), the builder's name as a statement that is not verified, and, where it pays another, that no participant can check from the deposit whom it pays, before it contributes (ZAP-0075) | `ConfirmationMissing`, before any read, until the builder was told that its seed alone will hold and recover the note; `LeafMismatch`: a proposal that states another leaf or label than the one the signer derives, before anything is signed; `KindUnavailable`: a depositor that is a MuSig2 or FROST group (kinds `0x0110` to `0x0113`), since the SDK has no signer for those kinds in any operation, a missing item of the SDK as a whole and not of the pool; `AnonTierRefused` on a view handle. |
| a group's ragequit (ZAP-0022, ZAP-0053; controller call 2026-12-27, the owner may override; BUILT) | no new call: the two of the cooperative exit. `zether_anon_ragequit_prove` on the wallet that holds the note's opening: the builder's for a deposit to the group itself (ZAP-0053), the payee's for a deposit that pays another, as today. `zether_anon_ragequit_sign` on each signer's own device, for an `msig` and a `bls12381-multi` group | for `…_prove`, as the ragequit row: the two shown terms, the group as the label's depositor and the note's value, and a `validUntilBlock` that leaves the group its time to sign; for `…_sign`, the group's key, the same handoff for every signer, and the value that signer confirmed | an operation prepared unsigned on each signer's device, the same one from the same handoff, signed through the SDK's built calls for that group's signature (an `msig`'s member slots, a `bls12381-multi` group's parts): no new signing path and no attestation, since the contract pays only the label's recorded depositor and the proof shows that its maker holds the opening. Each signer's review says that the whole note, its value, goes back as public units to the account the deposit came from, the group's own; names the label, what the exit reveals, that the proof is another wallet's and was checked on this device, and `validUntilBlock` with the blocks left at the head read. A second proof of the same note is another handoff and another operation: no signature over one counts for the other. Until the exit lands the holder of the opening can still withdraw the note alone, and a group whose builder does not prove cannot exit a deposit to itself: both are ZAP-0053's custody terms, shown before the deposit | `HandoffMismatch` on every signer's device before anything is signed, the ragequit row's list (label, leaf, nullifier, amount, a passed `validUntilBlock`, the proof), from the chain's pages and the proof alone: the device opens nothing, no key of its seed decides the answer, and what it asks of a node is the same for a handoff that holds and one that does not ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). Once the bound has passed: a signer that has not prepared is `HandoffMismatch`, a late submit is the contract's `Expired`, nothing is spent, the note stays live and its holder proves again. `KindUnavailable`: a MuSig2 or FROST group (kinds `0x0110` to `0x0113`). `zether_anon_ragequit`, the one-wallet call, keeps `Argument` for a group's key: a group's proof and its signatures are on several devices |
| issuer | `admin::zether_anon_exclude` | token, label, the issuer's `ref` and the `siblings` from state, by the tree call (Codex L3L4 A-10, C-2) | operation, outside the pool's gateway rule: direct by a native holder, else the router's `mtxZetherPoolExclude` by the `admin` module's path for relayed router ops (CTR-GOV-0034), `SubmitPathNone` where the profile has none (Codex L3L4 B-12); `siblings` staled by a deposit (`AssociationPathStale`, ZAP-0025) are rebuilt, `ref` unchanged, and its ZAP-0075 row shown again before it is signed again, never re-signed unseen (review Z-11) | — |
| ASP | `admin::zether_anon_set_asp_root` | token, root and `seq` | operation signed by `aspUA` for the direct call `mtxPoolSetAspRoot` (ZAP-0084), sent at fee 0 via `POST /v1/op` to a gateway whose verified announce lists the entry in `fee0_entries` for this token (ZAP-0089), or by the ASP's own account on its choice (the row "the own account's send"; BUILT) | `SubmitPathNone` with zero sends if no such gateway is available and no own account was chosen |
| the own account's send (ZAP-0059 ["The own account"](#own-account); controller call 2026-12-27, the owner may override; BUILT) | one new call, `Op::submit_bls_multi_linked`, for a `bls12381-multi` group, whose submit takes no confirmation; else the calls of the rows above that make an operation (both deposits, both withdraws, the next attempt of a withdraw, the ragequit and the depositor's half of the cooperative exit, the ASP root) and the taxed payment's two calls ([ZPX](2026-12-22-zether-pool-taxed-payment.md)) | the row's own inputs, and the user's choice of the own account in place of a relayer: the native account that sends, named by the user | operation; a withdraw and a taxed payment built with `relayer = 0` and `fee = 0`, a hidden deposit with a zero beneficiary, the three fee-0 entries as signed for a gateway | `ConfirmationMissing` (no confirmation that names the sending account, or one that names another; zero sends, and nothing proved where the entry is built for its path); `SubmitPathNone` (no gateway takes the entry and no own account was chosen: never a fallback); `Argument` (a relayer and the own account both named; an own-account attempt `resend` to a gateway); `GasUnquoted`, `FeeAboveCap`, `PayerDelegated` as CLI-SDK-0009's self-relay |
| auditor | `zether_anon_audit_scan` | token | public denominations and payouts, one local result per hidden deposit from [zetherPoolDepositRead](2026-11-30-zether-anonymity-ua-rs.md#deposit-auditor-read), withdraw labels and hidden credit copies from `zetherPoolLinkRead` (ZAP-0040, ZAP-0013, ZAP-0078) | [Per-record `Argument`](../../decisions/ARCH-POS-0031.md#zether-auditor-scan) on invalid records or a wrong auditor epoch or key. Later records are still processed. Only an explicit `absent` denotes an omitted copy |
| view keys (ruling 14, ZAP-0087) | `zether_anon_view_key_export` (the spend handle; a full view key for either incoming key; a shared incoming key for a per-version one; the dedication entries of the export's scope from the sealed store, controller call 71, and for a shared or a full key the versions that store knows, `knownVersions`, controller call 297), `zether_anon_view_key_import` (the watching device), `zether_anon_view_key_check_confirm` (the imported handle, once, after the user compared; verdict Z-1) | own UA, token, tier and, for an incoming key, the shared scope or one version (the token's dedicated version); the export's bytes, as `SecretBytes` (the import names the same UA, token, tier and scope, reads that UA's registered family-1 versions and hashes at one final block and passes them to `ua-rs`, ZAP-0087; Codex L3L4 A-8); for the confirm call the handle and the `check` its display showed | the bytes as `SecretBytes` (the pool view-key exception [CLI-SDK-0002](../../clients/scaas-sdk.md#CLI-SDK-0002) states, ruling 14's export; ZAP-0086; Codex L3L4 B-4, round-2 review Z-10), after ZAP-0075's row, which shows their `check`, is confirmed; a reference to a view handle of that tier, its import display showing the `check` `ua-rs` recomputed (all 32 bytes, 64 hex digits, to compare with the exporting device's) and, for a shared or a full key, listing every registered version with its status (dedicated by a carried entry, shared when `knownVersions` alone names it, unconfirmed when neither does, with the notice that the handle issues nothing until a new export; ZAP-0087, controller calls 81, 297), for a per-version key saying that it issues for its token (a carried entry dedicates it) or that it watches only, with no version shown as unconfirmed and no such notice (ZAP-0087's first Change of 2026-12-14; fix re-read 4, Z-9); for the confirm call the confirmation kept with the handle (ZAP-0078) | `AnonTierRefused` (a tier or scope above the handle's: a full key from an incoming handle, the shared key or another version from a per-version handle); for the export `KemDedicationsUnconfirmed` (the exporting handle's dedications are not confirmed: its list would be read as complete, each version its `knownVersions` alone names taken as shared; a shared or a full export first makes the issuance's read of the UA's `paymentKemVersions` at one final block, so a version another device of the same seed published since this handle's last scan is seen and refuses the export until confirmed (on a view handle, a full handle's export of the shared incoming key, until a new import: `zether_anon_dedications_confirm` keeps nothing there; ZAP-0087's second Change of 2026-12-14; fix re-read 4, Z-10), and a failed read exports nothing; a per-version export makes no such read; Codex L3L4 D-3, E-4; the class of the PQZ fix re-read's P-1) and `KemKeyNotOwn` (the registry lists no version of this UA that the exporting seed made, so no import could check the bytes; D-6) and `ViewKeyCheckUnconfirmed` (an export from an imported handle whose `check` is not confirmed; a request the same, above); for the confirm call `Argument` (a value other than the handle's `check`); `Argument` from `ua-rs` (more than 1,024 dedication entries, or a list that is not well formed, controller calls 81, 82; a `knownVersions` list of more than 2,048 versions, out of ascending order or with a duplicate, at export and at import; at import a failed `check`, bytes that are not the named UA, token, tier or scope, or no registered version the key rebuilds; D-1, E-1) |
| on a view handle (either tier; review X-3): `zether_anon_deposit_hidden`, `zether_anon_deposit_public`, `zether_anon_withdraw`, `zether_anon_withdraw_hidden`, `zether_anon_ragequit`, `zether_anon_ragequit_prove`, `zether_anon_ragequit_sign`, `zether_anon_resend_opening`, `zether_anon_publish_kem`, `zether_anon_publish_request`, `zether_anon_custody_attest`, `zether_anon_deposit_propose` (each proves, signs or seals for another party); a view handle keeps `zether_anon_request`, the scans, `zether_anon_import_opening`, `zether_anon_custody_check`, `zether_anon_dedications_confirm` and the view-key calls; the issuer, ASP and auditor calls take their own keys, never a pool handle | — | — | — | `AnonTierRefused` (the handle's tier lacks the right; zero sends) |

**A public destination is checked before the proof** (BUILT, `20eef92a5`, UNAUDITED; controller call 2026-12-27;
owner: no, the owner may override). For `zether_anon_withdraw`, whose recipient is public in the entry, the SDK checks
the recipient before any proof: on leg `PUBLIC` a derived id by the receiver check every payment prepare makes ([SDK
spec](2026-11-17-scaas-sdk.md) §7.1; owner 2026-11-19, R3); on leg `ZETHER` the registry record of the token's Zether
kind for that UA. One that the registry line does not hold, or any derived id on a chain profile naming no registry,
is `ReceiverUnregistered`, and a record of a kind the leg does not accept (one that does not sign on leg `PUBLIC`, any
but the token's Zether kind on leg `ZETHER`) `ReceiverKindNotAccepted` (§7.1 of that spec), with no proof made and
nothing sent. The token reverts for it, `UANotRegistered` or `UAKindNotAccepted` on leg `PUBLIC` and
`AccountNotRegistered` on leg `ZETHER` (ZAP-0020 (2)), today after the proof. It is the one condition of the contract
the SDK checks first, because the proof is the cost. The read is of a registry record, public data keyed by the payee,
which ZAP-0056 allows ("Nothing secret of the destination"); it is never made for `zether_anon_withdraw_hidden`, whose
recipient is not looked up (ZAP-0056). The token's revert stays the guard.
*Test, by property:* on each leg a withdraw to a recipient with no such record is refused by that name with the prover
never called (a call counter), nothing sent and the note live; once the record exists the same withdraw lands; a
native id on leg `PUBLIC` passes with no registry read; the trace of a hidden-amount withdraw holds no read keyed by
its destination (ZAP-0077's pin, unchanged). Mutants: the check after the proof; leg `ZETHER` checked as leg `PUBLIC`;
the check made for the hidden-amount withdraw.

**The `ua-rs` call behind each** (review X-10): the scan runs `poolScan` (per accepted note its position, `v`, `label`,
`passed`, `k`, the `kemVersion` that opened it and nullifier; a scanned note's `k` counts as used for that version
alone, the request row's default; Codex full read of 2026-12-14, B-26, controller call 299), a fresh install's recovery `poolRecover`, the import `poolImport`, the auditor's scan
`zetherPoolLinkRead` and, for a hidden deposit, `zetherPoolDepositRead` (ZAP-0074); every root and path (the leaf tree, the association tree, an exclusion's `siblings`, an ASP list) the
public tree calls; the deposits, withdraws, ragequits and the request the proving, signing and issuance calls of
ZAP-0074 and ZAP-0076, the payer's request checks ZAP-0076's. **A withdraw's token fee** (Fable's UNSURE under E): the `fee`
comes from the relayer's schedule in token units; CLI-SDK-0009's `FeeAboveCap` bounds native gas cost only and no SDK
rule caps a token fee, so the confirmation row that shows it (ZAP-0075) is the only guard.

**When an operation ends** (review Z-3; CLI-SDK-0018's terminal facts read as the pool has them): a pool entry has no
executed event and no lane nonce of the user's, so its facts are its consumption read (as
[NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)'s: the nullifier or the record), made from the ordered pages the wallet
already reads at a final block (ZAP-0056), never by a read keyed by the note: **landed** when the record the operation
writes is there with the values of one of its attempts (ZAP-0059), which the result names (every matching attempt,
when the record cannot tell two apart: below): a withdraw of either form,
its nullifier in the `poolSpends` pages with its kind (1 or 3), that attempt's `fee` and `leaves[changeIndex]` equal to
the change leaf it proved, for kind 1 also its `amount`, for kind 3 also the credit record `R_w` holding its `Y_rcpt`
and credit and `withdrawMemos[nf]` its `wMemo`, and with an in-pool transfer the delivery record of the change leaf
equal to the one it sealed; a ragequit, its nullifier with kind 2 (the payout is the label's depositor's, fixed by the
deposit record); a deposit, its label in the `poolDeposits` pages and `leaves[leafIndex]` of that record equal to the
leaf it built; an ASP root, the ring slot of its `seq` in `poolAspRoots()` holding its root (the slot is its `seq`'s while
`seq ≤ aspSeq < seq + 30`, compared without subtraction; with `aspSeq < seq` the post has not landed and is pending,
whatever the slot holds; round-2 review Z-8); a payment KEM version, CLI-SDK-0018's registry record. **What a public-amount record does not
prove** (Codex L3L4 B-1): a kind-1 record holds neither the recipient nor the leg, and without an in-pool transfer the
change leaf follows from the note, the amount and the fee alone (ZAP-0053's `ρ′`), so two withdraws of one note with
one amount and fee to two recipients leave the same record. Only the note's seed proves either (the proof takes
`ask`), so the other can only come from that seed: another device of it, a restore of it, or another withdraw call on
this device while an attempt of an earlier one can still land (ZAP-0060; fix re-read 5, Z-R25; controller call 309). The SDK therefore reports a
kind-1 withdraw as landed with `payout: unproven`: the note was spent by a withdraw of
this amount and fee, and the recipient and leg are this operation's unless another withdraw of the seed's spent the note (two
operations of this device whose records coincide are each shown so, neither recipient stated as paid);
it never states more. That holds with an in-pool transfer too (Codex full read of 2026-12-14, C-2; controller call
300, which replaces "a withdraw with an in-pool transfer is landed with `payout: proven`"): its delivery record
matches one build's bytes, but those bytes are public once the attempt is sent and `ρ′_free` is fixed by the nullifier
and the payee (ZAP-0053), so another device of the seed can land another recipient under the same change leaf and
delivery. The matched delivery proves the in-pool transfer and nothing about the public payout: the result says
`change: proven` beside `payout: unproven`. A hidden-amount withdraw (its record names `Y_rcpt`) is landed with
`payout: proven`. **A stated limit** (owner 2026-12-13, review
B-1): a public-amount withdraw (plain, or with an in-pool transfer whose delivery the other device repeats: the same
limit read over that form, controller call 300) whose note another withdraw of the same seed (another device's, or this device's own second call) spends with the same amount and fee
leaves no record of who was paid; no value is lost (the note pays one of the seed's own withdraws), and no event read
or record field is added to decide it. **Attempts the record cannot tell apart** (Codex full read of 2026-12-14, B-24;
controller call 301): a kind-1 record holds no relayer either, so a plain public-amount withdraw built again for
another relayer at the same fee (ZAP-0059) leaves one record that matches both attempts. The operation is landed once;
the result names every matching attempt as its own and says that state does not tell which relayer was paid (nothing
else differs between them: one recipient, amount and fee); where logs are served `PoolWithdrawn`'s `relayer` decides
it, and no event read is required. An attempt at another fee, a hidden-amount withdraw (its `R_w` is one build's) and
a withdraw with an in-pool transfer (its delivery) are named alone. **Consumed**
when that record was written by another operation: under `CREATOR` the depositor's ragequit ahead of the payee's
withdraw (the nullifier spent with kind 2, the payee shown its note revoked, never paid); a withdraw's nullifier with
a kind, amount, fee, change leaf, credit record or delivery record of none of its attempts (another device of the
seed); a deposit's label there with another leaf (another build at that counter: the label is the counter's,
ZAP-0024, so it cannot tell two builds apart; Codex L3L4 B-6), or absent while the depositor's counter is past the
build's (a hidden deposit: `sendCounter`, which any Zether transfer of the account also advances; a public one:
`poolNonce(ua)`; both reads keyed by the wallet's own UA, ZAP-0056, as
[NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)'s consumption reads); an ASP root whose `seq`'s ring slot holds
another root while `seq ≤ aspSeq < seq + 30`. An ASP root whose slot has left the ring (`aspSeq ≥ seq + 30` at the wallet's next final read) is
shown as **sequence passed**: its `seq` was taken, by this publication or by another of the same `aspUA` (the only
signer), which state no longer tells apart (Codex L3L4 B-8, C-10); the `PoolAspRoot(root, seq)` event, where logs
are served, decides it. **Its stored value** (spec fix 2026-12-22; owner: no; the lifecycle page's Ended values had
none for it): such a row is Ended and stored `consumed`, shown "sequence passed". It is the PQZ pool's rule for a
post pushed out of its ring ([PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116): a root outside the ring serves
no proof either way). Where logs are served and a final read holds `PoolAspRoot(root, seq)` with the publication's
own root, the row is stored `landed` instead. No other value is stored, and the lifecycle page gains none. Test:
the rotated-out slot stored `consumed` and shown "sequence passed"; with the event of its own root served,
`landed`; with the event of another root at that `seq`, `consumed`. **Expired** when the attempt's block bound is below a final block's number with the record
absent: the entry's `validUntilBlock`, and for a hidden deposit the earlier of it and `t.validUntilBlock` (ZAP-0015
checks both and the node uses the earlier, NODE-JOB-0030; Codex L3L4 B-7, C-9); an operation expires when each of its
attempts has. **No pool operation has a cancel**: an entry
handed to a relayer stays live until it lands, is consumed or expires, so the wallet shows it as live until then and
never as cancelled. The relayed exclusion (`mtxZetherPoolExclude`) keeps CLI-SDK-0018's facts (the router's event and
nonce). A native holder's direct `poolExclude` follows the [SDK's native send](2026-11-17-scaas-sdk.md#85-native-keys-and-evm-sends),
including [after restart](2026-11-17-scaas-sdk.md#135-following-fable-f4-follows-the-revised-cli-rpc-0009).
Only a decisive `tx_state` for that transaction settles it. Final success gives `Landed`, final revert gives
`Reverted` and replacement gives `Consumed`. The label's `excluded` flag alone cannot identify the transaction.
If another holder excludes first and this call reverts with `LabelExcluded` (ZAP-0025), its final result is `Reverted`.

**Tests** (review Z-7; as L3's ZAP-0076 for its layer): each refusal of the table's last column has a negative that can
fail beside its positive control, and a killed mutant run through `scripts/mutant_guard.py`: `KemKeyNotOwn` (a
`kemPkHash` of another seed; the own one issued), the request's `k` (a `k` 20 above the highest used issued, 21 above refused
`Argument`; the issued set kept over a restart; a restore issuing an unpaid `k` again; Codex L3L4 C-7; a restore with two shared versions 1 and 7 and one paid `k` = 20 under 7: the default `k` is 21
under 7 and 1 under 1, in both orders of the version list and with no read beyond the scan's; a mutant that counts
the `k` for the first version tried killed by the reversed order; B-26), `AnonRequestForeign` (another token, another `chainUid`; the
request's own), the fee minimum by entry (a gateway announcing `fee_min.withdraw` 2 and `fee_min.withdraw_hidden` 5: a hidden-amount
withdraw confirmed and proved at 5, a public-amount one at 2; the reversed prices; a gateway that announces no
`withdraw_hidden` passed over for the next; a mutant that takes `withdraw` for both entries killed by the gateway's
`POOL_FEE_BELOW_QUOTE`; B-21), the standalone registry writes (a registered UA with no native payer publishing a KEM
version, then a request, beside a gateway that announces every route: `SubmitPathNone`, zero sends and zero posts;
the same UA with a native payer: each self-relayed to `holderOf(ua)`, the control; a mutant that posts the write to
`/v1/ua/register` killed by the first; B-22, controller call 304), `AnonRecipientKeyMismatch` (a hidden-amount withdraw given the `Y_rcpt` of
another UA: refused under that name, zero sends; the recipient's own key proved, the control), `SubmitPathNone` at the
fee-0 entries (a ragequit whose wallet has no gateway listing it in `fee0_entries`: zero sends; the same ragequit
with one listing gateway sent there, the control), `KemHashMismatch` (a request whose `kemPk` is one byte off its `kemPkHash`, for a deposit and for an
in-pool payee; the matching key), the self-relay display (a self-relayed withdraw sent only after the confirmation that names the link; without it, zero
sends; owner 2026-12-02), `HandoffMismatch` (another label, another note, another statement; the matching
handoff), `AspListRefused` (a list that does not rebuild a posted root, one over the caller's limit, one with a
duplicate position, a length one byte off, a label `≥ r` (Codex L3L4 B-10); a matching list used; a 36-byte list naming position
`0xffffffff`: used when its root is in the ring and refused when it is not, each within the memory bound of ZAP-0076's
row (C-5); an older valid
list beside a newer malformed one, the note spendable using an older root (B-11)), `OpeningRefused` (ZAP-0054's import tests; a matching opening merged), the resend of an in-pool transfer's change
(ZAP-0076's tests through the SDK: both withdraws, after a restart, imported by the payee; no resend made from an
attempt that did not land; A-1),
`CustodyAttestationRefused` (ZAP-0053's vectors: an attestation naming another member, one bound to another record
digest, a role-3 attestation by a member other than the version's, one handed with that member's own role-2
attestation for the version while the cosigner kept another's, review R4-X-2; the attesting member shown; a cosigner
with no kept role-2 attestation shows the member as not verified and approves nothing; a kept role-2 attestation for
a proposal that lost the version to another member's record treated as none kept, in both landing orders, Codex L3L4
E-3; an attest call over a record another seed built refused with nothing signed, E-2; a role-1 check handed the
builder's deposit and attestation with another payee's valid request, and with "self", each refused and nothing
approved, the builder's request approved and its payee shown (C-1; a mutant that checks the deposit digest alone
killed by the swap); a FROST UA's public
self-deposit showing the custody terms with the builder not verified before any participant signs, E-5), `AnonTierRefused` (on an incoming and on a full view handle: both withdraws, a
ragequit and its cooperative proof, a deposit, a KEM publication, a full export from an incoming handle, and a shared
or another version's export from a per-version handle; the same calls on the spend handle, a per-version export from a
shared handle, and a request on each view handle, its `check` confirmed, as positive controls), `KemVersionDedicated` (both directions, for
`zether_anon_request` and for `zether_anon_publish_request`: a request or a publication for another token under a
dedicated version, one for the dedicated token under another version; the dedicated pair issued and published as
control; review R4-X-3). For `zether_anon_publish_kem` and first receive, test a version dedicated on another
chain, once before local publication and once with the version already held. Refuse both conflicts before any
send, including the first shared registration. For the common dedication control, show both
`(chainUid, token)` pairs and accept reuse only when the user explicitly chooses both for that version.
Also refuse a shared first receive when version 1 is dedicated elsewhere. Test `ViewKeyCheckUnconfirmed` (verdict Z-1: an export with `seed` and `key` replaced, and one made from the same UA's shared key for another token with this token named, each with a genuine KEM branch and `check` recomputed, import, the display's `check` differs from the one the genuine export's row showed, and with no confirmation the handle issues zero requests and makes no export while its scan runs; the genuine export imported: zero requests before `zether_anon_view_key_check_confirm`, one after; the confirm call given another value refused `Argument`, nothing kept; the confirmation still there after the profile is closed and reopened, and dropped at lock in a hidden set; a mutant that drops the gate is killed by the zero-requests case), `KemDedicationsUnconfirmed` (a wallet restored from the seed, the UA
with two versions: zero requests before `zether_anon_dedications_confirm`, one after, an empty list accepted; a shared
view handle whose export names no dedication, made after the exporter confirmed the empty list, issues with no dedication confirm (its `check` confirmed), both
versions shared and in its `knownVersions`; an export from the restored wallet before its confirmation refused, and after a confirmation naming
one of two versions carrying that entry (Codex L3L4 D-3, E-4); an export from a wallet with no registered version of
its seed refused `KemKeyNotOwn`, and made after its first receive (D-6); a version published after the
import stops the handle's issuing until a new export is imported, the confirm call not lifting it (ZAP-0087's second
Change of 2026-12-14); on the original spend handle a version another device of the seed published refused until
confirmed there; reviews R2-Z-2, R3-S-1, R4-S-1), the confirm call's `Argument` (an entry that
contradicts a held one, a list with two versions for one token of one chain, one with a version for two tokens, 1,025
entries; each beside an accepted list; reviews R4-S-1, R4-U-1), `AnonRequestUnverified` (ZAP-0054's vectors: a
substituted `aK`, a substituted `kemPk` with its matching hash, a record signed by a key not hashing to the UA, a
version-0-tagged record of an `msig` whose current version is 1 served by one node, an `msig` never updated read from
fewer than three nodes (paid with three that agree), a MuSig2 payee read with only `Q`, a quorum needing an ERC-1271 member: zero sends; reviews R5-F-1, R5-U-1; a pointer-list length word above the kind's bound, refused with no piece read: review R7-C-1, controller call 106; a genuine version-0 record that landed before an `updateMsig`, read with
three agreeing nodes, paid, and one of three nodes serving a record signed by the retired version-0 slots outvoted,
the payment built from the majority's record: review R6-T-1, controller call 104; the honest read paid, and an
older genuine request served as the latest paid to the payee's own address, the residue; review R4-X-1), the late
dedication (owner 2026-12-02: the token moves from version 1 to 2; the version-2 key misses the deliveries before the
point, the root key sees all, an old version-1 request still lands and is recovered by the root key; the token's
published request republished under version 2 only after version 2's record is final and shown pending until it
lands, the notice and payment by UA using version 1 before and version 2 after (R3-X-3, R4-S-2)).
Repeat with only a signed version-1 request pending at dedication (R4-C-1). While republication is pending,
declined or unsuccessful, assert that the notice says no request is published and warns that anyone may land
the signed request. With accurate count-zero storage the payer gets `AnonRequestNone` with zero sends.
Separately, have one named node serve that genuine, unlanded request as latest with a matching count and
registered key for a single-signature payee. The payer verifies it and pays the payee's signed address.
Change only the served signature to an invalid one and require `AnonRequestUnverified` with zero sends.
With both requests signed at `seq = 0`, land each first in separate runs. On accurate reads the notice and
payment use the winning version. The registry can no longer accept the other signature.
Also test `AnonRequestNone` (a payment by UA to a token with none published, by a
hidden and by a public deposit: zero sends; the published one paid; review R4-X-3), the hidden deposit's `auditor` input (both choices on an
`OPTIONAL` token; `Omit` on `FULL` and `Include` on `NONE` refused `Argument`; Codex L3L4 A-6, B-3, C-3), the payment KEM at registration (owner 2026-12-02, ZAP-0054's vectors): the default registration carrying both families' version 1, one transaction where it fits ARCH-POS-0033's block share and `register` then `storePqzPop` then the `setPaymentKemKey` steps where it does not, a restart between the steps resumed from the entries and the proof kept in `sdk.state` (each write confirmed again, none sent on its own), both forms leaving the same state; on the cached path (no `mldsa65` precompile) an `mldsa65` registration with both families splitting by the regular cap on a 200 M block, both entries leaving (review R5-P-1); a registry without `paymentKemFamilies()` refused `RegistryReleaseUnsupported` with zero sends (review R6-X-1, controller call 98), and a `PaymentKemFamily` simulation refusal registered without the entries, with zero entries sent (review R5-S-1); a FROST registration by default carrying no entry, and its first receive showing the custody terms before the group signs (review R5-X-3); switched off for one family, that family registered at its first payment request, the request issued only after the record landed, and on a view handle refused (`AnonTierRefused`, zero sends); a UA registered from a registration blob read back with no entry, repaired at its first receive (review R7-X-1, controller call 108); a registration front-run without its entries repaired by `setPaymentKemKey`, and `GasAboveTxCap` on a pool row (a depositor kind over 2^24, a deposit over the
block; one under both caps quoted); the split's boundary pairs (ARCH-POS-0033's block share at and one above, 2^24 at
and one above, a later step over its own limit) and the SDK's exclusion digest with non-zero unbound `relayer` and
`feeRecipient` (Codex L3L4 B-19). Each "zero sends" is asserted on a counting gateway and a counting RPC list. With
them: ZAP-0056's request trace and a lying-node fixture (a leaf page altered, refused because it does not rebuild a ring
root; a root withheld; two nodes that disagree under the majority option; the honest node as positive control); no
read of a secret of the destination in any trace, and no read keyed by the destination in the trace of a payment on an
off-chain request or of a hidden-amount withdraw (controller call 64 as restated); a payment by UA alone reading the
payee's published request and key, a published request for token A refused when paying token B, a stored `kemPk`
one byte off its `kemPkHash` refused (the matching record paid; owner 2026-12-02); the published request's own
`kemPkHash` (ZAP-0054, owner 2026-12-13; on the fake chain's lying mode, a two-seed group payee with genuine family-1
records A and B for one version): a request naming key A served with key B's record refused `KemHashMismatch` by a
hidden and by a public deposit, zero sends (red before the check), the same request served with A's record paid (the
positive control), a request with `kemPkHash` zero paid on today's path with either record (the stated limit, shown),
`zether_anon_publish_request` filling the own key's hash by default and zero with the option; a note shown as
received only once its block is final (controller call 66); the terminal facts above (a `CREATOR` withdraw consumed by
the depositor's ragequit shown revoked, never landed; a withdraw past its block bound shown expired, never cancelled;
two devices of one seed withdrawing one note with one amount and fee to two recipients, one landing: neither reports
the other's recipient as paid, both `payout: unproven`, and the same pair as hidden-amount withdraws to two `Y_rcpt`:
one landed and proven, the other consumed (Codex L3L4 B-1); one device, a plain withdraw whose job read `dead`
while its attempt can still land, then a second call for the same note, amount and fee to another recipient:
whichever lands, both operations `payout: unproven`, neither recipient reported as paid (Z-R25); the same pair as public-amount withdraws with one in-pool
transfer, the second device repeating the first's delivery bytes for another recipient: whichever lands, both report
`change: proven` and `payout: unproven`, neither the other's recipient as paid (C-2; a mutant that reports `payout:
proven` on a matched delivery killed by it); one plain public-amount withdraw built for relayers A and B at one fee,
in each inclusion order, no logs served: landed once, both attempts named, the relayer paid not stated, and the same
at fees 2 and 5 naming the one attempt (B-24; a mutant that names the first matching attempt killed by the order in
which B lands); a deposit whose counter another build took, its label
there with another leaf, and one whose `sendCounter` a plain transfer took, its label absent: both consumed, the
build's own record landed as control (B-6); a hidden deposit whose `t.validUntilBlock` passes before the entry's
bound, expired at the earlier one, in both orders and at equality (B-7, C-9); an ASP root of `seq` 12 read at `aspSeq`
13 landed by its ring slot, another root in that slot consumed, the slot rotated out shown sequence passed (B-8,
C-10); an ASP root of `seq` 42 read at `aspSeq` 41, its slot holding `seq` 12's root: pending, neither landed nor
consumed, Z-8);
ZAP-0059's relayer failover (the first relayer refusing: a second build bound to the second relayer, both attempts shown
live until one lands; with an in-pool transfer at fees 2 and 5, both payee amounts confirmed and the landed one reported, in each inclusion order, Codex L3L4 E-12; the build at fee 5 handing the proving call 65 with the kept five terms, for each of the two withdraws, fix re-read 4, Z-13); ZAP-0060's re-prove rule (a `POOL_ROOT_STALE` while the own ring read still holds the root: no
proof, the next relayer; the root gone: one re-prove; a live note root beside an association root out of its window:
the witness rebuilt at the head and one re-prove, Codex L3L4 B-5, C-8; a label an ASP dropped and whose root it posts
again before the block bound: no new proof, the first attempt shown live and landing, B-2; under `CHAIN_DERIVED` more
than 30 deposits between the final block and the head: proved from the head's pages and landed, E-8; under
`NAMED_ASP` more than 30 ASP posts between the final block and the head, the label in a held list whose root is in
the head ring only: proved from that list and landed, the note's state still the final scan's, Z-7; with a
stale job held by the first gateway, the next attempt built for the second relayer and settled there, with no post
to the first (the refusal `POOL_NOT_ADMITTED: pending` is ZAP-0090's node test; fix re-read 3, Z-R17), and with one
relayer nothing proved or posted while the stale job is held, nor after it reads `dead`, E-9; calls 306, 308). Round-2 controls (review Z-14): a received
`LINEAGE` note from a public deposit at a full tree shown with the cooperative exit (ZAP-0069), the same note below a
full tree shown spendable as control; the auditor's scan of unspent hidden deposits on BUNDLE and COMPACT
tokens after unrelated transfers by the same sender, with logs withheld. Check one transfer lookup per hidden
record, including the first at counter zero. An omitted optional copy shows `absent`, a present copy shows
zero or the device's maximum recoverable value exactly, and one unit above that maximum shows `above bound`
with the record kept. Change only the counter, reference or auditor epoch in separate runs. Each gives
`Argument` with the key unused. Compare the external trace across local results.
Rotate from A to B between two audited deposits and between their associated withdraws, with links and
credit copies present in both epochs. Scan the full history once with A alone and once with B alone.
Each reads its own amounts and labels and gets local `Argument` for the other's records with no key use
on those records. B reaches its later records. Repeat after restart over a plain `SecureStore` with
no wallet handle. Both scans start at zero, have identical external traces and leave the store untouched.

**Change (owner 2026-12-09).** (a) **A later step that waits for a chain fact** (a token's republication under a new
KEM version; the first receive's steps after version 1's `setPaymentKemKey`, up to three: version 1, the dedicated
version, the request): each later step is prepared and signed only after the record it waits for has landed at a
final block. No signed transaction is held back, and the operation lifecycle gains no state for it
([OPL-0001](2026-12-08-confidential-op-lifecycle.md#OPL-0001)); until each later step is sent, the display shows it as
pending. (b) **Registration with a family whose signer the build lacks**
(`payment_kem.zether_pool` or `payment_kem.pqz_pool` on, in a build without that pool's signer): refused
`FeatureMissing`, zero sends; nothing is left out silently. The registration row is one for both families and is built
once, by whichever pool's SDK round comes first.

<a id="ZAP-0078"></a>**ZAP-0078 — Records, reads and quotes.** **Kept** in the open profile's sealed store, never in clear:
each note with its line (ZAP-0053's recovery), each outgoing deposit for another owner (label, value, leaf index, the
payee's UA, request and address; its opening in `ua-rs`'s vault, by position; Fable F10-3, F11-7), the wallet's labels,
deposit records and checkpoints (ZAP-0056),
replacement openings (the vault, outside seed-only recovery, ZAP-0054), each paid payment request with the payee's `kemPk`, a deposit's and an in-pool transfer's alike, the latter kept with
its operation and, once it lands, by the change's position
(the resend's key, call 64; review R3-X-2) and unrequested notes, apart; per `(token, version)` the `k` values issued
(outside seed-only recovery; Codex L3L4 C-7); each signed `setPaymentRequest` as pending
until it lands or is dead (the token's count passed its `seq`; controller call 80, review R4-C-1); a cosigner's
approved role-2 custody attestations (ZAP-0053; controller call 83, review R4-X-2); the payment KEM versions dedicated
to a token (ZAP-0087: chain, token and version; as display data only, the dedication point, the block at which the
version's `setPaymentKemKey` landed on that chain, which a restored wallet re-reads from the `UAPaymentKemSet` event
(display data, absent when the logs are not served; controller call 84, review R4-S-2), and the list of earlier
versions that still cover the token's history; controller call 75),
outside seed-only recovery: a wallet restored from the seed holds the entries the user confirmed and a view handle those its import carried (`zether_anon_dedications_confirm` keeps nothing on a view handle, ZAP-0087), and neither issues a request before (`KemDedicationsUnconfirmed`, controller call 71); a shared or a full view handle's `knownVersions`, as its import carried them, kept with its entries and changed only by a new import (controller call 297); an imported view handle's `check` confirmation (ZAP-0087), kept with the handle and absent until `zether_anon_view_key_check_confirm`: without it the handle scans and reads but issues no request and makes no export (`ViewKeyCheckUnconfirmed`, verdict Z-1). A hidden set's accounts (CLI-SDK-0004) keep
none of this on disk: no event is emitted and no watch cursor kept for a hidden set's pool activity
([CLI-SDK-0004](../../clients/scaas-sdk.md#CLI-SDK-0004)); their pool records, the box, pending operations and
dedications are session-only and dropped at lock, the operations still in flight listed then (round-2 review Z-2;
test: a listener subscribed to the SDK's events while a hidden-set account receives and spends in the pool: no event
reaches it, an ordinary account's activity does as the positive control); after reopening, the wallet recovers from the seed
(ZAP-0053) and confirms its dedications again (Codex L3L4 C-11). **Note states** shown
by `zether_anon_notes`: spendable; spendable using an older root, at risk; excluded, or no verified witness, with its exit
(ZAP-0026); revocable (`CREATOR`, by the named depositor); locked for another owner under an exclusion, with the
cooperative exit (ZAP-0046); outgoing, a deposit for another owner (payee or `unknown`, label, leaf index; under
`LINEAGE` no exit by this wallet alone, the cooperative exit on the owner's handoff, ZAP-0022; Fable F10-3, controller
call 146 of the PQZ anonymity spec's §17); unattributed, a group UA's deposit this seed neither rebuilds nor holds a
record of (label, value, leaf index; another member's, or an own outgoing one whose record is lost; never counted;
ZAP-0053, Codex L3L4 A-2); **own or outgoing, undetermined** under `LINEAGE` when the handle lacks the hidden
deposit's value for a leaf comparison. This covers a full view handle and a restored spend handle with a full-record
deposit `above bound`, even for a group UA. A matching spend identifies an own deposit and a kept opening that
rebuilds the leaf can establish an outgoing payment (ZAP-0053, D-5). Under `CREATOR` the creator memo identifies
the owner even when the amount is `above bound`. A received `LINEAGE` note at a full tree shows the cooperative
exit (ZAP-0069, Codex L3L4 B-17). On a `CREATOR` line followed to its last known opening, the successor is shown
as `not followed` (ZAP-0053 (2), A-3). **Scans by tier** (ruling 14, ZAP-0087): the reads are ZAP-0056's whole ordered pages for every
tier, so a watching device's reads equal the wallet's and tell a node nothing new. The **full** tier shows what the
spend handle shows (every note and line, withdraws, changes, hidden amounts), except an own hidden deposit's value (Q5:
its notes shown with their withdraws) and a received hidden credit's amount it reads no spend for (below), and never a spendable state: its notes are shown as watched. **Display states**
(Codex T-5) preserve [ZAP-0053](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0053)'s recovery results for notes,
received hidden credits and auditor copies. At the device's discrete-log bound the amount is recovered. Above it
the SDK keeps the record and shows the reader's `above bound` result, distinct from `unknown`, `absent` and zero.
For an own hidden deposit the SDK shows the chain-confirmed value from transfer recovery with the Zether account
seed (ZAP-0053 (1)). Without a candidate (every view handle lacks that seed) the value is `unknown`. While the
value is unavailable, each dependent amount retains the recovery result (`unknown` or `above bound`). A later
`w` from `wMemo` is `unverified` without `v` for the change-leaf check. A public withdraw shows the amount in
its authenticated record (Codex U-12). For a received hidden credit the SDK shows the result of recovery
with the Zether account's read key (spend handle) or the amount from a spend it reads (its own hidden withdraw's `w`), else
`unknown` (ZAP-0053 (3); Codex U-13). The **incoming** tier shows the notes delivered to the UA's addresses (value, label, ZAP-0056's
label checks) as "received; this handle does not report spend status", never as a balance (the handle returns no
nullifier, so a withdrawn note would show at its old value; Codex S-14). **An unpassed delivery** (controller call 110 of the PQZ anonymity
spec's §17, Codex L0 C-2): under `CREATOR` a delivered note whose leaf carries `passed = 0` (its right pair under
`PAIR`, ZAP-0033) is accepted, and every tier's scan shows it as "unpassed" (its withdraw's change takes `ρ′_free`,
ZAP-0033). A view handle issues payment requests (ZAP-0053's checks on it; a per-version one only when a carried entry dedicates its token to its version, `KemVersionDedicated` otherwise, ZAP-0087's Change of 2026-12-14) and refuses
every call that proves, signs or seals for another party (ZAP-0077's last row names them), `AnonTierRefused` with zero
sends. **Reads** go through `scaas-rpc` with its node list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): every read that feeds a decryption, an acceptance or a recovery under the
decryption-read rule ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010), ZAP-0056) at a final block, the proof's roots
alone at the head (both, ZAP-0056; controller call 66), whole ordered pages, and reads of nothing secret of another UA (public data
keyed by another UA may be read: a payee's published request and `kemPk`, a watched UA's `paymentKemVersions`, read
again at each scan by a shared or full view handle, ZAP-0087; controller call 64 as restated by the owner 2026-12-02,
which closes review R2-Z-4); writes send the
same signed bytes to every gateway chosen, except a relayer-bound entry, which goes to its relayer only and is built
again for another (ZAP-0059). **The reference string** (review X-4, controller call 67): the SDK downloads the release's
final transcript of ZAP-0041 (`srs/eip4844-2p15.json`: 32,768 G1 and 65 G2 points, 3,552,323 bytes; the extracted file, not the published `transcript.json` of 253,714,449 bytes ≈ 254 MB) once per release and hands it to the facade, which
checks it against `POOL_TRANSCRIPT_SHA256` (ZAP-0009) and derives the powers it proves with from it (ZAP-0074); there is no
second pin and no truncated download. **Quotes** take the chain profile's gas rows for the entry and variant of ZAP-0080
(regular and state apart, [ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)) by CLI-SDK-0009's gas-table rule; with no
measured row, CLI-SDK-0009's next sources in its order (the module tables, the reference table the chain profile opts
in to, then the app's own figure, with the margin), never a figure in SDK code and never an estimate request: a
withdraw, a ragequit and a hidden deposit decrypt in `prepare`, whose review quote makes no request
([OPL-0007](2026-12-08-confidential-op-lifecycle.md#OPL-0007), CLI-SDK-0010), and an estimate of a proof-bearing
withdraw would hand an endpoint an executable call before the user's consent. With no figure from any source:
`GasUnquoted` on a self-relay, zero sends, and through a gateway the quote reports the gas as unquoted and is not
refused (CLI-SDK-0009). The quote names its source. (This read "CLI-SDK-0009's estimate rule" before: Codex full read
of 2026-12-14, B-27, C-4. Test: a withdraw with no row and no app figure, self-relayed: `GasUnquoted`; through a
gateway: quoted with the gas unquoted; each with zero estimate requests in the recorded trace; the app's figure used
and named, and a measured row, as the controls.) **The row's key**
(review X-7): a pool row is keyed by the entry and its `variant`, the string of ZAP-0080's columns for that entry in that
table's order, each named by its value, beside CLI-SDK-0009's key (a direct pool call takes its domain kind from the token
and has no fresh-lane part); the SDK picks the variant from `poolConfig()`, the token's disclosure mode, the counters of its scan (`poolNextIndex()`,
`poolDepositCount()`: a tree's first insert) and the operation's own fields (Codex L3L4 B-14), and a column
it may not read without a read keyed by the destination (a first credit, a `pendC`-only `pending` of the recipient)
takes the dearest row of the entry over that column (review Z-10). Test (round-2 review Z-9): a first `CHAIN_DERIVED`
public deposit (`poolDepositCount() = 0`) quoted at its first-insert row, the next one at the steady row. The key field is CLI-SDK-0009's format's to carry (a
key outside the format is `GasFieldUnknown`), added with the pool's gas rows. Events by subscription
([CLI-SDK-0011](../../clients/scaas-sdk.md#CLI-SDK-0011)): a deposit landed, a note received, revoked or excluded, a withdraw
landed, consumed, expired or re-proved after `POOL_ROOT_STALE` (ZAP-0060, ZAP-0077).

**Change (owner 2026-12-09).** (a) **The sealed store needs no user profile.** What a pool wallet keeps between calls
(a note's opening and `ρ`, a replacement opening, the sealed records above) is sealed by `ua-rs` into a box under a
key of the handle (ZAP-0074's Change of the same day); the SDK stores that box as an item of the `SecureStore` it was
opened over, whichever it is, and hands it back to `ua-rs`. Feature `zether-anon` does not take `user-profile`.
"`ua-rs`'s vault" and "the vault" above read as that box; its key and scope are ZAP-0074's (one box per UA, pool and
handle; Codex L3L4 D-9). (b) **The reference string's source.** The chain profile
names where the release's transcript file is; the SDK fetches it through `scaas-rpc`'s node list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), then checks its sha256 against the release's row
(`POOL_TRANSCRIPT_SHA256`) before it hands the bytes to the facade, which checks them again (ZAP-0074). A file whose
hash differs is refused and never handed on.

**Change (controller 2026-12-22; owner: no, the owner may override): one public call loads the reference string.**
The fetch and the two checks above are one public call of the SDK, made by the app before its first proving call.
No `prepare` and no proving call fetches: without the loaded string they answer a named refusal with zero sends,
and a readiness query says beforehand whether it is loaded. The source, the bound and the checks are those of the
Change of 2026-12-09 (b), unchanged.

**Change (pre-merge review of L4, 2026-12-25; owner: no, the owner may override): what "never in clear" covers, hidden
sets, and what is not built.** (a) **Names that say nothing, one sealed index** (owner 2026-12-25; owner: yes; review S-3;
BUILT on branch `zether-pool-l4-build`, UNAUDITED; it replaces "contents, not names", under which a plain store showed the
names). What is kept is sealed, and on a plain `SecureStore` (one opened without a user profile) no item's name says
anything: each item of a seed's main set is named by 32 random hex digits. Which item holds which record (the names made of
public fields: a kind, a line's root and live position, a label, a version) and the checkpoints are one **index** per scope,
a record that `ua-rs` seals under a type of its own
([ZAP-0074](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s Change of 2026-12-25) with the spend handle of the wallet that
opened the set, for an imported view handle's items too. The index holds its own item's name, its revision and the random id
of its store. Beside it a **head**, sealed the same way, holds that id and the revision and hash of the last index. These two
items alone are found without an index: `ua-rs` derives their names from the wallet's key and the scope, and they tell
nothing without the seed. **The index in ranges.** The index's own record holds at most 4,096 names, the lowest in the
names' order. The names above them rest in **ranges**: sealed items of their own, which the index lists by their item names.
A range holds at most 4,096 names that follow one another in that order, and is sealed as the index is, by the same call and
key, with its own random item name and the store's id inside. A range is written once. When a name of it is kept, kept again
or removed, its names go to a new item under a new random name, written before the index that lists it, and the item it
replaces is deleted after that index is in place: a stop between any two writes leaves the index before or the one after,
whole. A range that passes 4,096 names is divided at its middle, and one left with no name is dropped. So a write of one
name costs that name's item, its range, the index and the head, whatever the count of names, and a scope of at most 4,096
names has no range. **What is refused.** An index that does not open, is another wallet's, scope's or store's, is older than
its head, has no head or is missing beside one is `PoolIndexRefused` to every read and write: never used, and never read as
empty (a store with neither is empty). So is an index one of whose ranges is missing, does not open, holds no name, or is
not the item the index lists (an earlier item of that range, another range of the same index, another scope's or another
wallet's, each put under the listed name): a range refused is the index refused, never an index of fewer names. A scan takes
nothing from a refused index and writes the pool's again from the chain, every list from position 0 (the store's condition,
cause (a) of "the reads below a checkpoint that remain" below); `zether_anon_dedications_confirm` begins the UA's again.
**What a refused index loses** (a stated limit: no recovery from the store is built, and none is planned). The items it
named and its ranges stay in the store, unread. A `SecureStore` has no call that lists its items (it gets, puts and deletes
by name), an item's name is random, and but for the index, its head and its ranges a sealed item holds neither its item's
name nor a revision: no item is found again, and a later one would not be told from an earlier one. So what the index named
and neither the chain nor the seed gives is lost to the wallet with it. In a pool's scope: an imported replacement opening,
an outgoing deposit's opening, the paid requests (with them an outgoing deposit's payee, and what a withdraw keeps with its
operation for its next attempt), the `k` values issued, a pending `setPaymentRequest`. In the UA's scope: the dedication
list, an owed step and a cosigner's role-2 attestations. In an imported view handle's scope: its imported openings and the
`k` values it issued. This is the loss of a wallet restored from its seed alone, and no more: each of these is outside
seed-only recovery already ("Kept" above; ZAP-0074, "A record is outside seed-only recovery"), a limit the owner accepted on
2026-11-30 ([§17 Q5 = (c)](2026-11-30-zether-anonymity.md#17-open-questions-for-the-owner): a resent opening lives off
chain, in the payee's vault, and a wallet restored from its seed alone does not have it). What differs from such a restore
lies beside the index, not in it: `sdk.state` keeps its public rows, which a restore has not, so a main set's withdraw in
flight keeps its row, while a further attempt of it, whose kept terms are gone, is refused. A hidden set has no item and no
index outside its session (b). A profile keeps its HMAC naming and routes these names to its Zether tree by their form
([CLI-UPR-0019](../../clients/scaas-sdk.md#pool-manifests)). **The count of names** (it replaces the fault stated here
before: one index of at most 11 MiB held about 2 × 10^5 names and refused the write past it, against the Change of
2026-12-14 (3)). ZAP-0074's 11 MiB bounds each sealed piece, the index's own record and each range, and no longer the count
of names: nothing is evicted and nothing kept is lost. **The ceiling that is left** is the index's own record, which lists a
range in 35 bytes: it meets its 11 MiB at about 3 × 10^5 ranges, some 6 × 10^8 names with the ranges half full [computed
from the lengths], each name an item of the store beside it. A write past it is refused (`Argument`), a scan's commit
included, with nothing lost; a second level of ranges is not built. The Change of 2026-12-14 (3) names no ceiling at all:
this one is a bound of the form, stated and not ruled. **What a plain store still shows** to whoever reads the locked
device: the number and the sizes of the items, among them the ranges, about one for each 2,048 to 4,096 names above the
index's own, each of a size that follows the count of its names; to a reader who sees the store at two times, which items
one write replaced together (a name's item, its range, the index and the head), so whether two writes fell in the same
range, never which names; the kept pages, the ASP lists and the excluded labels, which are the pool's public words in clear,
the same for every reader of that pool, so that this device reads this pool and how far; and `sdk.state`, which holds each
pool operation's public row in clear: a main set's withdraw with its nullifier and change leaf, a ragequit with its
nullifier, a deposit with its UA, label and leaf, an ASP post with its root and `seq`. So that reader learns which pool
entries this device sent. A plain store put back whole, the head with it, is not told from itself; a profile's anchor tells
it ([CLI-UPR-0028](../../clients/scaas-sdk.md#CLI-UPR-0028)). An app whose users must hide these from a reader of the device
opens the pool over a profile. Tests: `names_on_a_plain_store_are_random`,
`index_not_the_last_of_this_wallet_and_store_is_refused`, `refused_index_is_rebuilt_from_the_chain`; for the ranges
`names_have_no_count_limit` (75,000 names kept by one commit and read by an SDK opened again; a name kept again in at most
six writes and deletions; no piece of 2 MiB; no name in clear), `index_in_ranges_survives_a_stop_at_every_write`,
`range_that_is_not_the_indexs_is_refused` (a range lost, changed, an earlier one, another of the same index, another
scope's, another wallet's; the untouched one as control).
(b) **Hidden sets** (BUILT on branch `zether-pool-l4-build`). A hidden set's withdraw, the one pool entry no key signs, has its row in the session: never
written to `sdk.state`, no event, counted by `HiddenOpsAbandoned` and listed by the lock's own result when the seed or the
set is locked (which lock returns the list: the SDK spec's
[§6.5](2026-11-17-scaas-sdk.md#65-hidden-sets-fable-f24)). After the lock
the SDK follows it no more, and an attempt already sent may still land. A deposit, an exit and an ASP root need a key reference, which names a seed's main
set alone: `WalletLocked` for a hidden set's. (c) **Highest paid `k`.** The highest `k` a received
note used is kept per version with the checkpoint, so a note a ragequit ended still counts ("a restore never issues a paid `k`
again", [ZAP-0077](#ZAP-0077)). (d) **A line's spends** rest in records of a fixed count beside the line record, which holds their
count and the hash of them all, so `linesDigest` answers for them. (e) **A stated exception to (iv)'s one read:** a kept head
the chain contradicts is found in the matching, after the call's requests; the scan then rereads from position 0, and that
reread is seen by the node (the limit of review T1 above). (f) **PLANNED:** the read of a dedication's point (the
`UAPaymentKemSet` event) after a restore, absent until then; the recheck of an outgoing entry at a reread, which waits for a
group UA's deposits (refused today, so no such entry is kept).

**Change (controller 2026-12-23; owner: no, the owner may override): "once per release" is once per process.** The
SDK holds the loaded reference string in memory for the process and writes no copy of it: a stored public file
would show that the device uses the pool, and a hidden set writes nothing about itself
([CLI-SDK-0004](../../clients/scaas-sdk.md#CLI-SDK-0004)). An app may keep the file for an open profile, never for
a hidden one.

**Change (owner 2026-12-14): the kept entries have no count limit and none is evicted.** It restates (a) of the
Change of 2026-12-09 above, and ZAP-0074's Change of that day, where they read as one sealed blob with a bound of
its own. (1) **Where they rest.** The kept entries (a received note's `ρ`, a replacement opening, an outgoing
deposit's opening, the live opening of a line) rest in the client's store, like the other sealed data: `ua-rs` seals
each entry on its own, under ZAP-0074's box key and associated data, and the SDK stores it as an item of the
`SecureStore` it was opened over. A profile uses [CLI-UPR-0019's Zether tree](../../clients/scaas-sdk.md#pool-manifests).
"The box" reads as the set of those items for one UA, pool and handle. (2) **What
a call takes.** A call takes, as named inputs, only the entries of the line or the positions it works on, never the
set, so a command's size is bounded by the command, whatever the store holds. ZAP-0074's length bound is an entry's
length and the count of entries one command takes, both the plan's. (3) **No limit, no eviction.** The set has no
count limit (the L3 plan's limit of 4,096 entries is withdrawn), and no entry is removed, replaced or refused to make
room. ZAP-0074's canonical-leaf rule stands: an entry whose position holds another leaf is dropped. (4) **A line of
unknown value.** A line with an amount of `above bound` (ZAP-0053) or `unknown` (an own hidden deposit on a
full view handle, ZAP-0087) is followed across calls by an authenticated record: a sealed
entry that holds no value and is bound to canonical chain data, checked against the pages of each call that uses it.
Such a line is barred from proving: no proving call takes that entry. **Why:** three review rounds of the L3 plan's count limit and eviction rules each raised new P2 findings, and a
mechanism whose review does not converge is removed (owner 2026-12-01). Tests: the L3 plan's (its
controller call 12).

**Change (spec fix 2026-12-22; owner: no): following a line across scans**
([ZAP-0074](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s Change of this day). "Each note with its line" of
**Kept** is a **line record** (`ua-rs`'s record form, the pool's scope): the public outputs `poolRecover` returned
for the line (root position, outcome, label, value, `passed`, `k`, `kemVersion`, each spend with its ordinal in the
`poolSpends` pages, the end, the live note's position) and the live note's nullifier, which is no public output:
it is secret-derived and links the note to its later spend, so it rests sealed in the record and is never logged
or sent. Beside the record rests the sealed entry of the line's live opening. This is a spend or a full handle's
rule: an incoming handle has no nullifier and no `poolRecover`, and its notes stay `poolScan`'s.
**What a match covers** (fix of 2026-12-22, re-review R1; one rule for every way a line gains a nullifier). A note
is shown live only when its nullifier was compared with the `nf` of every spend record from the note's **floor** to
the spend count of the read it is shown from, whichever call gave the line that nullifier; until then it is shown
waiting. The floor is the lowest ordinal a record that spends the note can have: for a change, one above the
ordinal of the spend record that made it; for a root whose leaf lies at or above the leaf count of the checkpoint
the scan started from (a delivery, an own deposit, a `CREATOR` deposit found in the new pages), that checkpoint's
spend count, since both counts are one final block's and no record at that block spends a leaf the tree did not
hold; for every other root, 0: a fresh scan's, and below the checkpoint an imported opening's, a delivery's of a
payment KEM version listed later (ZAP-0056). No field is added to the line
record: a live line's nullifier is matched up to the checkpoint's spend count, a waiting line's up to the ordinal
its record keeps. A scan from a
checkpoint (i) matches each line's kept nullifier, locally, against the `nf` of the spend records from that lower
end to the read's spend count: for a live line the new pages alone, for a waiting line from its kept ordinal;
(ii) for each match hands `poolRecover` that line's entry, the matching record, the leaf
count and the leaf words at the entry's position and at the record's change index, named by index, and under
`CREATOR` the delivery evidence; (iii) matches, from its floor, each nullifier a line gained in the scan (a run that advanced the line, a root
found), so a nullifier gained below the checkpoint is matched through the pages earlier scans
passed, which the wallet keeps (below); (iv)
commits every returned entry, nullifier and line record together with the checkpoint (Task 6's order). **The loop
ends** (fix of 2026-12-22, review P2-3). A line is matched again in a scan only when the run returned a nullifier
other than the one handed. A line returned waiting, or as it was, has the same nullifier and is not matched again:
it is handed once more, with the leaf word or delivery evidence its result names, from the same read or the kept
pages; returned so
a second time it leaves the scan, its line record committed as waiting with the ordinal of the spend record that
matched it. Such a note is shown waiting, never live. A later scan matches it from that ordinal by (i): the same
record matches again and is handed with the named evidence where the kept pages or that scan's own read hold it
(no read is made for it, below), and once the run advances the line (iii) matches its
new nullifier from one above that ordinal. An opening imported outside a scan (`zether_anon_import_opening`) has
floor 0: its line record is committed waiting from ordinal 0, and the note is shown waiting until a scan, the
import's own or the next, has matched it. The change of an own spend that landed has a change's floor, one above
the landing's record (re-review S4): it is shown waiting until a scan whose read holds that record has matched it
up to that read's spend count, and live from then. A spend record carries one nullifier and so matches one line: one scan
makes at most two continuations for each spend record of the ranges it matches, and then ends.
**What a scan may read** (fix of 2026-12-22, re-review S1; ZAP-0056's privacy rule in its general form, and
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-coverage)'s "never select reads by a match"). Neither
the requests a scan, an import or a recovery sends nor the time it sends them depends on the wallet's own lines:
on whether it holds a note, a line, a waiting line, an imported opening or a match. The requests of a call are a
function of four things only: the call made, the reader's checkpoint (a block and the positions read at it), the
public state the read returns (the counts, the roots, `assocEpoch`), and the reader's UA with its public registry
records. A read keyed by the reader's own UA is the same in every scan of the handle, whatever lines it holds. So
nothing below the checkpoint is read on a line's account, and what a line can need from there is kept. **The leaf
pages and the spend pages below the checkpoint are kept, by rule**: items of the store the checkpoint rests in,
written in the checkpoint's commit and dropped with it, one word a leaf (32 B) and three words a spend record
(`nf`, its record, `withdrawMemos[nf]`: 96 B). They are public words, the same for every reader of the pool, and
say nothing of the wallet. **The cost**, accepted (owner 2026-12-22; owner: yes: the pages are always kept): 9.6 MB of spend records at 10^5 spends and 96 MB at 10^6; the leaves, 3.2
MB at 10^5 and 32 MB at 10^6. The kept pages are used only when their record counts equal the checkpoint's leaf
and spend counts (re-review S3); a set that is shorter or longer is a store fault, treated as a digest mismatch
below. Every match below the checkpoint, for each gain named above (a waiting line, an import, a version listed
later), and every leaf word named by index come from these pages or from the scan's own read: never
from a read of one position, a page chosen by an ordinal of the wallet's own, or a reread that a line asks for.
This replaces "read only when some line's lower end or floor lies below the checkpoint" of the second fix: the
position of that read told nothing, its occurrence told the node that a line of this reader waits. The scan hands
no input of a line's root and no line that matched nothing; the roots in the new pages are found as before.
**The reads below a checkpoint that remain**, each with a cause no line decides: (a) every list from position 0
where the store holds no checkpoint (a fresh wallet, a lost store), after a digest mismatch, and where the kept
pages do not hold their counts: the store's condition, which a node cannot bring about; (b) the `poolDeposits`
pages from position 0 when `assocEpoch` moved (ZAP-0056, public state); (c) the delivery pages from position 0
under a version the UA's registry list names and the coverage does not hold (ZAP-0056's "the versions a scan
tries": the UA's own public record). A note that read finds has floor 0 and is matched in the kept spend pages, and
under `CREATOR` its delivery evidence lies in that same read; (d) after a discarded checkpoint, every list from position
0, by every reader that held it (below). An import reads what a scan reads, whole pages
from the checkpoint to the final block, or nothing, the same for an opening accepted and one refused.
**A read's own pages are whole.** For a spend record in the new pages, the change's leaf word and under `CREATOR`
the delivery records around it lie in the same read's pages: one transaction writes all three, and the counts are
one final block's. A read whose pages stop short of its own counts is a failed read for every reader, whatever it
holds (ARCH-POS-0031: nothing committed, the checkpoint unchanged, failover). So no line is committed waiting for
evidence its own read should have held, and a node that serves short pages sees the same retry from every reader.
**The one input that is neither kept nor read for a line: a delivery record below the checkpoint** (1,694 B each,
ZAP-0011; keeping them would cost 1.7 GB at 10^6 deliveries). Only `CREATOR` needs one (the creator memo around a
change), and only for a spend record below the checkpoint. One case is left, since a discarded checkpoint rereads
every list from position 0 (below) and nothing else restarts a line: an opening imported
under `CREATOR` whose note was spent below the checkpoint: no read is made for it. Its spend is certain from the
kept pages; the line is committed waiting at that record's ordinal as above, shown waiting and never live, and is
followed at the next reread from position 0 that a cause of the list makes. This is a stated limit, chosen over a
read that would tell the node that this reader imported an opening already spent (the owner kept it as written,
2026-12-22).
**A discarded checkpoint always rereads from position 0** (owner 2026-12-22; owner: yes), in both delivery modes:
the line records, the head entries, the checkpoint with its coverage and the kept pages are dropped, as at a digest
mismatch below, and every list is read again from position 0 at one final block, by every reader alike, whatever
it holds. No earlier checkpoint is resumed from. A stated limit (review T4): in the default mode one node's word
on the block hash discards the checkpoint, so a node that lies and then an honest one cost two rereads from 0;
the cost is the reread alone, nothing is lost and no entry the chain cannot rebuild is deleted, and under the
majority option one node's hash discards nothing. **Removed by this ruling**, with their tests and mutants: the cut
(a line cut back to its spends below a surviving checkpoint's count, its kept nullifier the cut entry's, a waiting
line's ordinal lowered to the surviving count, a line whose root lay past the surviving leaf count dropped whole);
the restart of one line at its root within a scan (after a cut, or on a stale head) with the floor 0 it had and
the `LINEAGE` rule for a restart's root inputs; the `CREATOR`-only reread of the fix before this one; and
ZAP-0056's "resumes from its last canonical one". A head entry that `ua-rs` returns stale in a scan from a
canonical checkpoint is a digest mismatch, and the scan rereads from 0. For a head below the checkpoint's leaf
count the contradicting word is a kept one, which only a store fault gives. A head at or above it (the change of
an own spend that landed, spent again before the scan) is checked against a word of the scan's own read, so a
node that lies in page content can make this wallet alone reread from 0: a stated limit (review T1), which shows
that node one bit, that this reader holds a line it served a false word for, in the default mode only. **A
non-head entry contradicted by a kept word** (review T2) takes the path "proven stale" gives below, with no
reread: a reopenable entry is deleted, an imported or outgoing one marked unused. It differs from a head because
a head is the scan's own result: a wrong one means what the scan derived cannot be trusted, so all of it is
derived again. A root entry is an input handed to the scan, and the kept word stands against it (the leaf pages,
the kept ones included, rebuild the read's root, ZAP-0056), so the input alone goes, with its line, and no other
line depends on it. **Not yet visible is not stale** (fix of 2026-12-22, re-review S2).
Three results of a read are kept apart. *Behind*: a read whose final block number is
below the checkpoint's. It is no discarded checkpoint: nothing is dropped, deleted or shown from it, and the scan ends
as on a failed read of that node (ARCH-POS-0015's failover). A checkpoint is discarded only when a final block of
its own number has another hash. *Not yet visible*: an entry, of any mark, whose position is at or above the leaf
count of the read (an opening imported just after its deposit landed, an outgoing deposit's, then a read through a
node whose final block is a little older). The SDK hands it to no call, so `ua-rs`'s stale result for a position
at or above the leaf count (ZAP-0074 (3)) does not arise from a scan, and would delete nothing if it did; it
deletes neither the entry nor its line record, and shows the note waiting. A later read whose leaf count passes
the position takes the entry up, as a root of floor 0 where it has no line record. *Proven stale*: the position
is below the read's leaf count and `ua-rs`
returns the entry stale: the word there, from whole pages accepted against the root ring, is another leaf. A
received note's reopenable entry is then deleted, since a scan writes it again from its delivery record. **An
imported replacement opening and an outgoing deposit's opening are never deleted** (owner 2026-12-22; owner: yes;
for these two kinds it replaces "an entry whose position holds another leaf is dropped" of the Change of
2026-12-14 (3) and of ZAP-0056's vectors): neither the chain nor the seed gives them again. Proven stale, the
entry stays stored with its bytes unchanged and is **marked unused**: the mark is the SDK's, a record of the pool
scope beside the entry and not in it; its line record is dropped, its note is not shown, it is handed to no run
and nothing is proved from it. **What clears the mark**: only a reread from position 0. A scan from a checkpoint
cannot clear it, because the word at the entry's position is then a kept one and does not change while the
checkpoint is canonical; the leaf can return only on another history (a reorganisation, or the first read was a
lying node's), and another history discards the checkpoint and so rereads from 0. That reread has `ua-rs` recheck
every imported and outgoing entry, marked or not, against its own pages (ZAP-0074: an entry is used only against
the canonical leaf) before any run is handed one: matched, the mark is deleted and the entry is a root of floor
0; proven stale again, it stays marked; at or above the leaf count, it is not yet visible and its mark stands. An
imported opening whose leaf landed again at another position after a reorganisation stays marked too (review T5):
the entry holds its position inside the seal, and a new import of the opening at the new position is the way
back. A
lost mark costs nothing: the entry is rechecked and marked again by the read that takes it up. So nothing the
chain cannot rebuild is ever deleted, and nothing at all for a leaf a read does not yet hold. **A record behind its
checkpoint** (fix of 2026-12-22, review P2-1). An earlier genuine entry and line record of a line, put back under a
newer checkpoint (a partial restore, a store fault), is neither `Aead` nor stale: the spent note's leaf stays in
the tree, the kept nullifier is the earlier one, and its spend lies below the checkpoint, where step (i) does not
look. `ua-rs` cannot see it. The SDK detects it: the checkpoint carries `linesDigest`, the keccak256 of
`u64be(n)` and then, for each of the `n` line records of the pool scope that are live or waiting at the commit, in
ascending root position, the keccak256 of the record's stored bytes and the keccak256 of its entry's stored bytes
(32 B each; 8 + 64·`n` bytes hashed; re-review R4). Every commit that writes or deletes such a line record or its
entry (a scan, an import, an own spend's landing) writes the digest in that same commit (re-review R3), so
only a store fault makes it differ. Before a scan from a checkpoint matches anything it takes the digest again over the store.
When it differs (a record or entry earlier or later than the checkpoint, one missing, one more), no kept line is
used and nothing is shown from them: the pool scope's line records, head entries and checkpoint are dropped and the
scan rereads from position 0, which gives each note its state from the canonical spend pages. **A mismatch and a
discarded checkpoint delete only what a reread writes again** (re-review R2): the line records, the checkpoint with its coverage,
the kept pages and the head entries, which are the entries `poolRecover` itself wrote (a head, a head of unknown value; the mark
is a public field of the entry's name). Every other entry stays where it is: an imported replacement opening and
an outgoing deposit's opening, which neither the chain nor the seed gives again (ZAP-0054: outside seed-only
recovery), and a received note's reopenable entry; so does every other record of the scope (the paid and issued
requests, the outgoing deposits). The reread is handed each kept root entry as its line's root (ZAP-0074 (1):
returned as handed, never replaced) and merges by `(pool, leafIndex)`; of these only a reopenable entry is ever deleted, as
"proven stale" above says, never for a position at or above a read's leaf count. What this does not detect,
and need not: a store put back whole (checkpoint, records and entries of one earlier commit) is consistent, its
scan goes on from its earlier checkpoint over the canonical pages and reaches the same notes; in a profile the
anchor refuses it besides (`ProfileRollback`, CLI-UPR-0028), and a plain `SecureStore` has no such guard. No rule
here shows a note as live on the store's word alone past a digest that differs. Whatever the path, the notes shown
equal a fresh wallet's over the same final read. Tests: a scan, the pool moving on, a scan from the checkpoint: equal to a fresh wallet's single scan
(`scan_follows_lines_across_scans`), with no leaf and no delivery code read again and no read keyed by a position;
a line spent twice between two scans followed through both spends; the reorganised checkpoint of ZAP-0056's vectors
with a line advanced past it: every list reread from position 0, the notes equal to a fresh wallet's on the
canonical branch; a line's entry and line record of one spend earlier put back under the newer checkpoint: the scan
rereads from 0 and shows the note spent, the untouched store scanning from its checkpoint with no reread (the
control); a line record deleted the same way; a line returned waiting twice (an opening imported under `CREATOR`
whose note was spent below the checkpoint, its delivery record not kept and not read): the
scan ends within the bound and shows the note waiting, and the next reread from position 0 follows it; an
incoming handle's scan keeps no line record. Mutants: only the first match followed; the
digest not compared, killed by the earlier-pair case; a line matched again on an unchanged nullifier, killed by the
waiting case (the scan's continuation count above the bound). Tests of the re-review's rules, one per way a line
gains a nullifier below the checkpoint, each equal to a fresh wallet's over the same read and each with the
unspent case as its control (shown live): a waiting line whose change was spent in a page an earlier scan passed,
shown spent once a reread from position 0 serves the evidence; an imported opening whose note was spent below the checkpoint, shown waiting and then
spent, never live; a delivery under a version listed after its pages were passed, its note spent below the
checkpoint. In each the recorded trace holds no `poolSpends` and no `poolLeaves` read below the checkpoint's
position (re-review S1: this replaces "position 0 or the checkpoint's position"). A digest mismatch
over a store that holds a line rooted at an imported opening and, under `LINEAGE`, an outgoing deposit's opening:
after the reread the imported note is shown and spendable and the outgoing opening is held, the head entries
written again. An import between two scans: the second scans from its checkpoint with no reread of a leaf page.
`linesDigest` over two fixed line records as a known answer. Mutants: a gained nullifier matched from the
checkpoint only; a spend page read from a kept ordinal; every entry dropped at a mismatch; the import's commit
without the digest. Tests of re-review 2's rules. **The requests are a function of public inputs** (S1): for each
case above that holds lines (a waiting line, an imported opening spent below the checkpoint, a line spent in the
new pages) the recorded request sequence, in order, equals the
sequence the test computes from the call, the checkpoint, the read's counts and the UA's version list alone, with
no knowledge of the store's lines; a planted `poolSpends` read from position 0 for a waiting line fails it (the
positive control). After each scan the kept leaf and spend record counts equal the checkpoint's; a kept spend page
set one record short: the scan rereads from 0, the whole set scanning from its checkpoint (the control). Under
`CREATOR` a read whose delivery pages stop below its own count: nothing committed, by a wallet that holds the
spent line and by one that holds none, the complete read followed (the control); a discarded checkpoint, under
each delivery mode: every list reread from position 0, by a wallet with lines and by one with none, the trace
holding no read that starts at an earlier checkpoint's position (a planted one fails it); a canonical checkpoint
scanned from its own position (the control). The change of a landed own spend shown waiting
until a scan matched it, then live (S4). **Not yet visible** (S2): an opening imported just after its deposit
landed, then a scan through a node whose final block is older than the import's read: the entry's stored bytes
and its line record unchanged, the note waiting, and a later read past its position shows it live (red before
this fix: the entry deleted, the later read showing nothing); the same for an outgoing deposit's opening under
`LINEAGE`; a read whose final block is below the checkpoint's: the store's bytes unchanged and nothing dropped, a final
block of the checkpoint's number with another hash discarding it (the control). **Proven stale**: an imported
opening whose position holds another leaf: the entry's stored bytes unchanged, the mark written, its note not
shown, nothing proved from it and no run handed it, under the default mode and under the majority option alike; a
reopenable entry proven stale by the same read deleted and found again from its delivery record (the control that
a deletion can happen). **The mark**: a later scan from the checkpoint leaves it; a discarded checkpoint and a
reread from position 0 whose pages hold the entry's leaf again: the mark gone, the note shown and spendable; a
reread whose pages still hold another leaf: still marked (the control). Mutants: the spend pages not kept (a
reread or a note left waiting, killed by the request-sequence test); a read from position 0 made for a waiting
line; an entry at or above the leaf count dropped; a read behind the checkpoint taken as a discarded one; an
imported entry deleted when proven stale; a marked entry handed to a run; the mark never cleared, killed by the
reread case; a discarded checkpoint resumed from an earlier one, killed by the trace; kept pages used past a count
that differs.

**The read-policy case** (spec fix 2026-12-22; owner: no; [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#delivery-replay-policy)'s
read policy for delivery replay, applied to what a scan keeps). A checkpoint, or a kept leaf or spend page, whose
inputs came from a source, or under an agreement setting, that the **current** read policy does not accept counts
as discarded: cause (d) of the list above, every list read again from position 0 under the current policy. The
checkpoint and the kept pages record, in the sealed store and in the checkpoint's commit, the agreement setting
they were read under and an identifier of the sources that returned them; a scan compares that record with the
current endpoint list, source eligibility and agreement setting (ARCH-POS-0015) before it uses either. A move to
a **weaker** policy keeps them: what a strict majority returned is accepted where one eligible source would be.
The cause is a setting of the wallet and not a line, so the reread is made by a wallet that holds notes and by
one that holds none alike and tells a node nothing about the client. Tests: a checkpoint and kept pages read from
one source, then the policy set to the strict majority: the next scan rereads every list from position 0 and the
notes shown equal a fresh wallet's; the reverse, the majority then one of its sources in failover: no reread, the
scan continues from the checkpoint (the control); a kept page whose recorded source the current list refuses:
not used, no word of it handed to a run, a reread from 0; the request sequence of each case equal for a wallet
with lines and one without. Mutant: the comparison skipped, which continues from the single-source checkpoint
under the majority setting and is killed by the first case.

**Change (spec fix 2026-12-23; owner: no, it applies the owner's ruling of 2026-12-13): the `msig` writes carry
signatures.** The registration row said that `registerMsig` registers with no signature; that holds for a
classical-dominant `msig` only. The PoP slots of a PQ-eligible `msig` are signed, so
[CLI-SDK-0030](../../decisions/CLI-SDK-0030.md)'s ruling of 2026-12-13, which names "the `msig` forms", applies to
`registerMsig`, `acceptMembership` and `updateMsig` as to `register`: nothing signed leaves the device before the
user confirms sending that write; before it the quote is the gas table's figure and the unsigned call is a refusal
check only, each signed slot holding a placeholder of that row's kind; the placeholder's expected revert of the
three entries is pinned by the forge test that pins `register`'s (a failed registration PoP `UAPoP`; a failed
membership or update signature `UAUnauthorized(ua)`, the membership case on an unaccepted slot, and an accepted
slot's return without a change pinned apart). Only a classical-dominant `registerMsig` carries no signature and is
quoted from its real call.

**Change (2026-12-22): a step that is owed and not yet signed.** ZAP-0077's Change of 2026-12-09 (a) signs a later
step only once the record it waits for is final and holds no row for it; what tells the SDK after a lock or a
restart that the step is owed was not named (spec fix; owner: no, but for the ruling below). **Kept** gains, for
each call whose sequence still has a step to sign (a first receive: the dedicated version after version 1, the
request after its version; `zether_anon_publish_kem`'s republication after the version), one **owed-step record**,
sealed by `ua-rs`'s record form (ZAP-0074) under the UA's scope. It holds the operation's group id, the call's
name, the chain, the UA, the family, and for each owed step in order its kind, its named inputs as the call's
review showed them (a version and its dedication; a request's token, version, `k` choice and `kemPkHash` option)
and the record it waits for. It holds no signature, no signed or built transaction, no key and no secret, and it
is no row and no state of the lifecycle page (OPL-0001). It is written with the first step's row, before that step
is sent. A step leaves it when the step's own row is created, in one commit with that row. It is deleted when no
step is left, and when a step it waits for ended with its record absent at a final block: nothing later is signed,
and the call is made again. A waited record present at a final read counts, whoever landed it. The display's
"pending" (ZAP-0077) is read from this record. The record authorizes nothing: every check of ZAP-0077's row runs
again when the step is prepared, and a step that fails one is refused by name with zero sends and its record
deleted. It is outside seed-only recovery; a hidden set keeps it for the session only and lists its owed steps at
lock with the operations in flight. **After a restart, a new confirmation** (owner 2026-12-22; owner: yes): after
a wallet restart an owed step is confirmed again by the user before it is signed. The SDK prepares and quotes it,
shows its review, and signs only on that confirmation; nothing of the record is signed or sent on its own (the
registration row's resume rule, one rule for both sequences). **What a restart is** (spec fix 2026-12-22; owner:
no): a new process. The confirmation the user gave at the call's review is held in the memory of the process that
took it and is never written, in the owed-step record or anywhere else; a process that opens the store and finds
an owed-step record it holds no confirmation for (the wallet closed, killed or crashed, the device restarted, the
record carried to another device) is after a restart. **An unlock within the session** (the writer's reading, not
the owner's ruling; owner: no, the owner may override): the key locked and unlocked while that process lives is no
restart, the confirmation is still held, and the step is signed at the unlock as ZAP-0077's row says, with no new
confirmation. Tests: between the two writes of a first receive the
record is present and neither store holds a signature (`first_receive_holds_nothing_signed`); after a restart with
the waited record final the step is shown pending, no signature is produced and nothing is sent until a new
confirmation, then one new row; the waited record landed by another device: the step proceeds; the first step
expired with no record: the record deleted, nothing signed; a record changed in one byte refused; a step that
fails a ZAP-0077 check at prepare refused by name, zero sends, its record deleted; the key locked and unlocked in
one process with the waited record final: the step signed with no new confirmation (the control of the restart
case); the stored bytes after the review's confirmation hold no confirmation. Mutants: the owed step signed at
restart, killed by the restart case; the confirmation written to the record, killed by the restart case too.
[PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s Change of this day is the PQZ pool's.

**Change (2026-12-27): nothing that a key decided decides a request** (controller calls; owner: no, the owner may
override; BUILT, UNAUDITED for this pool: `clients/ua-rs` `tests/zether_pool_recover.rs`
`change_index_not_above_the_spent_one_waits` and `root_entry_of_an_unlisted_version_refuses_no_run`;
`clients/scaas-sdk` `src/confidential/pool_notes_tests.rs` `refused_spend_record_asks_what_any_reader_asks`,
`head_contradicted_by_the_read_waits` and `altered_word_of_a_resumed_read_asks_what_any_reader_asks`,
`pool_tax_tests.rs` `zpool_tax_refused_record_waits`, `pool_read_tests.rs`
`change_not_above_the_one_before_is_a_failed_read`). [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s Change of
this day binds here, points 1 to 6, in this pool's terms. A spend record whose nullifier matched a line and whose
words the recovery then refuses leaves that line `waiting` at the record's ordinal, as a line returned waiting twice
is; the scan commits and its checkpoint advances. Before this Change one such refusal ended the scan with nothing
committed (a `changeIndex` at or below the spent leaf, refused `Argument` after the match), so the next scan started
at the old checkpoint and a node that altered one spend's record learned whether it was this wallet's (the review's
row 1). The checkpoint that "What a scan may read" names is the one every reader of the same read would hold, never
one that an outcome held back. Every list from position 0 follows the store's condition alone, cases (a) to (d): a
kept head compared with a word of this run's read is no such condition. `zether_anon_replay` is point 4's full reread
and asks what a fresh wallet asks; the audit scan keeps no position and is whole each time. Tests: point 6's, per
reader of this pool; a resumed read with each of its words altered in turn makes no list start at 0.

**A per-version view handle's requests** (owner 2026-12-14; owner: yes; ZAP-0087's Change of that day). Tests: a
per-version view handle of version 2 for token T whose bytes carry T → 2, its `check` confirmed, issues a request
(the positive control); a per-version handle of version 2 for token U whose bytes carry no entry for U refused
`KemVersionDedicated`, with no request, no `k` taken and no read made; a per-version handle of version 1 for T with
no carried entry, T dedicated to version 2 before the export, refused, its scan still showing version 1's
deliveries (the watch-only control); the shared incoming handle and the full handle for a token of the shared
version issue (the control that the refusal is the per-version handle's alone); the import's display saying that the handle issues for its token, or "watches only", and, with versions 1 (shared) and 2 (T → 2) both registered, the per-version handle of 2 showing no version as unconfirmed and no notice that issuing has stopped, and issuing for T (fix re-read 4, Z-9); a mutant that skips the carried-entry check killed by the
second and third cases.

**Restated with the PQZ design's re-read of 2026-12-14** (the same classes, checked here). (1) **The shown payee**
(A-1): every confirmation that shows a payee from a request (`zether_anon_deposit_public`,
`zether_anon_deposit_hidden`, a `CREATOR` in-pool transfer of `zether_anon_withdraw` and
`zether_anon_withdraw_hidden`) shows the request's `kemPkHash` and `k` beside the recipient UA, the KEM version and
`a_k` (ZAP-0075); test: a deposit whose request's `kemPk` and `kemPkHash` were replaced after the confirmation, and
one whose `k` was: zero sends. (2) **An imported opening** (A-3): `zether_anon_import_opening` takes the label,
`passed`, `k` and, on a handle that returns it, the nullifier from `poolImport` (ZAP-0074), so the merged note has
its label checked before it is shown, an unpassed delivery marked and a spent one followed, as a scanned note's
(ZAP-0056); test: an imported replacement of an unreadable delivery whose label is excluded shown excluded, one
with `passed = 0` shown unpassed, a spent one followed on the spend handle. (3) **The SDK's own records** (A-4):
the records of "Kept" above that are no opening are sealed and opened by `ua-rs`'s record form (ZAP-0074), under a
pool's scope or the UA's; the kept entries stay opaque to the SDK; test: a cosigner's approved role-2 attestation
and a two-chain dedication list read back after a restart over a plain `SecureStore`. The PQZ re-read's A-2 (a
pass's sink check on the first scan) has no twin here: a delivery's sealed note carries its label
([ZAP-0055](2026-11-30-zether-anonymity-contract.md#ZAP-0055)), `poolScan` returns it and the label check runs in
the SDK on the pages it holds (ZAP-0056), so one call serves.

**With the Codex fix re-read of 2026-12-14.** (4) **A later proof under one approval** (Z-1; ZAP-0059, ZAP-0075):
tests, for `zether_anon_withdraw` and for `zether_anon_withdraw_hidden`, each with a `CREATOR` in-pool transfer
confirmed once for a list of two relayers at one fee, the first relayer refusing, in two cases (re-read 3, Z-6):
(i) between the attempts the caller's copy of the request is changed (`kemPk` with its matching `kemPkHash`, then
`k` alone): the second build is made from the kept request and sent, the changed copy never read; (ii) the request
handed to the proving call is replaced the same two ways at that call's input, the confirmed terms unchanged:
`Argument`, no second proof and zero sends, each; both cases again after a stale root; the unchanged request built
for the second relayer (the control); a mutant that takes the request again from the caller for the second build
killed by case (i). (5) **The export reads first** (the class of
the PQZ row P-1; ZAP-0087): test: device A's store knows version 1, device B of the same seed publishes version 2
dedicated to T, and A, with no scan in between, is asked for a shared and for a full export: each refused
`KemDedicationsUnconfirmed`, the version read in the recorded requests; after A confirms T → 2 the export carries
that entry (red when the gate reads the store alone); a per-version export made with no version read (the control);
a mutant that skips the export's read killed by the refusals. (6) **A registered version is not sent again** (the
class of the PQZ row P-2): the first-receive row's tests. (7) **Display** (Z-4): the export's row says, for a
per-version key, that the importing device issues for its token or watches only, one case each; the hidden-amount
withdraw's confirmation shows the in-pool payee's `kemPkHash` and `k`. (7) **A view handle fails closed** (the PQZ row P-7 of fix re-read 3; owner
2026-12-14, controller call 297; ZAP-0087's second Change of that day): tests, each for a shared and for a full key:
the default wallet (version 1 shared, no dedication) exports zero entries and `knownVersions` = {1}, and its import
issues (the positive control); device B of the same seed publishes version 2, dedicated to another token U, after
device A's export and before its import: the import lists both, shows version 2 as unconfirmed, and every request
on the handle is refused `KemDedicationsUnconfirmed`, under version 1 and under version 2, zero issued, no `k` taken
(red under "taken as shared": a request issued under 2); a delivery under version 2 is still found by its scan
(watching goes on); the same refusal from the issuance's read for a version published after the import;
`zether_anon_dedications_confirm` on that handle, with U → 2 and with an empty list, keeps nothing (its entries, its `knownVersions` and version 2's unconfirmed status as before; the same list on the spend handle added, the control) and leaves the refusal; a per-version handle of version 2 for a token T, imported with no entry (watch-only), given T → 2, keeps none and still watches only, a request refused `KemVersionDedicated`; the full handle's own export of the shared incoming key refused `KemDedicationsUnconfirmed`, no bytes, before and after that confirm call; a full handle whose import carried `knownVersions` = {1, 3}, the registry listing version 1 alone, exports the shared incoming key with {1, 3}, byte for byte (the control, red when the list is rebuilt from the read; fix re-read 5, the class of the PQZ rows P-18, P-19; fix re-read 4, Z-10); after A confirms U → 2 and exports again, the
new bytes (`knownVersions` = {1, 2}), imported and their `check` confirmed, issue under version 1; the same bytes
imported with another chain named are `Argument` (the control for the case PQZ has and this design does not); a
per-version handle whose bytes dedicate its token issues with no version read (unchanged); a `knownVersions` list
out of order, one with a duplicate and one of 2,049 versions each refused `Argument` at import, nothing kept, beside
2,048 ascending accepted; mutants `view-handle-issues-past-an-unknown-version` (the check skipped), killed by the
refusals, `export-drops-the-known-versions` (the list exported empty), killed by the positive control, `view-handle-confirm-keeps-entries` (the confirm call's entries added on a view handle), killed by the keeps-nothing case, and `view-handle-exports-past-an-unknown-version` (the full handle's export not refused), killed by the export's refusal.
