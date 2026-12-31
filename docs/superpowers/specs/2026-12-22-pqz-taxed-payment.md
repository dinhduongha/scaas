# PQZ taxed confidential payment, part 1: the shared rule block and `R_TX_TAX`

**Status:** SPECIFIED; the core (L0, L1) and the token entry (§5, L2) are built, UNAUDITED, and §8's table of the two limits is measured at the default set, op 16 at its calibrated price ([CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#tax-calibration)); the L4 SDK is BUILT for a holder of a registry key ([scaas-sdk.md](../../clients/scaas-sdk.md) says what is left); every other section names its own status. Revised 2026-12-22 after its first review (rulings
verified before the fixes, ARCH-POS-0037): PTX-0014 is new; PTX-0002, -0005, -0008, -0012, -0013, -0022, -0033 to
-0035, -0040, §6, §8 and O3 changed. Second revision, owner rulings of 2026-12-22: a token holds several tax classes
and the class of a payment comes from the seller's signed request (PTX-0006, PTX-0015, R11; replaced since by R29: the buyer names it and no request reaches the chain); the envelope carries
`salt ‖ payNo` at one fixed size (PTX-0011); the numbers are stated for `n2304-kmax4096` (§8); no form is refused for a gas or block reason, the fit is decided
at send time from the connected chain's limits (PTX-0041); `taxRecipient` is never empty (PTX-0014). Third revision, owner rulings of the same day: bit 33 is `RELAY_FEE_MIN` (R16); bit 21 stays
contract-only for the mapping (R17; the mapping's bit is 34 since R21); on an opening token `salt ‖ payNo` is sealed once, 80 B, for the readers of the payment group, who may all read
it (R18, PTX-0016); a registry-key token keeps the envelope. Fourth revision after the second review (verified
first, ARCH-POS-0037): the statement's keys are pairwise distinct on chain (`KeyReused`, PTX-0033); a `single` request
names its buyer (PTX-0015; removed since, R20); `taxClass` is in the blob record (PTX-0034); the seal guard covers the auditor as a party
(PTX-0022); O5 is ruled (R19). Fifth revision after the diff review: the main blob is the built own-debit layout
with `ownTag` and the key-version tail last on every key class (PTX-0034, CTR-PQZ-0034); the 80 B ciphertext is named
`sealedRef`. Sixth revision after the Codex review of the merged spec (each finding verified first,
ARCH-POS-0037): the blob record carries the auditor of the landing (PTX-0034); the tax account and the hidden-fee
payee take the fee-leg seat, and the sender's key version is the current one (PTX-0033); the buyer signs under a
purpose of its own and both purposes are signed by checked calls only (PTX-0032, PTX-0042); a key is authenticated
before anything is sealed to it (PTX-0043); the seal guard runs once per build in every form (PTX-0022); the verdict
carries the tax id (PTX-0021); the proof log holds the rule block (PTX-0034); a grant of the mapping's bit has no scope
(PTX-0008); the seller is a PQZ key holder (PTX-0015); the known answers are cut by (R) (PTX-0013); O7 to O10 were
open then (ruled since, R21 to R24). Owner ruling of the same day (R20): the seller's request has no single-use mark and no `buyer` word, and
`requestHash` leaves the buyer's authorization and the event (PTX-0015). Seventh revision after the second Codex
review and one finding shared with the pool route (each verified first, ARCH-POS-0037; the whole spec reread): an
`msig` member signs a taxed struct only through a call that rebuilds it from named fields, and the opaque member
interface stays as built beside it, its blind signature accepted (PTX-0042, PTX-0044; ruled, R26, [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md)); an `msig` recipient's payment KEM record is read
under the agreement of at least three nodes (PTX-0043); every key of the statement carries a verified `R_REG`
proof, which is what excludes a related key (PTX-0033, §6.2); the inputs that rebuild a statement are listed in
full (PTX-0034); the seller's request and its signature are parameters beside the argument struct (PTX-0030,
PTX-0031; removed since, R29); the verifier service finds a leg's owner by the blob record (§6.2); a standing request can stand in
for an expired specific one, stated and accepted (PTX-0015; the request is removed since, R29); width rows are apart from witness negatives
(PTX-0013). Owner rulings of the same day on O7 to O10 (R21 to R24): the per-seller mapping has its own bit,
34 `TAX_ACCOUNT`, and bit 21 is as it was (PTX-0008, [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md)); the
fee-leg seats, the buyer's own purpose and the reading of the opening KEM key stand as applied. Owner ruling of
the same day (R25, replacing R6): `minAmt` is set by the holder of bit 23, one value per token, changeable; the
creation config is the built one (PTX-0005). Eighth revision after the third Codex review (each finding verified
first, ARCH-POS-0037; the changed sections reread): every account and key a payment encrypts or seals to, the
assignment included, comes from one read under the trusted-node or majority rule before anything is encrypted
(PTX-0043, the general rule the pool and the Zether routes cite); the builder checks each key's registration proof
itself before it releases a ciphertext (PTX-0033); the verifier service admits op 16 by a rule of its own spec
(§6.2, VS-0003); the envelope's KEM version is the latest published (PTX-0011); the fee of the landing has a
source for a rebuild under `NONE` (PTX-0034); an `msig` holder of bit 34 passes the grant check without a change
of the shared masks (PTX-0008); the fee-leg seat has no allow-list refusal on kinds 12 and 13 (PTX-0033). Owner rulings of the same day on O12
and O13 (R27, R28): a wallet may cache public keys of all three kinds and the result of their check, never what can change
(PTX-0043); the fee of the landing under `NONE` is kept in state when the token's proof store mode says so, the
new value 2 of `proofStore`, and comes from the event otherwise (PTX-0034). Ninth revision after the fourth Codex
review (each finding verified first, ARCH-POS-0037) and an owner ruling of the same day (R29): **the contract
never sees or checks a seller's request.** The buyer names a live class of the token in its own signed words;
the class follows the goods, so it comes from the seller's invoice, off chain, which is the QR `pay-request`
stating the tax as a rate or as an amount, with an optional seller signature (PTX-0015, R30); `PqzTaxRequest`, its purpose, its refusals, its
gas and its tests leave the contract, the node, the verifier service and the vectors, so whoever holds a signed
payment and its verdict can land it (when its envelope names a relayer, that relayer only: PTX-0015). From the review: the id of op 16's verdict, the auditor subject of a taxed
entry, the order of the service's length and id refusals and the size of its arguments (VS-0003, VS-0010); a
payment in flight is refused while a term it carries differs from the term in force (PTX-0005, PTX-0009); a
rebuild under `NONE` of a payment made with `proofStore` 0 needs its receipt (§5.5); the built readers that
meet `proofStore` 2 are named (PTX-0034); a cached key's bytes are rehashed at every use (PTX-0043). Tenth revision
after the fifth Codex review (each finding verified first, ARCH-POS-0037): the key cache compares what the built
registry views return, the key pointer and the proof hash, and says what a hit proves after a reorg (PTX-0043); the
invoice's signature covers its salt and every field the wallet uses, and the price a taxed build uses is stated
(PTX-0015, CLI-QR-0002); the seller compares a payment with the tax words of its landing and is told whether it
knows the tax exactly or within a bound (PTX-0015); an envelope that names a relayer is landed by that relayer
only (PTX-0015); a change announced before feature 23 is disabled still matures (PTX-0014, PTX-0005); the node's fee decision
counts what is payable to it as one sum in token base units, converted once (PTX-0040). Owner ruling of the same
day (R31): the build read is taken once per payment and kept with the pending operation, and the reads are direct
(PTX-0043). Eleventh revision after the sixth Codex review (each finding verified first, ARCH-POS-0037; text, wallet
and node rules and tests, nothing on chain): the node's public fee counts only what reaches its operator
(PTX-0040); a retry through a relayer with another hidden-fee UA reads that UA's keys and is confirmed (PTX-0043); a cold cache write
records the key hash the wallet computed (PTX-0043); the seller's `bound` result holds on every token without the
opening, and the invoice's scale and expiry rules are stated once (PTX-0015, CLI-QR-0002). Owner ruling of the same
day: the build read is not made at a finalized block, with its accepted limit (PTX-0043). Change (spec fix
2026-12-22 from the build of `pqz-stmt`; owner: no): §4.3's decoder order names the place of the zero header words,
after the salt, and says that a zero `payee` or `taxAccount` decodes and is refused by the token; no rule moves.
Change (controller 2026-12-22, written 2026-12-23; owner: no, the owner may override; built in `pqz-ffi`'s taxed
build): PTX-0022 writes out the opening's coins and `kek` with the role and the index, the auditor's index as the
group's number, and the three bytes of the guard's form; no other rule moves.
Every relation,
derivation and format here is
**UNAUDITED** design. Date 2026-12-22. PQZ only: the Zether counterpart is its own later spec and is never lumped with
this one (PQZ ≠ Zether).

**Goal.** A buyer pays a seller from its confidential PQZ balance and pays the tax in the same transaction. The tax
account's holder ("the state") learns the tax, buyer and seller know the payment, outsiders learn no amount, and a
buyer who underpays has no valid proof. Built before the freeze.

**Source.** [research/2026-12-22-pqz-scalar-tax.md](../../research/2026-12-22-pqz-scalar-tax.md) (the design, its §8
with every owner answer of 2026-12-22, and "Ready for spec"). Its decisions are settled and are specified here, not
reopened; where this spec differs, [§11](#11-deviations-from-the-research-note) says so and why. The rules that the
Zether design shares ([research/2026-12-22-zether-tax.md](../../research/2026-12-22-zether-tax.md) §5) are the block of
§3, written so that they carry over unchanged.

**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6
CLI and bindings → L7 clients; the node a side service.

- **Consumes:** PQZ as built ([pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md): `R_TXM`
  CTR-PQZ-0026, the split form CTR-PQZ-0038, the sealed opening CTR-PQZ-0040, the signed rollover CTR-PQZ-0041, the
  memo CTR-PQZ-0023, the fees CTR-PQZ-0025 and CTR-PQZ-0036); the regulated kinds and their tax
  ([asset-suite.md §2.12](../../contracts/asset-suite.md#tax), [pay-meta-tax](2026-11-05-pay-meta-tax.md)); the
  payment KEM record ([ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054)); the GovernanceRouter
  ([CTR-GOV-0028](../../decisions/CTR-GOV-0028.md)).
- **Offers:** the rule block (§3) to every taxed-payment route; the relation `R_TX_TAX` and its ids (§4); one token
  entry, its typed struct, events and reads (§5); vectors (§6.8).
- **Rule ids:** `PTX-NNNN`, defined once at their anchor here; the register entries are in §10.

## 1. Rulings specified here (owner 2026-12-22)

One line each; the reasoning is in the research note's section named.

| # | Decided content | Note § |
|---|---|---|
| R1 | A confidential payment carries its tax as a tax ciphertext proven in its own relation: `R_TX_TAX` from a confidential balance, `R_NOTE_OUT_TAX` from the pool, each with its own proof id. No confidential site has a public tax leg | §4.1, Q6, Q7, Q16 |
| R2 | Legs: net `N` to the seller, tax `T` to the tax account, the rate on the net (the buyer pays `N + T`). No decoys, no merchant flag, no maximum, no per-period bound, no declaration on ciphertexts | Q5, Q8, Q12, Q13, Q18, Q4 |
| R3 | Tax modes, per tax class of a token (R11) under bit 23 `TAX` with the rate's notice rule: T1 exact, T2 hidden within `ρ_min` and an optional `ρ_max`, T3 hidden above `T_min`; floor rounding everywhere; one general pair of bound rows over four public words | §4.6, Q27–Q31 |
| R4 | Fee modes: (a) none, (b) public fixed (today's model), (c) hidden above `F_min`, (d) hidden above `p_min`; no `p_max`; no fee leg and no ciphertext of 0 without a fee; the fee leg is its own randomness group on every key class | §5.6, §5.7, Q19–Q22, Q25 |
| R5 | `F_min` and `p_min` are token configuration changed under one new governance bit; a raise after the notice period, a decrease at once | Q23 |
| R6 | Replaced by R25. First: `minAmt` optional, on `N`, fixed at token creation, immutable | §5.2, Q10, Q11 |
| R7 | Tax account: one default per token and a mapping seller → account set by the holder of its own bit (bit 34 `TAX_ACCOUNT`, R21; first ruled as bit 21); tokens share nothing; a payment signed against a changed account is refused and signed again | §4.4, Q1 |
| R8 | Offered on sealed-opening tokens from the start: the seller's and the tax account's legs share one group, the relayer's hidden-fee leg is its own group; a relayer does not check its opening before relaying | §4.5, Q9, Q24 |
| R9 | Payment reference (on an opening token R18 replaces the envelopes): an optional commitment `payId`; an optional envelope to the seller under its payment KEM record of family `pqz-pool`, with its own derivation label, kept in contract state; an optional second envelope to the tax account, off by default; a clear `payNo` cannot be given | §4.7, Q32–Q36 |
| R10 | A relayer's fee-quote check is its own option and reads public words only | Q21 |
| R11 | One token supports several tax rates: it holds a set of allowed tax classes under bit 23, and the class of a payment is one of them. (First ruled as "from the seller's signed request, never from the buyer"; R29 replaces that part.) The class of each payment is public; hiding the rate is not needed. The relation, its rows and its proof ids do not change (owner 2026-12-22, after the first review; it replaces the proposal of O1) | this spec, PTX-0006, PTX-0015 |
| R12 | The numbers and the owner questions are for `n2304-kmax4096`. The other sets may run on customer chains with their own limits: a form over `MAX_PROOF` or a 60 M block there is noted in one line, raises no question, and is never refused by set; the node's named refusal at send time covers it. Soundness bounds stay stated for all four sets (owner 2026-12-22) | §8 |
| R13 | `payNo` is 32 bytes (`PayMeta.payNo` is `bytes32`, CTR-MTX-0026): the envelope carries `salt` and `payNo` only, one fixed size, no `body` (owner 2026-12-22) | PTX-0011 |
| R14 | A block limit can change, so nothing is removed or refused because of today's 60 M: fee modes (c) and (d) stay on opening tokens, the token never refuses a form for a gas or block reason at any set, and the fit is decided at send time from the connected chain's own block gas limit and per-transaction cap, both read and never literals. The SDK refuses by name before the proof is made and offers the modes that fit; the node refuses by name (owner 2026-12-22; it answers O3) | PTX-0041 |
| R15 | `taxRecipient` is never empty: `init`'s rule `taxRecipient ≠ 0 ⇔ feature 23` stays on every kind, because the tax address can change, so it is always set and then updated (owner 2026-12-22) | PTX-0014, PTX-0008 |
| R16 | Bit 33 is named `RELAY_FEE_MIN`; it sets both minimums of the hidden relayer fee, `F_min` and `p_min` (the words `feeFloor` and `feeRateLo`); a power with no scalar and no scope, any holder, valid on kinds 12 and 13 (10 and 11 with the Zether spec), not granted with the issuer seat, not delay-relaxed (owner 2026-12-22; it answers O2) | PTX-0007, [CTR-GOV-0035](../../decisions/CTR-GOV-0035.md) |
| R17 | The mapping's bit is contract-only (an `msig` UA counts, CTR-AS-0020) (owner 2026-12-22; it answers O4; ruled for bit 21 and carried to bit 34 by R21). **Replaced (owner 2026-12-24, [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md)):** bit 34 takes any holder, an EOA or a single-key UA too; narrowed by the token's holder level | PTX-0008 |
| R18 | On a sealed-opening token the tax account's holder and the auditor may always read `payNo`. There `salt ‖ payNo` is sealed once for the readers of the payment group (the payee, the tax account, the auditor when on), 80 B, in place of the 1,680 B envelope; the fee payee and the verifier service cannot read it; the second copy has no meaning there. A registry-key token is unchanged: the envelope under the payment KEM record, the tax account's copy an option, off by default (owner 2026-12-22; it answers O6) | PTX-0016, PTX-0011 |
| R19 | (Its first half, "a seller's request has no cancel entry", fell with the request, R29.) A token has 16 tax class ids for its life, used or retired, and a retired id is never reused (owner 2026-12-22; it answers O5) | PTX-0015, PTX-0006 |
| R20 | **Superseded by R29, which removes the request from the chain; kept for the record.** The seller's request has no single-use mark and no `buyer` word: `PqzTaxRequest` is `{chainUid, token, seller, taxClass, payId, validUntilBlock}`, and the used-request storage, its view, `TaxRequestUsed` and `TAX_REQUEST_SINGLE_UNBOUND` are removed. Single use promised nothing, since a payment of any amount consumed the request, and it let a third party burn another buyer's request. The amount is hidden, so the contract cannot tell that an order was paid in full or only once: the seller opens the amount and matches it by `payNo` before it delivers, and the wallet warns, from its own record, before it pays a `payId` it has already paid (owner 2026-12-22, after the Codex review) | PTX-0015 |
| R21 | The per-seller tax-account mapping has its own bit, 34 `TAX_ACCOUNT`, in place of bit 21 (it changes R7 and R17 in the bit only). A power with no scalar and no scope; `validUntil` and `maxUses` bound a limited grant; contract-only, an `msig` UA counts; valid on kinds 10 to 13 on the terms of bit 33. With feature 34 off the token has the default tax account only and entries already set stay in force. Bit 21 `MODERATE` is exactly what it was. Bit 23 still sets the classes and the default tax account. Reasons: bit 21 is a scalar bit of the seizure class with no body yet; a wrap refuses an underlying token that carries `FORCE` or `MODERATE` (CTR-GOV-0005), so the mapping under bit 21 would cost a token its wraps; and a mapping has no amount (owner 2026-12-22; it answers O7) | PTX-0008, PTX-0014, [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md) |
| R22 | At every taxed payment the tax account and the hidden-fee payee take the fee-leg seat (frozen, the lists, KYC); the payee is not read (owner 2026-12-22; it answers O8) | PTX-0033, [CTR-GOV-0017](../../decisions/CTR-GOV-0017.md) |
| R23 | The taxed payment has its own signing purpose, `scaas.ua.purpose.pqz-tax-auth.v1` (owner 2026-12-22; it answers O9) | PTX-0032, PTX-0042 |
| R24 | The opening KEM key is read from a node the reader trusts or by a majority of at least three. Separate work before the freeze: the registry keeps the scoped KEM record's signature in state, which also serves the built op 1 (owner 2026-12-22; it answers O10) | PTX-0043 |
| R25 | `minAmt` is set by the holder of bit 23 `TAX`: one value per token, on `N`, separate from the tax classes, changeable; a decrease at once, a raise after the notice period; 0 at creation; `minAmt ≤ maxShielded`. Its purpose: a relayer that takes a hidden percentage fee knows the least it receives, `⌊p_min·minAmt / 10^6⌋`, without reading the price. `ConfidentialConfig` is unchanged from the built one. Word 7 and row (M) are unchanged (owner 2026-12-22; it replaces R6) | PTX-0005 |
| R26 | `ua-rs` supports both member routes. It gains a checked member call beside `sign_member` (typed data and its `Expect`, the slot's structure path, the message built inside), which the SDK and our apps use. The opaque member call stays as it is: no marker, no default-off, no API or ABI change; blind member signing through `ua-rs` is allowed, the caller being responsible, and that it can sign a taxed struct unseen is accepted. A general rule with its own entry, additive work before the freeze (owner 2026-12-22; it answers O11) | PTX-0042, PTX-0044, [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md) |
| R27 | The builder checks the registration evidence of each key itself before it encrypts, and a wallet may cache public keys of all three kinds: signing keys (UA verification keys), KEM keys (opening and payment KEM keys) and encryption keys (PQZ keys). One rule: the immutable bytes and the result of their check are cached; assignments, current versions, revocation and `paymentKemLatest` are read fresh at each build. A cached success is scoped to the registration message (the chain included), the proof-system id, the key hash and the stored proof hash, and the current evidence is compared at every build. An entry is written only after the full check and belongs to one chain and one registry. An `msig`'s member list and version are read fresh. Secret keys are never in this cache (owner 2026-12-22; it answers O12) | PTX-0043, PTX-0033 |
| R28 | The fee of the landing under `NONE` is stored in state as an option of the token, off by default: off, it comes from the payment's event; on, one more slot per payment, about 0.1 M state gas. The setting is read at landing, a later change alters no earlier payment, the rebuild's reader says where the fee came from, and nothing changes under `LOG` (owner 2026-12-22; it answers O13) **Changed (owner 2026-12-27; BUILT with the payment-from-state round, UNAUDITED ([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md))):** the option is removed; the fee of every landing comes from state by the verifier fee's version ([PFS-0015](2026-12-27-payment-from-state.md#PFS-0015)) | PTX-0034 |
| R29 | The contract never sees or checks a seller's request: the class follows the goods, so it comes from the seller's invoice, off chain. Removed from the contract, the node, the verifier service and the statement side: `PqzTaxRequest` as a call argument, its typehash and its purpose on chain, `TaxRequestRequired`, `TaxRequestMismatch` and the other request refusals, with their gas, vectors and tests. The buyer names a live class of the token in its own signed words, and the entry checks that the class is live and that the tax meets it. Whoever holds the signed payment and its verdict can land it. The invoice is off chain: the token, the seller's UA, the price, the class, `payNo` with its salt or `payId`, an expiry; the seller's signature on it is an option, verified by the buyer's wallet when present, and an unsigned invoice is shown as unsigned. The wallet fills in the class from the invoice and shows price, tax, class and fee before it signs; with no invoice the person picks a class from the token's list. The seller compares `taxClass`, the amount and `payNo` with its invoice before it delivers. Accepted: a buyer can land a payment under a lower class than the goods call for; it is public in `taxClass`; the seller refuses delivery; seller and buyer together can still agree on a false class, which a signature would not prevent either. Bit 34 holds the seller's tax account only (owner 2026-12-22; it replaces the second half of R11 and supersedes R19's first half and R20) | PTX-0015, §7.5, [CLI-QR-0002](../../decisions/CLI-QR-0002.md) |
| R30 | The invoice states the tax as a rate or as an amount, not as a class id; the class id stays on chain. Two optional fields, at most one present: the rate in ppm (1,000,000 = 100 %, the unit of `setTaxRate`) and the tax amount in the unit and form of the request's `amount`. The wallet maps it to a live class from the build read: a rate to a T1 class at exactly that rate; an amount to every live class whose bounds admit it for that price, T1 included when it is the exact tax. One match is used, several are the person's choice, none is refused by name before anything is built; with neither field, the only live class, else the person chooses (refined by a controller's call: with neither field the wallet says the request states no tax and the person chooses a live class or an untaxed payment, PTX-0015). A class whose rate changed after the invoice was made no longer matches. The seller's optional signature covers the field present. `meta` with `salt` and `pay_no` is the one reference form (controller's call: no `pay_id`) (owner 2026-12-22; it refines R29's invoice) | PTX-0015, [CLI-QR-0002](../../decisions/CLI-QR-0002.md) |
| R31 | The wallet reads everything about a payment once, in the one-block build read before the first build, and keeps it with the pending operation. A retry or a rebuild of the same payment uses that record; it reads again only when a value changed (the contract refuses, or the landed state shows it) or the record is lost, and the person confirms what changed. A new payment is a new read. The reads are direct: the wallet reads the counterparty's keys and `msig` state for a payment in progress over the RPC nodes of its choice, and no schedule hides such reads. A read, the first or a repeated one, may ask about several accounts in one batch, which may reduce what the node learns and guarantees nothing: an option of the wallet, with no rule on how many or which. Nothing is built until every item of the read is there: a partial answer is refused by name (`TAX_READ_UNVERIFIED`), with nothing encrypted, proven or sent (owner 2026-12-22; it refines R27's "read fresh at each build") | PTX-0043 |

Recorded beside R29 and R30: three rulings relayed earlier that day (the request optional; a switch under bit 23 that requires it; a seller's allowed classes under bit 34, with no standing request) were each withdrawn by the owner before R29 and specify nothing here. Bit 23, bit 34, `PqzTaxAuth` and the statement are what they were before them.

## 2. Scope

**In (SPECIFIED):** the shared rule block (§3); the route from the confidential balance, `R_TX_TAX`, PQZL (§4, §5);
every layer the change reaches (§6).

**Follow-ups, named and not specified here:**

- **The pool route `R_NOTE_OUT_TAX`** (PQZH, its own pool id beside `poolPsid`). It waits for the Ligero size
  measurement of the research note's §6.7. It takes §3 unchanged: the words, their order, the rule, the configuration,
  the envelope and the known answers ([PTX-0001](#PTX-0001)); PTX-0016 alone is a rule of this route, and a route
  with a group seed states its own.
- **Zether** (`Z_TX_TAX` and the Zether pool): its own spec. It takes §3 unchanged but PTX-0016 (a rule of this route), with family `zether-pool` in
  [PTX-0011](#PTX-0011).
- **PQZH has no form of `R_TX_TAX`** (PLANNED: none). PQZH on value tokens is a backup not offered on chain, and the
  split relation is PQZL only (CTR-PQZ-0038); the taxed entry runs PQZL on every token.
- Other families (Soroban, Solana, NEAR, Algorand, Move, TON, Cosmos): PLANNED, each with its family's PQZ round; none
  has PQZ value tokens built today.

## 3. The shared rule block (SPECIFIED)

### 3.1 Words

<a id="PTX-0001"></a>**PTX-0001 — One block of twelve named public words, in one order, for every taxed-payment
route.** Each route places the block in its statement by that statement's own word rule (PQZL: 32-byte big-endian words,
§4.3; a later route in its own encoding). Names, order and meaning never differ between routes.

| # | Word | Meaning | Range | Written by |
|---|---|---|---|---|
| 0 | `payee` | the seller's UA | a UA id | the call, signed |
| 1 | `taxAccount` | the tax account for `payee` ([PTX-0008](#PTX-0008)) | a UA id | the token's state |
| 2 | `feePayee` | the relayer's UA of the hidden fee leg; 0 = no fee leg | a UA id or 0 | the call, signed |
| 3 | `taxRateLo` | `ρ_lo`, ppm | `≤ 10^6` | the token's state |
| 4 | `taxFloor` | `T_lo`, shielded units | `< 2^64` | the token's state |
| 5 | `taxRateHi` | `ρ_hi`, ppm | `≤ 10^6` | the token's state |
| 6 | `taxCap` | `T_hi`, shielded units | `< 2^64` | the token's state |
| 7 | `minAmt` | floor on `N`, shielded units | `< 2^64` | the token's state ([PTX-0005](#PTX-0005)) |
| 8 | `feeRateLo` | `p_min`, ppm; 0 when `feePayee = 0` | `≤ 10^6` | the token's state |
| 9 | `feeFloor` | `F_min`, shielded units; 0 when `feePayee = 0` | `< 2^64` | the token's state |
| 10 | `payId` | the payment reference's commitment; 0 = none ([PTX-0010](#PTX-0010)) | any | the call, signed |
| 11 | `envHash` | the hash of the envelopes ([PTX-0011](#PTX-0011)) or of the group's sealed reference ([PTX-0016](#PTX-0016)); 0 = none | any | the token, from the call |

"Written by the token's state" means: the caller passes the value it signed and proved against, and the token requires
it to equal the value in force ([PTX-0009](#PTX-0009)); the payer chooses none of them. All amounts are shielded units,
before `shieldScale`. *Tests:* `rule.json` layout row read by both provers and `clientkeys`
(`test/tax.rule.test.js` `blockOrder`); `pqz-stmt` `tax_block_order`: the encoder's block for a layout row whose twelve words are pairwise different equals
the row's 384 bytes, word for word; a mutant encoder that swaps two words turns it red. (Two UA words swapped still
decode, so the order is tested on the encoded bytes and not by a decoder refusal.)

### 3.2 The rule

<a id="PTX-0002"></a>**PTX-0002 — The rule over the integers.** With hidden `N`, `T` and, only when `feePayee ≠ 0`,
`F`, each in `[0, 2^64)`:

```text
(L)  10^6·T + (10^6 − 1) ≥ taxRateLo·N + 10^6·taxFloor        ⟺  T ≥ ⌊taxRateLo·N / 10^6⌋ + taxFloor
(U)  taxRateHi·N + 10^6·taxCap ≥ 10^6·T                       ⟺  T ≤ ⌊(taxRateHi·N + 10^6·taxCap) / 10^6⌋
(M)  N ≥ minAmt
(F)  10^6·F + (10^6 − 1) ≥ feeRateLo·N + 10^6·feeFloor        ⟺  F ≥ ⌊feeRateLo·N / 10^6⌋ + feeFloor      (fee leg only)
```

Rounding is floor in every line, as [CTR-AS-0019](../../contracts/asset-suite.md#CTR-AS-0019) (owner 2026-12-22, Q29).
(L) ⟺ its right side: for integers `x`, `a/10^6 − 1 < x ⟺ x ≥ ⌊a/10^6⌋`.

**(R) The sum is in range:** `N + T + F + fee < 2^64`, with `fee` the public fee word of the statement (§5.3) and
`F = 0` without a fee leg. A builder checks (R) before the balance; the relation needs no row for it, because row 7
proves `N + T + F + fee ≤` the sender's balance, and a balance is `< 2^64`. An `N` has a valid `T` when
`taxRateLo ≤ taxRateHi` and `taxFloor ≤ taxCap`, which the setter enforces ([PTX-0006](#PTX-0006)), **and** (R) holds
at the least `T` of (L): near the top of the range it does not, and such an `N` cannot be paid (the top rows of
[PTX-0013](#PTX-0013)). The rate is on the net: the buyer's balance loses `N + T + F` and the public fees. The public
[`mtxPayWithTax`](../../contracts/asset-suite.md#CTR-AS-0018) takes its rate on the gross (`tax = ⌊value·rate/10^6⌋`,
payee gets `value − tax`); the two entries differ and neither changes. *Tests:* the known answers of
[PTX-0013](#PTX-0013), evaluated by the PQZL prover's witness check, `clientkeys` and every `ua-*`.

<a id="PTX-0003"></a>**PTX-0003 — Tax modes are settings of the four tax words.** The mode is a name in a tax class
([PTX-0006](#PTX-0006)) and in wallets; the proof sees words only, and one relation serves all modes.

| Mode | `taxRateLo` | `taxFloor` | `taxRateHi` | `taxCap` | Enforces |
|---|---|---|---|---|---|
| T1 exact percentage `ρ` | `ρ` | 0 | `ρ` | 0 | `T = ⌊ρ·N / 10^6⌋` |
| T2 hidden within `ρ_min` and `ρ_max` | `ρ_min` | 0 | `ρ_max` | 0 | `⌊ρ_min·N/10^6⌋ ≤ T ≤ ⌊ρ_max·N/10^6⌋` |
| T2 without `ρ_max` | `ρ_min` | 0 | `10^6` | `2^64 − 1` | `T ≥ ⌊ρ_min·N/10^6⌋` |
| T3 hidden above `T_min` | 0 | `T_min` | `10^6` | `2^64 − 1` | `T ≥ T_min` |

With `taxRateHi = 10^6` and `taxCap = 2^64 − 1`, (U) reads `T ≤ N + 2^64 − 1` and holds for every `T < 2^64`. A fixed
public tax amount is not a mode (dropped, owner 2026-12-22). Only T1 enforces a rate class on chain; T2 and T3 enforce
a floor, and the tax account's holder cannot tell from `T` alone which rate was applied above it. *Tests:* one
known-answer group per row of this table, at each bound and one unit outside it.

<a id="PTX-0004"></a>**PTX-0004 — Fee modes.** A payment is one tax mode and one of:

| Mode | Fee leg | Words | The relayer decides on |
|---|---|---|---|
| (a) no relayer fee | none | `feePayee = feeRateLo = feeFloor = 0` | nothing to earn |
| (b) public fixed fee, today's model, unchanged | none | the same; the public `fee` of the route (§5.3) | the public fee, as today |
| (c) hidden, fixed floor | leg `F` to `feePayee` | `feeRateLo = 0`, `feeFloor = F_min` | `F_min` |
| (d) hidden, percentage floor | leg `F` to `feePayee` | `feeRateLo = p_min`, `feeFloor = 0` | `⌊p_min·minAmt / 10^6⌋` |

The public floor a relayer may rely on before relaying is `feeFloor + ⌊feeRateLo·minAmt / 10^6⌋`, from (F) and (M). No
upper bound on `F` (Q20). A payment without a relayer fee carries no fee leg and no ciphertext of 0; that "no hidden
fee" is then public is accepted (Q22). A present leg may encrypt 0 when the floor is 0; wallets send no leg for 0. In
(d) the relayer, once it reads `F`, knows `minAmt ≤ N < 10^6·(F + 1) / p_min` (accepted, Q14); in (c) it learns
nothing about `N`. A token whose floors are both 0 still admits a fee leg. The setter refuses both floors non-zero
([PTX-0007](#PTX-0007)), so the menu is exactly (a) to (d). *Tests:* known answers for (c) and (d) at the floor and one
unit below; `PqzTax.t.sol` `test_noFeeLeg_wordsZero`.

<a id="PTX-0005"></a>**PTX-0005 — `minAmt`: one value per token, set by the holder of bit 23.** **Its purpose:**
a relayer that takes a hidden percentage fee (mode (d)) knows the least it receives,
`⌊p_min·minAmt / 10^6⌋`, without reading the price (R25). It is a floor on the net `N` of every taxed payment of
the token, whatever its class: a word of its own, no field of a tax class and no field of the creation config
(`ConfidentialConfig` is the built one).

- **State:** `uint64 minAmt`, a pending value and its `eta`, in `scaas.regulated` with the storage of PTX-0006; 0
  at creation, 0 = no floor.
- **Setter:** `setConfMinAmt(uint64 minAmt, bytes32 chainUid)`, direct for a holder of bit 23, with a router twin
  at fee 0. `minAmt ≤ maxShielded`, else `ConfTaxTermsInvalid()`. The rule of PTX-0006: a matured pending folds in
  first; a value not above the one in force applies at once and clears the pending; a raise waits
  `eta = now + noticePeriod()`, and a later value not above the one in force cancels it. With feature 23 off the
  setter is refused and the value in force stays, as the classes do; a raise announced before the disable still
  matures at its `eta` and can no longer be cancelled (PTX-0014).
- **View:** `confMinAmt()` returns the value in force, the pending value and its `eta`.
- **At a payment** the call carries `minAmt` as a named field, the buyer's signature and the proof cover it, and
  the token compares it with the value in force: a payment proven against another value is `TaxTermsMismatch()`,
  the refusal of a changed class, and is proven and signed again (PTX-0009). Only the taxed payment reads it.
  Independent of the public fees: CTR-PQZ-0017's bound on them is unchanged.
- **What a change does.** After a raise's notice a payment **built against the new value** is refused only when
  its net is below it. A payment **in flight** was proven against the value it carries and is refused, whatever
  its net, **while that value differs from the value in force at execution** (`TaxTermsMismatch`: a raise from
  100 to 200 refuses an in-flight payment of 500 too); it is then proven and signed again. The check is equality
  with the value in force, not a count of changes: a payment signed at 100 lands again if a raise to 200 was
  followed by a decrease to 100 before it executes, as it is the payment its buyer signed under the terms in
  force. The plain confidential transfer and the
  withdrawals do not read `minAmt`. A decrease lowers the relay
  floor of mode (d) at once; no relayer is paid under a floor it did not see, because a payment in flight was
  proven against the old value and is refused, and the node reads the value in force at send time (PTX-0040).
  Any change, like a change of a class, refuses the payments in flight while it holds (§7.5).
- **Integrator notes.** Under T1 a net below `10^6/ρ` pays a tax of 0 (the row `N = 9` of PTX-0013), so a payment
  split into such pieces pays none; where that matters the holder of bit 23 keeps `minAmt ≥ ⌈10^6/ρ⌉` for the
  lowest rate in force, and raises it when it lowers a rate. A `minAmt` or a floor close to `maxShielded` leaves
  an outsider little or nothing to guess about `N` and `T` ([§7.1](#71-what-each-party-learns)): the token
  refuses no such value, and the SDK's setter call warns before it signs one whose interval against
  `maxShielded` collapses (below).

*Tests:* `PqzTaxConfig.t.sol` `test_minAmt_zeroAtCreation`, `test_minAmt_raise_waits` (the old value in force
until `eta`: a payment of `N` between the two lands before and has no valid proof after; the control at the new
value lands), `test_minAmt_lower_atOnce_clearsPending`, `test_minAmt_maturedPendingFolds`,
`test_minAmt_aboveMaxShielded_refused` (the control at `maxShielded` is set), `test_minAmt_missingRole` (a holder
of bit 33 and of bit 34), `test_minAmt_wrongChainWord`, `test_minAmt_feature23_off_frozen` (the setter refused; a raise announced before the disable matures at its `eta`:
`test_feature23_off_pendingMatures`, PTX-0014),
`test_minAmt_changeLeavesClasses` (the words of every class before and after), `test_configUnchanged` (the encoded
`ConfidentialConfig` of kinds 12 and 13 equals the built encoding: `create_config.json` rows unchanged);
`PqzTax.t.sol` `test_minAmtChanged_refused_nothingMoved` (proved against the old value, landed after a decrease:
`TaxTermsMismatch`, state hash unchanged; the control proved against the value in force lands; a mutant that
compares only the class's words lands it), `test_minAmt_raise_inFlightAboveNew_refused` (a raise from 100 to 200
matures; a payment of `N = 500` proven against 100: `TaxTermsMismatch`, state hash unchanged; the control, the same
`N` proven against 200, lands; a mutant that accepts a carried `minAmt` below the value in force lands the first),
`test_minAmt_restored_inFlightLands` (signed at 100; a raise to 200 matures: `TaxTermsMismatch`; then a decrease
to 100: the same payment lands; a mutant that marks a payment stale on any change since its signing refuses it);
SDK `tax_minAmt_collapse_warns` (`maxShielded = 1,100`, a T1 class of
10 %, `minAmt = 1,000`: the warning is returned before anything is signed; `minAmt = 100`: none); known answers at
`N = minAmt` and `minAmt − 1`.

### 3.3 Configuration and governance

The taxed confidential payment exists on the regulated PQZ kinds 12 `NORMAL_PQZ_REGULATED` and 13
`WRAPPED_PQZ_REGULATED` only: bit 23 `TAX` is valid on kinds 8–13 ([CTR-GOV-0021](../../decisions/CTR-GOV-0021.md)), and
the plain PQZ kinds have no tax configuration and so no taxed entry.

**Reused from the public tax and where this differs.**

| Public tax ([pay-meta-tax](2026-11-05-pay-meta-tax.md), CTR-AS-0018, -0019) | Here |
|---|---|
| Bit 23 `TAX`, its holders, immediate revoke, the chain word on every setter, router twins at fee 0 | reused unchanged |
| An increase after the factory's `noticePeriod()`, a decrease at once; a matured pending folds in first | reused per tax class, generalised to four words ([PTX-0006](#PTX-0006)) |
| One token-wide rate, no tax classes (CTR-AS-0019, O10) | not reused: a set of tax classes, the class named by the buyer in its signed words ([PTX-0006](#PTX-0006), [PTX-0015](#PTX-0015); CTR-AS-0019's Change). The public tax keeps its one rate |
| A payment in flight across a change is refused and signed again (`TaxMismatch`) | reused ([PTX-0009](#PTX-0009)) |
| `TaxRate.ratePpm`: one rate, on the gross, `taxMode` 1 PERCENT or 2 AMOUNT chosen by the payer | not reused: the confidential terms are their own words, on the net, and the payer chooses no mode |
| `taxRecipient`: a SIGNING UA paid in public units | not reused: the confidential tax account is a PQZ key holder, its own word and its own setter ([PTX-0008](#PTX-0008)). The public `taxRecipient` is still set on every token with feature 23 ([PTX-0014](#PTX-0014)) |
| Feature 23 as the switch of the tax, `requireFeature(TAX)` in the pay entry | reused: the taxed entry requires feature 23 ([PTX-0014](#PTX-0014)) |
| `PayMeta` in clear, `entryRef == metaPayId(meta)`, `save` | only the commitment function `metaPayId` is reused ([PTX-0010](#PTX-0010)) |
| `PaymentTaxed` with the tax amount | a new event without amounts (§5.5) |

`mtxPayWithTax` and its state are untouched; a kind 12 or 13 token with feature 23 has both entries.

<a id="PTX-0014"></a>**PTX-0014 — Features: what creation requires, and what a feature that is off does. The taxed
entry never moves a payment without its tax.** A power runs only while its feature is set (`GovernanceUse.use`
reverts `FeatureNotSet(bit)`), and features 23, 33 and 34 cannot be enabled after creation (only 8, 9 and 28 are
enableable), so each is chosen at creation and a disable is final.

| Feature | At creation | Off (never set, or disabled) |
|---|---|---|
| 23 `TAX` | required for the taxed entry. `init`'s rule is unchanged on every kind: `taxRecipient ≠ 0 ⇔ feature 23` (R15), so a token with the confidential tax always names a public `taxRecipient` too, set at creation and updated by `setTaxRecipient` | the taxed entry is refused `FeatureNotSet(23)` as its first check, whatever classes are stored; the class setters, the default-account setter and `setConfMinAmt` are refused; the stored terms stay readable. **A change announced before the disable still matures:** a pending change of a class's words, a pending retirement and a pending `minAmt` raise each take effect at their `eta` as announced, and can no longer be cancelled, because the setter that would cancel one is refused (the pool spec's C6; controller's call 2026-12-22, the owner may override). On this route no payment reads them after the disable; the pool route's taxed step B does. A disable (the admin's, at once, bit 23 is not delay-relaxed) so ends taxed payments on this route for good; it never turns one into an untaxed payment. **This check is the balance route's:** the pool route's taxed step B reads no feature, so that a payer between its two steps keeps a way to pay (the pool spec's rule; its C3) |
| 34 `TAX_ACCOUNT` | optional. Without it the token has the default tax account only | the per-seller setter is refused `FeatureNotSet(34)`. **Never set:** no entry was ever written, so every seller has the default. **Disabled:** entries already set stay in force and can no longer be changed or cleared; the taxed entry does not read feature 34 and keeps writing `taxAccountOf(payee)` into the statement, so the tax is paid as before. An admin clears the entries it does not want before it disables |
| 33 `RELAY_FEE_MIN` | optional. Without it both floors are 0 for good | the floors setter is refused `FeatureNotSet(33)`. The floors in force stay in force, and a pending raise matures at its `eta` as announced; the taxed entry does not read feature 33 and checks a fee leg against the floors in force |

- **The two tax addresses.** The public `taxRecipient` (a SIGNING UA, paid in public units by `mtxPayWithTax`) and
  the default confidential tax account (a holder of a PQZ key of the token's class and scope, PTX-0008) are two
  words with two setters under bit 23. The first is never empty on a token with feature 23. The second cannot be
  set at creation (a PQZ key of the token's scope exists only once the token does), so it starts at 0 and is set by
  the bit 23 holder; it may be the same UA as `taxRecipient` when that UA holds such a key, and need not be. **A
  token that takes taxed confidential payments always has it:** no class can be added while it is 0
  (`ConfTaxTermsInvalid()`), and it cannot be set back to 0 while a class exists (`TaxAccountInvalid(0)`). Until
  then a taxed payment is refused `ConfTaxNotConfigured()`: no class, so nothing to pay under.
- What no feature state can produce: a call of the taxed entry that moves `N` without a proven `T` to the tax account
  in force. The plain confidential transfer exists beside it on every token and pays no tax; that is R2 (no merchant
  flag) and §7.5, not a result of a feature.

*Tests:* `PqzTaxConfig.t.sol` `test_feature23_off_entryRefused` (never set, and disabled after a class was added; each
beside the passing control, state hash unchanged), `test_feature23_off_settersRefused`, **`test_feature23_off_pendingMatures`** (a tightening of class 1, a retirement of
class 2 and a `minAmt` raise are announced, then feature 23 is disabled before their `eta`: every setter that would
cancel one is `FeatureNotSet(23)`; before the `eta` the views give the old words, class 2 live and the old `minAmt`
as in force, after it the new words, class 2 retired and the new `minAmt`; the control without the disable cancels
each by its setter; a mutant whose views stop folding a matured pending once the feature is off turns the three
after-`eta` cases red),
`test_init_taxRecipientRuleUnchanged` (feature 23 without a `taxRecipient`, and the reverse, are
`RegulatedConfigInvalid` on kinds 12 and 13 as on 8 to 11), `test_class_withoutDefaultAccount_refused`,
`test_defaultAccount_zeroWhileClassExists_refused`, `test_noClass_paymentRefused` (`ConfTaxNotConfigured`; the
control after the default and a class are set lands),
`test_feature34_off_mappingFrozen_taxStillPaid` (the payment lands and the mapped account is credited),
`test_feature33_off_floorsFrozen_feeLegChecked` (a fee leg below the frozen floor has no valid proof; the pending
raise matures), `test_features_notEnableable` (23, 33, 34: `FeatureNotEnableable`). Mutant: the entry without its
feature check must turn the first red.

<a id="PTX-0006"></a>**PTX-0006 — Tax classes: a token holds a set of allowed classes under bit 23.** A class is one
row of [PTX-0003](#PTX-0003)'s table: its mode (1 T1, 2 T2, 3 T3) and the four words the mode gives, with a pending
copy of the words and its `eta`, and a retirement time (0 = live). Its id is `uint8 taxClass`, 1 to
`MAX_TAX_CLASSES = 16`; 0 is never a class. A token is created with no class, and the taxed entry refuses while it has
no live class (`ConfTaxNotConfigured()`). **Storage home** of PTX-0006 to PTX-0008: the regulated
namespace `scaas.regulated` (`RegulatedStorage`), appended after its last field `listFlags` (+7) in this order: the
classes (a mapping id → class, and the bitmap of used ids), `minAmt` in force with its pending value and `eta` (PTX-0005), the fee floors in force with the pending pair and `eta`,
the default tax account, the mapping seller → account. It is the namespace kinds 10 and 11
share, so the Zether spec reads the same slots; nothing existing moves, and the layout pins of `test/v2/layout/` name
each slot.

- **Setting a class:** `setConfTaxClass`, direct for a holder of bit 23, with a router twin. Named parameters:
  `taxClass`, the mode, `rateMinPpm`, `rateMaxPpm`, `capped` (T2 only: whether `ρ_max` applies), `floor` (T3 only), the
  chain word. A parameter the mode does not use must be 0 or false; rates `≤ 10^6`; `rateMinPpm ≤ rateMaxPpm` when
  capped; `floor < 2^64` and `≤ maxShielded`; the mode 1 to 3; else `ConfTaxTermsInvalid()`. The token derives the
  four words by the table of PTX-0003, so no setting outside that table is reachable.
- **Adding** (an id never used) applies at once: a new class binds no payer, because a payment carries only the class
  its buyer signed ([PTX-0015](#PTX-0015)). The first class needs a
  default tax account (PTX-0008). An id above 16 is `ConfTaxClassUnknown(taxClass)`. **The bound:** 16 ids for the
  life of the token, used or retired; it keeps the one view and every wallet's class list bounded, and a rate change
  is a change of a class, not a new id.
- **Changing** a live class, the rule of CTR-AS-0019 per class: a matured pending folds in first; a change is a
  *relaxation* when `taxRateLo`, `taxFloor` do not rise and `taxRateHi`, `taxCap` do not fall, whatever the mode; a
  relaxation applies at once and clears the pending; every other change waits `eta = now + noticePeriod()` (the
  factory's; 0 possible on a test chain, shown and never promised), and a later relaxation relative to the words in
  force cancels it.
- **Retiring:** `retireConfTaxClass(taxClass, chainUid)`, bit 23, with a router twin. It takes effect after the notice
  period, because a class that disappears can only raise what the buyers of its sellers pay; until then the class is
  live, and `setConfTaxClass` on it cancels the retirement. Once retired an id is retired for good and is never given
  to another class (`ConfTaxClassRetired(taxClass)` on every later use), so a signed payment that names an id never
  comes to mean other terms than the authority gave that id.
- **A payment against a class that changed or was retired** is refused by name with nothing moved
  ([PTX-0009](#PTX-0009)).
- **Views:** `confTaxClasses()` returns, for every used id, the id, mode, words in force, pending words, `eta` and
  retirement time; `confTaxClass(taxClass)` one of them; `liveTaxClassCount()`. **One fold, one boundary:** the
  words a payment is compared with, the words these views give as in force and the words a wallet's mapping and a
  node's simulation read are one fold of the matured pending values at the block's time; a class is live while
  `block.timestamp` is below its retirement time, or none is set, and retired from that time on, for the entry,
  the views, the SDK and the node alike.

*Tests:* `PqzTaxConfig.t.sol` `test_class_modeTable` (each mode's words), `test_class_unusedParam_refused`,
`test_class_add_atOnce`, `test_class_seventeenth_refused`, `test_class_tighten_waits`,
`test_class_relax_atOnce_clearsPending`, `test_class_maturedPendingFolds`, `test_class_retire_waitsNotice` (live
until `eta`, retired after; a payment before lands, after is refused), `test_class_retire_cancelledBySet`,
`test_class_retiredIdNeverReused`, `test_class_changeOneLeavesOthers` (the words of class 2 after a change of
class 1), `test_class_missingRole`, `test_class_wrongChainWord`.

<a id="PTX-0007"></a>**PTX-0007 — The fee floors, under bit 33 `RELAY_FEE_MIN`.** State: `feeRateLo`, `feeFloor`, a
pending pair and `eta`; both 0 at creation. One setter, direct for a holder of bit 33, with a router twin; named
parameters `feeRatePpm`, `feeFloor`, the chain word; `feeRatePpm ≤ 10^6`, `feeFloor < 2^64` and `≤ maxShielded`, not
both non-zero; else `FeeFloorInvalid()`. A raise of either waits the notice period; a change that raises neither
applies at once and clears the pending (the rule of PTX-0006). One view. With `minAmt = 0` a percentage floor
guarantees a relayer nothing before relaying; that is the choice of the holder of bit 23 (PTX-0005) and no refusal. The bit:
[CTR-GOV-0035](../../decisions/CTR-GOV-0035.md). *Tests:* `PqzTaxConfig.t.sol` `test_feeFloor_raise_waits`,
`test_feeFloor_lower_atOnce`, `test_feeFloor_bothNonZero_refused`, `test_feeFloor_missingRole`,
`test_feeFloor_bit23HolderRefused`.

<a id="PTX-0008"></a>**PTX-0008 — The tax account: a default and a mapping per seller.** `taxAccountOf(seller)` is the
seller's entry when set, else the token's default.

- **The default** is set by a holder of bit 23, at once (as `setTaxRecipient`), by its own setter and router twin. It
  is 0 at creation and may be 0 only while the token has no class: adding a class with no default is
  `ConfTaxTermsInvalid()`, and setting it to 0 while a class exists is `TaxAccountInvalid(0)`. Its relation to the
  public `taxRecipient`: [PTX-0014](#PTX-0014).
- **A seller's entry** is set by a holder of bit 34 `TAX_ACCOUNT` (R21;
  [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md)), at once, by its own setter and router twin with the named
  parameters seller UA, account UA, chain word. An account of 0 returns the seller to the default. No delay: an entry
  can only point tax at another valid account, and it is set back at once. A holder of bit 23 cannot map, and a
  holder of bit 34 sets neither a class nor the default.
- **Bit 34 and its grant words.** A power with no scalar and no scope, contract-only (an `msig` UA counts,
  CTR-AS-0020; replaced by [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md), SPECIFIED: any holder, narrowed by the token's holder level, and the mask mechanics of this bullet, `MSIG_HOLDER_BITS` and
  `_contractOnlyBits()`, describe the built check until that is built), valid on kinds 12 and 13 with this spec and 10 and 11 with the Zether spec, chosen at creation and
  not enableable later (PTX-0014). **How an `msig` UA counts, without moving a shared mask.** The built grant
  check lets a derived id hold a contract-only bit only when the bit is in `GovernanceBits.REGULATED_ROLES`
  (5, 6, 7, 10, 21) and the id is an `msig`. That constant is also what the regulated kinds 8 to 13 add to their
  role mask and their contract-only mask (`REG_ROLES`, `REG_CONTRACT_ONLY`), so bit 34 is **not** added to it: it
  would become a role of kinds 8 and 9. Instead the `msig` clause of the grant check reads a constant of its own,
  `MSIG_HOLDER_BITS = REGULATED_ROLES | (1 << TAX_ACCOUNT)`, and kinds 12 and 13 add bit 34 in their own
  `_validBits()`, `_roleBits()` and `_contractOnlyBits()`. On every other kind bit 34 is no role and a grant stops
  at `NoSuchRole(34)`, which the check reaches before that clause; `REGULATED_ROLES` and the three masks of every
  other kind keep their built values. `GovernanceLib` is used by every governed kind, so their bytecode moves by
  this one constant: size and gas pins move old → new in the commit, behaviour does not. The setter calls
  `use(34, holder, 0)`. A whole-shape holder passes. A limited
  grant takes the words of a scalarless bit and no other (the built `_words`): `validUntil`, `maxUses` (each change
  one use, the grantor's too) and `delegable`, which needs a `maxUses`; `min`, `max`, `total`, `perWindow`,
  `window` and a non-zero `scope` are refused at the grant (`GrantWordRefused(34, …)`). So a limited holder maps
  any seller, as often as its `maxUses` allows before `validUntil`; a holder limited to one seller is not offered
  (ruled, R21: no scope). The revoke is at once. **Bit 21 `MODERATE` is not used**: it is a scalar bit of the
  seizure class (`_scalarBits()` of the regulated kinds) with no body yet, a wrap refuses an underlying token that
  carries it (CTR-GOV-0005), and a mapping moves no amount.
- **A wrap does not refuse an underlying token that carries bit 34.** CTR-GOV-0005 refuses `FORCE` and `MODERATE`
  because their holder can move the wrapper's own balance out of it. A holder of bit 34 moves no balance: it
  changes where the tax of later taxed payments to one seller is credited, never the seller's `N`, and a wrapper
  holds a public balance, which no taxed confidential payment credits. The wrap's leg check stays as built.
- **A valid account**, checked at set time for both setters, else `TaxAccountInvalid(ua)`: a UA holding a current PQZ
  key of the token's key class and scope (on an opening token its scoped record, which carries the opening KEM key,
  CTR-UA-0043); not the token's `auditorUA`; not a pool, the sink or the token; for a seller's entry, not that seller;
  eligible under the token's rules `R` (an account that is not answers `NotEligible(ua, 0)`, the eligibility rule's own
  name, not `TaxAccountInvalid`) and not frozen (`Frozen(ua)`), as `setTaxRecipient` checks its recipient.
- **After set time the setters re-validate nothing; each payment checks the account it pays.** At every payment the
  tax account takes the fee-leg seat ([PTX-0033](#PTX-0033) step 1), as the public tax reads its recipient at each
  payment: an account frozen, denied or no longer eligible after it was set refuses every
  payment to the sellers mapped to it (`FeeRecipientFrozen(ua)`, `Denied(ua)`, `NotEligible(ua, 0)`; never
  `NotAllowed`: `ALLOWLIST` is invalid on kinds 10 to 13, CTR-GOV-0017),
  and one named `auditorUA` later refuses every such payment with the auditor on `AuditorAsParty` ([PTX-0033](#PTX-0033)
  step 3; with it off no auditor copy exists and the payment lands), until the entry or the default is changed: fail
  closed, before any signature or proof work, and visible only as those refusals. The auditor's setter does not look
  at the mapping.
- Every account is the token's own: tokens share no mapping, default or key scope.
- At a payment the tax account's key is read at its current version; a rotation between proof and landing fails the
  statement's key check, as for any recipient.
- **What the mapping changes for privacy:** nothing while the seller is public. Each tax credit sits in the entry
  that names the seller, so attribution is the same with an own account, a shared one or the default.

*Tests:* `PqzTaxConfig.t.sol` `test_taxAccount_defaultWhenUnset`, `test_taxAccount_entryWins`,
`test_taxAccount_zeroReturnsToDefault`, `test_taxAccount_invalid` (no PQZ key, the auditor, the seller itself, a pool,
the token, a frozen account, an account not eligible under `R`: one case each), `test_taxAccount_bit34Only` (a holder of bit 21, of bit 23 and of bit 33, and an EOA holder of bit 34, cannot
map; a contract and an `msig` UA holding bit 34 can), **`test_bit34_msigGrant`** (kinds 12 and 13: a grant of bit
34 to an `msig` UA is made and that holder maps a seller; to a single-key UA and to an EOA it is
`RoleNotContract(34, account)` (with [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md): granted at holder level 0, refused at levels 1 and 2); a mutant whose `msig` clause reads `REGULATED_ROLES` refuses the `msig` grant and
turns the first case red), **`test_masks_unchanged_otherKinds`** (`_validBits()`, `_roleBits()` and
`_contractOnlyBits()` of kinds 8 to 11 and of every kind that is not regulated equal the built values; a grant of
bit 34 there is `NoSuchRole(34)`; an `msig` grant of each of bits 5, 6, 7, 10 and 21 on kinds 8 to 13 passes as
built; a mutant that adds bit 34 to `REGULATED_ROLES` changes the masks of kinds 8 to 11 and turns it red; the
Zether spec moves the rows of kinds 10 and 11 when it adds the bit there), `test_taxAccount_bit34CannotSetClassOrDefault`,
`test_taxAccount_limitedGrant_maxUses` (a grant of two uses: the third change is refused as exhausted; the
control with three uses lands it), `test_taxAccount_limitedGrant_validUntil`, `test_taxAccount_grantWords_refused`
(a grant of bit 34 with `min`, `total`, `perWindow` or a non-zero `scope`, one case each: `GrantWordRefused(34, …)`
with that word's index; the control with `validUntil` and `maxUses` alone is granted and maps two different
sellers), `test_bit34_kinds` (`FeatureInvalidForKind(34)` on a kind outside 10 to 13), `test_bit21_unchanged`
(the masks, the scalar bits and the grant words of bit 21 on kinds 8 to 13 equal the built ones: the built
governance tests of bit 21 run unchanged), `GovLeg.t.sol` `test_wrap_underlyingWithBit34_accepted` (the control:
the same underlying with bit 21 is `UnderlyingInvalid`), `test_taxAccount_auditorNamedLater_paymentRefused`, the later-frozen, later-denied and
later-ineligible account (`PqzTax.t.sol` `test_creditSeats`, PTX-0033),
`test_taxAccount_keyRotated_oldProofRefused` (the account's key rotated between proof and landing: the proof fails,
nothing moves; the control lands).

<a id="PTX-0009"></a>**PTX-0009 — A payment made against a class, account or floor no longer in force is refused,
with nothing moved.** The call carries `taxClass`, `taxAccount`, the four tax words, `minAmt` and the two fee words
as named parameters; the buyer's signature covers all of them and the proof covers the words. Before any signature or
proof work the token compares each with its state: a `taxClass` never added is `ConfTaxClassUnknown(taxClass)`; a
retired one is `ConfTaxClassRetired(taxClass)`; `taxAccount ≠ taxAccountOf(payee)` is
`TaxAccountMismatch(expected, got)`; a tax word that differs from the words in force of that class, or a `minAmt`
that differs, is `TaxTermsMismatch()`; with a fee leg, a fee word that differs is `FeeFloorMismatch()`. There is no
grace window: a payment is refused while a word it carries differs from the one in force at execution, a value
restored before it executes lands it again (PTX-0005), and otherwise the buyer reads the class, proves and signs
again; after a retirement it names a live class. Consequences, both accepted with R7: a holder of bit 34 that changes an entry often makes payments
to that seller fail until its role is revoked; ciphertexts already credited stay with the old account. *Tests:*
`PqzTax.t.sol` `test_mappingChanged_refused_nothingMoved` (state hash before and after), `test_classChanged_refused`,
`test_classRetired_refused`, `test_classUnknown_refused`, `test_wordsOfAnotherClass_refused` (class 1 named with the
words of class 2: `TaxTermsMismatch`), `test_feeFloorChanged_refused_onlyWithFeeLeg`,
`test_pendingMatures_oldProofRefused`; each beside its passing control.

<a id="PTX-0015"></a>**PTX-0015 — The buyer names the class in its own signed words; the contract never sees or
checks a seller's request. The class follows the goods, so it comes from the seller's invoice, off chain** (ruled,
R29; it replaces the seller's signed request `PqzTaxRequest`, which is removed from every on-chain layer).

- **On chain.** The call names `taxClass`, a word of `PqzTaxAuth` (PTX-0032), and the entry checks that the class
  is live and that the tax meets its words ([PTX-0009](#PTX-0009), the relation). Nothing else selects the class:
  the entry takes no request and no seller signature, has no request typehash, purpose or refusal, and stores
  nothing of one. The payment lands in the class the buyer signed, which is written into its blob record and
  its event (PTX-0034). A relayer can change nothing of it: `taxClass` is under the buyer's signature. **Who can
  land it:** the direct form, anyone who holds the signed payment and, on an `OFFCHAIN` token, its verdict; the
  enveloped form, anyone when its envelope was signed unbound, and **only the relayer it names when the envelope
  signer set `MODE_RESTRICT_RELAYER`**: every other sender is `MetaTxUnauthorizedRelayer`, the built envelope
  check, which applies to every PQZ op. That binding is the envelope signer's own signed choice and nobody else
  can remove it; no seller's request stands in the way in either form.
- **The invoice is the QR `pay-request`** ([CLI-QR-0002](../../decisions/CLI-QR-0002.md),
  [QR §3.2](2026-11-28-qr-payloads.md#taxed-request); the same canonical bytes travel as PqChat's payment
  request). No new format: a `pay-request` with `payment = amount-hidden` on a token with a live tax class (kinds 12
  and 13 here; kinds 10 and 11 with the Zether spec, which cites this rule: the format names no kind) already
  names the chain, the `token` and the seller's UA `to`, may name the `payer`, and carries the price as `amount`.
  For a taxed payment it also carries:

  | Invoice content | `pay-request` field | Note |
  |---|---|---|
  | the price | `amount`, existing; optional beside a rate or beside no tax field, required beside `tax_amount` | the net `N` in the token's public base units, `N × shieldScale`. Which price a build uses, and where a value that is no multiple of `shieldScale` is refused: below |
  | the tax, as a rate | `tax_rate_ppm` (`uint`, 0 to 1,000,000; 1,000,000 = 100 %, the unit of `setTaxRate`) | added to the format |
  | or the tax, as an amount | `tax_amount` (`u256`, in the unit and form of `amount`: public base units, `T × shieldScale`) | added to the format; needs `amount` |
  | `payNo` with its salt | `meta`, existing (`salt`, `pay_no`, `save = false`, `schema = 0`, an empty `body`), now allowed on this path | the one reference form; the wallet computes `payId = metaPayId(meta)` ([PTX-0010](#PTX-0010)). A `meta` whose `salt` is zero is `QrMalformed` on this path: the signed digest fills an absent `meta` with zeros, so only a non-zero salt tells a reference from none |
  | the expiry | `valid_until`, existing, now allowed on this path | optional. Absent: the invoice does not expire. Present and zero is `QrMalformed`: the signed digest fills an absent `valid_until` with zero, so only a non-zero value tells an expiry from none. The wallet refuses an invoice once its clock is past the value (`now > valid_until`: `QrExpired`; [QR §3.2](2026-11-28-qr-payloads.md#taxed-request)) |

  The two tax fields are optional and at most one is present (both: `QrMalformed`). **The invoice names no class
  id** (R30): a class id is the token's own number, and the seller states what its customer knows, a rate or an
  amount. The class id stays on chain, in the buyer's signed words. **Which requests are paid by the taxed
  entry** (controller's call, the owner may override)**:** a request with either tax field is a taxed one. A
  request with **neither** does not say whether tax is due, and on such a token people also pay each other
  without tax, so the wallet does not decide silently (below). On a token without a live tax class, a request
  that carries a tax field or `meta` is refused (`QrFieldUnknown`) and nothing is built.
- **Which price a taxed build uses** (controller's call, the owner may override; QR §3's payer's choice). The
  price is the payer's confirmed choice `N`, never a value the wallet takes silently.
  - *A rate, or no tax field, with `amount`:* `amount` is the payee's suggestion, as on every amount-hidden
    request: the default, which the person may edit. A rate's class does not depend on the price, so the mapping
    stays; the tax is computed anew from the class's rate for the price chosen, and the review is shown and
    confirmed again before anything is signed.
  - *A rate, or no tax field, without `amount`:* the person enters the price; the SDK call takes it as a
    required argument, as with no invoice. Zero is never put in its place.
  - *`tax_amount`:* the stated tax belongs to the stated price, so the price cannot be edited: the build uses
    the invoice's `amount` and `tax_amount`, or nothing. Another price is `QrAmountNotAllowed`, the QR format's
    name for an amount the request does not allow, before anything is proven or signed; the buyer asks for a
    new invoice.
  - *The scale* (QR §3's payer's choice; the one exception is stated in
    [QR §3.2](2026-11-28-qr-payloads.md#taxed-request)). `QrAmountNotScaled` is a refusal of the price a build
    would use, which is a whole number of shielded units. Beside a rate, or beside no tax field, an `amount` that
    is no multiple of `shieldScale` is still a suggestion: it stays visible, verifiable and editable, and the
    person chooses a scaled price. Beside `tax_amount` nothing can be chosen, so an invoice whose `amount` or
    `tax_amount` is no multiple of `shieldScale` is `QrAmountNotScaled` and nothing is built.

  An edit leaves the invoice and its signature as issued (QR §3). The seller sees the price paid when it opens
  the credit and flags a difference (below).
- **The wallet maps the invoice to a live class of the token**, from the classes' words in force in the build
  read ([PTX-0043](#PTX-0043)):
  - *`tax_rate_ppm`:* the live classes whose words in force are exactly that rate (`taxRateLo = taxRateHi =` the
    value, no floor, no cap): a T1 class at that rate. The words decide; the mode is a name (PTX-0003).
  - *`tax_amount`:* with `N` and `T` the two amounts in shielded units, every live class whose rule admits
    `(N, T)` (PTX-0002's bound rows under that class's words): a T2 or T3 class whose bounds hold it, and a T1
    class only when `T` is its exact tax of `N`. The payment then carries that `T`.
  - *Neither field:* the wallet says that the request states no tax, and the person chooses a live class or an
    untaxed confidential payment (the plain confidential transfer, which carries no `payId`). With one live
    class that class is offered first and is still to be confirmed; nothing is preselected as agreed. A wallet
    run without a person, an SDK call, takes the choice as a named argument, a live class or untaxed, else
    `TAX_CLASS_REQUIRED`.

  **The tie rule, plainly: the wallet never chooses among classes.** One match: it is used. Several: the person
  chooses, each shown with its id, mode and rate or bounds; nothing orders them, not the lowest rate, not the
  lowest id. None: `TAX_NO_MATCHING_CLASS`, before anything is proven, encrypted or signed. Through the SDK,
  where no person is asked: several matches and no class named by the caller is `TAX_CLASS_REQUIRED`, and a
  class named by the caller that is not among the matches is `TAX_NO_MATCHING_CLASS`. With no invoice the person
  picks from the token's live classes (`confTaxClasses()`); a class that is not live is `TAX_CLASS_NOT_LIVE`.
  **The order of the three names:** first, a class named by the caller that is not live in the build read, never
  added or retired, is `TAX_CLASS_NOT_LIVE`; then, for a request with a tax field, no match, or a live class
  named that is not a match, is `TAX_NO_MATCHING_CLASS`; then `TAX_CLASS_REQUIRED` when a choice is still open:
  several matches and none named, or a request with neither tax field (or no invoice) and no choice named, with
  one live class as with several.
- **A class whose rate changed after the invoice was made no longer matches.** The match is against the words
  in force at the build read, never against a pending value or a cached one: the payment is refused
  `TAX_NO_MATCHING_CLASS` and the seller sends a new invoice. A change between the build and the landing is
  PTX-0009's refusal.
- **The seller's signature on the invoice is an option**, the `pay-request`'s own: by `to`, under the off-chain
  purpose `scaas.ua.purpose.pay-request.v1` in a domain with no `verifyingContract`, outside every contract's
  purpose list, signed through `ua-rs`'s checked call of the QR spec and never by a caller's digest. No contract
  accepts it and nothing of it is sent to a relayer, a node or the verifier service. **Signed:** the buyer's
  wallet verifies it as QR §3.2 states for every signer class and refuses the invoice if it is wrong
  (`QrSignatureInvalid`: nothing is built). **The digest covers every field the wallet uses:** the chain, the
  `token`, `to`, the path, whether `amount` is present and its value, `meta`'s `salt` and `pay_no` (taken from
  `meta` on this path as on the public one, so a changed salt, which is a changed `payId`, fails the
  signature), `valid_until` (absent or non-zero, never a present zero, so the digest tells the two apart), the tax field that is present with its value, that the other is absent, and
  `payer`. The wallet uses no field of a signed invoice that the digest leaves out. **Unsigned,** or signed by a signer the wallet cannot check: the
  wallet says the invoice is unsigned, QR §9's Caution, and the buyer may go on.
- **Before it signs** the wallet shows the price, the tax, the class it mapped with its mode and bounds, the
  fee, and whether the invoice is signed; the tax is computed from the class's words in force (PTX-0002), or is
  the invoice's `tax_amount`.
- **The seller** compares the landed payment with its invoice **before it delivers**: the reference, the amount
  and the tax terms. An invoice names no class, so there is no class id to compare with: the question is whether
  the class the payment landed in (`taxClass`, the blob record, PTX-0034) **matches the invoice under the words
  of the landing**.
  - *The reference:* `payNo` (the envelope or the sealed reference, or `payNo` and the salt checked against
    `payId`).
  - *The amount:* the `N` it opens, against the invoice's `amount` when it states one.
  - *The words of the landing* are the four tax words the payment's call carried: the entry refused the call
    unless they equalled the words in force of `taxClass` at execution (PTX-0009). **Their source is the landed
    call:** its calldata or, under `LOG`, the logged header (the sources of PTX-0034's rebuild), found through
    the payment's `ConfidentialPaymentTaxed` event. They are not kept in state: `confTaxClass(taxClass)` gives
    the words in force at the read, which a later change, also one later in the landing's block, has replaced.
    A seller that has state only is told the class id and that the terms of the landing were not read; nothing
    is reported as matching from the words in force at the read.
    **Changed (owner 2026-12-27; BUILT with the payment-from-state round, UNAUDITED ([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md))):** the words of the landing stay in state by version,
    the payment records its versions, and the reader and the match take them from there
    ([PFS-0011](2026-12-27-payment-from-state.md#PFS-0011),
    [PFS-0012](2026-12-27-payment-from-state.md#PFS-0012)); the reader finds the payment from the payee's pending slots,
    the event only an aid ([PFS-0005](2026-12-27-payment-from-state.md#PFS-0005)).
  - *The match,* the mapping rule above applied to that one class and those words: a rate invoice matches when
    the words are exactly the rate `tax_rate_ppm`; an amount invoice matches when the opened `N` is the
    invoice's price and the words admit `(N, T)` for the invoice's `T`. A request with neither field states no
    tax: the class and its words are shown and nothing is compared.
  - *What the seller knows of the tax paid,* reported apart from the match. **Exact** under words of an exact
    rate, on every token class: the proof gives `T = ⌊ρ·N / 10^6⌋` for the `N` it opened. **Opened** on an
    opening token, where the payee reads `T` (§7.1). **A bound only** under T2 or T3 words on every token
    without the opening (`S = 0`: a registry-key token, and an own-key `OFFCHAIN` token without the opening,
    PTX-0022): the seller cannot open the tax leg, and knows that `T` lies within the class's bounds for its `N`,
    not that it is the invoice's `tax_amount`. A seller that must know the exact tax there states a rate, or
    asks the buyer for a disclosure of the tax leg (CTR-PQZ-0014).

  A payment that does not match, is short, or is under an unknown reference is the seller's to refuse, refund
  or complete, as with any unsolicited payment. The seller's wallet shows each result beside the invoice's
  value (§6.5).
- **Accepted** (owner 2026-12-22, R29; §7.5). A buyer can land a payment under a lower class than the goods call
  for: the token enforces the rate of the class named and knows nothing of the goods. It is public: `taxClass`
  is in the payment's record and event. The seller refuses delivery. Seller and buyer together can still agree
  on a false class, which a seller's signature checked on chain would not prevent either.
- **What the token does not promise.** The amount is hidden from it, so it cannot tell that an order was paid in
  full, nor that it was paid only once: two payments of any `N ≥ minAmt` under one `payId` both land. **The
  wallet warns before it pays a `payId` it has already paid**, from its own record of its payments (its sent
  entries, which it recovers from state and its seed); it adds no storage on chain, and the buyer may go on (an
  instalment repeats a `payId`, PTX-0010). What warns, which operations the warning names and the caller hands
  back, and what the `submit` compares so that two payments prepared on one reference are not both sent
  unwarned: [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010), point 8 (BUILT, UNAUDITED).
- **Integrator note: a taxed seller always fills one of the two tax fields.** A request with neither leaves the
  choice, untaxed included, to the buyer.
- **Integrator note: an order with goods of several classes** is paid as one payment per class, or under a T2
  class whose range covers their rates, where the tax account learns only that the tax lies in the range.

*Tests:* `PqzTax.t.sol`, classes 1 = T1 8 % and 2 = T1 10 %, `N = 1,000`: **`test_class_buyerNames_lands`** (class
1 lands with `T = 80` and class 2 with `T = 100`, with one live class and with two; the record's and the event's
`taxClass` are the class named; the controls of PTX-0009 refuse an unknown, a retired and a mis-worded class),
**`test_class_relayerCannotChange`** (its own fixture: classes 1 and 4 live with identical words, T1 8 %, so the
statement and the proof are the same under either id. The call names class 4 where the buyer signed class 1,
nothing else is changed and the buyer's signature is kept: `AuthRejected`, state hash unchanged, on the direct
form and on the enveloped form, where the envelope signer signs the outer struct anew over the changed arguments,
so that the outer check passes and the inner one refuses; the control that names class 1 lands; a mutant
`PqzTaxAuth` without `taxClass` lands the payment in class 4 and turns both red. A changed argument under an
unchanged outer signature is another case, `test_outerStruct_bound`, PTX-0030), **`test_boundRelayer_onlyItLands`**
(the enveloped form signed with `MODE_RESTRICT_RELAYER` for relayer A: B sends the same bytes and verdict and is
`MetaTxUnauthorizedRelayer`, state hash unchanged; A lands it; the control signed unbound is landed by B; a
mutant that ignores the mode bit lets B land the bound one), **`test_entry_takesNoRequest`** (the `selector_audit` row of both forms
of the entry: no parameter of a request struct and no second `UASig` beside the buyer's and the envelope
signer's; the kinds' ABI holds no error `TaxRequestRequired`, `TaxRequestMismatch`, `TaxRequestExpired` or
`TaxClassMismatch` and no `PqzTaxRequest` typehash; a mutant entry that keeps the parameter turns it red).
`ua-rs` / SDK **`tax_invoice`** (one `pay-request` per case, each beside the valid signed control, a signed invoice with a non-zero salt (a row of `pay_request.json`), which fills
the price and `payId` and builds: a signature that does not verify, and one by another UA than `to`:
`QrSignatureInvalid`, the prover and the signer called 0 times; a signed invoice whose `tax_rate_ppm` was
changed, or replaced by a `tax_amount`, or whose `meta.salt` alone, or `amount` alone, was changed after signing,
one case each, with the info part and its `digest` field rebuilt for the changed fields, the original
signature bytes kept and their parts framed anew, each part's `info` being the hash of the rebuilt info part
(QR §5.2 (2); with the old `info` the parts are foreign and the import never reaches the signature check):
`QrSignatureInvalid`; the same edits with the old `digest` left in place stop earlier, at
`QrDigestMismatch`, tested apart; a `meta` with a zero salt: `QrMalformed`; the mutant, the message's salt taken as zero off the public path: in the verifier alone it
refuses the valid control, whose signature in `pay_request.json` is over the non-zero salt, and turns that row
red; in the signer and the verifier together it accepts the changed salt and turns the salt-only case red; unsigned: the result carries the
unsigned Caution and the payment is built only after the caller confirms; the expiry, on a fixed clock: `valid_until = now` builds,
`now − 1` is `QrExpired`, no `valid_until` builds, and a present zero is `QrMalformed` (a mutant that reads a
present zero as no expiry builds it: red; one that refuses at `now ≥ valid_until` turns the first red); `meta` given:
the block word `payId` equals `metaPayId(meta)`; the scale, at `shieldScale = 10,000`: a `tax_amount` invoice
whose `amount` is 70,001, and one whose `tax_amount` is 5,601 beside a scaled `amount`, are each
`QrAmountNotScaled`, the prover and the signer called 0 times; a signed rate invoice whose `amount` is 70,001
verifies, shows the suggestion and builds at a choice of 70,000, and the choice of 70,001 is
`QrAmountNotScaled` (mutants: one that refuses the unscaled suggestion of the rate invoice at import, and one
that rounds the amount invoice's values down and builds, each turns its case red); a tax field on a token with no live class: `QrFieldUnknown`; mutants: a wallet that
builds from an invoice whose signature failed, and one that shows a failed signature as unsigned, each turns
its case red), **`tax_invoice_class_match`** (the mapping, each case beside its control, the prover and the
signer called 0 times on every refusal. *A rate:* classes 1 = T1 8 % and 2 = T1 10 %, `tax_rate_ppm = 80,000`:
class 1 is used and `T = 80` for `N = 1,000`; `100,000`: class 2; `90,000`, a rate no class has:
`TAX_NO_MATCHING_CLASS`; a T2 class of 5 % to 9 % beside them is no match for `80,000`. *An amount inside a T2
range:* a T2 class 3 of 5 % to 9 % alone, `N = 1,000`, `tax_amount` worth `T = 70`: class 3 is used and the
payment carries `T = 70`; `T = 95`, above the range: `TAX_NO_MATCHING_CLASS`. *An amount two classes admit:*
classes 1, 2 and 3 live, `T = 80`: 1 and 3 match, the result lists both with mode and rate and builds nothing until one is
named (`TAX_CLASS_REQUIRED` through the SDK); naming class 1, and naming class 3, each builds in that class;
naming class 2, live and no match, is `TAX_NO_MATCHING_CLASS`; naming class 5, never added, and naming a
retired class, is `TAX_CLASS_NOT_LIVE` each (the order of the three names; a mutant that matches before it
checks that the class is live answers `TAX_NO_MATCHING_CLASS` and turns the two red). *T1 only at its exact tax:* classes 1 and 2, `T = 81`:
`TAX_NO_MATCHING_CLASS`. *Both fields present:* `QrMalformed`. *Neither:* with one live class and with two, the result
says the request states no tax, offers the live classes (the only one first) and the untaxed payment, and builds
nothing: `TAX_CLASS_REQUIRED` through the SDK; with a class given as the argument it builds the taxed payment in
it, with untaxed given it builds the plain confidential transfer; a mutant that takes the only live class
unasked, and one that pays untaxed unasked, each turns its case red. *A changed rate:* an invoice of `80,000` made while class 1 was 8 %, read after class 1
became 7 %: `TAX_NO_MATCHING_CLASS`; with the change pending and not yet in force it still builds in class 1;
the control, a new invoice of `70,000`, builds. Mutants, each turning its case red: a wallet that takes the
first match, one that takes the lowest rate, one that matches a rate against a T2 range, one that matches
against a pending or a cached rate, and one that accepts a T1 class for an inexact amount), **`tax_invoice_price`** (each case beside its control.
A rate invoice of `80,000` with `amount` worth `N = 1,000`: built at 1,000 with `T = 80`; the price edited to
900: the same class, `T = 72`, built only after a second confirmation, and the invoice's signature still
verifies. A rate invoice without `amount`: built at the caller's price. A `tax_amount` invoice worth `T = 80`
for `N = 1,000` with the price given as 900: `QrAmountNotAllowed`, the prover and the signer called 0 times;
the control at 1,000 builds. `tax_amount` without `amount`: `QrMalformed`. Mutants, each turning its case red:
a builder that keeps `T = 80` after the edit to 900, which has no valid proof under 8 %, and one that builds
the amount invoice at 900), **`tax_invoice_nothing_onchain`** (the built
calldata, the node job and the verifier request of a payment made from a signed invoice hold no byte of the
invoice's signature and nothing of the `pay-request` but the payee, the token, `payId` and the class the wallet mapped),
`tax_seller_match` (§6.5), `tax_warns_paid_payId` (a second payment under a `payId` the wallet's own record
holds: the warning is returned before anything is signed, and the payment is built only after the caller
confirms; a first payment gives none). QR: the `pay_request.json` rows of the taxed invoice (QR §3.2).

### 3.4 The payment reference

<a id="PTX-0010"></a>**PTX-0010 — `payId`: optional, a commitment, never a clear `payNo`.**
`payId = metaPayId(PayMeta)` as the public pay entries compute it
([CTR-MTX-0026](../../decisions/CTR-MTX-0026.md): `keccak256("scaas.pay.meta.v3" ‖ salt ‖ keccak256(abi.encode(payNo,
save, schema, body)))`), with a fresh 32-byte salt and `save = false` (a saved record would publish `payNo`). The word
is 0 when no reference is given. The taxed entries take **no** `PayMeta`, string or body parameter, so a clear `payNo`
cannot be attached then or later: that is the form of the refusal ([ARCH-POS-0017](../../decisions/ARCH-POS-0017.md)'s
Change). `payId` is a block word, so the proof and the buyer's signature cover it and a relayer can neither swap nor
strip it. The token does not require it to be unique: instalments may repeat it, and a repeated `payId` links those
payments (ARCH-POS-0017). Without an envelope the seller gets `payNo` and the salt off chain and checks them against
the word. *Tests:* `selector_audit` row of the entry (no `PayMeta`-typed or `string` parameter in its ABI);
`PqzTax.t.sol` `test_payId_bound` (a relayed call with the word changed fails the signature);
`rule.json` rows reproducing `metaPayId` with `save = false`.

<a id="PTX-0011"></a>**PTX-0011 — The payment envelope: `salt ‖ payNo` sealed to the payee's payment KEM record.**
Optional, only with `payId ≠ 0`, on a token without the sealed opening (`S = 0`); an opening token carries the
reference by [PTX-0016](#PTX-0016) and takes no envelope. One format and one size for every route; the family is the route's: `pqz-pool` (2)
on a PQZ token, `zether-pool` (1) on a Zether token. No new family, record type or registration
([ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054)'s Change).

- **Recipients.** Role 0: the payee. Role 1: the tax account, a second envelope, the payer's option per payment and off
  by default in wallets. Each needs a published payment KEM version of the family; the call names the version it
  sealed to, and the token refuses a version the registry does not hold (`PayEnvelopeNoKey(ua, version)`). The token
  checks no more than that, so the version and the key bytes are the payer's to check. **Which version:** the one
  the registry's `paymentKemLatest(ua, family)` names, the version published last (not the highest number), taken
  in the build read of [PTX-0043](#PTX-0043) with its record; the builder seals to no other version and has no
  option that names one. Before sealing it verifies the stored record of that version against the recipient UA,
  an `msig` recipient's under the agreement of at least three nodes (PTX-0043).
- **Plaintext:** `salt(32) ‖ payNo(32)`, 64 B, fixed. `payNo` is `bytes32` (`PayMeta.payNo`, CTR-MTX-0026, owner
  2026-11-09). There is no `body`, no `schema` byte, no length field and no padding: the commitment of a payment that
  carries an envelope is over `PayMeta{salt, payNo, save = false, schema = 0, body = empty}`. A payer whose
  reference has a body gives no envelope and hands the `PayMeta` to the seller off chain (PTX-0010); a builder asked
  for an envelope with another `schema` or a body refuses (`PAY_ENVELOPE_META`).
- **Sealing.** Scheme 1 of the record (ML-KEM-1024 with X25519, the combiner and checks of CLI-SGN-0043) gives `ss`;
  `key = HKDF-SHA256(ikm = ss, salt = ∅, info = "scaas/pay-envelope/v1" ‖ u8(family) ‖ u8(role))`;
  `sealed = AES-256-GCM(key, nonce = 0^96, plaintext, aad)`,
  `aad = chainUid ‖ token(20) ‖ recipientUA ‖ be8(kemVersion) ‖ payId ‖ u8(role)`. The label is used nowhere else: the
  pool's deliveries and notes derive under their own labels, so one KEM key never yields the same derived key for two
  purposes.
- **Coins.** `coins = SHAKE256("SCAAS-PAY-ENV-COINS-V1" ‖ seedPay ‖ u8(role) ‖ payId ‖ keccak256(kemPk))[0..64)`,
  the first 32 bytes the ML-KEM encapsulation randomness, the rest the X25519 ephemeral secret, as the sealed opening
  draws its coins (CTR-PQZ-0040). `seedPay` is the route's per-payment sender seed (`seed_enc` on this route). The
  sender can so re-open its own envelope from state and its seed; and a seed reused by a wallet fault never reuses a
  key and nonce on another plaintext, because another plaintext is another `payId`. No release build takes
  caller-supplied coins.
- **Bytes.** An envelope is `mlkemCt (1,568) ‖ x25519Eph (32) ‖ sealed (64 + 16)` = 1,680 B [derived], one size.
  `envHash = keccak256(u8(n) ‖` for each envelope present in role order `u8(role) ‖ envelope ‖ be8(kemVersion))`
  with `n` the number present; 0 when no envelope is given.
- **Token checks**, nothing cryptographic: each envelope empty or exactly 1,680 B
  (`PayEnvelopeLength(role, length)`); `payId ≠ 0` (`PayEnvelopeWithoutPayId()`); the KEM version exists.
- **In state.** Every envelope is kept in the op blob (§5.4), as the sender memo is.
- **Reading.** The recipient decapsulates, opens, and recomputes
  `keccak256("scaas.pay.meta.v3" ‖ salt ‖ keccak256(abi.encode(payNo, false, uint16(0), bytes(""))))`, the
  `metaPayId` of PTX-0010 with `save = false`, `schema = 0` and an empty body; it accepts `payNo` only when that
  equals the block word `payId` and `salt` is not 0 (a builder refuses to seal a reference with a zero salt). Any
  failure is "no envelope", with the same local handling whatever failed. Erasure
  by deleting the salt is lost for a payment that used an envelope, which is why it stays an opt-in.
- **Accepted (owner 2026-12-22): one key, two exposures.** Whoever holds the KEM secret reads the pool deliveries and
  the envelopes, the holder of an exported view key of a tier that carries the KEM secret included (PQP-0126); the
  wallet's notice before that export says so.

*Tests:* `envelope.json` (both roles; seal, open and the recomputed `payId`; read by `clientkeys` and every `ua-*`);
negatives, each against its positive control: a changed `payId`, token, recipient, version or role in the `aad` fails
to open; an envelope that opens to a `salt ‖ payNo` whose commitment is another `payId` is "no envelope" (a mutant
that skips the comparison turns it red); a pool-delivery key derived from the same `ss` does not open it;
`PqzTax.t.sol` `test_envelope_noKemVersion`, `test_envelope_withoutPayId`, `test_envelope_length` (1,679 B and
1,681 B refused, 1,680 B lands), `test_envelope_inBlob`.

<a id="PTX-0016"></a>**PTX-0016 — On an opening token the reference is sealed once for the payment group, under a
key from the group's seed.** Optional, only with `payId ≠ 0`, only with `S = 1`; a rule of this route (a later route
with a group seed states its own).

- **Readers** (R18): every holder of `seed_grp(1)` ([PTX-0022](#PTX-0022)) and nobody else: the payee, the tax account's holder, the auditor when on, and the sender. A reader's opening KEM secret, which unseals the seed, so now also reads `payNo`. "Nobody else" holds while each reader alone holds its opening KEM secret (**Who cannot read it**, below). A disclosure is a proof and hands out no randomness (CTR-PQZ-0014). The payer chooses only whether to give a `payNo` at all; there is no second copy
  and no choice of reader.
- **Plaintext:** `salt(32) ‖ payNo(32)`, as PTX-0011, with the same commitment (`save = false`, `schema = 0`, no
  body; the builder's `PAY_ENVELOPE_META` otherwise).
- **Sealing.** `ctx = chainUid ‖ token(20) ‖ payee ‖ taxAccount ‖ auditorUA` (0 when off) `‖ payId`;
  `key = HKDF-SHA256(ikm = seed_grp(1), salt = ∅, info = "SCAAS-PQZ-TAX-PAYREF-V1" ‖ ctx)`;
  `sealedRef = AES-256-GCM(key, nonce = 0^96, plaintext, aad)`, `aad = ctx`;
  80 B (64 and the tag) [derived]. `auditorUA` is the auditor of the landing: the statement carries its key, so a
  payment built under one auditor does not land under another. A reader takes it from the blob record
  (`taxedBlob.auditorUA`, [PTX-0034](#PTX-0034)), never from the token's current auditor, which may have been
  replaced since. No KEM is involved: the ML-KEM shared secret of an opening is used for nothing
  new and CTR-PQZ-0040 is unchanged (its `sealedSeed` bytes and the existing `opening.json` rows do not move). The
  key comes from the seed and not from an opening's `ss` because the readers are exactly the seed's holders: one
  ciphertext serves them all, and a key under one reader's `ss` would be computable by the others anyway (an
  opening's coins derive from the seed).
- **No key and nonce pair seals two plaintexts.** The nonce is fixed, so the key must be single-use: `payId` is in its derivation, and `payId` commits to the plaintext, so another `salt ‖ payNo` is another `payId` and another key (a collision of the commitment aside); the chain, the token and the parties are in it too, so another context is another key. A repeated `seed_enc` with the same parties and the same reference
  gives the same key and the same plaintext, so the same bytes; with another payee or tax account, or another key of either, it gives another
  `seed_grp(1)`. The auditor is not in the seed's derivation: another `auditorUA` is another `ctx`, so another key;
  another key of the same auditor gives the same key, plaintext and `aad`, so the same bytes, which is no reuse.
- **The seed's uses stay apart.** `seed_grp(1)` is a key in three functions and in no other: `Enc`'s stream,
  `SHAKE256("SCAAS-PQZ-ENC-V1" ‖ seed ‖ be4(ctr))`, from which `r`, `e1` and each `e2` are drawn in that order
  (§4.2 of pq-zero-knowledge.md); the openings' coins, `SHAKE256("SCAAS-PQZ-OPEN-TAX-COINS-V1" ‖ seed ‖ …)`
  (PTX-0022); and this key, HKDF-SHA256, which is HMAC-SHA256. The two SHAKE inputs start with labels that differ
  and of which neither is a prefix of the other; HKDF is another hash function, and its `info` label is used by no
  other HKDF call (the openings' `kek` and the envelope's key take an `ss` as `ikm`, never the seed). No output of
  one of the three is an input of another. The seed is also the plaintext of each sealed opening (CTR-PQZ-0040): a
  message there, not a key. So the key tells a reader nothing it does not hold, and tells nobody else anything of
  `r`, `e1`, `e2` or the coins. The seal goes through the payment guard of PTX-0022, whose fingerprint holds the same context and `keccak256(salt ‖ payNo)`, the plaintext and not the sealed bytes: a repeated seed with the same `payId` and another plaintext or context is `SeedReused`. A payer that seals a plaintext other than the committed one harms only itself: it knows
  the key, and the readers refuse the result.
- **Bytes and word.** `envHash = keccak256(u8(1) ‖ u8(2) ‖ sealedRef)` (role 2 = the payment group; no KEM version),
  so the proof and the buyer's signature bind the reference and a relayer cannot strip or swap it.
- **Token checks**, nothing cryptographic: `sealedRef` empty or exactly 80 B (`PayEnvelopeLength(2, length)`);
  `payId ≠ 0` (`PayEnvelopeWithoutPayId()`). The forms are apart: `sealedRef` on a token without the opening, or an
  envelope on an opening token, is a field its form does not use (`BadPayload`, PTX-0031); a builder asked for an
  envelope or a second copy on an opening token refuses `PAY_ENVELOPE_OPENING_TOKEN` and offers the reference.
- **In state:** in the main blob (§5.4).
- **Reading.** Each reader first has the seed by its own built path, and reads nothing without it: the payee and
  the tax account's holder only after the holder check of their own credit has passed and its outcome is recorded
  (so the seed is the one the ciphertexts were made from; a skipped credit reads nothing); the auditor only after
  the check of its own opening of the payment group has passed (its opening is the seed's, PTX-0022; a copy
  without digits loses that leg alone and not the reference; an unreadable opening reads nothing); the sender from its own `seed_enc`, once the blob's `ownTag` verifies,
  with nothing to check. Then: derive the key, open, recompute the
  commitment as PTX-0011 and accept `payNo` only when it equals the block word `payId`. Any failure (the tag, the
  commitment, a length) is "no reference", handled locally and the same whatever failed.
- **A failure to open changes nothing about the credit or about what is sent** (ARCH-POS-0013). The credit's
  outcome is final before the reference is read and is computed without it: the credit is accepted, counted and
  rolled over exactly as with a good reference or none; no skip mark is set or cleared; the holder signs the same rollover
  (CTR-PQZ-0041: the same credits, the same skip list), whose `entriesHash` is its own state's, because it covers
  each blob's code hash and so the stored reference; no transaction, message or report of the wallet or the SDK depends on whether
  it opened. No secret of the reader enters: the key is the sender's own, so the sender knows beforehand whether
  its reference opens, and a reader's later act on a `payNo` (a delivery) follows from a plaintext the sender
  chose.
- **Who cannot read it.** The fee payee holds only `seed_grp(2)`, a one-way output of `seed_enc` under another
  index, and cannot compute `seed_grp(1)`. The verifier service, the node and a relayer hold no seed. The holder
  of an exported view key reads it only if that key opens one of the group's openings.
- **That separation is conditional on separate custody.** "The fee payee cannot read `N`, `T` or `payNo`", and "the
  payee and the tax account's holder cannot read `F`", hold while no reader of one group holds an opening KEM secret
  of a reader of the other. Equal opening KEM key bytes are one secret. **The token** compares no opening KEM key: it
  compares the PQZ keys (PTX-0033), and the leg index of PTX-0022 keeps the `kek` of equal KEM keys apart, which
  protects the AEAD and separates nobody. **The wallet** can compare the public bytes and does: the builder refuses
  a payment in which the fee payee's opening KEM key equals the payee's, the tax account's or the auditor's
  (`EQUAL_OPENING_KEYS`, PTX-0012). A pair equal inside the payment group is not refused: those readers share the
  seed anyway. **No check sees** two holders that share a secret off chain, or a modified wallet that seals to
  equal keys; the result there is what the two holders could do by telling each other what they read.

*Tests:* `envelope.json` section `groupRef` (seal, open, the recomputed `payId`; read by `clientkeys` and every
`ua-*`); negatives beside the positive control, one change each: a changed `payId`, token, payee or chain fails to
open; a plaintext committed to another `payId` is "no reference" (a mutant that skips the comparison turns it red);
`ffi/tests/tax_envelope.rs` **`fee_seed_does_not_open_sealedref`** (the key derived from `seed_grp(2)` fails, from
`seed_grp(1)` opens; a mutant that derives the key from `seed_enc`'s fee group turns it red),
`sealedref_key_per_pay_id` (another `payId` under one seed: another
key), `sealedref_key_apart_from_seed_streams` (the key differs from the first 32 bytes of `Enc`'s stream at `ctr = 0` and from the coins of every role and leg under the same seed; the `Enc` and `opening.json` rows of that seed do not move; a mutant that takes the key from `Enc`'s stream turns it and the `groupRef` known answer red), `sealedref_same_seed_same_reference_same_bytes`, `sealedref_key_per_context` (another chain, token, payee, tax account or auditor, one each: another key), `guard_refuses_another_reference` (its cases `samePayId_otherPlaintext` and `otherContext`: the auditor, the payee, `payId`; each `SeedReused` beside the passing control, and the first payment builds again); `PqzTax.t.sol` `test_sealedRef_length` (79 B and 81 B refused,
80 B lands), `test_sealedRef_withoutPayId`, `test_sealedRef_onRegistryKeyToken_refused`,
`test_envelope_onOpeningToken_refused`, `test_sealedRef_inBlob`, `test_sealedRef_strippedByRelayer` (`AuthRejected`);
`ua-rs` `tax_sealedref_failure_keeps_holder_check` (a garbage `sealedRef` beside a good credit: the credit is accepted,
no skip mark, "no reference") and `tax_sealedref_failure_same_decisions` (three states equal but for the reference, one
good, one with a flipped tag, one with a plaintext committed to another `payId`: the holder-check outcomes, the
skip list and every field of the rollover the holder signs but `entriesHash` are equal in all three; each signature
is accepted by the token on its own state and refused on another's, because `entriesHash` covers the blob's code
hash; the control with a bad opening differs: a skip
mark; a mutant that reads the reference before the outcome is recorded and skips on failure turns it red).

### 3.5 Refusals

<a id="PTX-0012"></a>**PTX-0012 — Named refusals.** A prover, wallet or SDK refuses to build, by these names, what
the rule excludes; the token refuses what its state excludes. A witness outside the rule has no valid proof: on chain
that is the route's proof failure, never a named tax error, because the token never sees an amount.

| Where | Name | When |
|---|---|---|
| Builder | `TAX_BELOW_FLOOR` / `TAX_ABOVE_CAP` | (L) / (U) fails |
| Builder | `NET_BELOW_MIN` | (M) fails |
| Builder | `FEE_BELOW_FLOOR` | (F) fails |
| Builder | `AMOUNT_RANGE` | `N`, `T` or `F` `≥ 2^64`, or (R) fails: `N + T + F + fee ≥ 2^64`. Decided from the row alone |
| Builder | `BALANCE_BELOW_TOTAL` | `N + T + F + fee` above the sender's balance. Needs the balance, so it is no row of `rule.json`; each builder tests it beside its control |
| Builder | `EQUAL_KEYS` | two of the keys the statement names (the sender's, the payee's, the tax account's, the fee payee's, the auditor's) have equal bytes: the token refuses that statement (`KeyReused`, [PTX-0033](#PTX-0033) step 3), and `Enc` refuses equal bytes at an equal window (§4.2 of pq-zero-knowledge.md). The `pqz-ffi` encryption of a taxed payment compares the five keys pairwise before any draw and returns nothing on an equal pair, in one group or two, as the built `enc_split` and `enc_multi` do; the builder names it before proving |
| Builder | `EQUAL_OPENING_KEYS` | on an opening token the fee payee's opening KEM key has the bytes of the payee's, the tax account's or the auditor's ([PTX-0016](#PTX-0016)). The token does not check it |
| Builder | `PAY_ENVELOPE_NO_KEY` | the recipient has no payment KEM version of the family |
| Builder | `TAX_READ_UNVERIFIED` | the build read of [PTX-0043](#PTX-0043) (the tax account, the auditor's state, and every key, version and registration evidence the payment encrypts or seals to) was not served by a named or a default node, or by an agreed majority of at least three nodes, as one answer at one block; or it is incomplete: an item the payment uses is missing, or a sub-call failed. Nothing is encrypted, sealed, proven, signed or sent |
| Builder | `KEY_REGISTRATION_UNVERIFIED` | a key the payment encrypts to has no verified `R_REG` evidence in that read ([PTX-0033](#PTX-0033) step 3). Nothing is encrypted and nothing leaves the wallet |
| Builder | `PAY_ENVELOPE_KEY_UNVERIFIED` | the stored payment KEM record does not verify for the recipient UA, or cannot be verified, or is not the version `paymentKemLatest` names in the build read, or is an `msig` recipient's read without the agreement of three nodes ([PTX-0043](#PTX-0043)). Nothing is sealed |
| Builder | `PAY_ENVELOPE_META` | an envelope or a sealed reference asked for a `PayMeta` with `schema ≠ 0` or a body ([PTX-0011](#PTX-0011)) |
| Builder | `PAY_ENVELOPE_OPENING_TOKEN` | an envelope or a second copy asked for on an opening token ([PTX-0016](#PTX-0016)) |
| Builder | `TAX_CLASS_REQUIRED` / `TAX_CLASS_NOT_LIVE` / `TAX_NO_MATCHING_CLASS` | a choice is open and none was named: several live classes match, or the request states no tax (or there is no invoice), with one live class as with several / the class named is not live in the build read, checked first / no live class matches the invoice's rate or tax amount, or the live class named is not one that does ([PTX-0015](#PTX-0015), with the order of the three). A builder never picks among classes. A wrong invoice is refused by the QR format's own names (`QrSignatureInvalid`, `QrExpired`) |
| Token | `ConfTaxNotConfigured()` | no live class |
| Token | `ConfTaxClassUnknown`, `ConfTaxClassRetired`, `TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch` | [PTX-0009](#PTX-0009) |
| Token | `FeatureNotSet(23)` | [PTX-0014](#PTX-0014) |
| Token | `FeeRecipientFrozen`, `Denied`, `NotEligible` | the tax account or the hidden-fee payee at the fee-leg seat, [PTX-0033](#PTX-0033) step 1 (no `NotAllowed`: kinds 12 and 13 have no allow list) |
| Token | `StaleKeyVersion` | the sender's `keyVersion` is below its current one, [PTX-0033](#PTX-0033) step 3 (one above it is the built debit's `KeyVersionUnknown`, CTR-PQZ-0031) |
| Token | `SelfTransfer`, `DuplicateRecipient`, `TaxRecipientIsPayee`, `AuditorAsParty`, `KeyReused(ua)` | equal parties or equal key bytes, [PTX-0033](#PTX-0033) step 3 |
| Token | `PayEnvelopeWithoutPayId`, `PayEnvelopeNoKey`, `PayEnvelopeLength` | [PTX-0011](#PTX-0011), [PTX-0016](#PTX-0016) |
| Token, setters | `ConfTaxTermsInvalid`, `TaxAccountInvalid`, `FeeFloorInvalid`, `FeatureNotSet(23 / 33 / 34)` | PTX-0006 to PTX-0008, PTX-0014 |

*Tests:* each builder name has a row of `rule.json` or, for `BALANCE_BELOW_TOTAL` and `EQUAL_KEYS`, a builder test
beside its control (`ua-rs` `tax_balance_below_total`; `tax_equal_keys`: one case per pair of the five keys, one changed input each; `tax_equal_opening_keys`: the fee payee's opening KEM key equal to the payee's, the tax account's and the auditor's, one case each, nothing built; the control with four distinct keys builds, and so does the payee's key equal to the tax account's; `TAX_READ_UNVERIFIED` by `tax_assignment_false_genuine_keys` and `KEY_REGISTRATION_UNVERIFIED` by `tax_registration_checked_before_encrypt`, PTX-0043 and PTX-0033); each token name has
its negative in `PqzTax.t.sol` or `PqzTaxConfig.t.sol`.

### 3.6 Known answers

<a id="PTX-0013"></a>**PTX-0013 — One table, read by every implementation.** `smartcontracts/vectors/tax/rule.json`,
written by its generator, holds rows `{N, T, F, fee, block words} → accept | the builder's refusal name` and, per
row, the public fee floor `feeFloor + ⌊feeRateLo·minAmt / 10^6⌋`. A row holds everything its answer depends on: `fee`
is the public fee word (0 where the table below does not give it), and no row depends on a balance. Every prover of a
route, `clientkeys` and every `ua-*` evaluate the whole row; the node holds no amount and reads the public-floor
column only ([PTX-0040](#PTX-0040)). Editing one reproducer alone is a defect.
The rows below are part of it [derived; `10%` is `taxRateLo = 100,000`]:

| Row | Words `(ρ_lo, T_lo, ρ_hi, T_hi)`, `minAmt` | `N` | Valid `T` | One unit outside |
|---|---|---|---|---|
| T1 10 % | `(100000, 0, 100000, 0)`, 0 | 1,000 | 100 | 99 `TAX_BELOW_FLOOR`; 101 `TAX_ABOVE_CAP` |
| T1 10 %, small | the same | 9 | 0 | 1 `TAX_ABOVE_CAP` |
| T1 8 % | `(80000, 0, 80000, 0)`, 0 | 1,234,567 | 98,765 | 98,764; 98,766 |
| T1 10 %, top | `(100000, 0, 100000, 0)`, 0 | 16,769,767,339,735,956,014 | 1,676,976,733,973,595,601 (`N + T = 2^64 − 1`, `fee = 0`) | `N + 1` with the same `T`: (L), (U), (M) hold and `N + T = 2^64`, so `AMOUNT_RANGE` by (R); no `T` is valid for `N + 1` |
| T1 10 %, top, with a fee | the same, `fee = 1` | the same `N` | none | the same `T`: `AMOUNT_RANGE` by (R) (`N + T + fee = 2^64`) |
| T2 8–10 % | `(80000, 0, 100000, 0)`, 0 | 1 | 0 | 1 `TAX_ABOVE_CAP` |
| T2 8–10 % | the same | 49 | 3 to 4 | 2; 5 |
| T2 8–10 % | the same | 1,000 | 80 to 100 | 79; 101 |
| T2 8 %, no cap | `(80000, 0, 1000000, 2^64 − 1)`, 0 | 1,000 | 80 to 18,446,744,073,709,550,615 (`2^64 − 1 − N`, by (R)) | 79 `TAX_BELOW_FLOOR`; 18,446,744,073,709,550,616 `AMOUNT_RANGE` (`N + T = 2^64`) |
| T3 floor 5 | `(0, 5, 1000000, 2^64 − 1)`, 0 | 1,000 | 5 to 18,446,744,073,709,550,615 | 4 `TAX_BELOW_FLOOR`; 18,446,744,073,709,550,616 `AMOUNT_RANGE` |
| T3 floor 5 | the same | 0 | 5 to `2^64 − 1` (`N + T = 2^64 − 1`) | 4 `TAX_BELOW_FLOOR`; none above: the top is the word's own bound, and `2^64` is a width row (below) |
| `minAmt` | T1 10 %, `minAmt = 500` | 500 | 50 | `N = 499` with `T = 49`, its exact tax, so that only (M) fails: `NET_BELOW_MIN` |
| Fee (c) | T1 10 %, `feeFloor = 7` | 1,000, `T = 100` | `F` from 7 to 18,446,744,073,709,550,515 (`2^64 − 1 − 1,100`) | 6 `FEE_BELOW_FLOOR`; 18,446,744,073,709,550,516 `AMOUNT_RANGE` |
| Fee (d) | T1 10 %, `feeRateLo = 10000` (1 %), `minAmt = 500` | 1,000, `T = 100` | `F` from 10 to 18,446,744,073,709,550,515 | 9 `FEE_BELOW_FLOOR`; public floor 5 |

The row "T2 8–10 %, `N = 1`" is the case the ceiling form would have left without a valid `T`.

**Every interval is cut by (R).** The top of a range of `T` or `F` is `2^64 − 1` less the other amounts and `fee`,
never the word's own bound, except where the other amounts and `fee` are all 0 (the row `N = 0`); the value after
it is `AMOUNT_RANGE`. `fee = 0` in every row that does not give it. **A negative row states all of `N`, `T`, `F`
and `fee`, each below `2^64`, and fails exactly one of (L), (U), (M), (F) and (R)**, so that the name it expects
is the only one possible: the generator asserts it for every negative row and refuses to write a row that fails
two (its control: a row failing two conditions, fed to the generator's self-test, is refused).

**Width rows are apart from the negatives.** An `N`, `T`, `F` or `fee` of `2^64` or more is no witness: a builder
refuses it `AMOUNT_RANGE` on its width, before it evaluates any rule. Such inputs are their own section of
`rule.json`, `width`: one row per value at `2^64` with the others valid (among them T3 floor 5, `N = 0`,
`T = 2^64`, which would also fail (U) and (R)), each `AMOUNT_RANGE`. The single-condition assertion does not run on
that section; its second control is that row placed among the negatives, which the generator's self-test
refuses.

**Class rows** (`rule.json`, section `classes`; read by `clientkeys`, every `ua-*` and forge) [derived]: a token with
class 1 = T1 8 % `(80000, 0, 80000, 0)` and class 2 = T1 10 % `(100000, 0, 100000, 0)`, `N = 1,000`:

| The token's classes | The buyer's call | Answer |
|---|---|---|
| 1 and 2 live | class 2, its words, `T = 100` | accept |
| 1 and 2 live | class 1, its words, `T = 80` | accept |
| 1 and 2 live | class 2, the words of class 1, `T = 80` | `TaxTermsMismatch` |
| 1 and 2 live | class 2, its words, `T = 80` (the tax of class 1) | no valid proof (builder: `TAX_BELOW_FLOOR`) |
| 1 live, 2 retired | class 2 | `ConfTaxClassRetired(2)` |
| 1 and 2 live | class 3 | `ConfTaxClassUnknown(3)` |

*Tests:* the table's
checker regenerates and compares (`--check`); each consumer's reader test fails on one changed cell (mutant per
consumer).

## 4. `R_TX_TAX` (SPECIFIED; PQZL)

### 4.1 Forms and ids

<a id="PTX-0020"></a>**PTX-0020 — One relation, eight forms.** `R_TX_TAX` is `R_TXM`
([CTR-PQZ-0026](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0026)) with a fixed leg layout and the rows of
[PTX-0023](#PTX-0023): leg 0 the payee (`N`), leg 1 the tax account (`T`), leg 2 the fee payee (`F`) only when
`feePayee ≠ 0`. A form is `(S, F, A)`: `S` = 1 on an opening token (the sender's own randomness group, as `R_TXS`), 0
otherwise; `F` = 1 with the fee leg; `A` = 1 with the auditor on. No decoy leg exists in any form.

<a id="PTX-0021"></a>**PTX-0021 — Two new proof ids per set, as `PQZL_ID` and `PQZL_SPLIT_ID` are two.**
`PQZL_TAX_ID = keccak256("scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/tax-v1")` serves the four forms with `S = 0`;
`PQZL_TAX_SPLIT_ID = keccak256("…/tax-split-v1")` serves the four with `S = 1`. Both are generated by
`pqz-core/params/sets/gen_set.py` from `set.toml` into every generated header and `PqzSet.sol`; no hash is written by
hand. Under them `pqz-stmt` accepts `R_TX_TAX` only; every existing id refuses it; the split id is never served on the
precompile path, as `PQZL_SPLIT_ID` is not. The existing ids, their statements, vectors and id digests do not move
(R1). A token's `proofSystemId` is unchanged; the taxed entry uses the tax id of the token's opening flag, shown by its
own view. `opTag = keccak256("SCAAS-PQZ-OP-TRANSFER-TAX-V1")` =
`0x76cbd0339975c91d83daf2dc941d5f1a8ece1636f1c98c04c9c71e323745141c` [computed; the generator pins it]. Each form has
its own ABDLOP code, assigned by the generator and distinct from every existing code. **On an `OFFCHAIN` token the
verdict carries the tax id.** `PqzVerdict.proofSystemId` of a taxed payment is the tax id of the token's opening
flag, the statement's word 1, and not the token's `proofSystemId()`: the taxed entry passes it to `requireVerdict`
as its `psid`, the parameter through which the pool route passes `poolPsid` (PQP-0061); the verifier, epoch, shape
and signature checks of the scoped verifier key are unchanged. The verifier service and the node take the id from
the token's tax-id view (§6.2, [PTX-0040](#PTX-0040)). *Tests:* `PqzTax.t.sol` `test_verdict_taxId` (on an
`OFFCHAIN` token without the opening and on one with it: a verdict under the tax id lands; the same verdict made
under the token's `proofSystemId()` is `PqzVerdictMismatch` on the id field, state hash unchanged; a mutant entry
that passes the token's own id turns the control red); `pqz-stmt`
`tax_id_serves_only_tax` (each existing form under a tax id and each tax form under each existing id: refused as
`ProofSystemId`); `pqz-vectors --check` with the existing `proofs_fnv` lines byte-identical; `id-digests.json` rows of
the existing ids unchanged; a `PqzSet` test that the four ids of a set are pairwise distinct.

### 4.2 Groups and randomness

<a id="PTX-0022"></a>**PTX-0022 — Legs are grouped by trust; no group's seed opens another group.**

| Group | Legs and ciphertexts | `S = 0` (registry-key token, and `offchain-token` without the opening) | `S = 1` (opening token) |
|---|---|---|---|
| Sender's | the new balance `v_f` | inside the payment group, as `R_TX` | its own `(r_f, e1_f)` and `u_f`, as `R_TXS`; nobody gets a seed |
| Payment | `v_N`, `v_T`, their auditor copies | `(r_0, e1_0)`, `u_pay`; no seed is handed out | `(r_1, e1_1)`, `u_pay`; one sealed opening each to the payee and the tax account, and one to the auditor when on |
| Fee (`F = 1`) | `v_F`, its auditor copy | its own `(r, e1)`, `u_fee` (Q25) | its own `(r_2, e1_2)`, `u_fee`; one sealed opening to the fee payee, and one to the auditor when on |

- **Hint budget.** The payment group holds at most two legs with their auditor copies and, with `S = 0`, `v_f`: the
  shape of `R_TXM` at `M = 2`, `G = 1`, which every set builds (`S_AUD ≥ 2` at all four). Auditor windows as
  CTR-PQZ-0026: the payee's copy at window 0, the tax account's at 1, the fee payee's at 0 of its group.
- **Derivation, `S = 0`:** CTR-PQZ-0019's op 7 group rule unchanged: the payment group from `seed_enc`, the fee group
  from `seed_enc_1`.
- **Derivation, `S = 1`:** `(r_f, e1_f, e2_f)` from `seed_enc` as CTR-PQZ-0038. For group `g` (1 payment, 2 fee):
  `seed_grp(g) = SHAKE256("SCAAS-PQZ-ENC-TAXGRP-V1" ‖ seed_enc ‖ be4(g) ‖ (UA_j ‖ keccak256(pk_j)) for the group's
  legs in leg order)[0..32)`; `Enc` draws `r_g, e1_g`, then `e2` of each leg in leg order, then each auditor copy's
  `e2` in leg order. Each group seed is a one-way output of `seed_enc` with its own index; none is an input of
  another.
- **Openings, `S = 1`:** CTR-PQZ-0040 with `seed_leg` replaced by `seed_grp(g)` and two stated differences. The
  same: roles (0 a recipient, 1 the auditor), KEM and lengths (1,648 B); `aad`'s ciphertext hash is over `P(u_g)` and
  the reader's own `P(v)` (the auditor's: its copies of the group in leg order). **Difference 1, the leg index:** the
  coins and the `kek` derivation take `u8(leg)` after the role, under the labels `SCAAS-PQZ-OPEN-TAX-COINS-V1` and
  `SCAAS-PQZ-OPEN-TAX-KEK-V1`: `coins = SHAKE256("SCAAS-PQZ-OPEN-TAX-COINS-V1" ‖ seed_grp(g) ‖ u8(role) ‖ u8(leg) ‖
  keccak256(kemPk))[0..64)` and `kek = HKDF-SHA256(ikm = ss, salt = ∅, info = "SCAAS-PQZ-OPEN-TAX-KEK-V1" ‖ u8(role)
  ‖ u8(leg))`, 32 B. For a recipient `leg` is the leg index of PTX-0020 (0 the payee, 1 the tax account, 2 the fee
  payee); for the auditor it is the group's number, 1 the payment group and 2 the fee group. The payee and the tax
  account are both role 0 on one seed; without the index two UAs with equal opening KEM key bytes would get one `kek`
  at nonce 0 under two `aad`. The recipient's check is the holder check (CLI-SGN-0051) on its own leg: re-derive the
  group, re-encrypt, compare `u_g` and its `v` bytes; it never applies its PQZ secret to the credit. Its own opening must be
  the seed's too (re-sealed from the seed, equal to the stored bytes). **With the auditor on** the recipient's check
  also requires that the auditor's opening of the group is the seed's and that the auditor's copy of its own leg
  carries the digits of its `v`. The other leg's `v`, opening and auditor copy do not decide it; the auditor's
  opening does for both legs, and it has every copy of the group in its `aad`. An accepted reader of the payment
  group also gets the other leg's digits when that `v` has digits, read after its own outcome and deciding nothing.
  **The auditor's check** is of its own opening of the group: it opens, its seed gives `u_g`, and the opening
  re-sealed from the seed equals the stored bytes; any of the three failing is `unreadable` for the whole group,
  alike. Then it reads per leg: the digits of its copy, or none for a copy without digits, which loses that leg
  alone (the seed and the other leg still read); and whether the recipient's part of that leg is good (its `v` has
  the copy's digits and its opening is the seed's), for the auditor's own report, never sent. The auditor's PQZ
  secret is no input either. `memoHash` covers every opening, as CTR-PQZ-0034's Change:
  `memoHash = keccak256(memo ‖ ownTag ‖ keccak256(O_payee ‖ O_tax ‖ [O_aud] ‖ [O_fee ‖ [O_audF]]))`, the blob order,
  the payment group's and then the fee group's.
- **Difference 2, the seal guard is per payment.** CTR-PQZ-0040's guard is "one `seed_enc` seals one credit": a
  second credit under the same seed is `SeedReused`. A taxed payment seals up to five openings and the reference of PTX-0016
  (with `S = 0`, up to two envelopes) from one `seed_enc`, so as written the guard refuses the tax account's opening of every valid payment. Here: **one
  `seed_enc` seals one payment.** The payment fingerprint is `keccak256("SCAAS-PQZ-SEAL-GUARD-TAX-V1" ‖ chainUid ‖ token(20) ‖` the form
  `(S, F, A)`, three bytes `u8(S) ‖ u8(F) ‖ u8(A)`, each 0 or 1, `‖ P(u_f)` or empty `‖ P(v_f) ‖ P(u_pay) ‖ P(u_fee)` or empty `‖` for each leg in leg order its UA, its key hash, `be8(keyVersion)`, with `S = 1` the hash of its opening KEM key,
  `P(v)` and its auditor copy or empty `‖` the auditor as a party or empty (`auditorUA`, its key hash, `be8(keyVersion)`, with `S = 1` the hash of its opening KEM key) `‖ payId ‖` the inputs of what is sealed for the reference`)`: with `S = 1` `keccak256(salt ‖ payNo)` or empty; with `S = 0` for each envelope its role, recipient, `be8(kemVersion)`, `keccak256(kemPk)` and `keccak256(salt ‖ payNo)`. The fingerprint holds no byte that is sealed under it (not `envHash`, which exists only after the seal), so it is computed before the first item is sealed. It is the built
  credit fingerprint (CTR-PQZ-0040's code: every reader's AAD inputs and keys, `keccak256`) widened to the payment:
  each party, the auditor too, enters with its UA, key version, key hash and opening KEM key hash, because the
  auditor's opening takes its key version in the `aad` and its KEM key in the coins as a recipient's does. The sealer keeps
  one fingerprint per guard key (`SHA3-256` of a label and `seed_enc`, as today, in the same table as the single transfer's, so a
  seed used for an op 1 credit is refused here and the reverse). Every opening, the sealed reference and every envelope of the payment is
  sealed through the guard, with these properties, as the built sealer has them for one credit: **the sealer computes
  the fingerprint itself** from the payment it is given, and derives the group seeds from `seed_enc` itself, so
  neither can differ from what is sealed (a caller hands in no fingerprint and no group seed); it refuses, sealing
  nothing (`Refused`), when a group seed does not give that group's `u`; an equal fingerprint passes, for every item of the
  payment and for a rebuild of the same payment (the re-seal of the holder check); another fingerprint is
  `SeedReused` and nothing is sealed. So, within the guard's reach, a reused seed with any other party, key, key version, amount, ciphertext, `payId` or
  envelope is refused, which is what keeps `r_g`, the GCM key and nonce, and the envelope's key and nonce from a
  second use; and no valid payment is refused, because all its items carry one fingerprint. **The guard runs once per build, in every form, before
  anything is returned.** Its caller is the taxed encryption itself, not each seal: the build computes the
  fingerprint and reserves or compares it before it returns a ciphertext, an opening, the reference or an envelope,
  also when it seals nothing (`S = 0` without an envelope: `payId = 0`, or a reference handed over off chain). There
  the guard protects `(r_0, e1_0)`: a second build under the same `seed_enc` with another amount would publish two
  ciphertexts under one `r`. The built ops on such a token rely on CTR-PQZ-0019's fresh salt alone; this route has
  the guard in every form because one function builds them all. No release build returns anything of this route
  outside the guard.
- **The guard's reach** is the built one, unchanged: it is in memory, one sealer per wallet process for the
  process's life; it holds at most 4,096 seeds (`SEALER_CAP`) and then refuses every new seed (`Full`), for good,
  never evicting; a restart forgets. Across processes the guarantee is CTR-PQZ-0019's fresh salt per build, as for
  the single transfer.
- **What sharing the payment group reveals** (accepted, R8): the payee can compute `T` (which it knows from `N` and a
  T1 rate anyway); the tax account's holder reads `N` exactly; the auditor reads both. The fee payee holds only the
  fee group's seed and reads `F`.

*Tests:* `pqz-ffi` `opening` rows for both groups (`opening.json`); **separation:** the holder check of the fee leg
run with the payment group's seed fails, and the reverse, each beside its passing control (`ffi/tests/tax_groups.rs`
`payment_seed_does_not_open_fee`, `fee_seed_does_not_open_payment`); a mutant that derives the fee group from
`seed_grp(1)` must turn the first red; a salt reused with another payee gives another `seed_grp(1)`. **The guard**
(`ffi/tests/tax_guard.rs`): `guard_seals_whole_payment` (the positive control: all five openings and the reference of
form `(1,1,1)`, and both envelopes of form `(0,1,1)`, seal, twice); `guard_runs_with_zero_seals` (form `(0,0,0)` with `payId = 0`, nothing sealed: the same build twice returns the same bytes; a second build under the same `seed_enc` with `N` changed by one is `SeedReused` and returns no ciphertext; the same payment built again with a `payId` and one envelope is `SeedReused`; a mutant that calls the guard only where something is sealed turns both refusals red); `guard_refuses_reused_seed`, table-driven, one case per field of the fingerprint beside that control, every other field equal: the chain, the token, the form, each `P(u)` and `P(v)`, and per party (the payee, the tax account, the fee payee, the auditor) its UA, its key, its key version and its opening KEM key, `payId`, the reference's plaintext, and per envelope its role, recipient, `kemVersion`, `kemPk` and plaintext: `SeedReused`, nothing returned;
`guard_fingerprint_is_the_sealers` (a payment whose `u_pay` is not the one its seed gives: `Refused`, nothing sealed, the seed not recorded); `guard_full_refuses` (the 4,097th seed: `Full`; the 4,096 recorded payments still re-seal);
`guard_shared_with_single_transfer` (a seed that sealed an op 1 credit is refused, and the reverse); a mutant that
keys the guard per credit must turn the control red, and one that drops the fingerprint comparison must turn the
refusals red; and one mutant per field, each leaving that one field out of the fingerprint, must turn that field's case red (the runner fails on a field without its case). **The leg index:** `opening.json` rows where the payee and the tax account hold equal opening KEM key
bytes: the two `kek` differ; a mutant without the index makes them equal.

### 4.3 Statement

Serialization v1 ([§8.1](../../contracts/pq-zero-knowledge.md#serialization)): 32-byte big-endian words; a coefficient
canonical `< q`.

```text
statement = debit header (20 words, 640 B) ‖ rule block (12 words, 384 B, PTX-0001) ‖ body
body      = pk_f ‖ pk_payee ‖ pk_tax ‖ [pk_fee] ‖ [pk_a] ‖ u_Σ ‖ v_Σ ‖ u_pay ‖ [u_fee] ‖ [u_f]
            ‖ v_N ‖ v_T ‖ [v_F] ‖ v_f ‖ [v_aN ‖ v_aT ‖ [v_aF]]
length    = 1,024 + PK·(5 + 2F + A + S) + 128·(4 + F + A·(2 + F))        PK = the set's key size in a statement
```

`Σ = (u_Σ, v_Σ)` is the sender's total ciphertext that the token builds from state (`T` in pq-zero-knowledge.md; renamed
here because `T` is the tax). Header words as the debit header, with: word 0 the op tag of PTX-0021; word 1 the tax
id; word 6 `toUA` = 0 and word 10 `recipient` = 0 (the parties are block words); word 9 `amount` = 0; word 8 `fee` the
public fee (§5.3), `< 2^64`; word 14 `auditorOn` ∈ {0, 1}; word 19 `memoHash`.

**Decoder order** (`pqz-stmt`): op tag; id; header present; `auditorOn` ∈ {0, 1}; `F` from `feePayee ≠ 0`; `S` from
the id; the length equals the formula for `(S, F, A)`; the range of each block word (PTX-0001), with `feeRateLo =
feeFloor = 0` when `feePayee = 0`; `fee`, `amount`, salt; the header words that are zero (`toUA`, `amount`,
`recipient`), after the salt, where the built `parse_multi` checks its own; coefficients. Under one id `S` is fixed
and the words fix `F` and `A`, so the form is decided before the length is compared. A zero `payee` or `taxAccount`
is inside its word's range and decodes: who a party is, is the token's check, and the token refuses it (§5.3 step
3).

Lengths [derived from the formula]; all inside `MAX_INPUT` 524,288 B with a proof at `MAX_PROOF` 98,304 B (the
largest, 204,800 + 98,304 + 5 = 303,109 B):

| Set | `PK` | `(0,0,0)` | `(0,0,1)` | `(0,1,1)` | `(1,0,1)` | `(1,1,1)` |
|---|---|---|---|---|---|---|
| `n2048-kmax1024` | 16,384 | 83,456 | 100,096 | 133,120 | 116,480 | 149,504 |
| `n2304-kmax4096` | 18,432 | 93,696 | 112,384 | 149,504 | 130,816 | 167,936 |
| `n2560-kmax16384` | 20,480 | 103,936 | 124,672 | 165,888 | 145,152 | 186,368 |
| `n2816-kmax65536` | 22,528 | 114,176 | 136,960 | 182,272 | 159,488 | 204,800 |

*Tests:* `pqz-stmt` `tax_len` (the formula against the encoder at four sets, eight forms); `pqz_kat.py --check`
rebuilds every vector statement independently; decoder negatives, one per rule above, each one change from a valid
statement.

### 4.4 Witness and rows

<a id="PTX-0023"></a>**PTX-0023 — Rows.** Witness: `s_f, e_f`; per group `r_g, e1_g`; per leg its 16 digits
`d_N, d_T, [d_F]` and `e2`; `e2_f`; with the auditor one `e2` per leg; `d′`; and derived by the prover `M_i`, `c_i`,
`e_Σ`, and the bound rows' digits and carries. Rows 1–7 are `R_TXM`'s (with row 2′ and row 4 over `(r_f, e1_f)` when
`S = 1`, as `R_TXS`), with the legs above and `f = digits(fee)`:

```text
row 7    M_i + c_{i−1} = d′_i + d_N[i] + d_T[i] + [d_F[i]] + f_i + 16·c_i,           i < 16,  c_{−1} = c_15 = 0
row L    10^6·d_T[i] + κ[i] + k[i−1]  = ρ_lo·d_N[i] + 10^6·τ_lo[i] + y[i] + 16·k[i],   i < 22,  k[−1] = k[21] = 0
row U    ρ_hi·d_N[i] + 10^6·τ_hi[i] + k′[i−1] = 10^6·d_T[i] + z[i] + 16·k′[i],         i < 22,  k′[−1] = k′[21] = 0
row M    w[i] + μ[i] + m[i−1] = d_N[i] + 16·m[i],                                      i < 16,  m[−1] = m[15] = 0
row F    10^6·d_F[i] + κ[i] + k″[i−1] = p_lo·d_N[i] + 10^6·φ[i] + x[i] + 16·k″[i],     i < 22,  k″[−1] = k″[21] = 0   (F = 1)
```

Public, computed by prover and verifier from the block: `ρ_lo, ρ_hi, p_lo` (the rate words); `τ_lo, τ_hi, μ, φ` the
base-16 digits of `taxFloor`, `taxCap`, `minAmt`, `feeFloor` (16 digits, 0 above); `κ` the digits of `10^6 − 1`
(`0xF423F`, 5 digits, 0 above). `d_N[i] = d_T[i] = d_F[i] = 0` for `i ≥ 16` (they are not witness there). Ranges, each
exact by binary decomposition: `y, z, x, w ∈ [0, 16)`; `k, k′, k″ + 2^21 ∈ [0, 2^22)`; `m ∈ {0, 1}`; the norms and the
ranges of `d`, `d′`, `M_i`, `c_i`, `e_Σ`, every `e2`, `r_g`, `e1_g` as `R_TXM` and `R_TXS` state them. Multiplying each
row by `16^i` and summing gives, with the end carries 0, exactly (L), (U), (M) and (F) of
[PTX-0002](#PTX-0002) with `Y = Σ y[i]·16^i ≥ 0`, `Z ≥ 0`, `X ≥ 0`, `N − minAmt = Σ w[i]·16^i ≥ 0`; row 7 gives
`Σ M_i·16^i = b′ + N + T + F + fee`, so no overspend. The same digit witnesses `d_N, d_T, d_F` enter rows 3 (and 5),
which bind them to the published ciphertexts. Soundness of the integer reading: [§7.4](#74-soundness-of-the-integer-rows).

**Binary witness bits** [derived by counting; the effect on proof size and prover time is not measured]: row L and
row U `22·4 + 21·22 = 550` each; row M `16·4 + 15 = 79`; row F 550. Rows L and F would fit 21 positions (`Y, X <
2^84 = 16^21`) and only row U needs 22 (`Z < 2^85`); all three keep 22 so that they are one row shape, at 26 bits
each (D4). With `R_TXM`'s part (`base − 64 + 64·legs`,
`base = 2·16·4 + 16·MBITS + 15·CBITS + 16·EBITS`):

| Set | `base` | `F = 0`: `base + 64 + 1,179` | `F = 1`: `base + 128 + 1,729` |
|---|---|---|---|
| `n2048-kmax1024` | 917 | 2,160 | 2,774 |
| `n2304-kmax4096` | 1,011 | 2,254 | 2,868 |
| `n2560-kmax16384` | 1,105 | 2,348 | 2,962 |
| `n2816-kmax65536` | 1,199 | 2,442 | 3,056 |

*Tests:* `pqzl/rust/tests/tax.rs`: a valid proof per form and set; per row one witness that violates only that row
(`T` one below (L), one above (U), `N = minAmt − 1`, `F` one below (F), a balance one short) has no accepting proof
through the honest prover's refusal **and** through a test-hook prover that skips the witness check (the verifier must
reject); a statement with one block word changed after proving is rejected. The same rows through the C oracle, wasm32,
and both the generic and the specialised verifier (`sv`, `tbox`, `fnv` steps). Mutants on each row's constants
(`10^6`, `κ`, the end-carry constraints, the range widths) through `scripts/mutant_guard.py`.

## 5. The token entry (SPECIFIED; EVM)

### 5.1 One entry

<a id="PTX-0030"></a>**PTX-0030 — One operation, one declared entry, relayable.** Kinds 12 and 13 declare
`mtxConfidentialPayWithTax` in their ABI ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md); its body in a linked
external library first, a body module only behind the declared forwarder). As every PQZ op
([CTR-PQZ-0015](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0015), CTR-PQZ-0021) it is reachable as a direct call and
as the inner call of an envelope (`mtxExecute`, for a native and a registered signer: CTR-MTX-0030) whose data is byte-identical to the direct calldata, at an
outer fee of 0 too; it is on `mtxSelectors()` and `_uaAllowed`, and stays refused in `mtxBatch`
(`MtxNotBatchable`). **Two declared forms, as every built PQZ debit has them:** the direct form, and the enveloped
form with a leading `UAEnvelope` and the envelope signer's `UASig`, which runs the direct form as its self-call. The
enveloped form's outer typed struct is `UAPqzPayWithTax`: the built `UAPqzTransferSingle` with the args struct
replaced, so `from`, the args struct of PTX-0031, `proof`, `accHint` and the envelope's fields. It leaves out the
buyer's `pqzAuth` (a signature of its own, PTX-0032) and the verdict
(made after the signing). Both forms take the
`PqzSignedVerdict` as their last argument. There is no `…Compact` twin: the entry follows the token's `disclosureMode`, and the mode is
folded into the statement binding exactly as CTR-PQZ-0025 folds it (the direct binding binds the verifier fee in force
on an `OFFCHAIN` token). *Tests:* `PqzTax.t.sol` `test_direct_and_relayed_sameCalldata`, `test_relayed_feeZero`,
`test_batch_refused`, `test_UAPqzPayWithTaxTypehashIsPinned`; a `typed_ops.json` row with the enveloped form's
calldata and outer digest, reproduced by `clientkeys`, `ua-rs`, the node and forge; `test_outerStruct_bound` (one
changed field of the outer struct is refused at the envelope signer's check, before any inner check, by that
signer kind's own error: a native envelope signer `MetaTxBadSignature`, as the built `PqzTyped.t.sol` asserts for
op 1; a registered UA the registry's refusal out of `requireAuthorized`, `UAUnauthorized(from)`; never the inner
`AuthRejected`, which is the buyer's `PqzTaxAuth`; one case per signer kind, each beside the unchanged call, which
lands and alone uses the nonce); `selector_audit/` and the node's allow-list equality tests in both directions.

<a id="PTX-0031"></a>**PTX-0031 — Named, typed parameters; nothing packed.** The arguments are one struct of named
fields, the proof, the buyer's authorization, the beneficiary and the
optional `accHint`, as the single transfer has them, and last the `PqzSignedVerdict` ([CTR-PQZ-0029](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0029); the empty
verdict on a `PRECOMPILE` token), as every built PQZ debit takes it. The struct's fields, each a named typed member (a crypto object stays `bytes`):

| Group | Fields |
|---|---|
| Sender, as `PqzTransferArgs` | `p`, `validUntilBlock`, `shieldIn`, `fromUA`, `keyVersion`, `beneficiaryUA`, `salt`, `ownTag`, `vFrom`, `uFrom` (opening token only), `sealedMemo` |
| Parties | `payee`, `taxAccount`, `feePayee` |
| Class | `taxClass` |
| Terms the buyer signed against | `taxRateLo`, `taxFloor`, `taxRateHi`, `taxCap`, `minAmt`, `feeRateLo`, `feeFloor` |
| Reference | `payId`; on a token without the opening the payee's envelope with its `kemVersion` and the tax account's envelope with its `kemVersion` (each empty or complete); on an opening token `sealedRef` (empty or 80 B, PTX-0016) |
| Payment group | `uPay`, `vNet`, `vTax`, and with the auditor `vNetAuditor`, `vTaxAuditor` |
| Fee group (`feePayee ≠ 0`) | `uFee`, `vFee`, and with the auditor `vFeeAuditor` |
| Openings (opening token only) | one `PqzOpening` each: to the payee, the tax account, the auditor of the payment group, the fee payee, the auditor of the fee group |

**The entry takes no seller's request** (PTX-0015, R29): no request struct and no seller signature, in the struct
or beside it. The argument struct holds no signature, as `PqzTransferArgs` holds none, and its JSON nests no
deeper than a built op's arguments.

A field its form does not use is empty or 0, else `BadPayload`. Node JSON carries the same names in Solidity's spelling (`taxClass`; controller call 2026-12-26; owner: no, the owner may override: every built row, job-api.md, `ua-rs` and the SDK spell them so; it replaces "in snake case"), under `op.args.args` (the inner `args` is the entry's own parameter of that name), with `auditorUA`, `auditorKeyVersion`, `auditorCheck`, `proof` and `pqz_verdict` beside it under `op.args`; a job that carries the struct's fields flat under `op.args` is `BAD_PAYLOAD`; the sealed reference is `sealedRef`, never `pay_ref`, which is the 32-byte payment reference of `ua_pay` and `mtx_mandate_pay` (job-api.md) and stays theirs.
*Tests:* `PqzTax.t.sol` `test_unusedField_refused` (one case per optional field); the node's `guard.rs` rule refuses a
hex or packed form (`HEX_ARGS_REFUSED`).

### 5.2 Authorization

<a id="PTX-0032"></a>**PTX-0032 — The buyer signs a typed struct that names every block word.** `PqzTaxAuth`, in the
token's EIP-712 domain, checked through the registry's `requireAuthorized` under a purpose of its own,
`scaas.ua.purpose.pqz-tax-auth.v1` (an `msig`
by its m-of-n). It is not `PqzAuth`'s purpose: `ua-rs` signs a caller's digest under that one, and only a purpose of
its own lets every generic route that is told a purpose refuse this authorization ([PTX-0042](#PTX-0042), which also states the member path, where no purpose is visible; ruled, R23). Fields in order: `PqzAuth`'s fields from `op` to `memoHash` (with `to` and `recipient` 0 and `amount`
0), then the twelve block words under their names of PTX-0001, then `taxClass` (PTX-0015: the buyer's own choice of class, the only thing on chain that selects it), then
`bodyHash` (the statement after header and block)
and `proofHash` (ARCH-POS-0033). Its type string and typehash are generated, pinned by a `*TypehashIsPinned` test and
by a row of `typed_ops.json`. A wallet shows the parties, the class, the terms, the fee floor and `payId` from the typed data; when a `payNo` is given on an opening token it says, before signing, that the tax account's holder and the auditor will read it (PTX-0016);
it shows `N`, `T`, `F` from its own build. Confidential value moves only on this signature and the proof; an envelope
signer authorizes only the outer fee, as today. *Tests:* `test_PqzTaxAuthTypehashIsPinned`; `typed_ops.json` digest
rows reproduced by `clientkeys`, `ua-rs` and forge, one of them relayed with a non-zero unbound `relayer` and
`feeRecipient` equal to the zeroed form; `PqzTax.t.sol` `test_auth_eachBlockWordBound` (one case per block word, and for `taxClass`:
the call is the passing control's, whose words all equal the token's state, and the buyer's
signature is made over the digest with that one word changed: `AuthRejected`. A word changed in the call instead
would stop at `TaxTermsMismatch` or another check of step 2 and never reach the signature. A mutant that leaves the
field out of the digest turns its case red), `test_auth_wrongPurpose` (the buyer's signature over the same digest
under `PqzAuth`'s purpose: `AuthRejected`).

**The Solidity types, written once** (the pool route's table matches it). Every block word is one 32-byte word
of the statement whatever its type; the type below is the one of the call's named parameter, of the setter's
argument (PTX-0005 to PTX-0008), of the state field and of the `PqzTaxAuth` type string:

| Type | Fields |
|---|---|
| `bytes32` | every UA (`fromUA`, `payee`, `taxAccount`, `feePayee`, a setter's `seller` and `account`), `payId`, `envHash`, the chain word `chainUid` |
| `uint32` | the ppm rates: `taxRateLo`, `taxRateHi`, `feeRateLo`, and the setters' `rateMinPpm`, `rateMaxPpm`, `feeRatePpm` |
| `uint64` | shielded amounts and bounds: `taxFloor`, `taxCap`, `feeFloor`, `minAmt`, a setter's `floor`; the key and KEM versions (`keyVersion`, each `kemVersion`) |
| `uint8` | `taxClass`, a class's mode |
| `bool` | a setter's `capped` |

Each was checked against the built field it sits beside: `uint32 ratePpm` of the public tax
(`RegulatedLib.setTaxRate`), `bytes32` UAs, `uint64 keyVersion` (`IPqzToken`), `uint64` KEM versions
(`IUARegistry.paymentKemAt`), `uint64 verifierFee`: none differs. **Where the built type wins:** the fields
`PqzTaxAuth` takes over from the built `PqzAuth` keep `PqzAuth`'s types, which are wider than this table's
(`uint256 fee`, `uint256 amount`, `uint256 shieldIn`, `uint256 validUntilBlock`; `uint64 sendCounter` and
`uint64 p` as here), so the two type strings share their first part letter for letter; and `maxShielded` and
`confidentialFee`, against which `minAmt` and the floors are compared, are the built `uint256` creation words.
*Tests:* `PqzTax.t.sol` `test_types_oneTable` (the generated `PqzTaxAuth` type string, the `selector_audit` rows
of the entry and of each setter of PTX-0005 to PTX-0008, and the layout pin's field types equal this table,
and the inherited part of the type string equals `PqzAuth`'s; a mutant with `uint256 taxFloor`, and one with
`uint64 taxRateLo`, each changes a typehash and a selector and turns it red).

### 5.3 Checks, in order

<a id="PTX-0033"></a>**PTX-0033.** Cheap first; every refusal moves nothing.

1. Feature 23 (`FeatureNotSet(23)`, [PTX-0014](#PTX-0014)); a live class exists (`ConfTaxNotConfigured`);
   `block.number ≤ validUntilBlock`; the regulated hooks of a confidential transfer
   on kinds 12 and 13 for the sender, the `shieldIn` payer, the beneficiary and the verifier's payee, unchanged
   ([asset-suite.md §2.11](../../contracts/asset-suite.md#regulated-rules)). **The three credits, stated per party**
   (the built hooks read no credit of op 1 or op 7, so nothing is inherited here):
   - **The tax account and a non-zero `feePayee`** take the fee-leg seat
     ([CTR-AS-0025](../../contracts/asset-suite.md#CTR-AS-0025), the built `_feeRecipient`), as the public tax reads
     its recipient at every payment: frozen is `FeeRecipientFrozen(ua)`; on the deny list `Denied(ua)`; with KYC
     on, not eligible is `NotEligible(ua, 0)`. Kinds 12 and 13 have no allow list (`ALLOWLIST` is invalid on kinds
     10 to 13, CTR-GOV-0017), so the seat's `NotAllowed` cannot occur here and is no refusal of this entry. Both are public names, one set by an authority
     and one chosen by the payer, and this entry has no decoy (R2), so a refusal names nobody that was hidden. The
     amount is hidden, so the seat is taken whenever the leg exists, not only for a non-zero amount.
   - **The payee** is not read, as op 1's `toUA` is not ([CTR-GOV-0017](../../decisions/CTR-GOV-0017.md)): a frozen
     or denied seller still receives the credit and, while frozen, cannot move it out. A check here would stop
     nothing: the plain transfer beside this entry pays the same seller unread.
   - Cost before the proof: per seat one freeze read, one list read and, with KYC on, one bounded registry call, so
     at most two registry calls more than an op 1.
   The two seats are ruled (R22; [CTR-GOV-0017](../../decisions/CTR-GOV-0017.md)'s Change).
2. The class, the account and the terms ([PTX-0009](#PTX-0009)).
   Steps 1 and 2 come first; within steps 3 to 5 the order of the refusals is not fixed (the built debit's shared checks,
   the beneficiary, the version, the range and the fee word, run before the parties and the shapes): all precede step 6.
3. Parties: `fromUA`, `payee`, `taxAccount` and a non-zero `feePayee` pairwise distinct (`SelfTransfer`,
   `DuplicateRecipient`; `payee = taxAccount` is `TaxRecipientIsPayee`); each a registered UA holding a PQZ key of the
   token's class and scope (`AccountNotRegistered`). **The sender's key version is its current one:** `keyVersion`
   equals the version the registry holds as current, else `StaleKeyVersion(fromUA, keyVersion, current)`, as op 7
   requires: a stale version pays no one but its own holder (KV-8). The built debit-key read accepts an old version,
   for a holder's move to its new key, so the comparison is this entry's own line. With the auditor on, none is `auditorUA` (`AuditorAsParty`,
   finding F-4 of CTR-PQZ-0004), and under `FULL` the auditor is on (`AuditorRequired`). **Keys:** the keys the
   statement names (`pk_f`, the payee's, the tax account's, the fee payee's when present, `pk_a` when on) are
   pairwise distinct by their bytes, else `KeyReused(ua)` naming the UA of the later key in that order. It is
   `R_TXM`'s rule unchanged (`_distinct`: the code hash of each key pointer, which holds the key bytes alone).
   - **Why.** Two ciphertexts under equal key bytes and one `r` at one window give `v_j − v_k = Δ·(d_j − d_k)` and
     noise to anyone: every digit difference of the two amounts (CTR-PQZ-0004). In the payment group `v_N` and
     `v_T` sit at window 0, with `S = 0` `v_f` too, and the auditor's copies at windows 0 and 1 of `pk_a`
     (R0-1's fix, PTX-0022); in the fee group `v_F` and its auditor copy sit at window 0. Distinct UAs do not give
     distinct keys, so the UA checks above are not enough.
   - **What the registry covers.** A *proven* PQZ key belongs to one UA (`UAKeyInUse`, across the registry key and
     the scoped records; CTR-UA-0043), and a `PRECOMPILE` token accepts proven keys only: there two UAs with
     equal bytes cannot both be parties, but for two homes of one registry line (the owner's accepted residual,
     accounts.md). An `OFFCHAIN` token accepts an unproven key, checked on chain by length only, and an unproven
     key claims nothing in the registry: there two UAs can hold equal bytes, a copy of another holder's public key
     included.
   - **What the token's check covers.** Every case, on every token class, whatever the registry holds: it compares
     the bytes the statement will carry. It refuses every pair, also a pair in two groups (the fee payee against
     the payee, the sender against a leg with `S = 1`), where no difference would be public: one rule, as `R_TXM`
     has it. A UA that copies a party's public key can so be refused as a party itself and can stop nobody else,
     except through an account or auditor that an authority names: a tax account whose key equals a seller's
     refuses that seller's payments until the entry is changed (the mapping holder's risk of PTX-0009), and an auditor
     with a copied key is CTR-PQZ-0043's accepted risk. Equal opening KEM keys are not refused by the token: the leg index of
     PTX-0022 keeps their `kek` apart. The builder's `EQUAL_OPENING_KEYS`, and what no check covers:
     [PTX-0016](#PTX-0016).
   - **What a comparison of bytes cannot see: a related key. Every key the statement names carries a verified
     `R_REG` proof.** A key that differs in bytes can cancel the mask as an equal one does. In the payment group
     a payee key `pk_tax + δ` with a small `δ` gives `v_N − v_T = δᵀr + Δ·(d_N − d_T)` and noise, and a payee key
     that is `pk_a` shifted by one 16-coefficient window (a ring rotation, `X^{-16}·pk_a`) puts `v_N` on the
     window of the auditor's copy `v_aT`: either way the digit differences of `N` and `T` are public, which tells
     the payee `T` in T2 and T3 on a token without the opening, and, with the roles turned, tells a tax account's
     holder `N`. `KeyReused` passes both keys. What excludes them is the proof of possession, not a comparison:
     `R_REG` proves knowledge of the short secret of the key, and the secret of a key related to another
     party's is that party's secret (CTR-PQZ-0004, review M-3: "only the auditor can register one"). So the
     premise of this entry, on every token class and for all five keys (the sender's at `keyVersion`; the
     payee's, the tax account's, the fee payee's and the auditor's at their current versions):

     | Token class | Who verified `R_REG` for the key | Where a key without it stops |
     |---|---|---|
     | `PRECOMPILE` | the registry, on chain, when the version was stored; it holds the result as `proven` | the token's key read (the built `_usable`: `proven` and the set's length), for every party and the auditor: `AccountNotRegistered(ua)`. The tax-account setter reads the same way (PTX-0008) |
     | `OFFCHAIN` | nobody on chain: the token takes any stored key of the set's length (CTR-PQZ-0030) | the verifier service, before it signs: for each of the five keys the stored proof bytes hash to the record's and verify as `R_REG`, and the key has one owner (VS-0018 step 7; `POP_NOT_STORED`, `POP_HASH`, `POP_INVALID`, `KEY_OWNED_ELSEWHERE`). Its key list for the taxed entry is stated in §6.2, because a list left at op 1's (sender, one recipient, auditor) signs a payment whose tax account or fee payee holds a related key. Before that, and before any ciphertext exists, the builder's own check of the stored proofs (below) |

     On an `OFFCHAIN` token the exclusion **at landing** is therefore the verifier's, inside the trust that token
     class already places in it (§7.5). The fee group shares no randomness with the payment group, so a related
     key across the two groups opens nothing; it is checked all the same, one rule for five keys.
   - **The builder checks the registration proofs itself, before anything is encrypted.** The verifier checks
     after the ciphertexts have left the wallet, and a refused request is not private: the service, a relayer or
     a request row on a public store holds the ciphertexts of a payment that never lands (CTR-PQZ-0081's Change
     of 2026-12-03). A payee whose key is the tax account's plus a small `δ` would so read `d_N − d_T` from a
     payment the service refuses. So the premise holds before release, on every token class: for each key the
     builder encrypts to (the payee's, the tax account's, the fee payee's, the auditor's; the sender's key is its
     own) the build read of [PTX-0043](#PTX-0043) carries the registration evidence, all of it registry state:
     1. **`proven`** of that version's record (`pqzScopedKeyAt`, `pqzKeyAt`): the chain verified `R_REG` when the
        proof was stored. Enough on every token class, and the only evidence on a `PRECOMPILE` token.
     2. Else, on an `OFFCHAIN` token, **the stored proof bytes** (`pqzScopedPopOf`, `pqzPopOf`): they hash to
        the record's `pqzPopHash`, and the builder verifies them as `R_REG` in software, by the verifier that
        `pqz-ffi` holds (the one the service runs), under `PQZL_ID` and over that record path's message
        (CTR-PQZ-0030: one path is never evidence for another), for the key bytes it is about to encrypt to.
        A passed check may be cached, scoped to what was verified (PTX-0043's cache rule).
     3. **No event and no answer of the verifier service is evidence.** The proof's bytes are in state, so no log
        is read; the service has no route that checks a key without the payment, and asking it with the payment
        is the release this check comes before. A record that stores only the proof's hash has no evidence, as
        it has no verdict.

     A wallet may cache a key and the result of this check; what a cache replaces, and that the current
     evidence is still compared in each payment's build read, is [PTX-0043](#PTX-0043)'s cache rule (ruled, R27).

     A key without evidence is `KEY_REGISTRATION_UNVERIFIED`: nothing is encrypted, and nothing is sent to the
     service, a relayer or a store. A wallet build without the verifier accepts `proven` alone and refuses every
     other key by that name; it never leaves the check to the service. The service's own check of the five keys
     (§6.2) stays: it is what the token class trusts for the landing, and the builder's is what keeps an
     attempted payment private. The builder does not repeat the service's uniqueness duty (one owner per key):
     `EQUAL_KEYS` covers the five keys of the payment, and a copy held by a UA outside the payment shares no
     randomness with it.
4. Shapes: every field of its form present and of its length; no `u` all zero (`ZeroU`); coefficients `< q`; the
   reference ([PTX-0011](#PTX-0011), [PTX-0016](#PTX-0016)); the sender's checks of pq-zero-knowledge.md §7.4 (`p`, the inline window, `shieldIn`, `unitsOf ≤ K_MAX`,
   the beneficiary).
5. The public fee word: `fee = txFee + verifierFee` (`txFee = confidentialFee` with a beneficiary, else 0;
   `verifierFee` on `OFFCHAIN` only); no decoy fee exists on this entry. `≥ 2^64` is `AmountOutOfRange`.
6. The statement, built by the token from state and the arguments; `PqzTaxAuth`; then the proof: on a `PRECOMPILE`
   token `PQZ(OP_TRANSFER_TAX, statement ‖ proof)`, on an `OFFCHAIN` token the verifier's verdict (§6.2).

A statement view (arguments and binding in, statement bytes out) lets a prover and the node rebuild the exact bytes,
as `transferStatement` does. *Tests:* `PqzTax.t.sol` one negative per check with the state hash unchanged, each beside
the passing control; `test_statementView_equalsVerified`; `test_equalParties_refused` (the payee as sender, as tax
account, as fee payee; the auditor as each party: one case each, by the names of step 3);
**`test_staleSenderVersion_refused`** (the buyer rotates its key after it signed: `StaleKeyVersion`, the old
version's balance and the state hash unchanged; the control without the rotation lands; a mutant without the
comparison lets the old balance pay the seller and turns it red); **`test_creditSeats`** (the tax account frozen,
denied and not eligible, and the fee payee the same: six cases, each one change from an otherwise valid payment,
each by its name of step 1 and with the state hash unchanged; a frozen, a denied and a not-eligible payee: the
payment lands; mutants: the seat left off the tax account, and off the fee payee, each turns its three cases red);
**`test_keyReused_eachPair`** on an `OFFCHAIN` token, where two UAs can store one key: with pairwise distinct UAs,
one case per pair of (sender, payee, tax account, fee payee, auditor) holding equal key bytes, each
`KeyReused` with the later UA and the state hash unchanged; the positive control is the same payment with five
distinct keys, which lands; both forms `S = 0` and `S = 1`. Mutant: `_distinct` left out of the taxed entry turns
every case red (the call then reaches the verdict). `PqzTaxKeys.t.sol` `test_keyReused_precompileToken` (a registry
mocked without `keyOwner`, as `PqzKeyVersionsToken.t.sol` `test_keyReused_legs`: the payee's and the tax account's
key equal on a `PRECOMPILE` token is `KeyReused`), beside the registry's own `UAKeyInUse` test for a second proven
copy. `pqz-ffi` `tax_enc_equal_keys_refused` (the encryption of each form with two equal keys returns nothing, for each
of the ten pairs, by the ffi's own pairwise comparison of PTX-0012 and not by `Enc`'s window rule alone: the pairs in
two groups too; the control with distinct keys encrypts; a mutant that leaves the comparison to `Enc` turns the
cross-group pairs red) and `tax_auditor_windows` (with the auditor on, `v_aN − v_aT` is not
`Δ·(d_N − d_T)` plus small noise: the two copies sit at windows 0 and 1; a mutant that puts both at window 0
turns it red). **Related keys:** `scaas-pqz-verifier` **`tax_keys_all_checked`** (one row per party: the
sender's, the payee's, the tax account's, the fee payee's and the auditor's key stored with proof bytes that fail
`R_REG`: each `POP_INVALID` and no verdict; each with no proof bytes stored: `POP_NOT_STORED`; the control with
five proven keys gets its verdict; a mutant whose key list is op 1's turns the tax account's and the fee payee's
rows red); `PqzTaxKeys.t.sol` `test_unprovenKey_precompileToken_refused` (per party and for the auditor, a stored
key without `proven` on a `PRECOMPILE` token: `AccountNotRegistered`, state hash unchanged; the control with the
proven key lands; a mutant that reads the tax account's key without `_usable` turns its case red); `pqz-ffi`
**`tax_related_key_leaks`** under `test-hooks`, the reason kept as a test (a payee key made from the tax
account's public key plus a small `δ`, and one made from the auditor's public key shifted by one window, neither
with any secret: each differs in bytes from the four other keys, so the encryption's own comparison and the
token's `KeyReused` pass; from the published ciphertexts alone the test decodes every digit of `d_N − d_T`; the
control with an independent payee key decodes no digit; and the original key's stored `R_REG` proof does not
verify for either related key's bytes, so `tax_keys_all_checked`'s refusal is what stops them at landing and
the builder's check before release); `ua-rs` **`tax_registration_checked_before_encrypt`** on an `OFFCHAIN` token
(one case per key the builder encrypts to, the payee's, the tax account's, the fee payee's and the auditor's, and
per defect: stored proof bytes that fail `R_REG`, the related payee key of `tax_related_key_leaks` among them;
bytes that do not hash to `pqzPopHash`; no bytes stored; a valid proof of another record path: each
`KEY_REGISTRATION_UNVERIFIED`, with the encryption called 0 times and 0 requests to the verifier fake, the relayer
and the store, by counters. Controls: four keys with valid stored proofs build; a key with `proven` and no stored
bytes builds; a wallet build without the verifier builds with four `proven` keys and refuses an unproven key whose
stored proof is valid. Mutants: the check run after the encryption returns the refusal with ciphertexts made and
turns the counter red; a check that takes the service's later refusal as its own sends the request and turns the
request counter red); the cache: `tax_key_cache` (PTX-0043).

### 5.4 Effects and storage

<a id="PTX-0034"></a>**PTX-0034 — Every ciphertext, opening, envelope and sealed reference stays in contract state.**

- **Sender:** exactly a debit of pq-zero-knowledge.md §7.4: `acc` a reference to the new blob, `accUnits = 1`, `rolled = floor = p`,
  `sendCounter + 1`, the debit record; `totalShielded = totalShielded + shieldIn − fee`. `N`, `T` and `F` stay
  shielded, so the public supply invariants do not move.
- **Credits:** one pending slot per leg, in leg order, each one unit of its recipient's `K_MAX`; never refused for a
  full queue (CTR-PQZ-0008). Rollover is the existing one; on an opening token the holder-signed one with skip marks
  (CTR-PQZ-0041).
- **The blobs are the existing stored format, not a parameter.** An op blob is a concatenation of crypto objects in
  state (CTR-PQZ-0023, CTR-PQZ-0040), the one place the repository keeps such a format; the rule "no packed `bytes`
  holding several fields" governs call arguments, typed structs and node JSON, and PTX-0031 follows it. What a reader
  needs to parse a blob is not inferred from its length: it is the named record below.
- **The main blob** (one SSTORE2; `[x]` only in the form named):

  ```text
  R    = salt(16) ‖ P(u_pay) ‖ P(v_N) ‖ [P(v_aN)]_A ‖ payee(32) ‖ P(v_T) ‖ [P(v_aT)]_A ‖ taxAccount(32) ‖ payId(32)
           ‖ [env_0 ‖ be8(kemVersion_0)] ‖ [env_1 ‖ be8(kemVersion_1)]      (S = 0 only)
           ‖ [sealedRef(80)]                                                (S = 1 only)
  main = R ‖ [P(u_f)]_S ‖ P(v_f) ‖ [O_payee ‖ O_tax ‖ [O_aud]_A]_S ‖ ownTag(32) ‖ kv(8·n) ‖ u8(n),   n = 2 + A
  ```

  **It is the built layout of an own debit** (CTR-PQZ-0034, CTR-PQZ-0040): `R`, then on an opening token the
  sender's `P(u_f)`, then `P(v_f)`, then on an opening token one opening per reader, then the tail, on every key
  class and with `u8(n)` the blob's last byte. `kv` holds the key versions of the payee, the tax account and, when
  on, the auditor, in that order; `n` equals the number of openings. `ownTag` is CTR-PQZ-0034's, over `P(u) ‖
  P(v_f)` with `u = u_pay` (`S = 0`) or `u_f` (`S = 1`). So the sender finds and opens its new balance as after
  any debit, also after it rotated its key: last debit record → blob → the tail from the last byte → `ownTag`
  under the seed of the debit's key version → `(u, v_f)`. `R` to `taxAccount` is an op 7 `R` at `M = 2`, `G = 1`;
  `payId` and the envelopes or the sealed reference end `R`, so the objects after `R` sit at offsets that depend on
  the record's flags (below). `entryPtr[entryRef]` names the main blob; `entryRef` is CTR-PQZ's
  (`fromUA`, `sendCounter`), and `payId` is a separate word. With the auditor on at an epoch other than 0 the entry
  writes `entryAuditorEpoch[entryRef]`, as op 1 and op 7 do (CTR-PQZ-0043), so `auditorUAOf(entryRef)` answers for a
  taxed entry as for any other.
- **The fee blob** (a second SSTORE2, only with a fee leg, at every set):
  `P(u_fee) ‖ P(v_F) ‖ [P(v_aF)]_A ‖ feePayee(32) ‖ [O_fee ‖ [O_audF]_A]_S ‖ kv(8·n) ‖ u8(n), n = 1 + A`, the key
  versions of the fee payee and the auditor on every key class. It is no own debit: it holds no `v_f` and no
  `ownTag` (the payment's is in the main blob). The fee
  payee's pending slot points into it. One rule at every set: in one blob the largest form passes 64 KiB at
  `n2816-kmax65536` (43,669 + 22,569 = 66,238 B before any envelope) [derived from the layout].
- **Offsets** [derived; `U = n·PACK_BITS/8` the packed `u` (10,752 / 13,248 / 16,000 / 19,008 B per set), `V =
  2·PACK_BITS` the packed `v` (84 / 92 / 100 / 108 B), `a = A`, an opening 1,648 B]:

  | Object | Main blob offset | | Object | Fee blob offset |
  |---|---|---|---|---|
  | `salt` | 0 | | `P(u_fee)` | 0 |
  | `P(u_pay)` | 16 | | `P(v_F)` | `U` |
  | `P(v_N)`, `P(v_aN)` | `16 + U`, `16 + U + V` | | `P(v_aF)` | `U + V` |
  | `payee` | `16 + U + (1 + a)·V` | | `feePayee` | `U + (1 + a)·V` |
  | `P(v_T)`, `P(v_aT)` | `48 + U + (1 + a)·V`, `48 + U + (2 + a)·V` | | `O_fee` (`S = 1`) | `32 + U + (1 + a)·V` |
  | `taxAccount` | `48 + U + (2 + 2a)·V` | | `O_audF` (`S = 1`, `A = 1`) | `1,680 + U + (1 + a)·V` |
  | `payId` | `80 + U + (2 + 2a)·V` | | `kv` (`8·(1 + a)` B), `u8(n)` | `32 + U + (1 + a)·V + S·1,648·(1 + a)`; `u8(n)` the last byte |
  | `Y` = end of the fixed part of `R` | `112 + U + (2 + 2a)·V` | | | |
  | `env_0` (1,680 B, then `be8(kemVersion_0)`) | `Y` | | | |
  | `env_1` (1,680 B, then `be8(kemVersion_1)`) | `Y`, or `Y + 1,688` when `envelope0` is set | | | |
  | `sealedRef` (80 B, `S = 1`) | `Y` | | | |
  | `Z` = the length of `R` | `Y + E`, `E` the bytes of the envelopes or the reference present: 0, 1,688, 3,376 or 80, from the record's flags | | | |
  | `P(u_f)` (`S = 1`) | `Z` | | | |
  | `P(v_f)` | `Z + S·U` | | | |
  | `O_payee`, `O_tax`, `O_aud` (`S = 1`) | `Z + U + V`, then 1,648 and 3,296 further | | | |
  | `ownTag` | `Z + V + S·(U + 1,648·(2 + a))` | | | |
  | `kv` (`8·(2 + a)` B), `u8(n)` | 32 after `ownTag`; `u8(n)` the last byte | | | |
  | length | `145 + U + (3 + 2a)·V + 8·(2 + a) + E + S·(U + 1,648·(2 + a))` | | length | `33 + U + (1 + a)·V + 8·(1 + a) + S·1,648·(1 + a)` |

- **Length does not identify the form** [computed for the four sets]: on a token without the opening the 8 forms
  `(A`, an envelope to role 0, to role 1`)` have 6 distinct main-blob lengths, because one envelope to role 0 and
  one to role 1 are equal in length (1,688 B with the version); a reader that guessed would hand the tax account's
  envelope to the payee's parser. On an opening token the 4 forms `(A`, a reference`)` differ in length; that is a coincidence of sizes and no
  reader relies on it, nor on a taxed blob's length differing from an op 1 or op 7 blob's.
- **The built readers of an op blob, on a taxed entry.** Three built paths take `entryPtr[entryRef]` and read the
  blob from its end (`rOf`, which takes `n` from the last byte): `transferCiphertextHash`, `transferEntry` and
  disclosure. (1) `rOf` is **correct unchanged** on a taxed main blob, because the layout is the built one and `n`
  equals the number of openings: it returns `R`, so `transferCiphertextHash = keccak256(R)` and `transferEntry`
  is `R` (BUNDLE) or `keccak256(R) ‖ memo`, with `payId` and the envelopes or the reference inside `R`.
  (2) **Disclosure branches on `taxedBlob.part` before it reads a leg**: the built leg finder takes an op 7 shape
  from `R`'s length, which a taxed `R` does not have; for `part = 1` the legs come from the record and the offset
  table (leg 0 and 1 in the main blob, leg 2 in `other`), and the auditor copy's window is the leg's index in its
  group (0, 1, 0), not `j mod S_AUD`. (3) **The fee blob is never given to `rOf`**: no `entryPtr` names it, and it
  is read only through `other` and the fee payee's pending slot, by the offsets above. `pqzEntryBlob(entryRef)` returns the main blob's
  stored bytes and parses nothing; the fee blob has no `entryRef` and is read by its address ([PTX-0035](#PTX-0035)). (4) **A client's tail reader takes a taxed blob only with `taxedBlob.part = 1`**
  (`pqzBlobTailOf` in `clientkeys`, its equals in every `ua-*`): the fee blob also ends in `kv ‖ u8(n)` but has no
  `ownTag`, so the reader would return other bytes as the tag. With `part = 2` it refuses by name.
- **The blob record** (state, one word per blob of a taxed payment, written by the token; `PqzStorage`, a mapping
  appended after its last slot): `taxedBlob(address blob)` returns the named fields `part` (0 = not a blob of a taxed
  payment, 1 the main blob, 2 the fee blob), `opening` (`S`), `auditorOn` (`A`), `feeLeg` (`F`), `envelope0` and
  `envelope1` (whether the envelope of that role is present), `sealedRef` (whether the sealed reference is present), `taxClass` (the class the payment landed in, 1 to 16, on both blobs), `auditorEpoch` (the token's `auditorEpoch` when the payment landed, on both blobs; 0 with `auditorOn` off) and `other` (for a main blob its fee blob, 0 without a fee leg; for
  a fee blob its main blob); all of it is one word (an address, a `uint32`, a `uint8`, a two-bit part and six flags: 208 bits). The view also returns `auditorUA`, the auditor of that epoch as the token resolves it (the built `auditorAt` of CTR-PQZ-0043: the current auditor for the current epoch, the history's otherwise; 0 with `auditorOn` off). **So a reader that starts from a pending slot has the auditor of the landing from state**, whatever was replaced since: the slot gives the blob, the blob its record, the record the auditor. It needs no `entryRef`, to which no state path leads from a pending slot, and no epoch written into the blob's bytes. **From an `entryRef`:** `taxedEntry(bytes32 entryRef)` returns the main blob's address (`entryPtr[entryRef]`) and that blob's record, 0 and `part = 0` for an entry that is unknown or not taxed. It is the one read that leads from an `entryRef` to the record for a reader that takes views and no storage slot, the verifier service among them (§6.2); a client may read the pointer's slot as it does for the built ops. It adds no state. The token lands a payment in the class its buyer signed (PTX-0015); the seller matches its invoice by `payId`, the amount it opens and this record's `taxClass`. The record, with the offsets above, places every object; `part = 0` tells a reader that
  the blob belongs to another op and is parsed by that op's rule. Every reader starts from state it already has:

  | Reader | Path, all in state |
  |---|---|
  | Sender (recovery from its seed) | `sendCounter` → `entryRef` → `entryPtr` → the main blob → `taxedBlob` → `other` = the fee blob; the memo. The SDK's walk: [PTX-0045](#PTX-0045) |
  | Payee, tax account's holder | its pending slot → the main blob → `taxedBlob` (`part = 1`) → `taxClass`, `auditorUA` of the landing (the reference's key, PTX-0016), its `v`, its opening, `payId`, the envelope of its role or the sealed reference |
  | Fee payee (a relayer) | its pending slot → the fee blob → `taxedBlob` (`part = 2`) → its `v`, its opening, `auditorUA` of the landing; `other` → the main blob for the parties and `payId` |
  | Auditor, and a disclosure of any leg | `entryRef` → `entryPtr` → the main blob → `taxedBlob` → its copies and opening of the payment group, the sealed reference; `other` → the fee blob for `v_aF` and its fee-group opening |

- **Ceiling.** A test (`test_blobSize_underCeiling`, each set) holds each blob, with both envelopes or the reference, under the two limits that bound
  it at every set: the 64 KiB line of a stored blob (65,536 B with SSTORE2's one-byte prefix) and the pending slot's
  16-bit offsets (65,535). The largest main blob is 43,669 + 80 = 43,749 B at `n2816-kmax65536` (an opening token with the reference; without the opening 19,717 + 2 × 1,688 = 23,093 B); at `n2304-kmax4096` 32,149 B and 17,253 B [derived].
- **Sizes** [derived from the layout with `PACK_BITS`-packed objects, a 1,648 B opening, the main blob's tail of `33 + 8·n` B and the fee blob's of
  `8·n + 1` B on every key class, no envelope and no reference; not measured], main + fee:

  | Set | `S=0, A=1`, no fee | with fee | `S=1, A=1`, no fee | with fee |
  |---|---|---|---|---|
  | `n2048-kmax1024` | 11,341 | + 10,969 | 27,037 | + 14,265 |
  | `n2304-kmax4096` | 13,877 | + 13,481 | 32,069 | + 16,777 |
  | `n2560-kmax16384` | 16,669 | + 16,249 | 37,613 | + 19,545 |
  | `n2816-kmax65536` | 19,717 | + 19,273 | 43,669 | + 22,569 |

- **Proof log** ([CTR-PQZ-0035](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0035)). Under `LOG` the taxed debit emits
  `PqzDebitProof` as every debit does, and its `header` field holds the verified statement's first 1,024 bytes: the
  debit header and the rule block (640 B on every other op; the field is `bytes`, the event does not change). The
  block's tax and fee words and `minAmt` (word 7) are the token's state at landing, which a later change of a class, of `minAmt` or of a floor replaces,
  and the blob keeps only `taxClass`. A reader tells the two header lengths by the op tag (word 0).
- **Changed (owner 2026-12-27; BUILT on the EVM contracts and their readers, UNAUDITED).** A payment is found from contract state
  ([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)). Every blob a pending slot can name gains an origin before its
  count byte, so each payee reaches the payment's reference, sender and counter from its slot
  ([PFS-0003](2026-12-27-payment-from-state.md#PFS-0003), [PFS-0004](2026-12-27-payment-from-state.md#PFS-0004)); the
  entry's pointer word records the versions of the terms the payment was proven against, and the terms' words of the
  rebuild below come from state ([PFS-0010](2026-12-27-payment-from-state.md#PFS-0010) to
  [PFS-0012](2026-12-27-payment-from-state.md#PFS-0012)). `R` does not change.
- **Rebuilding a past taxed statement: the complete inputs.** It is CTR-PQZ-0035's rebuild of a debit with the
  block added; nothing else is needed, and nothing less is enough:
  1. **Header and block** (32 words). `LOG`: the event's `header`. `NONE`: rebuilt as CTR-PQZ-0035 rebuilds a
     header, and the block from the transaction's calldata (every block word but `envHash` is a named argument;
     `envHash` is recomputed from the envelopes or the reference, PTX-0011, PTX-0016). **The fee of the landing,
     under `NONE`.** The header's `fee` word (word 8) and, on the direct form of an `OFFCHAIN` token, the binding
     word (it folds the verifier fee in, `TAG_DIRECT_MODE_VF`, CTR-PQZ-0036) hold the fee in force when the
     payment executed. No argument and no state keeps it, and `verifierFee` has a setter: it may have changed
     since, also later in the same block, so neither the token's value in force nor a state read at the payment's
     block is a source. The source is the payment's own `ConfidentialPaymentTaxed` event (PTX-0035), in the
     receipt of the transaction whose calldata this rebuild reads anyway: its `fee` field is word 8, and
     `verifierFee = fee − txFee`, where `txFee` is `confidentialFee` when the event's `beneficiary` is not 0 and
     else 0 (`confidentialFee` is a creation word without a setter). The two fee floors, `minAmt` and the tax
     words are block words and come from the calldata. Under `LOG` the logged header holds both words.
     **Changed (owner 2026-12-27; BUILT on the EVM contracts and their readers, UNAUDITED):** the fee of the landing comes from state on every token:
     `verifierFee` keeps its versions and the entry's pointer word records the one of the landing, so the event is no
     source and the option below, `proofStore` 2 `NONE_FEE` with `taxedFeeOf`, is removed, its code to `legacy/`
     ([PFS-0015](2026-12-27-payment-from-state.md#PFS-0015)).
     **In state, as an option of the token** (ruled, R28). `proofStore` gains the value 2 `NONE_FEE`: no proof
     log, as `NONE`, and the taxed entry writes the fee of the landing into state, one word per payment in a
     mapping by `entryRef` appended to `PqzStorage` (`fee` and `verifierFee`, two `uint64`, and a set flag);
     `taxedFeeOf(bytes32 entryRef)` returns `stored`, `fee`, `verifierFee`. It is the same switch, under the same
     bit 24 `PQZ_PROOF` and `setProofStore`, in the same byte of slot 0 and the same 8-bit field of the debit
     record, so no layout moves and the typed op `UASetProofStore` is unchanged; only the range check moves from
     "above 1" to "above 2" (`ProofStoreInvalid`), at `init` and in the setter. **Default off:** creation
     takes 0, 1 or 2 (the range check at `init`, below); the default is 0, and a token created with 0 or 1, as
     every token today, writes no such word. A token created with 2 writes it from its first taxed debit. **Read at landing:** the entry reads `proofStore`
     once, the debit record keeps the mode its debit ran under (CTR-PQZ-0035), and a later `setProofStore`
     neither adds a word to an earlier payment nor removes one. **Nothing changes under `LOG`** (the header is
     logged and no word is written) nor under `NONE`. On every built debit value 2 behaves as `NONE`; their
     rebuild's fee is CTR-PQZ-0035's and is not changed here. A client that reads `proofStore()` treats 2 as
     `NONE` for everything but this word. **Every built reader and setter of the value, by layer** (a token set
     to 2 must stay usable by every built op, so each moves with the contract, none later):
     - *contract:* the range check at `init` and in `setProofStore` (`PqzStateLib`: above `LOG` today) admits 2
       and refuses 3; the log branch (`PqzCore`: `proofStore != LOG` returns) and the debit record's 8-bit
       field are right as built; the kinds without PQZ still refuse any non-zero `proofStore` in a creation
       config (`MetaTokenBase`, `ZetherLib`); the built pins of `ProofStoreInvalid(2)`
       (`PqzProofStore.t.sol`, `GovProofBit.t.sol`) move to 3;
     - *`ua-rs`:* the debit-record decoder (`facade/pqz_path.rs`) refuses a record whose `proofStore` is above
       1, and the release check of `pqz-read` takes any answer of `proofStore()` but 0 or 1 for a release
       before 3h: both admit 2 and refuse 3; the proven path's header rule (`proofStore == 1` ⇔ a header) is
       right as built;
     - *SDK:* the token check of `confidential/pqz.rs` refuses a `proofStore` above 1 as `TokenUncatalogued`:
       it admits 2; `admin_ua_set_proof_store` and the CLI pass `next` through and need no change;
     - *node:* the lane-cap rule compares with `LOG` only (`guard.rs`), so 2 takes the `NONE` branch, and the
       indexer's `ProofStoreSet` row carries any value: no code moves;
     - *`clientkeys`:* `pqzDebitRecordOf` returns the field unchecked: no code moves; *verifier service:* it
       does not read the value;
     - *vectors:* the typed op `UASetProofStore` and its rows are unchanged (`uint8 next`); no row of
       `state.json` or `create_config.json` moves. **The reader names its source:** it takes the mode from the debit
     record, never from the token's mode in force: 1 the log (`log`), 2 `taxedFeeOf` (`state`), 0 the event
     (`event`), and returns that name with the rebuilt statement. So every fee word of a rebuild has a source of
     the landing; under 0 that source is the receipt, which a reader of calldata alone does not have (§5.5).
  2. **The debit record** `pqzDebitRecord(fromUA, sendCounter)`: `prevBlob`, `p`, `deltaP`, `shieldIn`,
     `keyVersion` (CTR-PQZ-0033). The taxed debit writes it as every debit does.
  3. **`Σ = (u_Σ, v_Σ)`**, by CTR-PQZ-0033's rule: the predecessor blob's `(u, v_f)` (none for the account's
     first debit; for a predecessor that is itself a taxed main blob, at the offsets its record gives, with
     `u = u_pay` for `S = 0` and `u_f` for `S = 1`), plus the pending window `[p − deltaP, p)` of
     `(fromUA, keyVersion)` (`pqzPendingCt`), where a slot marked skipped adds zero (`pqzSkipped`, CTR-PQZ-0041),
     plus `Trivial(shieldIn)`.
  4. **The keys, by version:** `pk_f` at the record's `keyVersion`, which may no longer be current; the payee's,
     the tax account's and the auditor's at the versions in the main blob's tail; the fee payee's at the version
     in the fee blob's tail; the auditor is `taxedBlob.auditorUA`, the auditor of the landing.
  5. **The ciphertexts of the payment:** `u_pay`, `v_N`, `v_T`, `v_f`, `[u_f]` and the auditor copies from the
     main blob, `u_fee`, `v_F` and its copy from the fee blob (`other`), each at its offset from the record.
  6. **The proof:** `LOG` the event's; `NONE` the calldata's.
- **Memo:** CTR-PQZ-0023's encoding with `M = 2` or `3` legs (`18 + 40·M`: 98 B or 138 B), so the sender recovers
  `N`, `T`, `F` and the parties from state and its seed.
- **Disclosure:** CTR-PQZ-0014's relations, kinds and refusals unchanged; a leg of a taxed entry is addressed by its leg index, under the token's own
  `proofSystemId`, and found by the record, not by `R`'s length (above).

*Tests:* `PqzTax.t.sol` `test_blob_layout` (for each form `(S, F, A)` and each combination of envelopes: every object read back at
the offset the table gives from the record's fields, never from the length; with no, one and two envelopes, and with and without the reference), `test_taxedBlob_record` (the fields of
every form; the record is one storage word; `taxClass` of two payments in two classes, on both blobs; `other` in both directions; an op 1 blob and a burn's blob give `part = 0`; `taxedEntry(entryRef)` returns the main blob's address and `taxedBlob` of it, and `part = 0` for an op 1 entry and for an unknown `entryRef`),
`test_blob_equalLength_formsTold` (two payments whose main blobs are equal in length, one with the envelope to role 0
and one to role 1: each reader finds its own envelope; a mutant that swaps the two record fields turns it red),
`test_blob_feeGroupSeparate`, `test_blobSize_underCeiling` at four sets with both envelopes and with the reference,
`test_credits_oneSlotPerLeg`, `test_supply_unchanged`, `test_senderRecoversFromState`;
**`test_tail_onEveryForm`** (for each form `(S, F, A)`, with and without envelopes or the reference: the main blob's
last byte is `2 + A`, the `8·n` bytes before it are the key versions of the payee, the tax account and the auditor
read from the registry at landing, the 32 before them the call's `ownTag`; the fee blob's last byte is `1 + A`; a
mutant that writes the envelopes after the tail, and one that leaves the tail off with `S = 0`, turn it red);
**`test_builtReaders_onTaxedEntry`** (for the same forms: `transferCiphertextHash(entryRef)` equals `keccak256` of
an `R` the test builds from the objects it sent, and `transferEntry(entryRef)` equals that `R` or
`keccak256(R) ‖ memo`; the control is the same two views on an op 1 entry of the same token; a mutant that writes
`n = 2 + F + A` turns both red); `test_entryPtr_isMainBlob` (`taxedBlob(entryPtr[entryRef]).part == 1` for every
taxed entry; a mutant that stores the fee blob's address there turns it and the two views red);
`clientkeys` and `ua-rs` **`tail_reader_refuses_fee_blob`** (a fee blob with its record, `part = 2`, is refused; the
control is the main blob of the same payment, whose `ownTag` it returns; a reader that ignores `part` turns it red);
`test_disclosure_taxedEntry_byRecord` (a disclosure of each leg, the auditor's copies at windows 0, 1, 0, verifies
on a payment with one envelope and on one with none, whose `R` differ in length; a mutant that sends a taxed
entry through the op 7 shape finder is `BadPayload` and turns it red); `ua-rs` **`tax_restore_after_key_rotation`**
(a taxed debit with `S = 0` and one with `S = 1`, then the sender's key version + 1: a wallet restored from the
mnemonic and state alone finds each debit's blob, verifies `ownTag` under the old version's seed and opens `v_f`
to the balance the debit left; the control is the same restore after an op 1 debit; a reader that takes the tail
from a fixed offset instead of the last byte fails on the payment with an envelope); **`test_taxedBlob_auditorOfLanding`** (audited payments with a fee leg at epochs 0 and 1, then two more auditor
replacements: `taxedBlob(main).auditorUA` and `taxedBlob(fee).auditorUA` are each payment's auditor of the landing,
and equal `auditorUAOf(entryRef)`; mutants: a view that returns the current `auditorUA`, the epoch left unwritten
on the fee blob, and the `entryAuditorEpoch` write left out, each turns its case red); `ua-rs`
**`tax_reference_after_auditor_replaced`** (the payee and the tax account's holder, each restored from the mnemonic
and state alone and starting from its pending slot, open the sealed reference of a payment after two auditor
replacements, with no log and no identifier from the sender; the control reader that takes the token's current
auditor gets "no reference"); `test_proofLog_taxedHeader` (under `LOG` the event's `header` is 1,024 B and equals
the statement view's first 1,024 B; an op 1 debit on the same token logs 640 B) and `ua-rs`
**`tax_statement_from_log_after_terms_changed`** (after the class's words, `minAmt`, the fee floors and the auditor changed,
and with the calldata unavailable: the statement rebuilt from the inputs listed above equals the one
that was verified, and the logged proof verifies against it; the control reader that takes the words from the
token's state in force rebuilds another statement and the proof fails; a mutant token that logs 640 B leaves the
reader without the words) and **`tax_statement_rebuild_chain`** (one sender on an opening token: a taxed debit,
then a second taxed debit whose window holds two pending credits of which one is marked skipped and which has a
non-zero `shieldIn`, then the sender rotates its key; with the calldata unavailable each of the two statements,
rebuilt from the six inputs alone, equals the verified one byte for byte and its logged proof verifies; one
control per input taken wrong, each of which rebuilds another statement so that the proof fails: the window taken
empty, the skip mark ignored, `shieldIn` left out, the predecessor's `u_pay` taken where `u_f` is the balance's
`u`, the sender's current key in place of the record's version; the same on a token without the opening with
`u_pay` as the predecessor's `u`) and **`tax_statement_rebuild_none_after_fee_change`** (an `OFFCHAIN` token
under `NONE` with a verifier fee of 7: a direct taxed payment with a beneficiary and a relayed one without, then
`setVerifierFee(2)`, for one such pair in the same block after the payments: each statement rebuilt from the
calldata, the event's `fee` and the other inputs equals the verified one byte for byte, the binding word
included, and the calldata's proof verifies; controls, each of which rebuilds another statement so that the proof
fails: the fee taken from the token's value in force, and from a state read at the payment's block; a mutant
reader that takes `verifierFee = fee` with a beneficiary set turns the direct case red); `PqzTax.t.sol`
`test_event_feeOfLanding` (the event's `fee` equals word 8 of the verified statement, for a payment with a
beneficiary and for one without, each followed by a `setVerifierFee` in the same block; a mutant that emits
`verifierFee` alone turns the beneficiary case red); **`test_feeOfLanding_option`** (`proofStore` 0: a payment
writes no fee word, `taxedFeeOf` returns `stored = false`, and its state gas equals the built pin; 2: one more
slot, `taxedFeeOf` returns the fee and the verifier fee of the landing after a later `setVerifierFee`, also one
in the same block; 1: no word and the 1,024 B header logged; a change between two payments, 0 → 2 and 2 → 0:
each payment's record keeps its own mode, the earlier one gains or loses nothing; a token created with 2 stores
the fee of its first taxed debit, and one created with the default 0 stores none (a mutant that keeps the built
creation bound, above 1, refuses the creation with 2); `setProofStore(3)` and a
creation config with 3 are `ProofStoreInvalid`; an op 1 debit under 2 writes no word and logs nothing; mutants: a
word written under 0, none written under 2, and the fee read after the call from the value in force, each turns
its case red) and `ua-rs` **`tax_rebuild_fee_source`** (three payments on one `OFFCHAIN` token under modes 0, 2
and 1, then a `setVerifierFee`: each statement is rebuilt byte for byte and the reader reports `event`, `state`
and `log`; with the token's mode changed after the payments the reports are the same; a mutant reader that takes
the mode from the token in force looks for a word that is not there and turns it red); **the built readers under
2** (one test per layer the value reaches, each with 3 refused beside it): `PqzProofStore.t.sol` and
`GovProofBit.t.sol` with their range pins moved from 2 to 3 and an op 1 and an op 7 debit landing under 2 with no
`PqzDebitProof` log; `ua-rs` `pqz_path` (a debit record with `proofStore` 2 decodes, 3 is refused: the built
unit pin of 2 moves) and `pqz_read` (a token answering `proofStore() = 2` is read, one answering 3 is refused);
SDK `confidential_pqz` (a built transfer on a token whose slot 0 holds 2 is prepared; 3 is `TokenUncatalogued`;
the mutant that keeps `> 1` turns it red); node `proof_store_over_lane_cap_refused` with a third case (2: the
plain refusal of `NONE`, never `PROOF_STORE_OVER_LANE_CAP`); `PqzTaxInvariants.t.sol`: `balanceOf(SHIELD_POOL) == totalShielded·shieldScale`, no
slot deleted, `unitsOf ≤ K_MAX` for every party after any sequence; `test_disclosure_eachLeg`.

### 5.5 Events and reads

<a id="PTX-0035"></a>**PTX-0035.** Events carry no amount but the public fee: `Debited` and one `Credited` per leg as
today, and `ConfidentialPaymentTaxed` with `entryRef`, `fromUA` and `payee` indexed, `taxAccount`, `feePayee`,
`beneficiary`, `fee`, `sendCounter`, `payId`, `taxClass` and both blob addresses. The setters emit one event each with the
old and new values and, for a pending change, its `eta`. **No reader needs an event for a balance, a credit, a ciphertext or a
reference:** the events repeat state, and a reader that lost every log recovers all of those from state. **Two
things are not always in state. The public fee of the landing** (the event's `fee`), which only the rebuild of a
past statement under `NONE` reads (PTX-0034). With `proofStore` 2 it is in state (`taxedFeeOf`); with 0 it is in
the event alone, so that rebuild needs the payment's receipt beside its calldata: a reader that has the calldata
and no receipt cannot in general rebuild the statement of a payment made under 0, because the verifier fee may
have changed since. **And the tax words of the landing:** the blob record keeps `taxClass`, and the class's words
at that payment are in the landed call (its calldata, or the logged header under `LOG`), not in state once the
class has changed; the seller's comparison reads them there (PTX-0015). Reads, all from state: the class views (PTX-0006),
the fee-floor view (PTX-0007), `taxAccountOf(seller)` and the default, `minAmt`, the tax proof id, the statement view,
the blob record `taxedBlob` (by `entryRef`: `taxedEntry`) with the payment's `taxClass` and its auditor of the landing, and through it both blobs of an entry ([PTX-0034](#PTX-0034)'s reader table: the sender,
the payee, the tax account's holder, the fee payee, the auditor and a disclosure each reach every ciphertext, opening,
envelope and reference they need), the blobs' bytes (the main blob by `pqzEntryBlob(entryRef)`; any blob, the fee blob too, by its address: the code of an SSTORE2 pointer after its one-byte prefix, `eth_getCode`, the read the built clients use for every pending slot's pointer; no view is added for it), and in the main blob each stored envelope and the sealed reference, by the
record's offsets (no view of their own). *Tests:* `PqzTax.t.sol` `test_events_noAmount` (topics and data against the expected encoding);
`test_reads_recoverWithoutEvents`: after a payment of form `(1,1,1)` with the reference in class 1 and one of form `(0,1,1)` with both envelopes in class 2, and with no log read, each
of the five readers of that table and a disclosure of leg 2 reach their objects by the reads named here alone (the views, and a blob's code by its address) and the objects equal
the ones sent, and the payee and the tax account's holder read each payment's `taxClass`; a mutant that leaves `other` unwritten turns the sender's, the auditor's and the disclosure's case
red, and one that leaves `taxClass` unwritten turns the class read red.

## 6. Layers

Each layer has its row here or a PLANNED reason. Build order is the layer order; nothing above L2 waits for the pqz
gate (it is a post-check).

### 6.1 L0 core (SPECIFIED)

`pqz-core/pqzl`: `R_TX_TAX` in the Rust production prover and verifier and in the C oracle, wasm32, the generic and
both specialised verifiers; generated parameters for eight forms at four sets; `pqz-stmt`: the forms, the block decoder,
the two ids; `pqz-ffi`: the group seeds and openings (PTX-0022) and the memo at `M = 2, 3`; `gen_set.py`: the labels,
ids and op tag. Any change here is a relation change: new ids (done by PTX-0021), new vectors in every client, and the
full pqz gate (`pqz-gate.yml`, four sets) once, on the final core tree. A transcript or statement bug fixed in one
implementation is checked in all of them. Requirement on the linear rows: the rate words enter as public coefficients
that prover and verifier compute from the statement, as the keys do in rows 3.

**Parameter records, per form and set, before any proof is trusted.** The eight forms are eight new ABDLOP specs per
set with a larger witness than any built one. Each needs its two records in the set's directory, which `make.sh` and
its scripts write and the gate does not: `e-s1.txt` (the lattice-estimator check of the spec: MSIS β, hiding MLWE
uSVP and dual_hybrid ≥ 450) and `e-s0.txt` (the set budget, the exactness of the binary and ℓ2 norm proofs of the
relation, the Fiat–Shamir soundness per round). §7.4's integer reading rests on the exactness record: a range that
is only approximate there is a row that can wrap. A form that misses a target at a set is a parameter ruling, the
owner's, with the record's numbers; it is not fixed by editing a generated file. *Tests:* `gen_set.py --all --check`
lists the new specs; the two records exist for each of the 32 form-and-set pairs and state every target met
(`test_gen_set.py` `tax_records_present`, which fails on a missing or a failing line).

### 6.2 L1 precompile and verifier service (SPECIFIED)

- **Precompile:** op 16 `TRANSFER-TAX` (ops 1–15 are taken, PQP-0050 to PQP-0054), framed as ops 1–7, served under
  `PQZL_TAX_ID` only; `PQZL_TAX_SPLIT_ID` answers `…00` there. Its gas rows in `pqz-core/nethermind/chain/engine-pqz.json` are calibrated on measured
  verify time (`n2304-kmax4096`: [CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#tax-calibration); the other sets provisional); no timing run starts without asking the owner. The Nethermind plugin gains the op.
- **Verifier service:** `pqz-offchain` `verify_offchain` dispatches both tax ids; the verdict binds the op, the id and
  the statement as for op 1; `scaas-pqz-verifier` serves it with the same refusals. For a taxed statement (word 0
  the op tag of PTX-0021) the service compares word 1 with the token's tax id of its opening flag, read from the
  token's tax-id view, where for the built ops it compares the token's `proofSystemId()`, and signs the verdict
  with that id; another id is refused, after the length, `STATEMENT_PROOF_SYSTEM` or `PROOF_SYSTEM` (VS-0003's
  Change states which and in what order). A renewed verdict takes the same id.
  - **Admission of the entry is the service's rule:**
    [VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003)'s Change of 2026-12-22 (the row of
    `mtxConfidentialPayWithTax`: op byte 16; the buyer's `pqzAuth` checked as `PqzTaxAuth` under its own purpose,
    from the twelve block words, `taxClass` and a body that begins at byte 1,024; the eight statement lengths
    and the two tax ids; the key list; both transports). Without that row the built service refuses a taxed
    request before dispatch (`BAD_REQUEST` for the entry, `STATEMENT_LENGTH`, `STATEMENT_PROOF_SYSTEM`), and a
    service that checked the buyer as `PqzAuth` would refuse every correct one. This spec states only what the
    token fixes: the struct, the view, the id, the keys.
  - **The request's shape.** `op.args` is the argument struct of PTX-0031 and nothing else; the strict decode
    refuses any other field (`BAD_REQUEST`). The buyer's `pqzAuth` is the request's own top-level field
    (VS-0001), as for every debit. Nothing of the seller's invoice is part of a request (PTX-0015).
  - **Depth, per request form; neither bound moves.** Today's built route takes a body without an
    authentication field: the deepest value of a taxed request there is an opening inside the struct (`op` →
    `args` → a `PqzOpening`: three containers below the request object), inside the built bound of four
    (`MAX_DEPTH`). The authenticated request (VS-0005) carries `pqzAuth`: an `msig` buyer with a member `msig`
    reaches five containers below the request object (`pqzAuth` → `members` → a member → its inner signatures →
    one of them), and six in a mailbox row, which are VS-0005's bounds of five and six for every debit's
    `pqzAuth`.
  - **The statement** (VS-0018 step 6): the token's taxed statement view on `op.args` at the pinned block equals
    the request's `statement` byte for byte.
  - **The keys** (VS-0018 step 7, CTR-PQZ-0030): the key list of a taxed statement is every key it names, in the
    statement's order: the sender's at `args.keyVersion`, the payee's, the tax account's and, with a fee leg,
    the fee payee's at their current versions, and with `auditorOn` the auditor's. Each passes the built key
    check (one owner, the stored proof bytes, `R_REG`), which is what excludes a related key on an `OFFCHAIN`
    token ([PTX-0033](#PTX-0033) step 3).
  - **A disclosure of a leg of a taxed entry** is the built `verifyTransferAmount` request, under the token's
    ordinary `proofSystemId()` and never a tax id (PTX-0034). The service finds the leg's owner by the blob
    record, not by the blob's length: it reads `taxedEntry(entryRef)`; `part = 0` is the built path unchanged;
    with `part = 1`, leg 0 is the `payee` and leg 1 the `taxAccount`, each at its offset in the main blob
    (`pqzEntryBlob`), and leg 2, only when the record has `feeLeg`, is the `feePayee` at its offset in the fee
    blob, read as the code of `other` at the pinned block; any other leg is the lookup's `UNKNOWN_ENTRY`. **The auditor
    of a taxed entry comes from the record too:** the subject of role 3 and the key of kind 2 are
    `taxedEntry(entryRef).auditorUA`, and only when the record has `auditorOn`; an entry without it has no
    auditor subject (`SUBJECT_MISMATCH`). The built rule (the copies found by `_legOf`, the UA by
    `auditorUAOf(entryRef)`) is not used on a taxed entry: `_legOf` cannot parse its blob, and `auditorUAOf`
    alone answers epoch 0's auditor for an entry that opted out. The built owner lookup, which takes an op 7
    shape from the blob's length, is never given a taxed blob. **A leg the entry does not have** (leg 2 without
    `feeLeg`, leg 3 and above) does not reach the lookup through a request: the token's disclosure statement
    view runs first (VS-0018 step 6; in the built service before the key list) and reverts for it, so the answer
    is `STATEMENT_VIEW_REVERTED`; on the authenticated request with `subjectRole` 2 the subject's read (step 4)
    finds no party and answers `SUBJECT_MISMATCH` before that. `UNKNOWN_ENTRY` is the lookup's own refusal and is
    tested on the lookup.
- **Without the precompile** ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)): the software path PQZ already uses
  on such a chain (an `OFFCHAIN` token and its verifier, §9.5 of pq-zero-knowledge.md) serves the taxed entry with
  the same checks, limits and refusals; the kind is never disabled.

*Tests:* `pqz-ffi` `verify_input` rows for op 16 (valid, each decoder negative, the split id on the precompile path);
the plugin's op 16 rows equal the library's; `pqz-offchain` rows for both ids; `scaas-pqz-verifier` `tax_verdict_id` (for each tax id a verdict whose
`proofSystemId` is that id; a statement of a taxed length whose word 1 alone is the token's ordinary id, and an op 1
statement whose word 1 alone is a tax id: `STATEMENT_PROOF_SYSTEM`; word 1 alone the other tax id: `PROOF_SYSTEM`); a verdict for op 1 does not admit a
taxed entry (`PqzTax.t.sol` `test_verdict_opBound`); `scaas-pqz-verifier`, each through the HTTP service:
**`tax_request_shape_http`** (on today's route a taxed request passes the depth check, three containers, and
gets its verdict; the same body with an unknown field added inside `args` is `BAD_REQUEST`, and with a value
nested two levels below an opening `JSON_TOO_DEEP`; a mutant that raises `MAX_DEPTH` turns that refusal red); **`tax_disclose_owner_by_record`** (legs 0, 1 and 2
of a payment of form `(0,1,1)` with one envelope and of one of form `(1,1,1)` with the reference: each
disclosure gets its verdict under the token's ordinary id against the leg owner's key; leg 2 of a payment
without a fee leg, and leg 3, are `STATEMENT_VIEW_REVERTED`, the token's view refusing them before the lookup; the
control is an op 7 entry's legs, unchanged; mutants: the taxed blob handed to the built length-based lookup, and
leg 2 looked for in the main blob, each turns its legs red); **`tax_disclose_auditor_by_record`** (two taxed
entries on one token whose `auditorUAOf` answers the same UA for both, one with `auditorOn` and one that opted
out: the auditor's disclosure of a leg of the first gets its verdict, on a token without the opening as kind 2
and on an opening token as kind 0 with role 3; of the second it is `SUBJECT_MISMATCH` with no proof check; a
mutant that takes the subject from `auditorUAOf` alone admits the second); **`tax_leg_owner_lookup_refuses`** (the lookup
function alone, given a record without `feeLeg` and leg 2, and any record and leg 3: `UNKNOWN_ENTRY`; the control,
leg 1, returns the tax account; a mutant that maps leg 2 to `other` without reading `feeLeg` turns the first red);
`tax_keys_all_checked` (PTX-0033); the admission tests of the entry, `tax_request_admission` and
`tax_request_auth_both_transports`, are the service spec's (VS-0080).

### 6.3 L2 contract (SPECIFIED)

§3.3 and §5, on kinds 12 and 13; `ConfidentialConfig` is the built one (PTX-0005); the feature checks of PTX-0014; six setters with six GovernanceRouter typed ops (a class, a class's retirement, `minAmt`, the default account, a seller's
entry, the fee floors), each with its pinned typehash and the chain word, relayable at fee 0; bits 33 and 34 in
`GovernanceBits` and the feature and role masks of kinds 12 and 13 (34 in the contract-only mask too; the `msig` clause of the grant check reads `MSIG_HOLDER_BITS`, and `REGULATED_ROLES`, the masks of every other kind, the masks of bit 21 and the wrap's leg check are unchanged, PTX-0008), so a creation config may carry features 33 and 34 on those kinds and is `FeatureInvalidForKind` elsewhere; the storage of PTX-0006 (`scaas.regulated`, appended) and the blob
record of PTX-0034 and the fee-of-landing mapping with `proofStore` value 2 (`PqzStorage`, appended; PTX-0034); the storage layout pins and the size baseline move with reasons stated
in the commit. Suites: every forge directory at the default set; the per-set run
as a PQZ change. If a kind passes its size line the split is a linked library first; a body-module split beyond the
standing rulings is the owner's.

### 6.4 L3 `ua-rs` and the other signers

- **`ua-rs` (SPECIFIED):** the only signer. Builds the witness check of PTX-0002 with the refusals of PTX-0012, the
  proof through `pqz-ffi`, the openings, the envelope and the group's sealed reference (seal and open), the memo and the `PqzTaxAuth` digest; takes the
  terms from the SDK's read through a list of nodes (ARCH-POS-0015; `ua-rs` has no network code, so the tests of the serving rule run in the SDK). The holder check for a taxed credit: unseal, re-encrypt its own leg,
  compare; outcomes as CLI-SGN-0051. It offers no decrypt of an envelope or credit that returns anything to the
  source it came from. It verifies a seller's invoice, the QR `pay-request`, and signs one for a seller through the QR format's own
  checked call (PTX-0015); for a buyer it checks the class against the token's live classes before it builds and
  never picks among several (`TAX_CLASS_REQUIRED`, `TAX_CLASS_NOT_LIVE`, `TAX_NO_MATCHING_CLASS`). It reads `minAmt` in force with the terms (PTX-0005); it runs
  every build through the payment guard of PTX-0022, signs the buyer's purpose by a checked call only, an `msig` member's
  by the member call (PTX-0042), takes every account, key, version and registration evidence it encrypts or
  seals to from the build read of PTX-0043 before anything is encrypted (`TAX_READ_UNVERIFIED`,
  `KEY_REGISTRATION_UNVERIFIED`), and authenticates a payment KEM record before it seals to it. The opaque member
  call stays beside it (CLI-SGN-0088, PTX-0044).
- **`clientkeys` (SPECIFIED):** the JS reference: the rule evaluation, `PqzTaxAuth`, the envelope, the vectors'
  generator side, the `pay-request` with its tax fields (QR spec). Its factory config encoder does not change.
- **`zether-prover`:** not reached (the creation config does not move).
- **`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb` (PLANNED):** bindings over `ua-rs`;
  each gains the entry with its own round and reads the same vector rows. Reason: they follow `ua-rs`'s API, which this
  round fixes.

<a id="PTX-0042"></a>**PTX-0042 — The buyer's purpose is signed by a checked call only; an `msig` member by a member call of its own.** The buyer's
`scaas.ua.purpose.pqz-tax-auth.v1` is signed by `ua-rs` only
inside the call that made what is signed: the payment builder, which has built the statement and the proof, hashes
them itself and shows the parties, the class, the terms, the fee floor and `payId` (PTX-0032). (The seller's
on-chain purpose `scaas.ua.purpose.tax-request.v1` is removed with the request, R29; the invoice's optional
signature is the QR `pay-request`'s off-chain purpose and the QR spec's own checked call, PTX-0015.) It is the built rule of the pools' purposes (zether-pool L3 Task 16; pqz-pool L3
Task 11 on its branch) applied to this one, at the same three seats, and at a fourth that the pools' rule does
not have, the member path:

- **The digest routes** (a caller hands in a purpose and a digest: the UA signature, the `UASig` builder, the
  `msig` slot and member builders) refuse the purpose with nothing signed, in the one function that refuses the
  pool's purpose there.
- **The typed routes** (a caller hands in typed data: the SCaaS typed signer, its BLS multi form, and the typed
  signer under a check, for a native key too) refuse the struct `PqzTaxAuth` by its primary
  type, in the list that refuses the pools' structs.
- **The checked calls** sign through a request builder of their own that takes no caller's digest, for a single key
  and for each slot of an `msig`.
- **The member path** (an `msig` buyer, and a member `msig` inside it). A member does not sign under the
  tax purpose. It signs, under the registry's `member` purpose,
  `memberDigest(msigUA, uaMessage(msig, purpose, digest))`, and a leaf of a member `msig` signs the same one level
  down (the registry's `_msig` and `_memberOk`): by then the purpose and the struct are inside a hash. A refusal by
  purpose or by primary type cannot reach such a signature, so the three seats above do not cover a member. The
  taxed struct is therefore signed by a member through the checked member call of
  [PTX-0044](#PTX-0044): it takes the struct as typed data with its `Expect`, and the slot's structure path (the
  `msig` UA and, for a leaf of a member `msig`, that member's id), and **no digest, structure message or member
  digest**; it checks the struct against the `Expect`, rebuilds the typed digest, the structure
  message under the tax purpose and each level's member message itself, shows what the single-key call shows, and
  only then signs. For `PqzTaxAuth` it computes `bodyHash` and `proofHash` from the statement body and the proof
  it is handed, never takes them as words; a cosigner that holds no seed of the payment cannot open `N`, `T`
  and `F` and is told so in their place. Combining the members' signatures into the `UASig` signs nothing.
  **Exception:** for an `msig` buyer on a token with sealed openings this member call, and the SDK's assembly, refuse
  `PqzTaxAuth` until the call does steps 1 to 5 of
  [MOK-0010](2026-12-23-pqz-msig-opening-keys.md#MOK-0010) (MOK-0011); until then `tax_member_checked_call` and
  `tax_msig_uses_checked_call` ([PTX-0044](#PTX-0044)) run on a token without them.
- **What this rule covers, plainly.** The refusal of the purpose and the struct covers the digest
  routes, the typed routes and the SDK, whose `msig` flow signs through the member call above. It does not cover
  `ua-rs`'s opaque member call: `UaKey::sign_member(structure_ua, structure_ua_msg)`, the UA signature under the
  told purpose `member`, and the typed `UAAuth` under `member` that a native member signs each sign a member
  message they did not build, cannot see a purpose, and the registry accepts their output for every purpose. So
  **`ua-rs`'s opaque member call can sign a taxed struct unseen. Accepted by the owner (R26)**: `ua-rs` keeps
  both member routes, the opaque one unchanged for integrators, the caller being responsible
  ([PTX-0044](#PTX-0044), [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md); listed in §7.5). A single-key buyer
  is covered in full.

What stays as built: `PqzAuth` and its purpose, on every route they have today. The token never accepts a
`PqzAuth` signature for a taxed payment, nor the reverse (two typehashes, two purposes).
*Tests:* `ua-rs` `tax_purposes_refused_on_generic_routes`, table-driven: for the purpose and each
generic route (the digest route, the `UASig` builder, the `msig` slot builder, the typed signer, its BLS multi
form, the typed signer under a check), with a single key and with an `msig` member: refused, and the key signed
nothing (a counter of the signatures made). The positive control is the checked call, which signs the same digest
once. Mutants: the purpose left out of the digest routes' refusal, and the struct left out of the typed routes'
list, each turns its rows red. **`tax_member_checked_call`** (a 2-of-3 `msig` buyer one of whose slots is a 1-of-2
`msig`: the member calls, each given everything the call takes and nothing else (the typed data, its `Expect`, the slot's structure path, the statement body and the proof), produce signatures that
combine to a `UASig` the registry's `requireAuthorized` accepts under the struct's purpose, on anvil and as a
`typed_ops.json` row forge reproduces; with one named field changed for one cosigner the combined signature is
refused; a struct that differs from the call's `Expect` (another primary type, another token) is refused and
the key signed nothing; and the
signature each member call returns verifies against the member message rebuilt from the fields it showed and
against no other. Mutants, inside the call, which takes no message from its caller: one that builds the member
message for another structure path (the sibling slot's `msig` UA), and one that leaves `taxClass` out of the
struct it rebuilds, each while it shows the true fields: a cosigner is shown one thing and signs another, the
returned signature no longer verifies against the message rebuilt from the shown fields, and each turns that last
case red).

<a id="PTX-0044"></a>**PTX-0044 — `ua-rs` has two member routes; the general rule is
[CLI-SGN-0088](../../decisions/CLI-SGN-0088.md)** (ruled, R26; separate, additive work before the freeze, not part
of this route). `ua-rs` gains a checked member call beside `sign_member`: typed data and its `Expect`, the slot's
structure path, the member message built inside. The SDK and our apps sign as a member through it only. The
opaque member call stays as built, with no marker and no API or ABI change, for integrators: it signs without
showing the content, and the caller is responsible. **For this route:** the member call of PTX-0042 for
`PqzTaxAuth` is that checked call with the struct's `Expect`.

*Tests:* the entry's two: the checked member call refuses a struct that differs from its `Expect`, and the SDK's
`msig` path uses only the checked call. For this route, `tax_member_checked_call` (PTX-0042) and SDK
`tax_msig_uses_checked_call` (an `msig` buyer's payment through the SDK: the
opaque interfaces are called 0 times, by a counting signer; a mutant flow that signs a slot from a caller's
digest turns it red).

<a id="PTX-0043"></a>**PTX-0043 — Who a payment encrypts to is read under one rule, and a key is authenticated,
before anything is encrypted or sealed.** The token cannot do it for the builder: it checks that an envelope's KEM
version exists, and no KEM key of an opening at all, so a payment sealed to a substituted key lands and the
substitute's holder reads it; and what it does refuse, it refuses after the ciphertexts were handed over.

- **The build read (the general rule; the pool and the Zether routes cite it).** A builder encrypts to whoever
  its read names. That the token will refuse the statement protects nothing: the ciphertexts, openings and
  envelopes of a refused payment are already with a relayer, a verifier or a store. So **every account and key
  the builder encrypts or seals to, and the assignment that selects it, comes from one read at one block, taken
  before anything is encrypted, sealed or signed:**
  - *the assignments:* `taxAccountOf(payee)`; the token's auditor state (on or off, `auditorUA`, its epoch);
  - *per party it encrypts to* (the payee, the tax account, a fee payee, the auditor): the current version of
    its PQZ key of the token's class and scope, the key, its registration evidence (PTX-0033 step 3) and, on an
    opening token, its opening KEM key;
  - *per envelope:* `paymentKemLatest(ua, family)` and the record at that version (below; an `msig`
    recipient's under the stricter rule stated there).

  The read is served as [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md) serves a read that feeds a decryption:
  by a named or a default node alone, or by discovered nodes only under the agreement option with at least three
  nodes (a strict majority); one answer for all of it at one block, never mixed from two nodes. Otherwise
  `TAX_READ_UNVERIFIED`: no ciphertext, opening, envelope or reference is made and nothing is signed. **Checking
  the keys does not replace this.** A node that answers its own UA as the tax account or as the auditor then
  serves that UA's genuine keys, and every key check below passes; the payment is refused on chain
  (`TaxAccountMismatch`, or the statement's key check) after that UA's holder was handed what the party it stands
  for reads: as the tax account `T`, on an opening token `N` and `payNo` too; as the auditor every amount.
  - *Not read from the token:* the payee and the fee payee are the caller's inputs. The payee is the seller the
    buyer means. The fee payee is the relayer the payer relays through, named by that relayer; whoever is named
    reads `F` and nothing of the payment group (PTX-0022), so a false fee payee is paid the fee leg and opens
    nothing else. Its keys are in the read as every party's.
  - *The terms* (the class's words, `minAmt`, the floors) are read with the rest, but they select no reader: a
    false term gives a refused payment whose ciphertexts are under the true keys.
  - **Once per payment** (owner 2026-12-22, R31). The read is taken at the first build of a payment and kept
    with the pending operation: the assignments, the terms, the versions, the keys and their evidence. A retry
    or a rebuild of the same payment to the same parties (a new proof, a new signature, a renewed verdict; another
    relayer when the payment has no fee leg, or when the fee payee stays the same UA) uses that record and reads
    nothing again. It reads again, this same one-block read under the same rule, only when a value changed, which
    the wallet learns from a refusal of the contract or of the service (`TaxAccountMismatch`, `TaxTermsMismatch`,
    `FeeFloorMismatch`, `ConfTaxClassRetired`, a key rotation, an auditor replacement) or from the landed state,
    or when the record is lost (a changed fee payee: the next point). The person is shown what changed and confirms
    before the payment is encrypted anew from the new read. A new payment is a new read. **One case more** (controller
    call 2026-12-27; owner: no, the owner may override; SPECIFIED, for a later commit; the rule of
    [ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005)'s case 5, the same class): where the read found no payment
    KEM version for a UA that an envelope is sealed to and the payment has no operation, the next review makes the
    whole read again, the same batch in the same requests under this read's own rule, and takes from it the missing
    KEM versions alone, each with its record and what its signature is checked against. Every other word of the record
    stays, so a tax account reassigned since keeps its first value, and a payment that has an operation never reads
    for this case. Still no version: the refusal names the UA that has none and, for a tax account, the ways out: a
    new payment id, or no envelope to it. A version found is a change: it is shown and waits for the person's
    confirmation as any reread's. A prepare reads nothing: with a needed version missing from the kept record it is
    `TaxReadUnconfirmed`. As built the review keeps the record before the envelope's key is checked, so the id stays
    refused after the payee published a key; `pqz_tax_reread` then `pqz_tax_confirm` opens it, which no refusal and no
    text says. What the record and the payment's rows guarantee across retries, calls made at once and a lost record
    is [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010) (controller call 2026-12-26): the record is kept
    sealed under the payment's keyed name, the review writes it and a prepare only takes it, and while an attempt may
    still land no other one is built.
  - **A retry through a relayer with another hidden-fee UA is a changed input: one read of that UA's keys,
    and the person's confirmation** (the rule of the Zether routes). The fee payee is the caller's input (above)
    and the record holds the keys of the one it was read for. With a fee leg, a relayer whose fee UA is not in
    the record changes a party the payment encrypts to: the wallet reads that UA's items (its current PQZ key
    version, the key, its registration evidence and, on an opening token, its opening KEM key), one answer at
    one block under the serving rule above, checks them as every party's, shows the change and waits for the
    confirmation, then encrypts the fee leg, proves and signs anew (`feePayee` is a word of the block). The
    rest of the record stands. Nothing forces the complete read: the one-block rule ties an assignment to the
    keys it selects, and no assignment of the token selects the fee payee; its group shares no seed with the
    payment group (PTX-0022), and the fee terms are the token's, not the relayer's. With the same fee UA,
    or with no fee leg, the record is reused unread.
  - **What a reused record does not notice.** A retry from the record compares nothing with the chain: it
    encrypts and seals to the recorded keys, and a change made after the read is noticed only when the contract
    or the service refuses, or when the landed state shows it. A rotated PQZ key is refused at the landing
    (the statement's key check). An envelope is not: the token checks only that its KEM version exists, so **an
    envelope stays readable by whoever holds the KEM secret of the record read, also after a quorum changed.**
  - **Not at a finalized block** (owner 2026-12-22). The block of the read is the one the RPC layer's built rule
    gives ([CLI-RPC-0005](../../decisions/CLI-RPC-0005.md): the agreed read's default depth), which this spec
    does not change. **Accepted limit:** if a reorganisation replaces a recipient's KEM key under the same
    version after the read, a payer that restores from its mnemonic may be unable to reopen the envelope it
    sent (PTX-0011 derives its coins over the key bytes), and the wallet reports the reference as unavailable;
    the amounts are not affected. Accepted, and stated here once for later reviews.
  - **The reads are direct** (owner 2026-12-22, R31). The wallet reads the counterparty's keys and `msig` state
    for the payment in progress, over the RPC nodes of its choice under the rule above. Spreading reads over
    several nodes means whole reads, one payment's or one repetition's to one node and another's to another, or
    the majority form: one read is never assembled from the answers of different nodes. No schedule hides
    them. **A read, the first or a repeated one, may ask about several accounts in one batch**, which may
    reduce what the node learns and guarantees nothing: an option of the wallet, with no rule on how many accounts
    or which. Without it a node that serves the read sees which parties the wallet is about to pay.
  - **Nothing is built until every item of the read is there.** An item the payment uses that is missing from
    the answer, or a sub-call that failed (a revert, a timeout, an answer that does not decode), makes the
    whole read `TAX_READ_UNVERIFIED`: nothing is encrypted, sealed, proven, signed or sent, and no item is
    taken from another node, another block or a cache in its place. An answer that says "none" is an answer,
    not a missing item, and keeps its own name (`PAY_ENVELOPE_NO_KEY`, `KEY_REGISTRATION_UNVERIFIED`).
- **The key cache: public keys of all three kinds; it replaces the fetch and the check of bytes that are fixed
  for good, never the read of what can change** (ruled, R27). A wallet may keep, between builds, public keys and
  the result of checking them. Secret keys are never part of this cache. **The cache's file is the wallet's own,
  sealed or authenticated** (review row R3-F1): an entry is the result of a check, and a file that somebody else
  can write would hand that result over unchecked. As built (`70b1749f0`, UNAUDITED): the SDK starts every build
  with an empty `KeyCache` and writes no file. **Entries that come from a file are not taken as checked:** each
  is held as checked only after its first use here fetched the key's bytes and its stored proof and checked
  both, as a payment KEM entry read from a file is (`KemCache::from_entries`). For the key entries
  (`KeyCache::from_entries`) that is BUILT, UNAUDITED (test `tax_key_cache`); before it
  `ua-rs` took a file's entries as checked, so whoever wrote the file chose the key a payment is encrypted to.
  Not built: the sealed or authenticated file.

  | Kind | Cached: immutable bytes and the result of their check | Read fresh in the build read, once for each payment |
  |---|---|---|
  | Encryption keys: a PQZ key of `(ua, scope, version)` | the key bytes; a passed software check of its stored `R_REG` proof | the current version and, at that version, the key pointer `ptr`, `pqzPopHash` and `proven`: what `pqzScopedKeyOf` and `pqzKeyOf` return, one call per party |
  | KEM keys: the opening KEM key of a scoped version; a payment KEM record of `(ua, family, version)` | for a single-key UA's payment KEM record, the passed check of its stored signature, keyed by the record's `kemPkHash` and the hash of that signature | the key bytes themselves, in each payment's build read: the built views return a KEM key whole and no hash alone (`pqzOpenKemAt`: the 1,601 B key; `paymentKemAt`, the only view that returns `kemPkHash`, returns the key and the signature with it, so a cached payment KEM key still costs that request), with `paymentKemLatest` and the current scoped version. The read's bytes are hashed and are the ones sealed to; a cached KEM key is never sealed to |
  | Signing keys: a UA's verification key data | the key data of a UA whose id is `keccak256(keccak256(kind_tag) ‖ key_data)` | for an `msig`: its structure version, member list, enabled word and accepted bits, and each member's the same way |

  - *Why the bytes are fixed.* The registry writes a key version's record once and never rewrites or deletes
    it (a second write is `UAPqzKeySet` / `UAPqzKeyVersion`; a new key is a new version; a scoped record holds
    its opening KEM key and its hash is in the signed digest); proof bytes once stored are final; a payment KEM
    version is published once; and no key rotates inside a single-key UA (CTR-UA-0013). `proven` only goes from
    false to true and has no revocation, but it is one word of the read and is never cached.
  - *What makes a cached signing key safe.* For a UA whose key data gives its id, the wallet rehashes the
    cached key data against the UA id at every use: no node is asked, and none can pass another key. An `msig`
    id commits to none of its later structure, so nothing of an `msig`'s quorum is cached as current: its
    version, member list and enabled word come from the read (for an envelope under the three-node rule
    below), and only its members' own key data, each rehashed against that member's id, comes from the cache.
  - *A cached success is scoped to what was verified.* The entry of a registration check is keyed by the
    registration message the proof was verified over (it holds the UA, the key class, `chainUid`, the scope,
    the version and the key hash: CTR-PQZ-0030's message of that record path), the proof-system id it was
    verified under (`PQZL_ID`), the key hash and the stored proof's hash `pqzPopHash`. Two chains that hold the
    same `(ua, scope 0, version, key)` have two messages, so a success on one says nothing on the other.
  - *The current evidence is compared in each payment's build read, from what the built views return.* The read names, for
    the version it gives as current, the record's key pointer `ptr` and its `pqzPopHash` (words, not the key or
    the proof). The registry has no view that returns a key hash, an opening KEM key hash, or whether the proof
    bytes are stored, without the bytes themselves; none is added here (below). The entry holds the pointer and
    the proof hash it was written under, beside the message, the id and the key hash of its own check. It is
    used only when the chain, the registry, the UA, the record path, the version, the pointer and the proof
    hash all equal the read's; then the cached key bytes are rehashed, must give the entry's key hash, and are
    encrypted to; the proof is not verified again. Any difference, a newer version, another pointer, another
    proof hash, another chain, is a miss: the key and the proof are fetched and checked in full, and invalid
    evidence is `KEY_REGISTRATION_UNVERIFIED` as with no cache.
  - *What a hit proves.* A pointer's code is written once and has no way to change, so on one history of the
    chain the cached bytes are the record's key and the hit is exact. **After a reorg that rewrote the record**
    the same pointer address can hold other key bytes, and the stored proof can be gone while the record's
    words are the same (`storePqzScopedPop` reorged out at version 0: the same version, pointer, proof hash and
    `proven = false`). A hit then differs from a cold build, which fetches, finds no proof or a failing one, and
    refuses `KEY_REGISTRATION_UNVERIFIED`. What the hit still guarantees is the premise of PTX-0033 step 3: the
    wallet encrypts only to the cached bytes, for which it verified `R_REG` itself over this UA's registration
    message on this chain, never to bytes it did not check, so no related key enters through the cache. What it
    does not guarantee is that the payment lands: the token's statement or, on an `OFFCHAIN` token, the service
    (`POP_NOT_STORED`, `POP_HASH`, its key check) refuses it, with its ciphertexts released under proven keys
    only. **On a refusal that names a key or its proof the builder drops the entries that payment used**, and
    the next build reads and checks in full: such a refusal is a changed value, so it is one of the cases in
    which a payment reads again (above).
  - *Why no view is added* (controller's call, §12; the owner may override). One registry view that returns the
    key hash, the proof's presence and the opening KEM key hash of the current version would make every hit
    equal a cold build, across a reorg too. It is registry work with a size effect to measure
    (`size-baseline/`), for a case that costs a refused payment and no secrecy. The cache is therefore the
    narrower one the built views support.
  - *Write.* Only after the full check passed. For a PQZ key no built view returns a key hash (above), so
    there is none in the read to compare with: the entry's key hash is the one the wallet computes from the
    bytes it fetched behind the read's `ptr`, and it is written after the fetched proof hashed to the read's
    `pqzPopHash` and verified `R_REG` over the registration message built with that computed hash. A key hash is
    compared with one the read returns only where a view returns one: a payment KEM record's `kemPkHash`.
    A failed or missing check is never cached (the proof may be stored later), and nothing a node served is
    cached unchecked.
  - *Scope.* An entry belongs to one chain (`chainUid`) and one registry address and is never used under
    another, a later registry generation included.
  - *Not cached, ever:* the tax-account assignment, the auditor's state, any "current" or "latest" pointer, an
    `msig`'s structure, and the answer that a key has no evidence.

- **The payment KEM key of an envelope** (`S = 0`). Its record's signature is in registry state (`paymentKemAt`
  returns the key, its hash and the stored signature). Before sealing, the builder checks that record with the
  built check of a stored payment KEM record (`ua-rs` `check_payment_kem_record_current`, the check a pool payer
  runs) for the recipient UA, the family, the version and the key bytes it is about to seal to. A record that
  fails, or one the check cannot decide, is `PAY_ENVELOPE_KEY_UNVERIFIED`: nothing is sealed, nothing is signed. A
  single-key recipient's UA id commits to its key data, so no node can pass the check for a key that holder
  never published. **The version** is not committed to by the id: the builder seals to the version
  `paymentKemLatest(ua, family)` names in the build read (the version published last), and a genuine record of
  another version, which passes the signature check, is `PAY_ENVELOPE_KEY_UNVERIFIED` all the same.
- **An `msig` recipient of an envelope, and a recipient whose quorum uses an `msig` member: the agreement of at
  least three nodes, as the pool payer reads it** (ZAP-0054). The local check takes the structure version from
  the stored signature's tag, and the structure, the enabled word and the accepted bits from the node; beyond
  version 0 the UA id commits to none of them. One node, named or not, can so serve a record that verified once:
  signed by a quorum replaced or disabled since, for a KEM key the present holders never published. The token
  checks only that the version exists, and the envelope then gives `payNo` to the former quorum. So for such a
  recipient everything the check reads is one answer at one block under ARCH-POS-0015's agreement option with at
  least three nodes (a strict majority): `paymentKemLatest`, the record and its stored signature, the structure at the tag's version
  and the current version, the enabled word, the accepted bits, every member's key data, and the same of a
  member `msig`. Then the built check runs on the agreed answer. Without that agreement, a named or a default
  node alone included, it is `PAY_ENVELOPE_KEY_UNVERIFIED`; a quorum that needs an ERC-1271 member is refused the
  same way. The payer then sends no envelope to that recipient and hands the reference over off chain
  (PTX-0010). This rules the envelope's record only; the opening KEM key is the next bullet's.
- **The opening KEM keys** (`S = 1`) **and every party's PQZ key: why the build read is their only guard.** The scoped
  record that carries an opening KEM key is signed, but the registry keeps that signature in its event and not in
  state, so nothing a reader has from state can be checked locally. These reads are taken as
  [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md) takes a read that feeds a decryption: a named or a default
  node may serve alone, a discovered node only under the agreement option with at least three nodes; one read
  answers all the keys of a payment at one block, never mixed from two nodes. A substituted PQZ key fails on chain
  (the statement's key check); a substituted opening KEM key does not, which is why this rule is stated. The built
  op 1 on an opening token reads the same key the same way (ruled, R24). **Separate work, before the freeze:** the
  registry keeps the scoped KEM record's signature in state, so that an opening KEM key is checked locally as a
  payment KEM record is; it is a registry change that reaches every opening token and serves the built op 1 too,
  and it is not part of this route.

*Tests:* `ua-rs` `tax_envelope_kem_record_checked` (a reader that returns another KEM key at the payee's published
version with the true record's signature, and one that returns a key with a record signed by another UA:
`PAY_ENVELOPE_KEY_UNVERIFIED`, nothing sealed and nothing signed; the control with the true record seals; the same
for role 1; a mutant that skips the check seals to the substituted key and turns the four cases red);
**`tax_envelope_msig_record_majority`** (an `msig` payee published its payment KEM record under its first
structure, then replaced its quorum by `updateMsig` and published a new key. One named node serves the genuine
old record: its real signature by the former slots, with the structure and the accepted bits of that time, so
the local check passes on that answer; the builder refuses `PAY_ENVELOPE_KEY_UNVERIFIED`, nothing sealed and
nothing signed. Three nodes of which that one lies: built, sealed to the key the two honest nodes agree on. Two
nodes: refused. The same three cases for a payee whose quorum has an `msig` member. The control: a single-key
payee served by one named node builds. A mutant that lets one node serve an `msig` recipient seals to the
former quorum's key and turns the first case red);
`tax_key_reads_discovered_node` (the parties' keys served by one discovered node: `TAX_READ_UNVERIFIED` before any seal; by a
named node: built; by three discovered nodes in agreement: built; by three of which one returns another opening
KEM key for the payee: built from the two that agree, and the sealed opening unseals under the true key; a mutant
that lets one discovered node serve turns the first case red);
**`tax_assignment_false_genuine_keys`**, on a token with the opening and on one without (one discovered node
answers `taxAccountOf(payee)` with its own UA `X`, a registered holder of a proven PQZ key of the token's scope
and of an opening KEM key, and every other read truthfully, `X`'s genuine keys included; in a second case it
answers `auditorUA = X` on a token whose auditor is another UA; in a third, an auditor `X` on a token whose
auditor is off: each is `TAX_READ_UNVERIFIED` with the encryption, the seal and the signer called 0 times, by
counters, and nothing returned. Three discovered nodes of which that one lies: built for the tax account and the
auditor the two honest nodes agree on, and `X`'s secrets open nothing of the result. Two nodes that disagree:
refused. The control: a named node that answers truthfully builds. The one-node refusal is a control
only: one discovered node cannot serve agreed keys either, so it stays green without the assignment check. The
mutant, which puts only the keys under the rule and takes the assignment from the first node that answers, must
fail the three-node case: there the lying node answers the assignment first and the two honest nodes serve the
genuine keys of `X`, so the mutant returns ciphertexts under `X`'s keys: red);
**`tax_envelope_version_latest`** (a single-key payee published payment KEM versions 5 and then 3: the envelope
is sealed to version 3's key, the one published last; a builder handed the genuine record of version 5 beside a
read that names 3 is `PAY_ENVELOPE_KEY_UNVERIFIED`; one discovered node that answers `paymentKemLatest = 5` with
that genuine record is `TAX_READ_UNVERIFIED`, and three of which it is one seal to version 3; mutants: a builder
that seals to whichever verified record it was served, and one that takes the highest version number, each seals
to version 5 and turns its case red); **`tax_key_cache`**, on an `OFFCHAIN` token of the shared scope unless a case names another (a payment
to parties not paid before runs four registration checks and writes four entries. **The control:** a second
payment with nothing changed verifies 0 proofs and fetches 0 PQZ keys and 0 proofs, by counters, and still makes the
one-block read, which carries the opening KEM keys. Then, one change each, each from that warm cache: the payee publishes key version + 1: the
cached entry is not used, the new key is fetched and checked, and the ciphertext is under the new key; the same
UA, scope 0, version and key bytes on a second chain whose stored proof is invalid there:
`KEY_REGISTRATION_UNVERIFIED`, the encryption called 0 times; the read names the cached version with another
`pqzPopHash`, and with another key pointer, the evidence behind it invalid: refused, 0 encryptions, and with valid
evidence checked in full and built; **a reorg that removes only the stored proof** of the payee's version 0 (the
read is unchanged: the same version, pointer, proof hash and `proven = false`): the warm builder verifies 0
proofs and builds, every ciphertext under the cached key, the verifier fake answers `POP_NOT_STORED`, nothing
lands, the entries are dropped, and the next build is the cold one, `KEY_REGISTRATION_UNVERIFIED` with 0
encryptions, which is also the control run cold on that state; **a record rewritten under the same pointer and
proof hash with other key bytes** (a test registry): the warm builder's ciphertext is under the cached key,
never under the read's bytes; **the quorum case, on an own-key `OFFCHAIN` token without the opening**, where an
`msig` holds a key and a payment takes an envelope (the shared scope admits neither): an `msig` payee publishes
payment KEM version 1 and is paid once, its quorum is replaced by `updateMsig` and the new quorum publishes
version 2; the structure and the member list are read again under the three-node rule, the envelope is sealed
to version 2's key, and version 2's secret opens it where version 1's does not; a payment KEM key and an
opening KEM key altered in the cache file change nothing, because the read's bytes are hashed and used; a single-key payee's cached key data that does not hash to its UA id, and a cached PQZ key whose bytes were
altered under an unchanged entry key, are each dropped and fetched; a key
whose check failed leaves no entry and builds once its proof is stored; **the cold write:** the entry's key hash
equals `keccak256` of the bytes fetched behind the read's pointer, and a node that serves other key bytes there
beside the true proof is `KEY_REGISTRATION_UNVERIFIED` with no entry written (a mutant that verifies the proof
over a key hash it did not compute from the fetched bytes writes the entry and encrypts to them: red); an entry written under one registry is
not used under another; the cache file holds no secret key. Mutants, each turning its case red: an entry keyed by
`(ua, scope, version, key hash)` alone accepts the second chain and the changed proof hash; an entry used by UA
alone encrypts to the replaced key; an `msig` structure taken from the cache seals to the former quorum; an
entry written before the check; cached bytes used without the rehash encrypt to the altered key; a hit that encrypts to the bytes behind the
read's pointer, unchecked, encrypts to the rewritten key; a builder that keeps its entries after
`POP_NOT_STORED` never reaches the cold refusal; a KEM key taken from the cache seals to the altered key);
**`tax_read_once_per_payment`** (one payment built, then rebuilt three times with nothing changed, a new proof, a
new signature and a renewed verdict: the read counter stays at 1 and each rebuild encrypts to the recorded keys;
a rebuild after `TaxAccountMismatch`: one more read, the changed account returned to the caller, and the
encryption called 0 times until the caller confirms; the pending record deleted: one more read; a second payment
to the same parties: its own read, the counter at 1 for it. **Another relayer:** a payment without a fee leg
retried through relayer B, and a payment with a fee leg to `U_A` retried through A again: the read counter stays
at 1 and every leg is encrypted to the recorded keys; the payment with the fee leg retried through
B, whose fee UA is `U_B`: one more read, of `U_B`'s items alone and at one block (the item counter shows no
other party's), `U_B` returned to the caller as the change, the encryption called 0 times until the caller
confirms, then the fee leg opens under `U_B`'s secret and not under `U_A`'s, and the payment group's ciphertexts
are under the recorded keys; `U_B`'s keys served by one discovered node: `TAX_READ_UNVERIFIED`. **A change the record does not show:** the
payee publishes a newer payment KEM version after the read and the payment is rebuilt with a new signature: the
read counter stays at 1, the envelope is sealed to the recorded version, lands, and opens under that version's
secret only. Mutants, each turning its case red: a builder that
reads at every rebuild, a counter of 4; one that rebuilds from the kept record after the mismatch and meets the
same refusal; one that encrypts anew before the confirmation; one that reuses the first payment's record for
the second; one that keeps the record through B and encrypts the fee leg to `U_A`, refused on chain where
`feePayee` is `U_B`; one that encrypts to `U_B` before the confirmation; one that takes `U_B`'s keys from the
one discovered node);
**`tax_envelope_reopen_key_replaced`** (the accepted limit: a payer restored from its mnemonic against a test
registry in which the payee's payment KEM record of the sealed version holds other key bytes: the reference of
that payment, on a COMPACT token with a fee leg and one payee envelope, is reported unavailable, and `N`, `T` and `F` are recovered unchanged from the memo; the control
with the record unchanged reopens the envelope; a mutant that fails the whole payment's recovery turns the
first red); **`tax_read_incomplete`** (a named node, each case beside the complete read, which builds. *A
missing item,* one case per item kind: the answer leaves out the tax-account assignment, the auditor's state, a
party's key pointer, the tax account's opening KEM key, the payee's payment KEM record. *A failed sub-call,* one
case per kind: one call of the read reverts, times out, or returns bytes that do not decode. Each is
`TAX_READ_UNVERIFIED` with the encryption, the seal, the prover, the signer and every send called 0 times, by
counters. A payee with no payment KEM version is `PAY_ENVELOPE_NO_KEY`, not this name. Mutants, each turning
its case red: a builder that fills the missing opening KEM key or key bytes from its cache; one that asks
another node, or the same node at a later block, for the failed item alone and builds from the mixed answer;
one that builds without the auditor's copies when the auditor's state is missing) and **`tax_read_batch`** (the
same payment built from a read that asks about the parties alone and from one that asks about them among other
accounts in one batch: equal ciphertexts and statement under equal seeds; no item of an account that is no
party enters the payment or is cached unchecked; a failed sub-call for an item the payment uses refuses the
batched read as the unbatched one).

### 6.5 L4 SDK (BUILT for a holder of a registry key, UNAUDITED; the rest SPECIFIED)

One call that reads the classes, `minAmt`, the tax account and the fee floors (with the auditor's state, the keys, their versions and their registration evidence: the build read of PTX-0043, before anything is encrypted), takes the payee and the reference from the seller's invoice when one is given (the QR `pay-request`, verified first) and the price by PTX-0015's rule (the payer's confirmed choice: the invoice's `amount` by default, the caller's when the invoice states none, never another than the invoice's beside a `tax_amount`), maps its rate or tax amount to a live class (PTX-0015), and else takes them from the caller, builds and submits or relays; on `TaxAccountMismatch`, `TaxTermsMismatch` or `FeeFloorMismatch` it
re-reads and asks the wallet to sign again, never silently; on `ConfTaxClassRetired`
it maps again, and on `TAX_NO_MATCHING_CLASS` it asks for a new invoice. A second call makes a seller's invoice (token, price, the tax as a rate or as an amount, `payNo` with a fresh salt,
expiry, signed or not) through `ua-rs` and the QR format. **For the seller** a third reads its incoming taxed credits and compares each with an invoice by PTX-0015's rule: it returns `payNo`, the amount opened, `taxClass` from the blob record with the tax words of the landing read from the landed call (`terms not read` without it, and then no match), whether that class matches the invoice's rate or amount under those words, and what is known of the tax paid (`exact`, `opened`, or `bound` with the two bounds), each beside the invoice's value, and flags a difference. Before it pays a `payId` its own record already holds as paid it warns and waits for the caller (PTX-0015; a reference whose row was pruned is answered from the stub, [OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010), 8). It shows the price `N`, the tax
`T`, the fee `F`, the class, its mode and its bounds, and whether the invoice is signed, before signing; sends no fee leg for a fee of 0; uses one default per token for
`payId` (on, fresh salt) and keeps the envelope, the second envelope and, on an opening token, the sealed reference off unless asked; asked for a `payNo` on an opening token it shows that the tax account's holder and the auditor will read it. Its token-creation call
does not change. A call sets `minAmt` (`setConfMinAmt`, direct or through the router) and warns before signing when the value leaves an outsider one possible amount against `maxShielded` and the classes in force (PTX-0005). No gas figure in code: the
rows of §6.9. *Tests:* SDK flow tests against anvil with the verifier fake: the three mismatches, the re-sign prompt,
no fee leg at 0; `tax_invoice` and `tax_invoice_class_match` (PTX-0015); `tax_seller_match` (classes 1 = T1 8 %, 2 = T1 10 %, 3 = T2 5 % to 9 %, and 4 = T1 5 % with a raise to 8 %
pending. *A rate invoice* of `100,000`, `N = 1,000`, `payNo = P`, and four payments to the seller: the one in
class 2 is reported paid with the tax `exact`, 100; one in class 1, one of `N = 900` and one under another
`payNo` are each flagged by its own field and none is reported paid; the class comes from `taxedEntry` and its
words from the landed call. *An amount invoice two classes match,* worth `T = 80`, on a registry-key token: a
payment in class 1 is reported paid with the tax `exact`, 80; one in class 3 that paid `T = 50` is reported as
matching with the tax `bound`, 50 to 90, never as `exact` and never as 80; the same payment on an own-key
`OFFCHAIN` token without the opening is reported `bound`, 50 to 90, as well (a mutant that gives `bound` on a
registry-key token only reports no tax result there and turns it red); the same payment on an opening token
is reported `opened`, 50, and flagged against the invoice's 80. *The terms of the landing,* against a rate
invoice of `80,000`: class 1 lowered to 7 % after a payment landed in it at 8 %: still reported paid; a payment
in class 4 landed before the raise's `eta` and read after it: flagged, not paid; a reader without the landed
call reports `terms not read` and paid for neither. Mutants, each turning its case red: one that compares with
a class id taken from the invoice, one that reads the class's words in force at the read, and one that reports
a bound as the exact tax).

<a id="PTX-0041"></a>**PTX-0041 — Whether a payment fits is decided at send time, from the connected chain's own
limits; the token never refuses a form for a gas or block reason.** One rule for every form `(S, F, A)`, every
set, and the envelopes (R14). Every other proving `prepare`: [CLI-SDK-0042](../../clients/scaas-sdk.md#CLI-SDK-0042).

- **The token** has no gas, block or set condition on any form: fee modes (c) and (d) are offered on opening tokens
  as on registry-key tokens, and a form that fits no block of one chain today fits a chain or a limit of tomorrow.
- **The limits are read, never literals:** the connected chain's block gas limit (its latest block's) and its
  per-transaction cap on regular gas (the chain profile's value for the fork in force), through the list of nodes
  of ARCH-POS-0015. No constant `60 M`, `2^24` or set name appears in the decision.
- **The SDK decides before the proof is made, on the payment and not on the form alone.** From everything that
  moves the cost and is known before the proof it takes the measured regular and state gas on that chain profile
  (the rows of §6.9; no gas figure in code): the form and its envelopes or reference; the
  buyer's signer kind; the proof-store mode (`LOG` adds the proof and the 1,024 B header as log data; 2 adds one state slot, PTX-0034); the
  auditor's epoch (other than 0: one state slot); the sender's account state (pending credits to fold, an `acc` materialised
  without its hint). Two payments of one form can so differ in both sums. It requires
  regular ≤ the cap and regular + state ≤ the block gas limit (EIP-8037). The regular gas is CLI-SDK-0009's
  regular figure, the chain's own `max(floor, standard)` with no margin, and every signature the entry has checked
  (the envelope's and the buyer's `pqzAuth`) is priced by its kind on this chain (SPECIFIED;
  [its Changes of 2026-12-27](../../decisions/CLI-SDK-0009.md)). When it does not fit it refuses
  `TX_EXCEEDS_CHAIN_LIMIT` with the two figures and the two limits, makes no proof, and names what does fit on that
  chain: the same payment with fee mode (a) or (b), or without an envelope or reference. It never changes the payment itself.
  **A third limit where the chain profile gives it** (controller call 2026-12-31; owner: no, the owner may override): the largest
  transaction in bytes that the chain's nodes accept, held before the proof as the two gas limits are
  ([scaas-sdk.md](../../clients/scaas-sdk.md#tx-bytes)).
- **The node** refuses the job by the same name (`TX_EXCEEDS_CHAIN_LIMIT`, NODE-JOB-0028) from its own read of the
  chain, whatever the SDK did; terminal for that chain, nothing sent. The lane's own `max_gas_per_tx` is a third limit, the
  operator's: a form above it ends by that setting's name, whatever the chain admits.

*Tests:* SDK `tax_fit_twoLimits`: the same payment (form `(1,1,1)`, with a reference) against two local chains that
differ only in block gas limit: at 60 M it is refused `TX_EXCEEDS_CHAIN_LIMIT` with the prover never called (a call
counter) and the offer naming modes (a) and (b); at 100 M it is built and lands. `tax_fit_capRead` (the same with
the per-transaction cap lowered under the form's regular gas: refused; at the default cap: lands).
`tax_fit_signerAtTheBoundary` (a block gas limit set between the cost of a payment by an `fndsa512` buyer and of the
same payment by an `mldsa87` buyer: the first is built and lands, the second is
refused before the proof; a mutant that decides on the form alone builds the second, which the chain refuses). Node
`tax_exceeds_chain_limit_twoLimits` (the same two chains, the same job bytes). Mutants: a literal 60 M in place of
the read turns the 100 M case red; a decision on regular gas alone turns the 60 M case red. `PqzTax.t.sol`
`test_noGasCondition_inEntry` (at each set, the largest form whose proof is within `MAX_PROOF` lands on a token of
that set under a block limit that holds it: form `(1,1,1)` at the default set). A proof over `MAX_PROOF(id)` is no
condition of this entry: it is the verifier's input rule for every op (§9.1 of pq-zero-knowledge.md: the answer 0,
on chain `ProofRejected`), one bound at every set, and a form that passes it at a set (by estimate `(1,1,1)` at
`n2816-kmax65536`, §8) has no valid proof there until the measurement and a parameter ruling (R12); the same test
asserts that a proof of 98,305 B is `ProofRejected` and that the entry's code holds no length, gas or set branch
of its own.

<a id="PTX-0045"></a>**PTX-0045 — A sender lists its own taxed payments made from a balance through one read,
which walks its own `sendCounter` in state and opens its own debits alone** (controller call 2026-12-26; owner:
no, the owner may override; BUILT, UNAUDITED: `pqz_tax_sent`, `clients/scaas-sdk/tests/confidential_tax_sent.rs`).
It is the PQZ call beside the Zether route's
([ZTX-0033](2026-12-22-zether-taxed-payment.md#ZTX-0033)), named by its writer in the pattern of the built PQZ
taxed reads (`pqz_tax_…`); the two share no code path and no record.

- **What the caller names.** Its own UA, by a seed's name and an account, the chain, the token, and `from`, the
  first `sendCounter` to read (0 after a restore). No blob, ciphertext, word or key data.
- **One final block,** named by number and hash in the answer; every word read at it as storage words and code
  hashes, never views but `holderOf` (where a recipient's KEM key is held: an address, asked by public words), marked as feeding a decryption
  ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)), through the list of nodes
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)).
- **The walk** is PTX-0034's sender path: from `from` to the UA's `sendCounter` at that block, at most 64
  counters a call; for each, `entryRef` from the UA and the counter, `entryPtr`, the main blob with its record,
  the fee blob where the record names one, and the memo on a token that keeps one. A counter whose entry is no
  taxed payment's is passed over. The answer gives `next` and `complete`; a `from` above the UA's counter is
  `Argument`.
- **Every request before the key.** The words of all counters of the call, and the keys the reference was
  sealed to at the versions the blob's tail names, are chosen by the location and by public words and are all
  read before a key is used. After it the call asks nothing, whatever opens
  ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). A walk of more than 64 counters is several calls: a caller
  that walks on starts the next call on its own clock, not when the last one returns, since that moment carries
  the time the keys took. The limit is stated to the app.
- **The reader is the token's** (review row AL-5). The key class is the token's, from its creation words read at
  the same block (`pqzOwnKey`, `pqzOpening`), never from a blob: the registry key on a registry-key token, the
  scoped handle on a token with sealed openings
  ([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)), each of the version the debit was made with.
  **An own-key token without the opening is refused,** `PqzOpeningUnsupported`, before a word of the holder is
  read (controller call 2026-12-26; BUILT, `tax_sent_own_key_token_refused`, UNAUDITED). **To change with the
  `OFFCHAIN` landing (2026-12-29; SPECIFIED):** the payer's scoped key is opened by the one holder key of
  [PQP-0142](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0142) and the request carries the holder's acceptance for that token as a
  named field ([PQP-0143](2026-11-30-pqz-anonymity-sdk.md#PQP-0143), point 7); the refusal then stays only for a
  request without it. Its key
  exists only once the holder accepts what the token's verifier can learn of it; that acceptance is the holder's
  own, per token (CTR-PQZ-0037), and the SDK never makes it for them: no call of the SDK takes it yet, the taxed
  payment included, so the list refuses such a token as the payment does. The registry key is handed no blob of
  an own-key token (ARCH-POS-0013). The readers are built in `ua-rs`; that the registry key's reader refuses a
  blob with the opening is the split between the readers, not a limit of the walk.
- **What it returns** for each taxed payment: its counter and `entryRef`, the class, the payee, the tax account
  and the fee payee where there is one, `payId`, the balance the debit left, `N`, `T` and `F` where the memo
  gives them (amounts unavailable without a memo, or with one that does not name the blob's parties), and the
  reference, that the payment has none, or **reference unavailable** when it does not open again (a KEM key
  replaced since: PTX-0043's accepted limit, which leaves the amounts as they are). A reference that does not open
  never yields a `payNo`.
- **Faults.** A debit whose words do not hold together, or whose `ownTag` is not this key's for that counter, is
  named at its counter as refused, with nothing decrypted, and hides no other. A fault ends the call, with nothing
  reported and `next` not moved; a fault is one that no word read can cause (the device, a key that is absent or
  locked). Every failure to open or to check is its counter's refusal: a word that could end the call would make
  the caller ask for the same range again, which a node sees.
- **Nothing below the SDK changes,** and the list writes no row, record or stub and binds no payment
  ([OPL-0010](2026-12-08-confidential-op-lifecycle.md#OPL-0010),
  limit (iv)).

*Tests:* SDK `tax_sent_walks_the_counter` (taxed debits of each form between op 1 and op 7 debits, more than 64
counters, on a registry-key token and on an opening token, in a store
restored from the seed: two calls, `next`
and `complete`, the parties, the class, `payId`, the balance left and the amounts as paid);
`tax_sent_after_key_rotation` (the sender's key version + 1 after the debits: each is read under its own
version); `tax_sent_reference_unavailable` (the recipient's KEM key replaced: unavailable and no `payNo`; the
control re-opens it); `tax_sent_requests_before_the_key` (equal traces for a debit that opens, one whose
reference does not and one refused; no request after a key was used); `tax_sent_final_block_only`;
`tax_sent_fault_ends_the_call`; `tax_sent_own_key_token_refused` (an own-key token without the opening on which
that key made a payment that landed: `PqzOpeningUnsupported`, no word of the holder asked; the control walks a
registry-key token). Mutants: the walk stops at the first counter that is no taxed payment; an opening
token's debit is handed to the reader of a token without the opening; an own-key token's debit is handed to the
registry key; the SDK accepts the token key's exposure itself; the holder's counter is asked before the refusal;
the key class is taken from the blob; a refused debit hides the next; a refused debit ends the call;
`next` moves past a call that failed; one request is added after a key was used; the words are read at the head.

### 6.6 L5 app cores, L6, L7 (PLANNED)

`scaas-app` and the TUI show a taxed payment, its class and terms and the seller's order match (to the seller the class each payment landed in, beside the amount and `payNo`), and make, show and scan the seller's
invoice, the QR `pay-request` with its tax rate or amount and its signed or unsigned state, and the choice among several matching classes, in a QR and as PqChat's payment request (CLI-QR-0002's fields, a client
change with those rounds); PLANNED with their own rounds,
because their screens depend on the SDK call of §6.5 and on no rule of this spec. `pqvault-core` and `pqchat-core` are
not reached.

### 6.7 Node (SPECIFIED)

<a id="PTX-0040"></a>**PTX-0040 — The node relays on public words only.**

- **Row.** One `ua_metatx` row for the entry on contract kind `pqz` (`typed.rs`), its `guard.rs` rule equal to the
  token's allow-lists in both directions; args built from the named fields of PTX-0031 (`taxClass` among them) under `op.args.args`, and beside it under `op.args` `auditorUA`, `auditorKeyVersion`, `auditorCheck`, `pqzAuth`, `proof`, `pqz_verdict`, `pqz_fee`; every decode bounded by length and depth. A job carries nothing of the seller's invoice (PTX-0015). No new job kind; never on the mesh.
  The row is the outer struct `UAPqzPayWithTax` of PTX-0030 under the built PQZ plan: the envelope, the args, the
  proof, `pqzAuth`, `accHint`, the envelope's signature, and the verdict last, outside the struct. To the verifier service the node sends the args and the buyer's `pqzAuth` as the request's own field (§6.2, VS-0003). The node asks for
  and attaches the verdict under the token's tax id, read from the tax-id view and never from `proofSystemId()`
  (PTX-0021); a renewed verdict takes the same id.
- **Fee decision: one sum, in one unit, converted once.** **What is built:** the node's one enforced price
  check is the conversion of a relay-fee router job (`guard.rs` `relay_fee_covers`, NODE-JOB-0037 (7)); a
  `ua_metatx` row, a PQZ debit among them, is relayed today with any public fee and no quote check. So without a
  fee leg a taxed job is relayed as those rows are, a fee of 0 included; the decision below is new code of this
  row, on the built rate lookup, comparison and quote (`conversion`, `Rate::covers`, `relay_quote`). With a fee leg the node reads `feePayee`, `feeRateLo`, `feeFloor` and `minAmt` from the job
  (each must equal the token's value in force at send time, or the simulation refuses `FeeFloorMismatch` /
  `TaxTermsMismatch`) and counts what the job pays to it, in **token base units**:

  ```text
  paid      = pub + floorBase
  pub       = envFee + benFee
  envFee    = the fee the token pays for the envelope, when it pays the lane or the operator's fee recipient; else 0
  benFee    = txFee × shieldScale, when the header's beneficiary UA is the operator's UA; else 0
  floorBase = (feeFloor + ⌊feeRateLo·minAmt / 10^6⌋) × shieldScale, when feePayee is the operator's UA
  ```

  **Only what reaches the operator is counted.** *The envelope's fee* (token base units): the token pays the fee of the envelope's fee mode, 0 under `NONE`
  whatever the field `fee` holds, to the submitted `feeRecipient`, or to the sender, the lane, when that is 0,
  bound or not (`MtxPipelineLib._close`, `_callFee`). The node counts that fee when that address is the lane's
  or `[[chains]] fee_recipient` ([NODE-LANE-0010](../../node/submit-lanes.md#NODE-LANE-0010)); else 0. *`txFee`* (`confidentialFee` with a beneficiary, else 0; PTX-0033 step 5) is paid by the
  token to the beneficiary UA of the header, which the signer chose: it counts only when that UA is the
  operator's UA of the fee rule (below). *The verifier's fee is never counted:* it is in the statement's fee
  word, `fee = txFee + verifierFee`, and the token pays it to the verifier's payee (`PqzLayer._payFees`), so the
  node takes `txFee` and never the word. *The floor* counts when `feePayee` is the operator's UA.

  **The units, named once.** `feeFloor`, `minAmt` and the entry's fee word are **shielded units**; `shieldScale`
  is the token's creation word, read from the token. `floorBase` and `pub` are token base units: the floor is
  multiplied by `shieldScale` once, as written; `txFee` enters `pub` as `txFee × shieldScale`, scaled
  once, and an envelope's fee is in token base units already. A gas quote is in
  **native base units**, and the fee rule's `rate` is native base units per token base unit (NODE-JOB-0037).
  Only when the token's fee rule sets `convert = true` the node requires `⌊paid × rate⌋ ≥ quote`, the built
  conversion and its rounding, made once, on the sum, and exact: `paid × units ≥ quote × per` over the whole
  sum, never a truncated `paid`; below ⇒ `RELAY_FEE_REFUSED`. The floor is never compared
  with a quote without the scale or without `rate`, and the two parts are never converted or decided apart.
  *Worked example at a scale other than 1:* `shieldScale = 100`, `rate = "5/10"` (half a native base unit per
  token base unit), a quote of 75 native base units. A public floor of 1 shielded unit and no public fee:
  `paid = 100`, `⌊100 × 5/10⌋ = 50 < 75`, refused, although 100 is above 75. A floor of 2: `paid = 200`,
  `100 ≥ 75`, relayed. A floor of 1 with a public fee of 100 token base units to this node: `paid = 200`,
  relayed, though each part alone is worth 50. The least `paid` is `⌈75 × 10 / 5⌉ = 150` token base units.
  *The verifier's fee and another beneficiary:* the same scale, rate and quote, a floor of 1 payable to the
  operator, `verifierFee = 1` and no `txFee`, so the statement's fee word is 1: `paid = 100`, worth 50, refused;
  counting the word would give 200 and relay it. With `txFee = 1` to a beneficiary that is not the operator's UA
  it is still 100 and refused; to the operator's UA it is 200 and relayed.
  *One rounding, on the sum:* `shieldScale = 100`, `rate = "5/1000"`, a quote of 1, a floor of 1 and an envelope
  fee of 100 to the operator: `paid = 200`, `⌊200 × 5/1000⌋ = 1 ≥ 1`, relayed; each part converted alone is
  `⌊100 × 5/1000⌋ = 0`, and their sum 0 would refuse it.
  Of `rule.json` the node reads the public-floor column only (PTX-0013); it evaluates no row
  with an amount. A rule may name the operator's
  hidden-fee UA (the fee file's key `hidden_fee_ua`), the one UA `benFee` and `floorBase` are counted for; a job whose `feePayee` is another UA is then
  `RELAY_FEE_REFUSED`. A converting rule that names none counts neither `benFee` nor `floorBase`: the node cannot
  tell that either reaches its operator. A `rate` of 0 with a positive quote takes no job: `⌊paid × 0⌋ = 0` is
  below it whatever is paid. An operator without a policy relays
  with no check. The quote check is the operator's option, not a protocol rule (R10).
- **Never an oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The node holds no PQZ or KEM secret of the
  fee payee, so it cannot decrypt the fee leg or unseal its opening; no code path of the relay decision takes such a
  secret, and no operator hook may add one before inclusion (Q24). The operator reads its credit after inclusion, in
  its wallet, as any holder.
- **Fit** ([PTX-0041](#PTX-0041)): `TX_EXCEEDS_CHAIN_LIMIT` from the connected chain's limits, as for any job.
- **Simulation** refuses what the chain would refuse; the refusals of PTX-0009 are terminal for the job
  (the buyer must sign again), named in the job's status; never `dead` while a sent transaction may still land.
- **Operators' note.** (1) No existing job changes shape; the create job is the built one. (2) One new entry and one new fee-file key (`hidden_fee_ua`, the operator's hidden-fee
  UA). The create row's feature and role masks admit bits 33 and 34 on kinds 12 and 13, checked by the token; no create field is added for them. The relay floor of mode (d) moves with `minAmt`, which the holder of bit 23 can lower at once. (3) A hidden fee is a PQZ credit: the operator's UA needs a PQZ key of the token's class and scope, so one per
  own-key token it serves, and reads its fees in its wallet, never in the node.

*Tests:* `scaas-node` `tax_relay`: the row built from named fields and simulated; `tax_fee_floor_below_quote_refused`
and its control; `tax_fee_floor_scale` (`shieldScale = 10^6`: a floor that covers the quote only after the scale is
relayed, and one unit of floor less is refused; and the worked example at `shieldScale = 100`, its three cases;
mutants, each turning its case red: one that compares the shielded floor at `rate` without the scale, one that
compares `floorBase` with the quote without `rate`, which relays the floor of 1, and one that decides each part
alone, which refuses the floor of 1 with the public fee; and the rounding case at `rate = "5/1000"`, relayed,
where a mutant that converts each part and adds the results computes 0 and refuses it);
**`tax_fee_pub_reaches_operator`** (`shieldScale = 100`, `rate = "5/10"`, a quote of 75, a floor of 1 to the
operator's UA, one change each beside the control, which adds an unbound envelope fee of 100 and is relayed:
`verifierFee = 1` in place of the envelope fee: `RELAY_FEE_REFUSED`, and a mutant that counts the statement's
fee word relays it; `txFee = 1` to a beneficiary that is another UA: refused, to the operator's UA: relayed, and
a mutant that counts `txFee` for any beneficiary relays the first; the envelope fee bound to another address:
refused, bound to the lane, bound to 0 and bound to `[[chains]] fee_recipient`: relayed, and a mutant that counts every
envelope fee relays the first; the control's fee fields under fee mode `NONE`: refused, and a mutant that
counts by the field relays it; `shieldScale = 10^39`, a floor of 1, `rate = "1/100000000000000000000000000000000000000"`, a quote of 4: relayed
(worth 10), and a mutant that cuts `paid` to 128 bits computes 3 and refuses it; a mutant that adds `txFee` without the scale computes 101, worth 50, and
refuses the operator's case; a floor of 2 and no public fee, which the rule that names the UA relays, is refused
under a converting rule that names none, and a mutant that counts the floor for an unnamed payee relays it; a
`rate` of 0 with a quote of 1 refuses the control, and with a quote of 0 relays it);
`tax_fee_floor_reads_current_minAmt` (a job that carries the `minAmt` in force is decided on it; after a decrease the same job is refused in the simulation `TaxTermsMismatch`, terminal, nothing sent. That stale job cannot show a cached floor, because the simulation refuses it whatever the fee decision; so also a job **freshly signed at the lowered value**: `feeRateLo` 1 %, `feeFloor` 0 and `minAmt` lowered from 1,000 to 100, so the public floor fell from 10 to 1, against a quote worth 5: it passes the simulation and is `RELAY_FEE_REFUSED`; the control with a quote worth 1 is relayed; a mutant that takes the floor from a cached `minAmt` computes 10 and relays the first); `tax_fee_payee_not_operator_refused`; **`tax_relay_ignores_opening`:** two jobs, each valid and
authorized on its own (its own proof, `memoHash` and buyer's signature) and equal in every public word the fee
decision reads, one whose fee opening its payee can unseal and one whose fee opening is sealed from another seed
(well formed, bound by `memoHash`, unreadable): the same relay decision for both, and each job's own bytes sent
unchanged. (A changed opening or fee ciphertext inside one job tests nothing here: it changes the calldata, the
signed `memoHash` or the statement, and the simulation refuses it.) `tax_verdict_taxId` (the verdict the node
attaches carries the tax id; a mutant that reads `proofSystemId()` meets `PqzVerdictMismatch` in the simulation); `tax_job_fields` (a job with a `tax_request` or a `tax_request_sig` field, as an earlier shape of this spec had, is refused as an unknown field, nothing sent; the control without them is relayed); `tax_hex_args_refused`; `tax_terms_mismatch_terminal`; e2e on anvil with the verifier fake.

### 6.8 Vectors (SPECIFIED)

All generated, then checked; every language reads the same rows.

| File | Holds | Read by |
|---|---|---|
| `smartcontracts/vectors/tax/rule.json` | the block layout, the known answers and the class rows (PTX-0013) | PQZL prover, `clientkeys`, every `ua-*`, node guard; later the pool and the Zether provers |
| `smartcontracts/vectors/tax/envelope.json` | PTX-0011: both roles, the recomputed `payId`, negatives; section `groupRef`: PTX-0016 | `clientkeys`, every `ua-*` |
| `smartcontracts/vectors/pqz/[<set>/]proof_pqzl_tax.json`, `negative.json` rows | per form: statement, witness, proof; per decoder rule and per row a negative | `pqz-vectors --check`, `pqz_kat.py --check`, the C oracle, forge |
| `opening.json` rows | the group seeds and openings of PTX-0022 | `pqz-ffi`, `clientkeys`, `ua-rs` |
| `typed/typed_ops.json` rows | `PqzTaxAuth` with its purpose tag (signed by a single PQ key and by an `msig` buyer one of whose members is an `msig`, with each level's member message), the outer `UAPqzPayWithTax` with the enveloped calldata, and the six router ops: typehash and full digests | `clientkeys`, every `ua-*`, the node, forge |
| `governance/governance_bits.json` | a row each for bit 33 `RELAY_FEE_MIN` and bit 34 `TAX_ACCOUNT`: number, name, kinds, masks (34 in the contract-only mask; the `holder` value follows [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md) when built); the rows of bit 21 unchanged; the sentence of bit 23 on kinds 12 and 13 names its confidential powers too (the classes, the default tax account, `minAmt`) | `clientkeys`, every `ua-*`, the SDK, forge |

The seller's invoice has no row here: it is the QR format's `pay_request.json`, which gains the taxed rows when that format is built (QR §3.2).

`factory/create_config.json` and `pqz/<set>/state.json` do not move: the creation config is the built one (R25).

A vector already canonical does not show a client that forgets to zero an unbound `relayer` or `feeRecipient`: the
relayed rows carry non-zero unbound values.

### 6.9 Deploy, catalogue and gas rows (SPECIFIED)

- **Releases.** Kinds 12
  and 13 gain the entry and their setters (the other kinds' releases and the factory's config encoding do not move); the GovernanceRouter gains six ops, which is a new router address and so a reset of each
  chain ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)'s Change); the precompile image gains op 16. Nothing deployed
  is upgraded: new versions enter the factory's catalogue, and every chain is test-only, so there is no migration.
  The deploy script's change runs the node e2e deploy on anvil before merge; every contract deployed is verified on
  the chain's explorer.
- **Catalogue.** The catalogue rows of kinds 12 and 13 state the taxed entry, the tax proof ids per set and
  the `minAmt` setter; a token's terms hash document names the tax mode at creation where the issuer discloses it.
- **Gas rows.** A forge gas pin per form class (`S`, `F`, `A`) and key class at the default set and the set-sensitive
  pins at the others, each written old → new in its commit; `clients/scaas-sdk/gas/reference/` and `test/vectors/sdk_gas/` rows per chain
  profile, with the per-option rows PTX-0041 adds to a form's (`LOG`, `proofStore` 2,
  an auditor epoch other than 0); the op 16 precompile rows of `engine-pqz.json` and, if the entry is the cheapest or dearest built debit, the
  `debit_min_gas` family of bounds; the minimum block gas limit per set under EIP-8037 (regular + state within the
  block limit) recorded as CTR-PQZ-0037's Change records it. All of them are measurements of §8, none is known today.

## 7. Security

### 7.1 What each party learns

| Party | Learns | Does not learn |
|---|---|---|
| Public | `fromUA`, `payee`, `taxAccount`, time; the token's classes and `minAmt` in force, and **the class of each payment** (its words: in T1 the rate; accepted, owner 2026-12-22: hiding the rate is not needed); whether a hidden fee leg exists, `feePayee` and its floor; the public fee; whether `payId`, envelopes or the sealed reference are present; `N ≥ minAmt` | `N`, `T`, `F`, the rate paid in T2, the document behind `payId` |
| Payee | `N`; on an opening token also `T`; `payNo` when given on chain; the buyer's UA | `F`; the buyer's balance |
| Tax account's holder | `T`, the buyer and the seller; `N` within `10^6/ρ` units in T1, within the bounds in T2, only `N ≥ minAmt` in T3; on an opening token `N` exactly, and `payNo` whenever it is given on chain (R18); on a registry-key token `payNo` only with the second envelope or from a party | `F` |
| Fee payee | `F` after inclusion; in (d) `minAmt ≤ N < 10^6·(F + 1) / p_min` | `N` in (c), `T`, `payNo` on every token class |
| Auditor (when on) | `N`, `T`, `F`; on an opening token `payNo` whenever it is given on chain (R18) | `payNo` on a registry-key token |
| Verifier of an `OFFCHAIN` token | the public statement | every amount; `payNo` (it holds no seed and no KEM secret) |

The fee leg, `payId` and the envelope each split a seller's payments into public classes; none hides or reveals the
buyer, who is public on this route. A token that names the state as auditor gives it every amount; T2's and T3's
"the state does not learn `N`" then does not hold on that token.

**An amount is hidden only inside what the public words leave open.** Everybody knows `N ≥ minAmt`, the class's
bounds, the fee floors and the token's ceiling: `N + T + F` cannot pass `maxShielded`, nor what the buyer holds
shielded. A buyer's own public top-ups (`shieldIn`) do **not** bound what it holds: it also holds every
confidential credit it received, whose amounts are hidden (a buyer that never topped up can hold 1,100 units from
one incoming payment and spend them here). They bound it only for a buyer that received no credit, which the
public record shows. Where the public words leave one value, that value is public. With `maxShielded = 1,100`, `minAmt = 1,000`, a T1 class of 10 % and no fee, every payment is `N = 1,000`,
`T = 100`; with `maxShielded = 1,000`, `minAmt = 900` and a T3 floor of 100, `N = 900`, `T = 100`. Every "does not
learn" of the table is read with that bound. The token refuses no narrow setting; the holder of bit 23 keeps `minAmt` and
the floors far below `maxShielded`, and the SDK's setter call warns of a collapsed interval (PTX-0005), and a buyer that received no credit and tops up
by exactly what it pays tells the sum.

**The rows of the fee payee and of the payment group's readers assume separate custody** of the opening KEM
secrets (PTX-0016).

### 7.2 Decryption oracles ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md))

| Holder | Ciphertext another party chose | Why no oracle |
|---|---|---|
| Payee, tax account's holder, fee payee on a registry-key token | its credit | rows 2, 3 and the norms prove it well formed on chain before it is readable; decryption of accepted state cannot fail (CTR-PQZ-0003), so the holder's reaction depends on nothing the sender can craft |
| The same on an opening token | its credit and opening | admitted by a verdict, not a proof, so the holder never applies its PQZ secret: it decapsulates (IND-CCA, outside the rule by its Change), re-encrypts and compares bytes. A bad opening is a skip mark, a reaction to what the sender already knows |
| The same on an `offchain-token` token without the opening (`S = 0`) | its credit | admitted by a verdict, and the holder applies its PQZ secret: the exposure CTR-PQZ-0037 accepts for that class (a key of that token only, toward that token's verifier). For a tax account it is one key under every seller's payments of the token; an issuer that does not accept that takes the opening |
| Payee (and tax account) | the envelope | not proven, therefore never under a PQZ key: an IND-CCA KEM and an AEAD. Every failure is "no envelope" with one local handling. Delivering or not after reading `payNo` depends on a plaintext the buyer chose, not on a secret |
| Payee, tax account's holder, auditor on an opening token | the sealed reference | an AEAD under a key the sender made, opened only after the reader's own check of its seed passed (PTX-0016: the holder check, the auditor's check of its opening); no secret of the reader enters, and a failure is "no reference" with one local handling that changes neither the holder check nor a skip mark (PTX-0016) |
| Relayer | the fee leg and its opening before inclusion | decides on public words and the proof's validity only (PTX-0040); it holds no secret that could open either, and may not unseal first (Q24). It carries the risk of a credit with a bad opening |
| Auditor | its copies | as the recipient's row of its token class |
| Verifier service, node, SDK | any | decrypt nothing; return nothing about a decryption to a source |

The seller's visible action after a payment (delivery) follows from `N` and `payNo`, both of which the buyer knows:
it tells the buyer nothing about a key.

### 7.3 Replay and binding

- **Replay:** `sendCounter` (in the statement, the signature and `entryRef`), `validUntilBlock`, the envelope's nonce
  for the outer fee, and `p` against the sender's state: a second submission fails the counter.
- **The class:** `taxClass` is a word of the buyer's `PqzTaxAuth`, so the class a payment lands in is the one
  its buyer signed, and no one else can change it. **The seller's invoice binds nothing on chain** (PTX-0015):
  its optional signature is under an off-chain purpose no contract accepts, so it authorizes no movement and
  cannot be replayed as an authorization; it tells the buyer who issued the invoice.
- **Cross-token and cross-chain:** `chainId`, `chainUid`, `token` and `registry` are header words and signed; the
  EIP-712 domain is the token's; the opening's and the envelope's `aad` carry `chainUid` and `token`.
- **Cross-relation:** the tax ids, the op tag and the per-form ABDLOP codes are in the transcript; an `R_TXM` proof at
  `M = 2` with the same legs is not a taxed payment and the reverse (PTX-0021's test).
- **Cross-party:** every party and term is a block word; the keys are in the body; a proof for another payee, tax
  account, fee payee or term does not verify, and the token writes the tax account and terms from its own state.
- **Relayer:** it can refuse or delay; when the envelope names one relayer, no other can land that form
  (PTX-0015). It cannot change a word, the class, strip `payId`, an envelope or the sealed reference (`envHash`), swap an
  opening (`memoHash`), or redirect the fee (`feePayee`); the mode binding stops replay through another storage mode.
- **`payId`** is no replay guard and need not be unique.

### 7.4 Soundness of the integer rows

Each row is proven modulo `q`. It is an equation over the integers when the largest possible absolute difference of
its two sides, over the **proven** ranges and not the honest ones, is below `q`. Worked per row:

- **Rows L, U, F.** Terms and their proven maxima: `10^6·d ≤ 15·10^6` (three such terms across the two sides, with
  the public `10^6·τ` digit term and a rate word `≤ 10^6` times a digit), `κ[i], y[i] ≤ 15`, an incoming carry of
  magnitude `≤ 2^21`, and `16·k[i]` of magnitude `≤ 2^25`. The sum of all maxima is
  `3·15·10^6 + 30 + 2^21 + 2^25 = 80,651,614 < 2^27`.
- **Honest carries fit the proven range.** `k[i] = (side difference)/16` gives `|k| ≤ (30·10^6 + 15 + |k|)/16`, so
  `|k| ≤ 2,000,001 < 2^21`. Honest `Y < 2^84` and `Z < 2^85` (`10^6·2^64·2`) fit 22 digits (`2^88`).
- **Row M.** Terms `≤ 15 + 15 + 1` and `≤ 15 + 16`: at most 62.
- **Row 7.** As `R_TXM` with up to three legs: `2^MBITS + 2^CBITS + 5·15 + 16·2^CBITS`.

| Set | `q` | Rows L, U, F: `q` / 80,651,614 | Row 7 bound | Row 7: `q` / bound |
|---|---|---|---|---|
| `n2048-kmax1024` | 4,398,046,510,889 | 54,531 | 51,275 | 85,773,700 |
| `n2304-kmax4096` | 61,275,424,977,257 | 759,754 | 204,875 | 299,086,882 |
| `n2560-kmax16384` | 1,125,899,864,532,089 | 13,960,041 | 819,275 | 1,374,263,665 |
| `n2816-kmax65536` | 18,014,398,509,481,657 | 223,360,669 | 3,276,875 | 5,497,432,312 |

No row can wrap at any set; the tightest is rows L, U, F at `n2048-kmax1024`, a factor 54,531 below `q` [derived from
`pqz_set.h`]. The telescoping then needs only the two end carries fixed to 0, which are constraints of the rows.
Three further points the review must check: the digit witnesses of the bound rows are the *same* committed
coefficients as in rows 3 and 7, not copies; `d_N, d_T, d_F` above index 15 are constants 0 in the row, not witness;
and the public coefficients come from the decoded, range-checked block words. Noise and units: three fresh one-unit
credits and a fresh `v_f`; `B_FRESH`, `E` and `K_MAX` are untouched, so CTR-PQZ-0003's argument stands without a new
bound. *Tests:* §4.4's per-row negatives; a test-hook prover that sets an end carry to 1, or a digit above index 15,
is rejected by every verifier; `worstcase_noise.json` unchanged per set.

### 7.5 Trust and residual risks

- **Accepted (owner 2026-12-22, R29; not to be raised again): the buyer names the class.** A buyer can land a
  payment under a lower class than the goods call for; the token enforces the rate of the class named and
  knows nothing of the goods. It is public in `taxClass`, and the seller, who compares the class's words of the landing, the amount and
  `payNo` with its invoice, refuses delivery. Under T2 or T3 on a token without the opening the seller knows the tax
  within the class's bounds only (PTX-0015). Seller and buyer together can still agree on a false class, which a
  seller's signature checked on chain would not prevent either (PTX-0015).
- **An unsigned invoice** can come from anyone: the wallet says so, and what it names (payee, price, tax) is
  the buyer's to check before it signs, as for every unsigned `pay-request` (CLI-QR-0002).
- **Collusion** of buyer and seller on a low `N`, or a plain untaxed transfer, is not prevented, as with cash; no
  merchant flag (R2). The state's control is its audit.
- **An `OFFCHAIN` token trusts its verifier:** a false verdict admits a payment with a wrong tax, as it admits any
  wrong debit there. The sealed opening keeps key recovery out; it does not make the verdict a proof. The same
  trust carries the exclusion of related keys there at landing: the token compares key bytes, and only the
  verifier's `R_REG` check of all five keys keeps out a key built from another party's (PTX-0033 step 3, §6.2).
  On a `PRECOMPILE` token that exclusion is the chain's. An **attempted** payment does not rest on the verifier:
  the builder verifies the stored proofs itself before it encrypts (PTX-0033 step 3).
- **Accepted (owner 2026-12-22, R26; not to be raised again): `ua-rs`'s opaque member call can sign a taxed
  struct unseen.** A member of an `msig` buyer whose key is driven through `sign_member` or the two
  other opaque interfaces authorizes a `PqzTaxAuth` it was never shown; the purposes'
  refusal covers the digest and typed routes and the SDK, not that call (PTX-0042). `ua-rs` keeps both member
  routes by ruling; the SDK and our apps use the checked one. A quorum is still needed, and nothing changes on
  chain.
- **A node that lies about a key.** A single-key recipient's payment KEM record is checked locally; an `msig`
  recipient's is read under the agreement of at least three nodes and is refused without it (PTX-0043). An
  opening KEM key cannot be checked locally, so
  its reading rests on the nodes the reader named, or on a majority of at least three discovered ones (PTX-0043).
  A dishonest named or default node can still have a payment sealed to its own opening KEM key and read `N`, `T`
  and `payNo`; the holder check then fails for the true reader (a skip mark), which shows it after the fact.
  **The assignments rest on the same nodes** (PTX-0043): a dishonest named or default node can name its own UA
  as the tax account or the auditor, with its genuine keys, and read what that party reads of a payment the
  token then refuses; a discovered node cannot, alone or as a minority of three.
- All of §3 to §6 is `UNAUDITED` until an AI audit round covers the built code at its commit.

## 8. Numbers

Nothing of this spec has been measured; the estimates start from measured transactions of the built code, each
named. Every figure in this spec is one of: **[derived]**, with its working shown where it stands
(statement and blob lengths, witness bits, the wraparound bounds, the known answers, the op tag); or an
**[estimate]** below.

All of this is for `n2304-kmax4096` (R12), auditor on, the dearest relay path, and is [estimate], but for the table of
the two limits, which is measured (2026-12-26, `PqzTaxGas.t.sol`, `runs/2026-12-26-pqz-tax-calibration.txt`): the whole relayed
transaction, with op 16 at the calibrated price of its row in the node's own schedule (`chain/engine-pqz.json`,
[CTR-PQZ-0011](../../decisions/CTR-PQZ-0011.md#tax-calibration)), a buyer never debited with one shield pending, KYC off, and the payment KEM records mocked.

**Proof size:** `(0,0)` about 53 KB, `(0,1)` 71 KB, `(1,0)` 69 KB, `(1,1)` 87 KB, against `MAX_PROOF` 98,304 B.
Basis: the codegen sizes in the set's `e-s1.txt` (`tx` 48,724 B, `txs` 63,990 B, `burn` 47,844 B). A randomness
group is 75 polynomials of the commitment (`txs − tx` = 15,266 B), a leg `tx − burn` (880 B), and the bound rows 19
polynomials of 64 bits without a fee leg and 28 with one (1,179 and 1,729 bits), priced at the group's cost per
polynomial. Codegen figures run about 4 % above measured proofs (`R_TX`: 48,724 against 46,670 measured).

**Stored bytes** [derived]: the main blob 13,877 B (`S = 0`) or 32,069 B (`S = 1`); the fee blob 13,481 B or
16,777 B; an envelope 1,688 B with its version, so 15,565 / 17,253 B with one / two on a registry-key token; the sealed reference 80 B, so 32,149 B on an opening token.

**The two limits of a transaction**, M gas. A transaction is included only if **both** hold: regular gas at most
the per-transaction cap, `2^24` = 16.78 M on our chains (EIP-7825), and regular plus state gas at most the block gas
limit (EIP-8037; `gas_used = max(…)` is accounting, not inclusion). "60 M" and "100 M" below are two example block
limits, information only: the decision is PTX-0041's, from the chain's own limits.

| Form `(S, F)` | Envelopes | Regular (cap 16.78) | State | Regular + state | 60 M block | 100 M block |
|---|---|---|---|---|---|---|
| `(0,0)` registry-key, no hidden fee | 0 / 1 / 2 | 7.70 / 7.73 / 7.77 | 22.49 / 25.08 / 27.66 | 30.19 / 32.81 / 35.43 | fits | fits |
| `(0,1)` registry-key, hidden fee | 0 / 1 / 2 | 10.24 / 10.28 / 10.32 | 43.60 / 46.18 / 48.76 | 53.84 / 56.46 / 59.09 | fits; with two envelopes 0.9 M to spare | fits |
| `(1,0)` opening token, no hidden fee | no `payNo` / the sealed reference | 7.41 / 7.41 | 50.33 / 50.45 | 57.74 / 57.86 | fits, with about 2 M to spare | fits |
| `(1,1)` opening token, hidden fee | no `payNo` / the sealed reference | 9.78 / 9.79 | 76.48 / 76.60 | 86.26 / 86.39 | **does not fit** | fits |

Plainly: on an opening token at this set a taxed payment with `payNo` on chain measures 57.9 M with the
auditor on, under a 60 M block (the reference adds about 0.13 M where the envelope added 2.7 M); the margin is
about 2 M. A hidden fee there needs a block of about 90 M. The buyer's own check is beside this: the dearest form of a
registry-key token leaves it 16,777,216 − (10,323,021 − 151,718) = 6,605,913 regular gas, and the registry admits an
`msig` of a dearer check (it counts the cheapest debit, CTR-PQZ-0012), which can send op 1 and not this form; the client
then refuses that form by name (PTX-0041).

Basis of the estimates this table replaced, each from a measured transaction of the built code plus the layout's added
bytes:

- **Regular, `S = 1`** (an `OFFCHAIN` token, no precompile call): the transaction sits at the EIP-7976 calldata floor,
  `15,000 + 64` per calldata byte. The built op 1 on an opening token with the auditor is exactly there (7,123,864 =
  15,000 + 64 × 111,076). Added calldata: a leg, an opening, the named words, the proof's growth; with a fee leg a
  packed `u`, a leg, two openings and the proof's growth.
- **Regular, `S = 0`** (a `PRECOMPILE` token): interpolated on proof size between two measured relayed debits, the
  burn (7,468,098, proof 45,857 B) and op 7 `M = 8` with the auditor (13,827,060, proof 80,289 B). The op 16
  precompile row was not calibrated then, so this was the weakest figure of the table.
- **State:** the measured state gas of the built op 1 (21,612,780 on a registry-key token, 47,218,860 on an opening
  token) plus 1,530 per added stored byte and 97,920 per added slot. The measured op 1 already pays its own tail
  (49 B with the auditor), so the taxed main blob's tail adds 8 B to it and the fee blob's 17 B. The blob records add about 0.1 M per blob and
  are inside the rounding.
- **An envelope** adds about 2.7 M: 1,688 stored bytes (2.58 M state) and its calldata at the floor (0.11 M).
- **The sealed reference** adds about 0.13 M: 80 stored bytes (0.12 M state) and 0.005 M of calldata.
- **No seller's request** (R29): the request of the earlier revisions, its calldata (0.07 to 0.32 M regular per
  payment by seller kind) and the registry's check of its signature, is in no payment.
- **Moved by the sixth revision,** all small and inside the table's rounding: the blob record is still one word
  (the auditor's epoch fits its free bits), so no stored byte moves; under `LOG` the logged header is 1,024 B
  instead of 640 B, about 0.003 M regular; an audited payment at an auditor epoch other than 0 writes one more slot,
  about 0.1 M state, as the built op 1 does (form `(1,0)` with the reference is then about 58.0 M, still under a
  60 M block by about 2 M); the two fee-leg seats cost reads and, with KYC on, two bounded registry calls of
  regular gas (not measured). No form's fit at `n2304-kmax4096` changes.
- **Moved by the seventh revision:** no stored byte and no slot. The one new
  view `taxedEntry` adds runtime size to kinds 12 and 13 (not measured; item 4 below); the verifier service's
  JSON depth bound stays 4 (a taxed request reaches 3).
  No form's fit at `n2304-kmax4096` changes. `minAmt` as state (R25): one setter and one router op more (runtime
  size, item 4 below), three slots written by the setter and none by a payment, which reads one slot where it
  read a creation word; the creation config and its vectors do not move.
- **The fee of the landing in state** (R28, `proofStore` 2 only): one more slot per payment, 97,920 state gas,
  about 0.1 M; form `(1,0)` with the reference is then about 58.0 M (58.1 M at an auditor epoch other than 0),
  under a 60 M block by about 1.9 M, and no form's fit changes. Nothing under 0 or 1. A key cache (R27) moves no
  gas: it saves the wallet's fetch and check of a key it has checked.
- **Moved by the eighth revision:** no stored byte, slot or calldata byte of a payment; no form's fit changes.
  The verifier service's body limit does not move: the largest taxed statement, form `(1,1,1)`, is 167,936 B,
  under the largest statement the service already serves at this set, op 7 at `M = 8` with the auditor,
  260,992 B [derived: `640 + 10·18,432 + 18,560 + 3·18,432 + 17·128`, `S_AUD = 3`], which is `S` of VS-0005. The
  eight taxed lengths the service admits are 93,696, 112,128, 112,384, 130,688, 130,816, 149,120, 149,504 and
  167,936 B [derived from §4.3's formula]. The depth bounds do not move (four on today's route; five, and six in
  a mailbox row, on the authenticated request). The builder's software check of `R_REG` on an `OFFCHAIN` token
  is wallet time, at most four proofs for parties it has not paid before, then remembered (not measured). `MSIG_HOLDER_BITS` is one constant in `GovernanceLib`: the runtime size and the
  gas pins of the kinds that use it move by it (not measured; item 4 below).
- Without the auditor each form is lower by its auditor copies and, on an opening token, one opening per group
  (about 2.8 M per group).

**Why the reference is not sealed under an opening's `ss`** (the first form asked for, R18): an opening's coins
derive from the group's seed (CTR-PQZ-0040: each reader recomputes the other's opening byte for byte), so every
holder of the seed computes every reader's `ss`; a key under the payee's `ss` hides nothing from the tax account's
holder or the auditor. The owner ruled that they may read `payNo` on an opening token, so the key comes straight
from the seed (PTX-0016): the same readers, one ciphertext, and CTR-PQZ-0040 untouched.

**The other sets** (customer chains with their own limits, R12), one line: by the same estimate forms `(0,1)`,
`(1,0)` and `(1,1)` pass 60 M at `n2560-kmax16384` and `n2816-kmax65536`, `(1,1)` passes 60 M at `n2048-kmax1024`,
and `(1,1)` at `n2816-kmax65536` is about 104 KB of proof, over `MAX_PROOF`; no form is refused by set, and PTX-0041
covers each at send time.

**To measure before the plan is fixed** (timing and gas runs are asked for before they start):

0. The parameter records of §6.1 (`e-s1.txt`, `e-s0.txt`) for each of the eight forms at each set: they come first,
   because the codegen sizes above and the exactness of every range of §7.4 are read from them.
1. PQZL proof size, prover time and verify time of `R_TX_TAX` for each of the eight forms at each set, against
   `MAX_PROOF` 98,304 B and the 60 ms verify criterion; with them the choice "one general pair of rows" (R3) is
   confirmed or brought back with numbers.
2. The full transaction of each form class and key class, with no envelope, one and two, or with the sealed reference: regular gas against `2^24`
   (EIP-7825, which forge does not enforce by default) and regular + state against the block limit (EIP-8037), at
   each set, the two results side by side as in the table above; the minimum block gas limit per set and form that
   results.
3. The op 16 precompile gas row; the verdict path's cost on `OFFCHAIN` tokens.
4. Runtime and init size of kinds 12 and 13 and of the GovernanceRouter with the six ops, against the size gate.
5. The signed rollover's `ROLL_MAX` is unchanged, but a tax account under load is measured once: credits per refresh
   (`K_MAX − 2`) and rollovers per day at a stated payment rate.

No form is disabled or refused by the token for a limit (R14); whether one fits a chain is PTX-0041's decision at
send time. *Test of this section:* the gas test that pins each form logs regular and
state apart and asserts each against its own limit (`PqzTaxGas.t.sol` `test_twoLimits_perForm`; a form over either is
a red row with its figure, never a skipped one); its summary in `runs/` sets each measured figure beside this
section's estimate.

## 9. Tests and gates

Every rule above names its tests. Round-level rules: a negative test runs beside a positive control and changes one
thing; each new refusal and each row has a mutant through `scripts/mutant_guard.py`; the per-task suites run at the
default set and the full matrix once at the round's end on CI (`ci-full`); the pqz gate runs once on the final core
tree and is recorded in `runs/`; pins move only with old → new figures.

## 10. Register entries

New, each SPECIFIED, normative here until built:

- [CTR-PQZ-0056](../../decisions/CTR-PQZ-0056.md): the taxed confidential payment, the shared rule block and
  `R_TX_TAX`.
- [CTR-AS-0032](../../decisions/CTR-AS-0032.md): the confidential tax configuration (tax classes, tax-account mapping,
  `minAmt` under bit 23).
- [CTR-GOV-0035](../../decisions/CTR-GOV-0035.md): bit 33 `RELAY_FEE_MIN`.
- [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md): bit 34 `TAX_ACCOUNT`.
- [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md): `ua-rs` has a checked member call beside the opaque one; the SDK
  and our apps use the checked call (a general rule of the signer, separate additive work).

Amended, each by a Change in its entry (the text is there, not repeated here):

| Entry | Change |
|---|---|
| [CTR-AS-0018](../../decisions/CTR-AS-0018.md) (ruling O8) | "no confidential site has a tax leg" is replaced: a confidential payment carries tax only as a proven tax ciphertext |
| [ARCH-POS-0017](../../decisions/ARCH-POS-0017.md) | a confidential payment takes no clear `PayMeta` |
| [CTR-PQZ-0039](../../decisions/CTR-PQZ-0039.md) | several groups in one relation on an opening token, one seed per group; op 7 stays unsupported there |
| [CTR-AS-0019](../../decisions/CTR-AS-0019.md) | the confidential tax holds a set of tax classes; the public tax keeps its one rate |
| [CTR-GOV-0017](../../decisions/CTR-GOV-0017.md), CTR-AS-0025 | the tax account and the hidden-fee payee of a taxed confidential payment take the fee-leg seat; the payee is not read (R22) |
| [ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054) | the payment envelope as a second use of the pool family's record, under its own label |
| [CTR-PQZ-0035](../../decisions/CTR-PQZ-0035.md), [CTR-GOV-0022](../../decisions/CTR-GOV-0022.md) | `proofStore` value 2 `NONE_FEE`: no proof log, and a taxed payment keeps the fee of its landing in state (R28); the built readers that admit 2 |
| [CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md), [VS-0003](2026-11-30-pqz-verifier-service.md#VS-0003) | the verifier service admits `mtxConfidentialPayWithTax` (op 16): `PqzTaxAuth`, the tax ids, the taxed lengths and the five keys, on both transports |
| [CLI-QR-0002](../../decisions/CLI-QR-0002.md), [QR §3.2](2026-11-28-qr-payloads.md#taxed-request) | the `pay-request` on the amount-hidden path carries the tax as a rate or as an amount, a reference and an expiry: the seller's invoice for a taxed payment (R29, R30) |

Withdrawn: this spec's Change of [CTR-GOV-0008](../../decisions/CTR-GOV-0008.md). Bit 21 `MODERATE` carries no
mapping and is exactly what it was (R21).

## 11. Deviations from the research note

| # | Note | Here | Why |
|---|---|---|---|
| D1 | §5.7 row 11: the fee's percentage floor as `10^6·F ≥ p_min·N` (a ceiling); the relayer's floor `⌈p_min·minAmt/10^6⌉` | the general lower row on the fee leg (floor form); the relayer's floor `⌊p_min·minAmt/10^6⌋` | the note's §4.6 already says the fee is "the same lower row"; one row and one rounding everywhere (Q29, Q30) |
| D2 | §4.4: the default tax account is the existing `taxRecipient` | its own word and setter under bit 23 | a confidential tax account must hold a PQZ key of the token's class and scope, a `taxRecipient` is a SIGNING UA paid in public; the Zether note §5.3 reaches the same result |
| D3 | "its own `proofSystemId`" | two ids per set, `tax-v1` and `tax-split-v1` | the split forms are never served by the precompile; the existing rule "an id is served on one path" carries over unchanged |
| D4 | about 1,050 witness bits for the general pair, 22-digit differences, carries of about 21 bits | 1,100 bits: 22 positions and exact 22-bit carry ranges | the honest carry reaches 2,000,001, which needs the range `[−2^21, 2^21)`. Rows L and F need only 21 positions and keep 22, one row shape for the three, at 26 bits each |
| D5 | every `u`, `v` and opening in "the op blob" | a second blob for the fee group | one blob passes 64 KiB at `n2816-kmax65536` [derived]; one rule at every set |
| D6 | the second envelope's switch "is the spec's to state" | the payer's option per payment on a registry-key token; no such option on an opening token (R18) | no configuration, setter or role is needed; a token-required flag can be added later without touching the relation, since the word exists |
| D7 | the envelope's AEAD, padding and labels left to the spec | PTX-0011: AES-256-GCM, one fixed size (`salt ‖ payNo`), coins derived from the sender's seed and `payId`; on an opening token no envelope but one 80 B seal for the payment group (PTX-0016, R18) | the sender recovers from state; no key and nonce is reused on another plaintext |
| D8 | the sender's `v_f` on a registry-key token not stated | inside the payment group there (`S = 0`), its own group on an opening token | as `R_TX` and `R_TXS`; a separate `u_f` on registry-key tokens would cost one stored `u` per payment for no reader |
| D9 | rate classes "from the token's allowed set and the seller's signed request" (§4.1, §7) | the set as the note has it, by owner ruling R11: at most 16 classes. The choice inside it is not the note's: no seller's signed request reaches the chain (R29); the buyer names the class in its signed words and takes it from the seller's off-chain invoice, whose signature is an option | the class follows the goods, which only the seller's invoice knows; a signature check per payment costs gas and prevents no agreed false class. The class is not a block word: the token compares the signed words with the class's, so the relation is unchanged |
| D11 | §4.4: the per-seller mapping under bit 21 `MODERATE` | its own bit, 34 `TAX_ACCOUNT` (R21) | bit 21 is a scalar bit of the seizure class, a wrap refuses a token that carries it, and a mapping has no amount |
| D12 | §5.2: `minAmt` fixed at token creation | set by the holder of bit 23, changeable, no creation field (R25) | the owner's ruling: its purpose is the relayer's known minimum, and the creation config stays the built one |
| D10 | every `u`, `v` and opening "in the op blob", read as the op blobs are | a named record per blob, `taxedBlob`, beside the blobs | the blob length does not identify the form (PTX-0034), and the fee blob must be found from the main one without an event |

## 12. Owner questions

O1 to O13 are ruled. R29 and R30 came as rulings, not as answers to a question here; the two points the fourth round left with the owner are settled by R30 (no `pay_id`; the builder names `TAX_CLASS_REQUIRED`, `TAX_CLASS_NOT_LIVE` and `TAX_NO_MATCHING_CLASS`). No question is open.

**Controller's calls of the fifth round** (2026-12-22; applied as proposals, the owner may override each):

| # | Applied | Not taken |
|---|---|---|
| C1 | The key cache compares the key pointer and the proof hash, which the built registry views return, and reads KEM keys in each payment's build read. A hit after a reorg can build a payment that is then refused, never one under an unchecked key (PTX-0043) | a registry view that returns the key hash, the proof's presence and the opening KEM key hash: registry work, its size effect to measure |
| C2 | A taxed invoice's `meta` has a non-zero salt (`QrMalformed` otherwise), so the signed digest tells a reference from none (PTX-0015, CLI-QR-0002) | a `hasMeta` field in the digest |
| C3 | The price of a taxed build is the payer's confirmed choice: editable beside a rate, entered when the invoice states none, fixed beside a `tax_amount` (`QrAmountNotAllowed`) (PTX-0015) | matching a `tax_amount` again for an edited price |
| C4 | The seller reads the tax words of a landing from the landed call, not from state; without it nothing is reported as matching (PTX-0015, PTX-0035) | the words of each payment kept in state: more state per payment |
| C5 | After feature 23 is disabled, a class change, a retirement or a `minAmt` raise announced before still matures at its `eta` and can no longer be cancelled (PTX-0014, PTX-0005; the pool spec's C6) | dropping the pending changes at the disable |
| C6 | The node's fee decision counts the public fee and the hidden floor payable to it as one sum in token base units and converts it once at `rate` (PTX-0040; the rule of the Zether routes) | each part compared with the quote alone |

- **O1. Ruled** (owner 2026-12-22, R11, and R29 for how a payment's class is chosen): one token supports several tax rates; PTX-0006 and PTX-0015.
- **O2. Ruled** (owner 2026-12-22, R16): bit 33 is `RELAY_FEE_MIN`
  ([CTR-GOV-0035](../../decisions/CTR-GOV-0035.md)).
- **O3. Answered** (owner 2026-12-22, R14): a block limit can change, so nothing is removed because of today's 60 M.
  Fee modes (c) and (d) stay on opening tokens; the token never refuses a form for a gas or block reason; the fit
  is decided at send time from the connected chain's own limits, by the SDK before the proof is made and by the
  node, both by name ([PTX-0041](#PTX-0041)). The figures at `n2304-kmax4096` (§8) are information.
- **O4. Ruled** (owner 2026-12-22, R17): the mapping's bit is contract-only (bit 34 since R21). Replaced (owner 2026-12-24,
  [CTR-GOV-0038](../../decisions/CTR-GOV-0038.md)): the holder by the token's holder level.
- **O5. Ruled** (owner 2026-12-22, R19): class ids are 16 for the life of a token and a retired id is never
  reused (PTX-0006). Its other half, on the seller's request, fell with the request (R29).
- **O6. Ruled** (owner 2026-12-22, R18): on an opening token the tax account's holder and the auditor may always
  read `payNo`; the reference is sealed once for the payment group (PTX-0016). A registry-key token keeps the
  envelope.
- **O7. Ruled** (owner 2026-12-22, R21): the mapping has its own bit, 34 `TAX_ACCOUNT`, with no scalar and no
  scope; a limited grant is bounded by `validUntil` and `maxUses`; bit 21 is as it was (PTX-0008,
  [CTR-GOV-0036](../../decisions/CTR-GOV-0036.md)).
- **O8. Ruled** (owner 2026-12-22, R22): as applied. The tax account and the hidden-fee payee take the fee-leg
  seat at every payment; the payee is not read (PTX-0033 step 1).
- **O9. Ruled** (owner 2026-12-22, R23): as applied. The taxed payment has its own signing purpose (PTX-0032).
- **O10. Ruled** (owner 2026-12-22, R24): as applied. The opening KEM key is read from a node the reader trusts or
  by a majority of at least three (PTX-0043). The registry keeping the scoped KEM record's signature in state is
  separate work before the freeze, which also serves the built op 1.
- **O11. Ruled** (owner 2026-12-22, R26): `ua-rs` supports both member routes. A checked member call is added
  beside `sign_member`, and the SDK and our apps use it; the opaque call stays as it is, and its blind signature,
  a taxed struct's included, is accepted ([CLI-SGN-0088](../../decisions/CLI-SGN-0088.md), PTX-0044, §7.5).
- **O12. Ruled** (owner 2026-12-22, R27): as applied, with a cache. The builder checks each key's registration
  evidence itself before it encrypts (PTX-0033 step 3); a wallet may cache public keys of all three kinds and
  the result of their check, scoped to what was verified, and reads what can change in the build read of each payment (PTX-0043; once per payment, R31).
- **O13. Ruled** (owner 2026-12-22, R28): the fee of the landing under `NONE` is stored in state as an option of the
  token, `proofStore` value 2 under bit 24, off by default; otherwise it comes from the payment's event (PTX-0034).
  The built debits' rebuild under `NONE` (CTR-PQZ-0035: "the token's … fee") has the same gap after a `setVerifierFee`
  and is not touched here. **Changed (owner 2026-12-27):** the option is removed and the fee of a taxed payment's
  landing comes from state on every token ([PFS-0015](2026-12-27-payment-from-state.md#PFS-0015)); the built debits
  take their fee word from the fee's rows, the proof deciding ([PFS-0016](2026-12-27-payment-from-state.md#PFS-0016)).