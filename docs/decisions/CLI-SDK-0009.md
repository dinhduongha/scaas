### CLI-SDK-0009 — An operation is quoted and confirmed, written ahead, then sent to a gateway that takes it or relayed by the holder
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0009 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0009).) Gateway for door-A entries, the same body to the chosen gateways; self-relay from the holder's own native account for any entry; a reviewed quote (payer, gas, maximum cost), caps from the SDK's configuration (`FeeAboveCap`), `GasAboveTxCap`, the PQ registration split, `PayerDelegated`; job API server-side only; `SubmitPathNone`; sign, write the row with the signed body, then send; a written row sent at restart, a sent row never re-sent automatically, only by `resend` of the same bytes.
**Status.** BUILT on EVM (plan T10, T10b, T13, T38, T41.evm; commits 523479bb7, 87cf36103, 4be676df3, 8fc3fbedd, faecafcd2) and Soroban (plan T41.soroban, dc1128a2f); the other families after the freeze (owner 2026-11-22); the node's door A takes token entries only (NODE-GW-0003), so `SmartKeyAccount`, mandate-wallet, router and factory entries go by self-relay until the node takes them (spec §25 Q-S1). UNAUDITED.
**Why.** Every entry is relayable by anyone, so the holder may relay its own signed entry and pay gas; no end-user build holds a job-API key (NODE-ADM-0006). Fable F6 (an endpoint's huge fee spent the payer's balance unseen), F5 (a send before the record loses an operation that lands), F22, F23 (no gas assumption: EIP-7825, EIP-8037), F36 (a gateway-queued operation never sent).
**Cost if wrong.** An entry the app cannot send at all; a payer drained by a lying endpoint; an operation that lands while the SDK has no record of it.
**Source.** NODE-GW-0003, NODE-ADM-0006, CLI-RPC-0008; [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §13.3, §13.4.

Change (owner 2026-11-17, on the `scaas-tui` spec review's ask D9 (a); owner: yes; status: SPECIFIED): old, `submit` ran to `sent`; new, `submit` returns the `OpId` once the row is written, and every send result after that arrives as `OpState`, never as an `Err` of `submit` (an `Err` means nothing was signed or written), so no caller takes a send error for "not paid" and pays again.

Change (controller call 2026-12-27; owner: no, the owner may override; status: BUILT on EVM, `e2ba6578c`, UNAUDITED;
the landing of test (2) in this form and the mutant rows are not run yet): **the figure held to the regular cap is the
chain's own count.** Old: the quote's regular figure was the rows' regular execution plus the intrinsic cost and every
calldata byte at the floor's price, with the half margin on the sum, and that was held to the regular cap. New, the
two figures a quote holds to the two caps, and its limit:
- **The regular figure**, held to the regular cap (`GasAboveTxCap`): what the chain counts as the transaction's regular
  gas, `max(floor, standard)`. `floor` is the intrinsic cost plus the calldata bytes at the floor's byte price (the
  `transaction` row); `standard` is the intrinsic cost plus the same bytes at the standard side's byte price (the
  `transaction.standard` row; a table without that row prices them at the `transaction` row's, which is the sum of
  before) plus the execution's regular gas from the rows (the base row's `regular` with its parts, and every signature
  check as the next Change prices it). **No half margin is on it.** Each part is already a bound: every byte at the
  non-zero price on both sides, the signature at its kind's `sig_bytes` before signing and at its real length after
  (the signed re-quote recomputes both sides), the longest proof where none is made yet (PQP-0098), every row the
  measured worst case rounded up to 1,000, a data-dependent check with its row's own `margin`, a counted row's line at
  or above every measured point. The figure is not sent to the chain, which holds what a transaction uses and not
  what it asks, so a margin on it protects nothing and refuses what fits.
- **The whole figure**, held to the total cap (the block gas limit, or a lower `Limits::max_gas`; `GasAboveTxCap`): the
  regular figure plus the rows' state gas, with no half margin on it either. The chain charges
  `max(floor, standard + state)`, which it is at or above: the record's hidden ragequit used 34,710,848, its standard
  side 13,251,068 plus 21,459,780 of state, with a floor of 14,158,744.
- **The gas limit** is the whole figure plus half of it, the half on every part; where that is over the total cap it
  is the total cap. So it is never below the whole figure, and no quote is refused for the margin alone. Old: the
  floor and the execution added, then the half, and the quote refused when that was over the cap (the same ragequit
  asked 68,144,616, over a block of 60 M; it now asks about 53.4 M). The maximum cost and `FeeAboveCap` are of the
  limit as asked. The limit keeps the margin because it is what the transaction may draw: a forge-measured state
  figure is below what a node charges ([ARCH-POS-0033](ARCH-POS-0033.md), owner 2026-12-01); the state at landing is
  not the state at the quote (a slot another transaction wrote or cleared, a fresh lane); and a limit asked too low
  loses the transaction and its gas, where one asked too high is charged only for what was used. The block share of
  a registration step (66 %, owner 2026-12-02) keeps its own rule.
- **A transaction whose real need is over a cap is still refused.** The regular figure is at or above the chain's
  count for every transaction its rows describe, and a row found under it is a defect of the row, fixed in the table
  and never by a margin. The whole figure is no such bound in its state part, which forge under-measures: a
  transaction that draws more than the total cap leaves it is refused by the simulation of the signed calldata
  (`SimRefused`, never broadcast), the one case the cut gives up the margin for, and only at the cap. A figure with no
  split (a native send's estimate, an app's total, a write without its row) is held whole to both caps, an app's total
  with the intrinsic cost and its calldata at the floor's price added; a figure from an estimate, or of no source, has
  no half to take off. A passing simulation is never the reason a figure passes.
- **As built, by the rulings of 2026-12-27.** One function makes the figure for every reader: the quote, the signed
  re-quote, a `resend`, a taxed payment's fit and a pool's continuation. A quote's `gas` keeps the whole figure with
  its half; `gas_limit` is what is cut, and the whole figure is read back from `gas`, never from a cut limit.
  `mtxExecute`: the app's inner figure stands whole in the execution's regular gas, the larger side is taken on the
  sum, with no half, and the simulation stays its guard. A fit before a proof prices the form's calldata at the
  longest proof the verifier takes: the quote's figure at equal length, at or above it otherwise; its figures are
  derived (pinned rows plus counted bytes), not a landing. A registry write moves only its regular figure and keeps
  its gas limit; `registerBlsMulti` keeps its sum as the regular bound. `submit` starts from the confirmed quote and
  adds the signature's extra bytes; `resend` takes the larger of its own figure and the quote's, within the caps. An
  estimate above the rows is counted over the whole figure; `SignedGasAboveCap` is the whole figure over
  `Limits::max_gas` after signing; a decrypting operation's quote takes the block limit its prepare read; a hidden
  deposit's payer is judged by the function that quotes it, a chain's L1 gas included.
- **Why.** The local landing (`clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.txt`): every landed transaction
  with a proof counted 6.2 to 14.2 M regular at the chain and was quoted 18.2 to 36.0 M, so a chain profile that names
  the cap 2^24 refused the self-relay of each.
- **Class.** One figure wherever the SDK holds a transaction's regular gas to the cap: an operation's quote, its signed
  re-quote and a `resend`'s, for every entry (both pools' and, outside the pool, the PQZ debits, the Zether transfers,
  the taxed payments); the fit decisions before a proof (PTX-0041, PPX-0060, ZTX-0030, ZPX-0014); a hidden deposit's
  step-2 path (PQP-0091); a registry write, whose own rule of which parts carry a margin stands (owner 2026-11-20).
  PQP-0098's continuations hold this figure already. Unchanged: the group registration's limit
  ([CLI-SDK-0032](CLI-SDK-0032.md), owner 2026-11-22) and the tree planner's bounds, rules of their own.
- **Tests, by property.** (1) The larger side: for a transaction its calldata binds the figure is the floor, for one
  its execution binds the standard side; each side moved alone moves the figure only while it is the larger. (2) The
  landing: for every landed transaction of the record's operations, in both configurations, the figure is at or above
  the receipt's `max(floor, standard)` and the gas used is at most the gas limit. (3) The cap: on a chain profile
  whose cap is one gas under the figure the quote is `GasAboveTxCap` with nothing signed or sent and the payer's nonce
  unchanged; at the figure it passes and lands. (4) After signing: a signature longer than the quote counted, enough
  to lift the floor over the cap, is `GasAboveTxCap` with nothing written. (5) A figure with no split is held whole.
  (6) The total cap between the whole figure and the figure with its half: the quote is not refused, its gas limit is
  the cap exactly, its maximum cost is of that limit, and the transaction lands; the record's hidden ragequit on a
  block of 60 M is the case with the whole half. (7) The total cap one gas under the whole figure: `GasAboveTxCap`,
  nothing signed or sent. (8) For every quote the gas limit is at or above the whole figure and at most the total
  cap, and for every landed transaction the gas used is at most the whole figure. Mutants: the sum for the larger
  side; the half left on a figure held to a cap; the half taken off the gas limit; the floor's byte price on the
  standard side; the signed re-quote keeping the quote's figure; the floor and the execution added in the limit; a
  limit cut below the whole figure; the refusal decided on the limit; the maximum cost of the limit before its cut.

Change (controller call 2026-12-27; owner: no, the owner may override; status: BUILT on EVM for the entries that have
a row, `7b1ccc1f4`, UNAUDITED; its landing is not run yet): **every signature a transaction has checked is priced at
this chain's own check for its key kind.** Old: the envelope's signature and an attached one (`payerSig`, `consent`)
were verify parts by kind on the chain's verify path; a holder's statement beside the envelope's signature (`pqzAuth`)
was inside the entry's base row, measured with a stand-in at a precompile's price on every chain. New: a base row
holds every check the entry makes at the native reference signer's cost, the statement's too, and a verify row stays
the kind's excess over that reference. A PQZ holder is always a derived UA, so its statement cannot be measured with
that signer: the row is the pinned measurement less the pinned verify delta of the kind it was measured with
(`verify_0x0131_delta`), both named in the row's source and rounded up apart, so the row with a kind's verify row
added back is never under the measured figure. Each signature the entry has checked (the envelope's `auth`,
`payerSig`, `consent`, `pqzAuth`, `poolAuth`) is a verify part of its own, by the kind of the key that signs it, on
this chain's verify path for that kind (a precompile, the registry's cached path, Solidity), in both figures of the
Change above; its bytes at the kind's `sig_bytes` where the quote's calldata does not hold them yet. A kind that
cannot be read takes the dearest accepted kind; a check with no row on this chain's path is no figure (`GasUnquoted`
on a self-relay), never another path's row. The entries with two checks, read from the contracts: in the pool
`mtxPoolDepositHidden`; outside it `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact`,
`mtxConfidentialTransferSingle`, `mtxConfidentialTransferSingleCompact`, `mtxUnshield`, `mtxUnshieldUnwrap` and
`mtxConfidentialPayWithTax`, each of the envelope's `auth` and the holder's `pqzAuth`. A Zether entry's second
signature is `ownerSig`, on `mtxRollOverSigned` and `mtxSetRollOverMode`: it is of the holder's Zether key, a kind the
entry fixes, and is measured inside those rows, so the quote adds no part for it.
- **Rows, since 2026-12-29** (`57a682ce4`, `0a71764f7`; BUILT, UNAUDITED): all eight entries have a row, the three named below as missing included. An ML-DSA signer on a chain without the ML-DSA precompile is quoted from its kind's `cache` row (the registry's check on the cached expanded key); the table also carries an `uncached` row a kind (the check from the FIPS key), which the parser takes and no quote reads, since no registry accepts that check. The text below is the state before.
- **Rows.** Five of the eight entries have a row: `mtxPoolDepositHidden`, the two single transfers and the two
  unshields. `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact` and `mtxConfidentialPayWithTax` have none and
  stay `GasUnquoted` on a self-relay until their forge fixtures exist; they are measured after the payment-from-state
  round is in `dev`, which moves the PQZ op blob and with it these figures (plan Task 36b): a gap to close, not a
  limit. The pool's entries with one signature (`mtxPoolDepositPublic`, `mtxPoolRagequit`, `mtxPoolPostAspRoot`) held
  the same check inside their base row, with the signer's row on top: taken off there too.
- **A base row whose measured check has no pinned delta keeps its figure** (controller's default, 2026-12-28; owner:
  no; SPECIFIED: no row's source says it yet, plan Task 36b Step 0). The quote then counts that check once too often
  and never too little, and the row's source says so.
- **A hidden deposit, before its proof:** both checks are held to the caps (`GasAboveTxCap`), and a holder kind with
  no verify row on the chain's path is `GasUnquoted` there, on a gateway path too. The landing checks an `fndsa512`
  and an `mldsa65` holder; a transaction that counts above its quote's regular figure puts its row back to the
  measured one.
- **Why.** The same landing, software configuration, `mtxPoolDepositHidden` by an `fndsa512` holder: the chain counted
  10,877,271 regular where the rows gave 8,820,984, the second check being Solidity there (7,501,940 of other
  execution against 5,179,435 with the precompile). For an `mldsa65` holder the same transaction is about 18 M
  [estimate, not measured], over 2^24, where the rows give about 12.4 M: it would pass the check and fail on chain.
  For the debits outside the pool nothing was measured.
- **Tests, by property.** (1) The same entry quoted on two chain profiles that differ only in a kind's verify path:
  both figures differ by that kind's two verify rows' difference, once per signature the entry has checked. (2) Test
  (2) of the Change above over `mtxPoolDepositHidden` and one debit outside the pool, in the software configuration.
  (3) The `mldsa65` holder's hidden deposit in the software configuration: on a chain profile naming the cap,
  `GasAboveTxCap` before step 1 with nothing sent; on one naming none it lands and the record takes its figures.
  Mutants: the statement's check left in the base row at its stand-in's price; one check counted where two are made;
  the envelope signer's kind taken for a signature of another kind's key; the precompile's row answering a chain that
  checks in Solidity.

Change (controller call 2026-12-29; owner: no, the owner may override; status: BUILT in the SDK, UNAUDITED, `src/confidential/pqz_pool/availability_tests.rs` `a_debit_is_its_paths_row_and_its_verifiers_check` and `src/op/offchain_tests.rs` `a_burns_own_transaction_is_quoted_on_its_path`, the [`OFFCHAIN` landing plan](../superpowers/plans/2026-12-29-offchain-pool-landing.md), Task 6; the plain debits' own rows are not measured, Task 15; before, a plain debit had one row whatever the token's verify mode, so on an `OFFCHAIN` token it was quoted at the precompile's cost and without the check of its verdict): **the quote of an entry of an `OFFCHAIN` token is its own row on the path `offchain` plus the check of the verdict by the verifier's own kind.** The base row is the entry measured without the verdict's signature check; the check is the registry's verify row of the verifier's kind on the chain's path, the row this rule already names for a signer of that kind (an ML-DSA kind on a chain without its precompile: the `cache` row; no quote reads `uncached`), and for an `msig` verifier its own row at the slots that sign with each slot's row ([PQP-0098](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0098)). One composition for the pool's entries and for the plain debits (a transfer to one and to several payees, a burn, an unwrap, a refresh, a taxed payment), in the admission and in a self-relay's quote. **A roll-over is not among them**: it has no proof, asks no verdict and has no request, so on every token its quote is its own entry's row (`mtxRollOver`, or `mtxRollOverSigned` on an opening token) with the envelope signer's check as for any signed operation, and no verdict's check is added. On PQZ, `mtxRollOverSigned` has a second check, the holder's `ownerSig`, a signature of the UA's own kind and not of one kind the entry fixes (as Zether's is, measured inside its row): its row is measured without that check and the quote adds the verify row of the holder's kind for it, beside the envelope's. The PQZ table has no row of `mtxRollOverSigned` today (only `mtxRollOver`), so the entry is `GasUnquoted` on a self-relay until the landing plan's Task 15 measures it. No row of the path, or no verify row of the verifier's kind: `GasUnquoted`, nothing sent; a `PRECOMPILE` row never answers for an `OFFCHAIN` token. No kind is switched off ([ARCH-POS-0018](ARCH-POS-0018.md)): a total above the chain's transaction cap is `GasAboveTxCap` with the figures, nothing sent. Tests: a plain debit on an `OFFCHAIN` token quoted with the verdict's check and without the precompile's cost, per verifier kind, an `msig` included; no debit that fits refused by a dearer row and none that does not fit sent; a roll-over on an `OFFCHAIN` token quoted without a verdict's check; a table without the path's row `GasUnquoted`. Mutants: the `PRECOMPILE` row read; the verdict's check left out; an `msig`'s slots not counted; a verdict's check added to a roll-over.

Change (controller call 2026-12-30; owner: no, the owner may override; status: BUILT, `src/config.rs`, `src/op/gas.rs`, `gas/generate.py`, UNAUDITED): a gas row whose bytes are kept in state holds its per-byte part as whole gas and its regular part apart, with the row's own regular figure; the regular part a byte keeps the bound of 1,000, the whole is held to a counted item's bound; a length above the measured one has no figure; `storeMessage` gets its row (kind `app_3`). The text is [scaas-sdk.md](../clients/scaas-sdk.md#gas-bytes-kept).

Change (controller call 2026-12-31; owner: no, the owner may override; status: BUILT, UNAUDITED; normative ["The state a debit meets"](../clients/scaas-sdk.md#CLI-SDK-0042)): **a confidential debit is quoted in the state it meets, never in the cheapest one.** The row of an entry was measured in one state of its account and token, and a payment that met a dearer one was quoted below its cost. A PQZ debit adds to its row the taxed payment's parts by public words of the account (each waiting entry it folds and its last debit's blob, `acc` in state words, an auditor's record on a token with a list, the proof a token logs, the second word of a first debit's record at another key version than 0): one function of the token forms every debit's statement, so the parts are measured once. A Zether transfer that names an auditor has a row of its own (`audited`: the copy, eight slots a leg inline, and the record), since at 16 legs one row for both would put a payment without a copy over a block of 60,000,000. A roll-over is measured over received payments and, on PQZ, after a debit. A transfer whose `decoyFee` is above 0 counts the credit of each leg; an inline transfer on a token whose every transfer is compact has the compact entry's row; an unshield's and a public pool payout's row is a derived UA's, the dearer payee.
  Tests: each PQZ debit's sum at or above its measurement over no entry, one and sixteen, after a debit, with `acc` in state words, with a listed auditor, on a token that logs, on a compact one, at key version 1; the paid legs at the largest and a smaller count; the audited row at or above its measurement at 1 to 16 legs, the plain row unchanged and below it.
  Mutants: `runs/2026-12-31-sdk-gas-states-mutants.py`, tasks DEBIT and AUDITED.
