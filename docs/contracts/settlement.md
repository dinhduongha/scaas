# Settlement — every kind, one page

> [!NOTE]
> This page is a map. It adds no rule and defines no id: each row says where the rule lives and links it, and the
> component doc wins wherever the two differ ([precedence](../README.md#precedence)). Status tags are those of
> [docs/README.md](../README.md#status-tags): **BUILT**, **SPECIFIED**, **PLANNED**, and **Transitional (BUILT)** for
> built code that still differs from the target.

<p align="center"><img src="../assets/settlement-kinds.svg" width="860" alt="Settlement kinds by who checks them. The token: typed transfer and payment (built, v2 tiers), payee fee (built, EVM), signature wrap (built, P2a), confidential Zether (built, unaudited). Another contract takes part: generic gasless call through the selector allowlist (built), DEX order book (token side built, P2a), exchange against AMMs (built, P2c), mandate through MandateWallet (built), asset-suite action (specified, nothing built), tender (specified, nothing built). Also: gas sponsorship by node policy (specified; SponsorshipPool planned) and the non-EVM families (built as MetaOp v1; target specified)."></p>

**Contents**

1. [What settlement means here](#1-what-settlement-means-here)
2. [The kinds at a glance](#2-the-kinds-at-a-glance)
3. [The kinds, one by one](#3-the-kinds-one-by-one)
4. [Who checks what](#4-who-checks-what)
5. [Fees](#5-fees)
6. [Finality](#6-finality)

## 1. What settlement means here

A **settlement** is the on-chain transaction that moves value and makes a signed intent final. Before it, a signature
is only a promise that anyone may carry; after it (and after the chain's finality gate, [section 6](#6-finality)) the
intent is a booked fact. Every kind below shares these properties:

- **Signed intents.** The subject signs EIP-712 typed data, never `personal_sign` ([CTR-MTX-0014](metatx.md#CTR-MTX-0014));
  the contract is the verifier and checks signature, nonce, expiry and limits on every call.
- **Anyone submits, the relayer pays gas.** The subject never pays gas; a relayer lane (a sponsor's, the company's, the
  payee's, a venue's) carries the signed intent ([CTR-MTX-0016](metatx.md#CTR-MTX-0016)).
- **The fee is in the token** being moved, chosen by the signer within a published cap, or absent
  ([CTR-MTX-0013](metatx.md#CTR-MTX-0013)); [section 5](#5-fees).
- **All or nothing.** A failure reverts the whole transaction, nonce and fee included, so the user never pays for an
  operation that did not happen ([CTR-MTX-0016](metatx.md#CTR-MTX-0016)). The one batch exception is the DEX, where each
  settlement inside one call is tried on its own ([CTR-DEX-0016](dex.md#CTR-DEX-0016)).
- **Expiry.** Every intent carries `validUntil`; the one deliberate exception is a cancel, which never expires
  ([CTR-DEX-0002](dex.md#CTR-DEX-0002)).
- **Lanes and nonces.** Meta-transactions use 2D nonces `(from, batch) -> nonce`, so one stuck intent never blocks
  another ([CTR-MTX-0015](metatx.md#CTR-MTX-0015), [metatx.md section 6](metatx.md#6-2d-nonces-and-lanes)); a payment
  request has its own lane and is payable once ([CTR-MTX-0003](metatx.md#CTR-MTX-0003), [CTR-MTX-0004](metatx.md#CTR-MTX-0004)).
  Trade orders have a separate order lane (`minNonce`), not the meta-transaction lane of the same name.
- **Salted domains, `chain_uid`.** Every EIP-712 domain is `(name, version, chainId, verifyingContract, salt =
  chain_uid)` ([CTR-GEN-0005](README.md#CTR-GEN-0005), [CTR-MTX-0002](metatx.md#CTR-MTX-0002)); `chain_uid` is the chain's word of
  [NET-ALL-0022](../networks/README.md#NET-ALL-0022) (derived from the genesis hash and the chain id, BUILT 2026-12-02). There is no cross-token and no cross-chain replay.
- **No allowance for a SCaaS token.** A token grants no allowance to an EOA ([CTR-TOK-0001](token-wrappers.md#CTR-TOK-0001));
  a trade or a wrap is verified by the token itself, which moves funds only into the contract the signer named.

## 2. The kinds at a glance

"Final when" is the node's gate for the chain ([section 6](#6-finality)); "tx" means the settlement transaction itself.

| Kind | Entry points | Signs / submits | Checked by | Fee, paid by | Final when | Status | Normative |
|---|---|---|---|---|---|---|---|
| Typed transfer / payment | `mtxExecuteTransfer`, `mtxBatchTransfer`, `mtxTransfer`, `mtxTransferWithFee`, `mtxPay` on `payLane(payId)`; direct `payWithFee`; event `PaymentSettled` | payer signs `MetaTransfer`; any relayer | token | NONE / PERCENT / FIXED in the token, on top, signer's choice, never to the payee | tx | **BUILT** (v2 tiers) | [CTR-MTX-0023](metatx.md#CTR-MTX-0023), [-24](metatx.md#CTR-MTX-0024), [-10](metatx.md#CTR-MTX-0010), [-08](metatx.md#CTR-MTX-0008), [-09](metatx.md#CTR-MTX-0009) |
| Payee fee | `mtxPayWithPayeeFee` | payer signs `MetaTransfer`, payee co-signs `UAPayeeFee`; the bound relayer | token | absolute fee from the payee's balance | tx | **BUILT** (EVM, Hedera) | [CTR-MTX-0005](metatx.md#CTR-MTX-0005), [-06](metatx.md#CTR-MTX-0006) |
| Generic gasless call | `mtxExecute`, `mtxBatch`, `executeMetaTransaction` | subject signs `MetaTransaction`; any relayer | the contract's selector allowlist | per fee class, after the call | tx | **BUILT** | [CTR-MTX-0012](metatx.md#CTR-MTX-0012), [-19](metatx.md#CTR-MTX-0019), [-20](metatx.md#CTR-MTX-0020) |
| Signature wrap | `mtxWrap` | holder signs a `TradeOrder` in the underlying's domain; any relayer | underlying and wrapper | order `fee` to the relayer, out of the minted units | tx | **BUILT** (P2a, `WrappedToken`) | [CTR-TOK-0020](token-wrappers.md#CTR-TOK-0020) |
| DEX order book | `SCaaSDex.mtxSettle`, `mtxCancelOrders`, `mtxInvalidateNonces`; token side `mtxTrade` | each party signs a `TradeOrder`; the venue lane | token (Path A) or DEX (Path B, outside legs); DEX conservation | one signed rate, split relayer / treasury by the DEX | tx, then the DEX watcher | token side **BUILT** (P2a); `SCaaSDex` **BUILT** (P2b-1 SCaaS legs, P2b-2 outside legs); `SCaaSDexV1` pair `settle` **BUILT** | [CTR-DEX-0013](dex.md#CTR-DEX-0013) to [-19](dex.md#CTR-DEX-0019), [-22](dex.md#CTR-DEX-0022), [-24](dex.md#CTR-DEX-0024) |
| Exchange against AMMs | `mtxExchange`, `mtxExchangeVia` | the same signed orders; the venue lane | token or DEX, DEX conservation | signed rate on the floor; surplus to the signers | tx; the DEX watcher reads no `ExchangeLegSettled` yet (**P7, SPECIFIED**) | **BUILT** (P2c, `SCaaSDex`) | [CTR-DEX-0020](dex.md#CTR-DEX-0020) to [-23](dex.md#CTR-DEX-0023) |
| Confidential (Zether) | `mtxConfidentialTransfer*`, `mtxShield`, `mtxUnshield`, roll-over; `mtxWrapShield`, `mtxUnshieldUnwrap` (`WRAPPED_ZETHER`) | owner signs the call, the proof binds the envelope; any relayer | token verifier | outer NONE / FIXED (never PERCENT), inner `confidentialFee` | tx | **BUILT, UNAUDITED** (the `*_ZETHER` kinds, P3); PQZ **SPECIFIED** | [zether.md](zether.md), [pq-zero-knowledge.md](pq-zero-knowledge.md) |
| Mandate | `payUnderMandate` (named `mtxPayUnderMandate`), `revoke` | delegate signs; any relayer | `MandateWallet` | NONE; relayer pays gas | tx | **BUILT** (P4: epoch, `mtx` names) | [CTR-ACC-0006](mandates.md#CTR-ACC-0006), [-07](mandates.md#CTR-ACC-0007) |
| Asset-suite action | forced transfer, freeze, `VestingGrant.release`, `Distribution` claim, `ExchangeOffer` | issuer / compliance role, or a permissionless claim | token or action contract | by action | tx | **SPECIFIED**, nothing built | [asset-suite.md](asset-suite.md) |
| Tender | `commitBid` (deposit is a `MetaTransfer`), `revealBid`, `withdrawDeposit` | bidder signs only the deposit | tender and token | NONE | tx | **SPECIFIED**, nothing built | [CTR-TND-0001](tender.md#CTR-TND-0001), [-03](tender.md#CTR-TND-0003) |
| Gas sponsorship | node policy; `SponsorshipPool` | the sponsor's node | node | native-gas refund | not on the transfer path | policy **SPECIFIED**, pool **PLANNED** | [NODE-SPN-0001](../node/sponsorship.md#NODE-SPN-0001), [NODE-SPN-0004](../node/sponsorship.md#NODE-SPN-0004) |
| Non-EVM families | `mtx_pay`, `mtx_transfer`, `mtx_<name>`, DEX settlement programs | subject signs `MetaCall` / `MetaTransfer`; a relayer lane | the family's contract | none off EVM; lane pays native gas | per family | **BUILT** (as `MetaOp` v1), target **SPECIFIED** | [NET-ALL-0026](../networks/README.md#NET-ALL-0026), [dex.md section 11](dex.md#11-non-evm-dex-programs) |

## 3. The kinds, one by one

### 3.1 Typed transfer and payment

The payer signs a `MetaTransfer` (`entryRef = 0` is a transfer, `entryRef != 0` a payment); `mtxExecuteTransfer` takes
it as given, the named functions only build the same struct ([CTR-MTX-0009](metatx.md#CTR-MTX-0009)), so one signature
works on both paths and consumes the lane once. `mtxPay` derives the lane on chain, `payLane(payId) =
keccak256("scaas.pay.lane" || payId)`, nonce 0 ([CTR-MTX-0010](metatx.md#CTR-MTX-0010)). `payWithFee` is the direct form:
`msg.sender` pays its own gas and the fee is on top. The Universal Account ledger has the twin `uaExecuteTransfer`
(**SPECIFIED**, [CTR-UA-0026](accounts.md#CTR-UA-0026)).

```mermaid
sequenceDiagram
    participant P as Payer
    participant R as Relayer
    participant T as Token
    P->>R: signed MetaTransfer
    R->>T: mtxExecuteTransfer(t, sig)
    T->>T: relayer, expiry, mode, nonce, signature
    T->>T: fee cap, payee check, balance covers value + fee
    T->>T: write nonce, move fee, move value
    T-->>R: PaymentSettled (entryRef), MetaTransactionExecuted
```

- **Atomic:** the checks run before the fee and the transfers cannot fail afterwards; `mtxBatchTransfer` is atomic for
  all items ([CTR-MTX-0024](metatx.md#CTR-MTX-0024), [CTR-MTX-0011](metatx.md#CTR-MTX-0011)).
- **On failure:** everything reverts, the nonce is not consumed. A lane is spent once whichever struct spent it; a
  second `PaymentSettled` for the same `entryRef` (other lane, `payWithFee`) is a reconciliation exception, never a
  second payment ([CTR-MTX-0010](metatx.md#CTR-MTX-0010)). Pay-once holds for 30 days of `validUntil`
  ([CTR-MTX-0004](metatx.md#CTR-MTX-0004)).
- **Node:** a `metatx` job on the relayer lane; simulation before signing, the consumption check when someone else
  lands the intent ([NODE-LANE-0023](../node/submit-lanes.md#NODE-LANE-0023), [NODE-LANE-0009](../node/submit-lanes.md#NODE-LANE-0009));
  unbound `relayer` / `feeRecipient` are rewritten by the submitter ([NODE-LANE-0010](../node/submit-lanes.md#NODE-LANE-0010));
  batching is [NODE-LANE-0011](../node/submit-lanes.md#NODE-LANE-0011) (**PLANNED**). `PaymentSettled` reaches clients
  only in a final range ([indexer-feeds.md](../node/indexer-feeds.md#event-items)); booking and reconciliation are in
  [integration.md](../integration.md#payment-references).
- **Transitional (BUILT):** the v1 token line still uses the single 11-field struct with `data` ops (Zether left it in P3)
  ([metatx.md Transitional](metatx.md#transitional-built)).

### 3.2 Payee fee

The payer signs a plain payment (`entryRef != 0`, fee `NONE`, relayer bound, `batch = payLane(entryRef)`, nonce 0); the
payee co-signs `UAPayeeFee(payment, fee, feeRecipient, validUntil)` nesting the payer's payment. One transaction:
the payer pipeline runs untouched, then `fee` moves from the payee to the fee recipient ([CTR-MTX-0005](metatx.md#CTR-MTX-0005)).

```mermaid
sequenceDiagram
    participant P as Payer
    participant Y as Payee
    participant R as Relayer
    participant T as Token
    P->>R: MetaTransfer (fee NONE)
    Y->>R: UAPayeeFee co-signature
    R->>T: mtxPayWithPayeeFee(t, payerSig, fee, feeRecipient, pfValidUntil, payeeSig)
    T->>T: payer pipeline, then check the co-signature
    T->>T: payee pays fee to feeRecipient
    T-->>R: PaymentSettled (gross N), UAPayeeFeePaid
```

- **Atomic and single-use:** a failing payee signature reverts the whole call; the co-signature is bound to one
  digest, so the payer's nonce spends it once. Shape rules: [CTR-MTX-0006](metatx.md#CTR-MTX-0006).
- **Node:** such jobs travel only on the restricted bus scope ([NODE-MESH-0017](../node/mesh.md#NODE-MESH-0017)); the
  payee books receipt `N` and expense `F` ([sponsorship.md](../node/sponsorship.md#payee-fee)). EVM and Hedera only.

### 3.3 Generic gasless call

`mtxExecute(m, sig)` runs the signer's calldata as a **self-call** of one selector on the contract's published
allowlist `mtxSelectors()`, then charges the fee **after** the call ([CTR-MTX-0017](metatx.md#CTR-MTX-0017),
[CTR-MTX-0019](metatx.md#CTR-MTX-0019)). On the built tokens: `cancelNonce`, `burn` (`NormalToken`), and on
`WrappedToken` the single- and multi-leg `wrap`, `unwrap` and `addReserve`. Gasless unwrap is `mtxExecute` with the
real `unwrap` calldata and a `minOut` ([CTR-MTX-0012](metatx.md#CTR-MTX-0012)). Fee classes ([CTR-MTX-0020](metatx.md#CTR-MTX-0020)):
`AMOUNT(i)` for `burn` and `unwrap`, `ABSOLUTE` for `wrap`, `addReserve`, `cancelNonce` and every Zether selector.
Never allowlisted: `approve`, `transferFrom`, role functions, `transfer` and `pay` (they are `MetaTransfer`s), any
`mtx...` entry.

- **Atomic:** the call runs first, the fee second; any failure, of the call or the fee, reverts all with the inner
  revert data, nonce included. `mtxBatch` is atomic; items may mix selectors, never structs.
- **Node:** the node reads `data` through the cached allowlist table, `422 SELECTOR_NOT_ALLOWED` before simulation
  ([NODE-JOB-0020](../node/job-api.md#NODE-JOB-0020)); unwrap jobs are simulated in full and never batched
  ([NODE-LANE-0022](../node/submit-lanes.md#NODE-LANE-0022)). A `call` job is a different thing: a direct call by the lane,
  from a fixed table, never to a token ([NODE-JOB-0001](../node/job-api.md#NODE-JOB-0001)).

### 3.4 Signature wrap

The holder signs a `TradeOrder` in the **underlying's** domain with `dex` = the wrapper; `WrappedToken.mtxWrap`
quotes `minted`, calls `underlying.mtxTrade(...)` and the underlying moves funds only into the wrapper
([CTR-TOK-0020](token-wrappers.md#CTR-TOK-0020)). The holder never approves anything.

```mermaid
sequenceDiagram
    participant H as Holder
    participant R as Relayer
    participant W as Wrapper
    participant U as Underlying (SCaaS token)
    H->>R: signed TradeOrder (dex = wrapper)
    R->>W: mtxWrap(underlying, o, sig)
    W->>U: mtxTrade(o, sig, fill)
    U->>U: signature, price, fee bound
    U-->>W: amount (only to the named dex)
    W->>W: mint minted - wrapFee to holder, wrapFee to relayer
```

- **Atomic:** the wrapper requires `received == o.amount`; any failure reverts the order's `pulled` state with it.
  `NativeNotGasless` for the native coin; `WrappedZetherToken` inherits it (P3).
- **Node:** a `metatx` job entry point. Clients refuse to build an order whose `dex` is not a registered wrapper of the
  underlying ([CTR-DEX-0019](dex.md#CTR-DEX-0019)).

### 3.5 DEX order book

One settlement call matches **one taker against many makers**; the roles are chosen at settlement time, the order has
none ([CTR-DEX-0013](dex.md#CTR-DEX-0013), [CTR-DEX-0016](dex.md#CTR-DEX-0016)).

```mermaid
sequenceDiagram
    participant V as Venue (relayer lane)
    participant D as SCaaSDex
    participant T as Sell token (SCaaS)
    participant O as Outside token
    V->>D: mtxSettle(settlements)
    D->>D: check legs, match at maker prices, minimum fills
    D->>T: mtxTrade per SCaaS leg
    T-->>D: sellFill (Path A) or amount (Path B)
    D->>O: DexPuller.pull per outside leg
    D->>D: pay destinations, split fees, refund Path B
    D->>D: assert DEX balances unchanged
```

- **Path A** (default): the token enforces every bound the signer set against the figures the DEX passes and moves
  exactly `sellFill` into the DEX ([CTR-DEX-0015](dex.md#CTR-DEX-0015)). **Path B** (`ESCROW`, implies IOC): the whole
  `amount` is pulled, the DEX enforces price, minimum and fee on the matched part and refunds the rest in the same
  call. **Outside tokens:** the same order signed in the DEX's domain as `DexOrder`, pulled by `DexPuller` under an
  allowance to the puller, never to the DEX; `ESCROW` refused ([CTR-DEX-0018](dex.md#CTR-DEX-0018),
  [CTR-DEX-0022](dex.md#CTR-DEX-0022)). The kind is the DEX's own listing, never the leg's claim.
- **Minimum fill:** every order in a settlement fills at least its signed `minFill` unless it closes its remainder; no
  protocol floor (owner 2026-10-29; the built code still applies 50 %, [CTR-DEX-0014](dex.md#CTR-DEX-0014)); IOC is closed at its single pull, FOK is `minFill = amount`
  ([CTR-DEX-0004](dex.md#CTR-DEX-0004), [CTR-DEX-0005](dex.md#CTR-DEX-0005)).
- **Fee split and conservation:** [section 5](#5-fees); the DEX ends each settlement with every token balance
  unchanged, else `ConservationBroken` ([CTR-DEX-0016](dex.md#CTR-DEX-0016)).
- **Atomic:** each settlement inside the call is atomic; a failing one reverts only itself and emits `MatchFailed`; if
  none succeeds the call reverts, so the relayer's simulation catches it. A reverted settlement consumes nothing.
  What stays consumed: a filled or IOC-pulled order (`pulled[h]`), and a cancel.
- **Cancels:** `mtxCancelOrder` / `mtxInvalidateNonces` on the token, `mtxCancelOrders` on the DEX for outside legs;
  cancel signatures never expire ([CTR-DEX-0002](dex.md#CTR-DEX-0002)).
- **The named `dex` is a contract and nothing more** ([CTR-DEX-0019](dex.md#CTR-DEX-0019)); `OpenFactory.createDex` makes
  the clone, `admin` can list markets and set the fee split, never change an amount
  ([CTR-DEX-0024](dex.md#CTR-DEX-0024), [CTR-DEX-0003](dex.md#CTR-DEX-0003)). A managed market is an instance whose admin is the
  venue operator ([CTR-DEX-0012](dex.md#CTR-DEX-0012)).
- **Node:** the book and matcher, `mtxSettle` as a `call` job in `~dex`, intake reads, the DEX watcher with its own
  cursor ([NODE-DEX-0015](../node/dex-venue.md#NODE-DEX-0015), [NODE-DEX-0004](../node/dex-venue.md#NODE-DEX-0004),
  [NODE-DEX-0016](../node/dex-venue.md#NODE-DEX-0016)); `settled` is final, a late settled trade debits a restored order
  ([NODE-DEX-0010](../node/dex-venue.md#NODE-DEX-0010)).
- **Status and Transitional (BUILT):** the token side (`mtxTrade`, cancels, `TradeLib`) is built in P2a; the
  `SCaaSDex` clone (`createDex`) with SCaaS legs in P2b-1; outside-token legs (`DexOrder`, `DexPuller`), the DEX's
  `mtxCancelOrders` / `mtxInvalidateNonces` and the ERC-1271 cap in P2b-2. `MatchFailed` keeps the first 256 bytes of
  the revert data (controller ruling, pending the owner) and a starved ERC-1271 check reverts the whole call (CTR-DEX-0008). What the
  node uses until P5 is the pair `settle(Match[])` of `SCaaSDexV1` (the DEX built before P2b, renamed): DEX-signed
  `Order`s over allowances, one pair per self-call, fees per market, a separate relayer fee, `OrderFilled` / `Matched` /
  `MatchFailed` ([dex.md section 13](dex.md#transitional-built)). The legacy `MetaTxDex` stays until its planned removal (P5).

### 3.6 Exchange against AMM routes

`mtxExchange(plan, interactions)` (the DEX calls routers) and `mtxExchangeVia(plan, executor, data)` (an executor with
a callback) execute the **same signed orders** against pools, multi-hop or cycles X to X, instead of `makers[]`
([CTR-DEX-0020](dex.md#CTR-DEX-0020)). Steps: check, snapshot balances, pull each leg as in `mtxSettle`, execute, pay the
surplus above each signed limit to its signer ([CTR-DEX-0021](dex.md#CTR-DEX-0021)), conservation over every snapshotted
token. A plan is atomic with no `try`. Interactions may not call the DEX, the puller or `mtxTrade`; targets may be
listed ([CTR-DEX-0023](dex.md#CTR-DEX-0023)); the holder approves the puller, never the DEX
([CTR-DEX-0022](dex.md#CTR-DEX-0022)). Node: the `OrderRouter`, off unless enabled, EVM only
([NODE-DEX-0017](../node/dex-venue.md#NODE-DEX-0017)); it keeps no surplus ([NODE-DEX-0018](../node/dex-venue.md#NODE-DEX-0018)).
Status **BUILT** (P2c, `SCaaSDex`): the DEX also refuses a sell token that arrives inexact, resets every allowance an
`approve` interaction granted and refuses `increaseAllowance` and Permit2 `approve` (controller ruling, pending the owner; [dex.md](dex.md#CTR-DEX-0023)).

### 3.7 Confidential settlement (Zether, PQZ)

Confidential tokens are meta-tx tokens: the target is a `ZetherLayer` on `MetaTokenBase`, every confidential entry
point an allowlisted self-call of `mtxExecute` with `ABSOLUTE` fee class ([CTR-ZTH-0008](zether.md#CTR-ZTH-0008),
[CTR-ZTH-0034](zether.md#CTR-ZTH-0034)). Kinds of settlement: **shield** from the public balance (`mtxShield`,
[CTR-ZTH-0035](zether.md#CTR-ZTH-0035)), **transfer** to one or several recipients with decoys and one proof
(`mtxConfidentialTransfer`, `...Single`, `...Compact`, [CTR-ZTH-0037](zether.md#CTR-ZTH-0037),
[CTR-ZTH-0038](zether.md#CTR-ZTH-0038)), **unshield** (`mtxUnshield`) and **roll-over** of pending credits
([CTR-ZTH-0045](zether.md#CTR-ZTH-0045)). The proof carries an envelope binding, so a proof lifted out of its envelope
fails ([CTR-ZTH-0006](zether.md#CTR-ZTH-0006)). PQZ mirrors the names with `pqz` and relays the same way
([CTR-PQZ-0021](pq-zero-knowledge.md#CTR-PQZ-0021), [CTR-PQZ-0022](pq-zero-knowledge.md#CTR-PQZ-0022)); nothing of PQZ is built.

- **Atomic:** a failed proof or check reverts everything; the relayer simulates first. A direct call carries no outer
  fee ([CTR-ZTH-0013](zether.md#CTR-ZTH-0013)).
- **Node:** re-encodes the dynamic arguments and refuses non-canonical `data` before computing the mesh `intent_id`
  ([NODE-JOB-0020](../node/job-api.md#NODE-JOB-0020)).
- **Status:** BUILT (P3), UNAUDITED: the `*_ZETHER` kinds run on every chain with the BLS12-381
  precompiles once the registrar enables the kind ([CTR-ZTH-0052](zether.md#CTR-ZTH-0052), owner ruling 2026-10-31). The old `ZetherToken` with its own envelope and
  names is backed up in `smartcontracts/evm/legacy/p3/`.

### 3.8 Mandates

A delegate signs `payUnderMandate(token, payee, amount, entryRef, epoch)`; the `MandateWallet` checks delegate, epoch, revocation,
expiry, approved payee, per-payment and per-period caps and single-use `entryRef`, then pays with
`payWithFee(..., NONE, ...)` from its own balance, no allowance ([CTR-ACC-0006](mandates.md#CTR-ACC-0006)). A revoke signed
by the delegate is bound to the mandate's epoch as well ([CTR-ACC-0007](mandates.md#CTR-ACC-0007), **BUILT**, P4).

- **Atomic:** a cap or payee failure reverts the payment and `entryRef` stays unused; reconciliation is that of a
  manual payment.
- **Node:** a `call` job to the wallet's named entry point from the call table
  ([NODE-JOB-0001](../node/job-api.md#NODE-JOB-0001)); the node checks the wallet's `chainUid()` against the chain profile.
- **Built (P4):** the wallet is on `MetaTxBase` with the salted domain; the typed-struct entry points (`revokeWithSig`,
  `executeAsOwner`, a pay without the epoch) are in `legacy/p4/`.

### 3.9 Asset-suite actions

All **SPECIFIED**, nothing built ([asset-suite.md](asset-suite.md)): forced transfer by the issuer only against a
recorded order and from a frozen subject ([CTR-AS-0004](asset-suite.md#CTR-AS-0004)); freeze ([CTR-AS-0005](asset-suite.md#CTR-AS-0005));
`VestingGrant.release()` and Merkle `Distribution` claims, permissionless and paying only the beneficiary
([CTR-AS-0010](asset-suite.md#CTR-AS-0010), [CTR-AS-0011](asset-suite.md#CTR-AS-0011)); `ExchangeOffer` (redemption, split),
gasless through a `TradeOrder` leg it pulls as its `dex` ([CTR-AS-0013](asset-suite.md#CTR-AS-0013)). Regulated checks run at
the token's shape step, so a regulated leg that slips through intake fails alone ([CTR-DEX-0012](dex.md#CTR-DEX-0012)).
EVM and Hedera only ([NET-ALL-0017](../networks/README.md#NET-ALL-0017)).

### 3.10 Tender and sponsorship

**Tender (SPECIFIED).** The bidder's one signature is the deposit, a `MetaTransfer` to the tender; `commitBid` calls
`token.mtxExecuteTransfer` ([CTR-TND-0001](tender.md#CTR-TND-0001)). Reveal and refund are permissionless; forfeits go to
the immutable `slashSink` ([CTR-TND-0003](tender.md#CTR-TND-0003), [CTR-TND-0004](tender.md#CTR-TND-0004)). **Sponsorship** is node policy for who pays gas
([NODE-SPN-0001](../node/sponsorship.md#NODE-SPN-0001)); an on-chain pool that refunds the relayer's native gas is **PLANNED**
([NODE-SPN-0004](../node/sponsorship.md#NODE-SPN-0004)). Neither moves value on the payment path.

### 3.11 Non-EVM families

Every family signs the two kinds `MetaCall` and `MetaTransfer` ([NET-ALL-0026](../networks/README.md#NET-ALL-0026)); the lane
pays native gas and there is no token fee field. DEX settlement is a per-family program with the same invariants but
its own leg shape: two signed legs, `filled[orderHash]`, cross-multiplied price, cap 1 %, settlement bound to the
relayer ([dex.md section 11](dex.md#11-non-evm-dex-programs), [CTR-DEX-0009](dex.md#CTR-DEX-0009),
[networks/README.md](../networks/README.md#dex-per-family)). Accepted differences: no partial fills on Cosmos and GRAM,
IOC closes at the first maker on Sui, Aptos and Solana, GRAM holds funds briefly in escrow. Family detail: the
pages under [networks/](../networks/README.md).
**Transitional (BUILT):** the token's `relay(op, auth)` checks `MetaOp` v1, not yet the two target kinds.

## 4. Who checks what

| Kind | Token | DEX / settling contract | Node |
|---|---|---|---|
| Typed transfer, payment | relayer binding, expiry, mode, nonce, signature, fee cap, payee check, balance | none | simulates, consumption check, normalizes unbound fields, waits for finality |
| Payee fee | payer pipeline, then the payee's co-signature and shape | none | restricted bus scope, books receipt and fee |
| Generic call | allowlist, data shape, fee class, ticket (one self-call) | none | reads `data` by the cached allowlist, full simulation of unwrap |
| Signature wrap | underlying: signature, price, fee bound, funds only to `dex` | wrapper: quote, `received == amount`, mint | metatx job; clients refuse unregistered wrappers |
| Order book | SCaaS leg: signature, expiry, lane, closed state, every bound on Path A | match, listing, relayer, self-trade, Path B and outside-leg checks, payout, fee split, conservation | book, matcher, intake rules mirror the contract, simulation, DEX watcher |
| Exchange | as the order book, floor figures | price floors, snapshots, targets, surplus, conservation | `OrderRouter` quotes, buffer, simulates the whole call |
| Zether | base envelope, then proof, registration, counters | none | canonical re-encoding of `data` |
| Mandate | payment path of the token | `MandateWallet`: delegate, caps, payee, epoch | call-table check, `chainUid()` check |
| Non-EVM | none | the family's contract: signature, lane, relayer | per-family adapter, same gate |

## 5. Fees

Detail: [CTR-MTX-0013](metatx.md#CTR-MTX-0013) (modes), [CTR-MTX-0020](metatx.md#CTR-MTX-0020) (classes).

| Where | Modes | Basis and cap | Paid by, to whom |
|---|---|---|---|
| `MetaTransfer` | `NONE`, `PERCENT` (ppm), `FIXED` | `value`; at most 1 % (`MAX_FEE_PPM` 10 000), on top | signer, in the token, to the signed `feeRecipient` or `msg.sender`; never to the payee ([CTR-MTX-0008](metatx.md#CTR-MTX-0008)) |
| `mtxExecute`, class `AMOUNT(i)` (`burn`, `unwrap`) | `PERCENT`, `FIXED` | argument `i`; at most 1 % | signer, after the call, in the token (wrapped units for unwrap) |
| `mtxExecute`, class `ABSOLUTE` (`wrap`, `addReserve`, `cancelNonce`, Zether) | `FIXED` only | the signed amount, no 1 % cap | signer; for `wrap` out of the minted units |
| Contract without a balance (`MandateWallet`, `SmartKeyAccount`) | `NONE` only | none | the relayer pays gas; any charge is off chain ([CTR-MTX-0022](metatx.md#CTR-MTX-0022)) |
| Payee fee | payer fee `NONE`; co-signed absolute fee | `0 < fee <= value`, no 1 % cap | the payee from its own balance, never to itself ([CTR-MTX-0006](metatx.md#CTR-MTX-0006)) |
| Signature wrap | order `fee` in ppm | `wrapFee = ceil(minted * fee / 10^6)`, rate at most 1 % | the holder, out of the minted units, to the submitting relayer |
| DEX | the order's signed `fee` in ppm | at most 1 % of what the order receives, `ceil`, once per order per settlement ([CTR-DEX-0011](dex.md#CTR-DEX-0011), [CTR-DEX-0017](dex.md#CTR-DEX-0017)) | each party, from what it receives; split `relayerSharePpm` to the submitter, rest to `treasury`; no separate relayer fee |
| Exchange | the same signed `fee`, on the floor | surplus above the limit carries no fee | signer pays the fee; surplus goes to the signers ([CTR-DEX-0021](dex.md#CTR-DEX-0021)) |
| Zether | outer `NONE` or `FIXED`; `PERCENT` refused | outer absolute, uncapped; inner `confidentialFee` is a constant per token | outer from the public balance; inner to the beneficiary UA ([CTR-ZTH-0005](zether.md#CTR-ZTH-0005), [CTR-ZTH-0007](zether.md#CTR-ZTH-0007)) |
| Non-EVM | none | none | the lane pays native gas ([NET-ALL-0026](../networks/README.md#NET-ALL-0026)) |

A sponsor that wants the user to pay nothing uses `NONE` with the relayer bound to its lane
([metatx.md Payers](metatx.md#payers)). With `relayer = 0` on a DEX order, whoever submits earns the relayer share of
every fee in the settlement, which is why clients default `relayer` to the venue node.

## 6. Finality

The node, not the client, decides finality: each chain has `finality = {mode, depth, quorum}`, the indexer sends only
final ranges, and there is no "observed" state, so a non-final log never becomes a booking
([NODE-IDX-0002](../node/indexer-feeds.md#NODE-IDX-0002)). Final head is the minimum agreed by at least `quorum` endpoints
with the same hash, and the event set must agree too ([NODE-IDX-0001](../node/indexer-feeds.md#NODE-IDX-0001)). A reorg below
the gate is outside the model ([NODE-IDX-0003](../node/indexer-feeds.md#NODE-IDX-0003)). The payment-bound flows wait for
hard finality; soft finality is **PLANNED** and never applies to them. The DEX watcher has its own cursor, so a DEX
ingest fault never blocks payment booking ([NODE-DEX-0004](../node/dex-venue.md#NODE-DEX-0004)).

| EVM chain | Profile | Gate | Status |
|---|---|---|---|
| SCaaS testnet (chain id 22779) | `scaas-testnet` | depth 1, quorum 1 (single-provider trust, reported as such) | **BUILT** |
| Anvil, 31337 / 1337 | none | depth | **BUILT** (dev only) |
| Gnosis Chain, 100 | `gnosis` | tag `finalized`, ~160-240 s, quorum >= 2 | seeded `draft` |
| BNB Smart Chain, 56 | `bsc` | tag `finalized`, ~1 s, quorum >= 2 | seeded `draft` |
| Polygon PoS, 137 | `polygon` | tag `finalized` (milestones, ~3-6 s); `safe` unsupported | seeded `draft` |
| Base, 8453 | `base` | `l1_batch`: `safe` ~90 s, `finalized` ~16 min | seeded `draft`; the `l1_batch` mode is **PLANNED** |
| Celo, 42220 | `celo` | `l1_batch` | seeded `draft`; **PLANNED** |

Source: the table in [networks/evm.md](../networks/evm.md#1-chains) and [NET-EVM-0001](../networks/evm.md#NET-EVM-0001).
Until `l1_batch` exists the node uses `tag` ([indexer-feeds.md](../node/indexer-feeds.md#finality)). A chain becomes
supported only through a profile with a measured gate, an RPC quorum and a passing deployment.

- **Hedera:** `instant`, depth 0: a transaction in a record file is final (aBFT), read through the mirror node
  ([hedera.md](../networks/hedera.md#5-finality-and-events)). Settlement is the same Solidity as on EVM.
- **Other families:** Cosmos, Soroban, Sui and Aptos finalize at inclusion (`instant`), GRAM at the masterchain block,
  Solana at commitment `finalized` ([networks/README.md section 9](../networks/README.md#9-finality-per-family)).
- **Per kind:** the transfer, wrap, mandate, Zether and tender kinds are final when their transaction is in a final
  range. An order-book settlement is final when `mtxSettle` is; the venue marks the trade `settled` from the DEX
  watcher's final event and removes closed orders from the book. A consumed intent that landed through another
  relayer is `consumed`, not failed, and is marked final from the feed
  ([NODE-LANE-0009](../node/submit-lanes.md#NODE-LANE-0009)). Lanes: [submit-lanes.md](../node/submit-lanes.md); feeds:
  [indexer-feeds.md](../node/indexer-feeds.md); venue: [dex-venue.md](../node/dex-venue.md).
