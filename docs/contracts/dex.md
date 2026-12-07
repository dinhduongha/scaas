# Order-book DEX

SCaaS runs an order-book exchange whose book lives off chain in the node ([node/dex-venue.md](../node/dex-venue.md))
and whose settlement contract settles signed orders on chain. Users never pay gas: orders and cancels are signed
messages that a relayer submits, and a SCaaS token needs **no allowance** to trade — its order is verified by the token
itself, which moves funds only into the DEX the signer named. Status: the target of this file (token-verified
orders, `SCaaSDex.mtxSettle`, outside-token legs, one signed fee rate, the exchange path against AMMs
`mtxExchange`, the `DexPuller`) **BUILT** (`SCaaSDex`, P2b-1, P2b-2, P2c; the node's venue on it, P5); `SCaaSDexV1` and
`MetaTxDex` are in `legacy/p5/` ([Transitional](#transitional-built)); non-EVM settlement programs **BUILT** with the fixes below **SPECIFIED**.
UA orders and legs — a derived UA (PQ kinds included) trades through `UATradeOrder` on its SCaaS tokens and in the same
book ([CTR-DEX-0025](#CTR-DEX-0025), [CTR-DEX-0026](#CTR-DEX-0026); owner 2026-10-13) — are **BUILT** on EVM (UA-5b, plan
`docs/superpowers/plans/2026-10-13-ua5b-trade-dex.md`). Since the `ua*` / `mtx*` merge every SCaaS token's order, a native
id's included, is a `UATradeOrder` (shape 1) and `TradeOrder` is an outside token's (shape 0)
([CTR-MTX-0030](metatx.md#CTR-MTX-0030)); the node takes each in its own form (`LEG_SHAPE` otherwise) and indexes
`UALegSettled`.
The **DEX round** (2026-10-30, branch `dex-round`; merge and push wait for the owner's go) is **BUILT**: the signer's `minFill`
is the only per-fill minimum ([CTR-DEX-0014](#CTR-DEX-0014)), `mtxHybrid` / `mtxHybridVia` settle a taker against the book and
an AMM route in one call ([CTR-DEX-0027](#CTR-DEX-0027)), `mtxExchangeBatch` isolates failing plans and `InteractionFailed`
wraps a failing interaction ([CTR-DEX-0028](#CTR-DEX-0028)), and the reference `UniswapExecutor` has an opt-in fork test on
real Uniswap bytecode ([CTR-DEX-0029](#CTR-DEX-0029)).

**Contents**

1. [Overview](#1-overview)
2. [Signed orders](#2-signed-orders)
3. [The token's side: `mtxTrade`](#3-the-tokens-side-mtxtrade)
   - 3.1 [Cancel](#31-cancel)
4. [The DEX's side: `mtxSettle`](#4-the-dexs-side-mtxsettle)
5. [Fees and governance](#5-fees-and-governance)
6. [Outside-token legs](#6-outside-token-legs)
7. [Exchange settlement](#7-exchange-settlement)
8. [The named `dex`](#8-the-named-dex)
9. [Signature checks](#9-signature-checks)
10. [Intake reads and invariants](#10-intake-reads-and-invariants)
11. [Non-EVM DEX programs](#11-non-evm-dex-programs)
12. [Managed markets](#12-managed-markets)
13. [Transitional (BUILT)](#transitional-built)
14. [Conformance](#14-conformance)

## 1. Overview

<a id="scaasdex"></a>
<a id="CTR-DEX-0001"></a>**CTR-DEX-0001** — **A complete DEX** (owner): an off-chain **persistent** book, markets per pair,
price-time priority, limit + IOC/FOK, partial fills each at least the signer's minimum fill ([CTR-DEX-0014](#CTR-DEX-0014)), signed expiry,
cancel by off-chain signature plus on-chain cancel and lane invalidation, a public read API. On chain, a leg in a
**SCaaS** token is a role-free `UATradeOrder` ([CTR-DEX-0013](#CTR-DEX-0013), [CTR-DEX-0025](#CTR-DEX-0025)) checked by **its own token** against the fill
figures the DEX passes, and the token moves funds **only into the DEX** — no allowance ([CTR-DEX-0015](#CTR-DEX-0015)); a leg
in an **outside** token is the same order as a `TradeOrder`, checked by the DEX and pulled under an allowance ([CTR-DEX-0018](#CTR-DEX-0018)).
One settlement call matches one taker against many makers, pulls every leg into the DEX, pays every party, fee share
and refund in the same call, and ends with the DEX's balance of every token unchanged ([CTR-DEX-0016](#CTR-DEX-0016)). The
same orders can instead be executed against AMM pools — multi-hop routes, cycles X→…→X — with the surplus above each
signed limit paid to its signer ([exchange settlement](#exchange), [CTR-DEX-0020](#CTR-DEX-0020)), and one call can take the
book first and route only the rest outside ([hybrid](#hybrid), [CTR-DEX-0027](#CTR-DEX-0027)). The
fee **rate** is the order's signed `fee` (≤ 1 %, on the received part); the DEX distributes it per the split a holder of `FEE_ROUTING` set and
can never change the amount ([CTR-DEX-0017](#CTR-DEX-0017)). Every user action is a signature; client systems configure
markets, read the book and book the fees.

| Layer | What it does |
|---|---|
| Sell token (SCaaS) | verifies the `UATradeOrder` signature, expiry, nonce lane, closed state, and on Path A the fill against every signed bound; moves exactly the pulled amount **to `dex`**; keeps `pulled[orderHash]` and `minNonce` |
| `SCaaSDex` | checks the match (tokens, listing, self-trade, relayer), computes fills at each maker's price, pulls every leg, enforces Path B and outside-token legs, pays out, splits fees, asserts conservation; on the exchange path runs the route's interactions or executor and pays the surplus ([CTR-DEX-0020](#CTR-DEX-0020)); `mtxHybrid` / `mtxHybridVia` do both for one taker, refund its unsold remainder and restore its capacity ([CTR-DEX-0027](#CTR-DEX-0027)); `mtxExchangeBatch` runs independent plans, each isolated ([CTR-DEX-0028](#CTR-DEX-0028)) |
| `UniswapExecutor` | the reference executor of path (b): exact-input Uniswap v3 and v4 hops, holds nothing between calls ([CTR-DEX-0029](#CTR-DEX-0029)) |
| Node | the book per market, price-time priority, partial fills, settlement through `call` jobs, its own final-event watcher, intake fee policy per role ([NODE-DEX-0001](../node/dex-venue.md#NODE-DEX-0001)); the `OrderRouter` for AMM routes ([NODE-DEX-0017](../node/dex-venue.md#NODE-DEX-0017)) |

```mermaid
sequenceDiagram
    participant R as Relayer (node)
    participant D as SCaaSDex
    participant T as Sell token (SCaaS)
    participant O as Outside token
    R->>D: mtxSettle(settlements)
    D->>D: check legs, match at maker prices, minimum fills
    D->>T: mtxTrade(uaOrder, auth, fill) per SCaaS leg
    T->>T: verify signature and bounds
    T-->>D: transfer sellFill (Path A) or amount (Path B)
    D->>O: transferFrom(from, DEX, fill) per outside leg
    D->>D: pay destinations, fee shares, refunds
    D->>D: assert DEX balances unchanged
```

A hybrid (mode 3) is one call too: makers at their own prices, the rest of the taker's sell through a route, the taker's
unsold remainder back to it ([CTR-DEX-0027](#CTR-DEX-0027)):

```mermaid
sequenceDiagram
    participant R as Relayer (node)
    participant D as SCaaSDex
    participant T as Sell tokens (SCaaS)
    participant X as Route (router / UniswapExecutor)
    R->>D: mtxHybrid(plan, interactions) or mtxHybridVia(plan, executor, data)
    D->>T: pull the taker and every maker (mtxTrade)
    D->>X: outsideSell of the taker's sell token
    X-->>D: output in the receive token (at least outsideFloor)
    D->>D: pay makers at their price; taker gets the floor and all the output above it
    D->>T: restorePulled(taker order, unsold remainder), after refunding it
    D->>D: assert DEX balances unchanged
```

## 2. Signed orders

<a id="CTR-DEX-0013"></a>**CTR-DEX-0013** — **One role-free order for every leg** (owner): a `TradeOrder` for an outside token's
leg, and since the `ua*` / `mtx*` merge its id form `UATradeOrder` for every SCaaS token's leg, a native seller's included
([CTR-DEX-0025](#CTR-DEX-0025), [CTR-MTX-0030](metatx.md#CTR-MTX-0030)); the two carry the same 13 fields in the same order. A
signed order is one blob with **no role** in it: whether it acts as taker or maker is decided at settlement time by the node or whoever submits
the settlement, so the same order can rest as a maker and later take, or the reverse. Hence `from` (the signer), never
`maker`/`taker`, and no counterparty field: who may match an order is the job of `relayer`.

```solidity
struct TradeOrder {
    address from;          // signer; this token's balance is sold
    address receiveToken;  // what the signer receives
    uint256 amount;        // at most this much of THIS token in total
    uint256 receiveAmount; // signed price limit: `amount` for at least `receiveAmount` (gross, before the DEX fee)
    uint256 minFill;       // signer's minimum fill per settlement (CTR-DEX-0014, no protocol floor); = amount ⇒ fill-or-kill
    uint256 fee;           // DEX fee rate in ppm the signer agrees to pay on what it receives; ≤ 10 000 (1 %)
    address relayer;       // the matching party allowed to submit the settlement (0 = anyone)
    address dex;           // the only contract that may pull this order's funds, and the only place they go; a contract
    address destination;   // receives the proceeds in receiveToken; 0 = from
    uint8   flags;         // IOC 1 | ESCROW 2 (Path B; implies IOC) | LISTED_POOLS 4 (exchange path, CTR-DEX-0023)
    uint256 batch;         // order lane (minNonce), not the meta-tx lane of the same name
    uint256 nonce;         // valid while nonce ≥ minNonce[from][batch]
    uint256 validUntil;
}
// "TradeOrder(address from,address receiveToken,uint256 amount,uint256 receiveAmount,uint256 minFill,uint256 fee,"
// "address relayer,address dex,address destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil)"
// an outside leg's order, nested in DexOrder (CTR-DEX-0018); its cancel CancelDexOrder(DexOrder order) and
// InvalidateNonces(address from,uint256 batch,uint256 minNonce), both in the DEX's domain
// a SCaaS leg: UATradeOrder (bytes32 from, bytes32 destination), cancel CancelUAOrder(UATradeOrder order) — nested since
// typed-signing C6 —, UAInvalidateNonces(bytes32 from,uint256 batch,uint256 minNonce), in the sell token's domain
```

A SCaaS leg is signed in the **sell token's own** domain — `("SCaaS MetaToken","1",…)` or `("SCaaS ZetherToken","1",…)`,
with `chainId`, `verifyingContract` = the token and `salt` = `chain_uid` ([CTR-MTX-0002](metatx.md#CTR-MTX-0002)) — under the UA
purpose `trade`; an outside leg as `DexOrder` in the DEX's domain ([CTR-DEX-0018](#CTR-DEX-0018)); so the token, chain and
contract need no fields of their own. It is a different struct from `UAMetaTransaction`, not a second hash of it
([CTR-MTX-0011](metatx.md#CTR-MTX-0011)). A native signer is an EOA (ECDSA low-s) or a contract (ERC-1271, e.g. a passkey
`SmartKeyAccount`), told apart as in the token pipeline, and a derived UA signs through the registry: an EIP-7702 designator is an EOA and signs by its own
key only, its delegate's ERC-1271 is never asked ([CTR-UA-0024](accounts.md#CTR-UA-0024), owner ruling D1, 2026-10-30; the
node's venue `valid_sig` follows the same rule). `nonce` is not
consumed per fill: it is the cancel handle of its lane. `relayer ≠ 0` means only that address may submit the
settlement — the meaning of `UAMetaTransaction.relayer`. Clients show `dex`, `relayer`, `destination` and the
minimum fill (`minFill`) before signing, warn when `destination ≠ from`, default `relayer` to the venue node, and label the order
lane and the meta-tx lane (both called `batch`; they live in different maps).

<a id="CTR-DEX-0014"></a>**CTR-DEX-0014** — **Minimum fill: the signer's `minFill`, for every order in a settlement; no
protocol floor** (owner 2026-10-29; it replaces the 50 % floor `MIN_FILL_PPM` of 2026-10-08). In one settlement call
**every** order — the taker and each maker alike — must satisfy

```text
sellFill ≥ minFill   or   sellFill == amount − pulled[h]   (the remainder closes)
```

`minFill > amount` is refused (`BadMinFill`); `minFill = 0` is valid and accepts any fill above zero (`ZeroFill` still
refuses 0). `minFill = amount` is fill-or-kill (with `pulled == 0` the remainder clause is the whole amount). There is
no received-side line: the price limit with `sellFill > 0` already gives `receiveFill > 0`, and `receiveFill ≥
minFill · receiveAmount / amount` follows from the sold side. The remainder clause stays: without it a remainder below
`minFill` could never close. Consequences: an order fills in any number of settlements, each at least `minFill` except
the one that closes it; the signer alone decides how small a fill it accepts. `minFill` is in the **sell** token's units, so a bid signs it in quote; clients take the minimum in base and convert ([CLI-SGN-0035](../clients/signers-clientkeys.md#CLI-SGN-0035)).

**Why an amount, not a percentage** (owner question 2026-10-30): `minFill` is an absolute sell-token amount signed in the order. It means the same in every settlement of a partly filled order (a percentage would have to say "of the original amount" or "of what remains", and the second changes after each fill); it states the signer's real constraint (do not fill me below X tokens: a smaller fill is not worth its fee and gas); the chain checks it with one comparison, no ppm arithmetic or rounding; a wallet that thinks in percent signs `minFill = amount · p`; and it covers fill-or-kill (`minFill = amount`) and any fill (`minFill = 0`). The removed 50 % floor was exactly a protocol-wide percentage.

Why no floor ([decisions.md](../decisions.md#ctr-dex-0014--minimum-fill-the-signers-minfill-for-every-order-in-a-settlement-no-protocol-floor)): the floor was a fixed
number the signer could not lower. It let a large order at the best price show as liquidity that only takers of half
its size could take (a cheap fake wall), pushed small takers to worse prices, made users split orders (more signatures
and verifies, so more on-chain work), locked a Path A order to two fills, and ruled out partial coincidences of wants.
Junk fills are the venue's policy, not the contract's ([NODE-DEX-0015](../node/dex-venue.md#NODE-DEX-0015)): a dust fill
costs its submitter the gas, pays the maker its price, and its fee rounds up ([CTR-DEX-0011](#CTR-DEX-0011)). Clients
default `minFill` to the market's minimum size ([CLI-SGN-0035](../clients/signers-clientkeys.md#CLI-SGN-0035)). The
non-EVM programs never had the floor ([section 11](#11-non-evm-dex-programs)).

Status **BUILT** (DEX round, 2026-10-30, branch `dex-round`, task T1): `TradeLib.record` refuses `move != amount −
pulled && move < minFill` (`BelowMinFill`) and has no received-side line, `SCaaSDex._calc` Path B refuses `sold != amount &&
sold < minFill`, `MIN_FILL_PPM` is deleted, the node's `min_fill` returns `minFill` ([NODE-DEX-0015](../node/dex-venue.md#NODE-DEX-0015)) and
clientkeys shows the signed `minFill` ([CLI-SGN-0035](../clients/signers-clientkeys.md#CLI-SGN-0035)). Tests: a fill below half settles, an
order fills in five settlements, a maker filled at 10 %, `minFill = 0` takes any fill above zero, the remainder closes below
`minFill`, fill-or-kill `minFill = amount`, Path B below `minFill` refused, `minFill > amount` refused (`Trade.t.sol`,
`Dex.t.sol`, `DexOutside.t.sol`, `UATrade.t.sol`, `UADex.t.sol`). The pre-round `TradeLib`, `SCaaSDex`, `ISCaaSDex` and the floor tests are
kept in `smartcontracts/evm/legacy/dex-round/` (owner: backup, not delete). Tokens and DEXes made before the new releases keep the
50 % floor until redeployed (all chains are test-only, no migration); a client meeting one sees fills refused below half,
never a loss.

## 3. The token's side: `mtxTrade`

<a id="CTR-DEX-0015"></a>**CTR-DEX-0015** — **The sell token verifies the order and moves funds only into `dex`.** In the
base `ERC20MetaTx` ([CTR-MTX-0007](metatx.md#CTR-MTX-0007)):
Change (2026-11-10, [CTR-DEX-0030](#CTR-DEX-0030)): the token has a second DEX-only pull, `mtxLiquidityPull(LiquidityOrder, UASig, amount, submitter)` in module T of every kind: the token computes `h` in the DEX domain of `msg.sender`, requires its caller to answer `liquidityOrderDigest(o) == h` (a capped `staticcall`, the capability check T7: a DEX release without the liquidity module cannot make it pull; CTR-DEX-0019 unchanged), checks relayer, expiry, its own lane, that it is exactly one input and `0 < amount ≤ max`, verifies `h` under `trade` always, pulls once (`pulled[h]`) into the caller. BUILT.

```solidity
// the token's trade entries since the ua*/mtx* merge (src/trade/ITradeToken.sol; the full list with events: CTR-DEX-0025)
struct TradeFill { uint256 sellFill; uint256 receiveFill; uint256 dexFee; address submitter; }
function mtxTrade(UATradeOrder calldata o, UASig calldata auth, TradeFill calldata f) external nonReentrant;   // only o.dex
function mtxCancelOrder(UATradeOrder calldata o, UASig calldata auth) external nonReentrant;   // CancelUAOrder(UATradeOrder order), nested; CancelUAWrapOrder when o.dex == o.receiveToken
function mtxInvalidateNonces(bytes32 from, uint256 batch, uint256 newMin, UASig calldata auth) external nonReentrant;
function pulled(bytes32 orderHash) external view returns (uint256);               // amount pulled (amount = closed)
function minNonce(bytes32 from, uint256 batch) external view returns (uint256);   // id => order lane => min valid nonce
function tradeOrderDigest(UATradeOrder calldata o) external view returns (bytes32);   // dex == receiveToken (a wrap) hashes as UAWrapOrder, every other order as UATradeOrder
function cancelOrderDigest(UATradeOrder calldata o) external view returns (bytes32);  // the nested cancel, not a digest of a digest
```

`mtxTrade` checks, in order (error in brackets; every error carries the order hash where it has one):

1. Caller and identities: `msg.sender == o.dex` (`NotDex`) and `_isContract(o.dex)` (`DexNotContract`);
   `o.from ≠ pad(address(this))`, `o.dex ≠ address(this)` (`SelfOrder`); `o.receiveToken == address(this)` is allowed — a
   cycle order sells X for more X on the exchange path ([CTR-DEX-0020](#CTR-DEX-0020)). The DEX implements no ERC-1271, so it
   can never be an order's `from`.
2. `o.relayer == 0 || o.relayer == f.submitter` (`WrongRelayer`; the DEX reports its own `msg.sender`).
3. Order shape: `block.timestamp ≤ validUntil` (`OrderExpired`); `o.nonce ≥ minNonce[from][batch]`
   (`NonceInvalidated`); known flags (`IOC`, `ESCROW`, `LISTED_POOLS`; the token does not interpret `LISTED_POOLS`), `ESCROW` requires `IOC`
   (`BadFlags`); `amount > 0`, `receiveAmount > 0`
   (`ZeroAmount`); `minFill ≤ amount` (`BadMinFill`); `fee ≤ 10 000` (`FeeAboveCap`).
4. Signature over `h` = the order's digest by the UA rule under the purpose `trade`: a native `from` signs it itself (EOA
   low-s, ERC-1271 with the 50 k/400 k cap; Hedera's override adds HIP-632; no registry), a derived one through
   `requireAuthorized(from, trade, h, auth)` (`UALedgerOff` while the registry is unset) ([CTR-DEX-0025](#CTR-DEX-0025)). **Skipped when `pulled[h] ≠ 0`** (owner 2026-10-13; BUILT,
   UA-5b; on the DEX's outside legs too): `pulled[h]` becomes non-zero only after a verified pull or a verified cancel,
   and `h` binds every field, so a Path A order's second fill needs no second check (for a PQ signer up to 5.95 M gas).
5. With `p = pulled[h]`: `p < amount` (`OrderClosed` — covers filled, cancelled and already-pulled IOC orders).
6. **Path A** (`ESCROW` clear) — the token enforces every bound the signer set, against the figures the DEX passes:
   `f.sellFill > 0` (`ZeroFill`); `p + f.sellFill ≤ amount` (`Overfill`); the minimum fill of
   [CTR-DEX-0014](#CTR-DEX-0014) (`BelowMinFill`); price `f.sellFill · receiveAmount ≤ f.receiveFill · amount`,
   checked multiplication (`PriceLimit`); `f.dexFee ≤ ceil(f.receiveFill · fee / 10⁶)` (`FeeAboveSigned`). It moves
   exactly `f.sellFill` from `from` **to `o.dex`** (`_uaMove(o.from, pad(o.dex), sellFill)`).
7. **Path B** (`ESCROW` set): `p == 0`; `f.sellFill == amount`; `f.receiveFill == 0` and `f.dexFee == 0`
   (`EscrowFillShape`); it moves `amount` from `from` **to `o.dex`**. The DEX enforces price, the minimum fill and
   the fee on the matched part.
8. Effects before the transfer: `pulled[h] = IOC ? amount : p + f.sellFill`. Emit `UATradeFilled(h, from, sellFill,
   receiveFill, dexFee)` (a Path B leg shows `sellFill = amount`, `receiveFill = 0`; the DEX's `LegSettled` is the
   accounting record of what was matched and refunded).

`minNonce` is keyed by id (`bytes32`, an address zero-padded), one floor per id and order lane (BUILT, UA-5b; one entry
`mtxInvalidateNonces(bytes32 from, …)` since the merge).
The token has exactly one recipient, `o.dex`; it splits nothing and pays no fee itself. Besides `mtxTrade` the DEX may call the
token's `restorePulled(o, amount)` (a `UATradeOrder`; `msg.sender == o.dex`, at most this
transaction's pull for the order hash, `RestoreExceedsPull`, event `PullRestored`) to give a hybrid taker's unsold
remainder back: the restore moves `amount` from `o.dex` to `o.from` and gives the capacity back with it
([CTR-DEX-0027](#CTR-DEX-0027)); it is on no allowlist and forbidden in every interaction. With `sellFill > 0` and
`receiveAmount > 0` the price and received-side checks force `receiveFill > 0`. `mtxTrade` is not in any allowlist
(`msg.sender` must be a contract other than the token) and stays a direct read of `msg.sender`
([CTR-MTX-0018](metatx.md#CTR-MTX-0018)); a wrapper calls it to wrap by signature (`mtxWrapOrder`, [CTR-TOK-0020](token-wrappers.md#CTR-TOK-0020)).

**Transitional (BUILT, P2a).** The token side is built on every kind on `MetaTokenBase` (`NORMAL`, `WRAPPED`, and P3's `*_ZETHER` for their public units; refused inside `mtxExecute`); v1 `MetaToken` has no `mtxTrade`: `mtxTrade`, `mtxCancelOrder`, `mtxInvalidateNonces`, `pulled`, `minNonce`, `tradeOrderDigest`, `cancelOrderDigest`, `invalidateNoncesDigest` and the events, in `ERC20MetaTx` through the external `TradeLib` (namespace `scaas.trade`, `precheck` → the token's signature check → `record`). Errors the list leaves open (controller ruling, pending the owner): `MinNonceNotIncreasing(current, requested)`, `MinNonceAboveCap(requested)`; `EscrowFillShape` is named by the spec and carries the order hash, `NotDex` and `DexNotContract` are named by the spec and only their arguments (the caller, the `dex`) were open; the others carry the order hash. The DEX side is `SCaaSDex` ([CTR-DEX-0016](#CTR-DEX-0016)).

<a id="ua-trade"></a>
<a id="CTR-DEX-0025"></a>**CTR-DEX-0025** — **`UATradeOrder`: a UA's order, verified by its token** (owner 2026-10-13,
[CTR-UA-0027](accounts.md#CTR-UA-0027)). A separate struct in the sell token's domain, because `from` cannot be an
`address` ([CTR-UA-0019](accounts.md#CTR-UA-0019)). Since the merge every seller on a SCaaS token signs it: a native id
zero-padded, by its own key, with no registry; a derived UA through the registry. `TradeOrder` stays for the DEX's outside
legs, its vectors unchanged.

```solidity
struct UATradeOrder {
    bytes32 from; address receiveToken; uint256 amount; uint256 receiveAmount; uint256 minFill; uint256 fee;
    address relayer; address dex; bytes32 destination; uint8 flags; uint256 batch; uint256 nonce; uint256 validUntil;
}
// "UATradeOrder(bytes32 from,address receiveToken,uint256 amount,uint256 receiveAmount,uint256 minFill,uint256 fee,"
// "address relayer,address dex,bytes32 destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil)"
// "UAInvalidateNonces(bytes32 from,uint256 batch,uint256 minNonce)"; cancel: CancelUAOrder(UATradeOrder order), nested (typed-signing C6); `mtxTrade`, `mtxCancelOrder`, `mtxInvalidateNonces` take `UASig` (the `ua*` names before the merge)
// since the ua*/mtx* merge (decisions CTR-MTX-0030) the token's only trade entries (src/trade/ITradeToken.sol):
function mtxTrade(UATradeOrder calldata o, UASig calldata auth, TradeFill calldata f) external;          // only o.dex
function mtxCancelOrder(UATradeOrder calldata o, UASig calldata auth) external;                          // never expires
function mtxInvalidateNonces(bytes32 from, uint256 batch, uint256 newMin, UASig calldata auth) external; // strictly up
function restorePulled(UATradeOrder calldata o, uint256 amount) external;                               // only o.dex (CTR-DEX-0027)
function tradeOrderDigest(UATradeOrder calldata o) external view returns (bytes32);
function cancelOrderDigest(UATradeOrder calldata o) external view returns (bytes32);
function invalidateNoncesDigest(bytes32 from, uint256 batch, uint256 newMin) external view returns (bytes32);
function minNonce(bytes32 from, uint256 batch) external view returns (uint256);
event UATradeFilled(bytes32 indexed orderHash, bytes32 indexed from, uint256 sellFill, uint256 receiveFill, uint256 dexFee);
event UAOrderCancelled(bytes32 indexed orderHash, bytes32 indexed from);
event UANoncesInvalidated(bytes32 indexed from, uint256 indexed batch, uint256 minNonce);
```

`mtxTrade` checks exactly [CTR-DEX-0015](#CTR-DEX-0015) steps 1–8 with `o.from ≠ pad(this)` (`SelfOrder`) and step 4 by the
UA rule: a native `from` signs the digest itself, a derived one through `requireAuthorized(from, trade, h, auth)` (the
purpose `trade`, [accounts.md](accounts.md#purposes)); the same purpose covers the `CancelOrder` digest over a UA order
hash and the `UAInvalidateNonces` digest. The fill moves by `_uaMove(o.from, pad(o.dex), sellFill)` (a derived seller:
`Transfer(UA_POOL, dex)` + `UATransfer`). `pulled[h]` is keyed by the digest; `minNonce` is the one `bytes32`-keyed map
of CTR-DEX-0015 (one floor per id across both structs); `TradeLib`'s checks run over the fields both structs share, so no
logic is duplicated. The rest of CTR-DEX-0015 (one recipient, no allowlist, a direct read of `msg.sender`) and
CTR-DEX-0002 (cancels never expire, the `2^128` cap) apply unchanged. Status **BUILT** (UA-5b): `ITradeToken`,
`TradeLib` (one internal form: a `TradeOrder` is read in memory as a `UATradeOrder`, the same 13 words), `ERC20MetaTx`;
a derived `from` reverts `UALedgerOff` while the ledger is off, a native one needs no registry; `test/ua/UATrade.t.sol` (every CTR-DEX-0015 error on the UA shape, shared floors both ways, verify
once on both paths), `UATradeVectors.t.sol` (`uatrade_kat.json`, every classical and PQ row through the real
verifiers). Measured before the merge (forge, osaka, a `p256` stand-in verifier): `uaTrade` first fill 92,625 gas, a second fill of
the same order 22,381 (no verify); not re-run on the merged `mtxTrade`.

<a id="CTR-DEX-0004"></a>**CTR-DEX-0004** — **IOC is closed on chain at its single pull.** An `IOC` order is pulled **once**:
the token (or, for an outside leg, the DEX) sets `pulled[h] = amount` at that pull, whatever was matched, so an IOC
order means "only in this settlement", even when it meets several makers in one call; Path B (`ESCROW`) implies IOC. A
short `validUntil` is the second layer. The Move and Solana DEX programs close IOC at the first match (one maker)
instead; the book handles that per family ([NODE-DEX-0001](../node/dex-venue.md#NODE-DEX-0001)).

<a id="CTR-DEX-0005"></a>**CTR-DEX-0005** — **FOK is checked on chain** as `minFill = amount` with `pulled == 0`: the token
(Path A) or the DEX (Path B, outside legs) refuses any smaller fill. Partial fills, each at least the signer's
`minFill` ([CTR-DEX-0014](#CTR-DEX-0014)), are the default.

### 3.1 Cancel

<a id="cancel-no-expiry"></a>
<a id="CTR-DEX-0002"></a>**CTR-DEX-0002** — **Cancel signatures never expire** (`CancelUAOrder`, `UAInvalidateNonces` on a token; `CancelDexOrder`,
`InvalidateNonces` on the DEX) — a deliberate exception to "every signature expires": a cancel only moves one way, in the signer's favour, and replay is
a no-op; a `validUntil` would only create a window in which an order removed from the off-chain book could still
settle until its expiry because the on-chain cancel job expired. On the token: `mtxCancelOrder` sets `pulled[h] =
amount` (closed forever, even through another relayer that holds the signed order; emit `UAOrderCancelled(h, from)`; an
already-closed order is a no-op, not an error); `mtxInvalidateNonces` raises `minNonce[from][batch]`, strictly
increasing and capped at `2^128` (emit `UANoncesInvalidated(from, batch, minNonce)`), so one mistaken signature cannot
lock an address out forever. An order with `nonce ≥ 2^128` is refused at the pre-check (`NonceAboveCap(orderHash)`, review C6-5): no
lane floor could ever reach it, only a per-order cancel would. The venue's intake and `clientkeys` `checkTradeOrder` refuse it the same way. A signer with orders on several tokens cancels per token; the off-chain book drops them
at once. For outside-token orders the DEX keeps the same state and entry points, with address events (`OrderCancelled`,
`NoncesInvalidated`; [CTR-DEX-0018](#CTR-DEX-0018)).

**Nested cancels (typed-signing C6, TS-D19; controller call, owner may override).** A cancel nests the struct the order was signed in, so a wallet shows the order's fields and not a hash: `CancelOrder(TradeOrder order)`, `CancelUAOrder(UATradeOrder order)`, `CancelWrapOrder(WrapOrder order)`, `CancelUAWrapOrder(UAWrapOrder order)` in the token's domain, `CancelDexOrder(DexOrder order)` in the DEX's. The `pulled` key stays the order digest, so the cancel binds the full order and closes exactly what it names. A wrap order (`dex == receiveToken`) cancels as `CancelUAWrapOrder`, through the same `mtxCancelOrder`; a `CancelUAOrder` of such an order can no longer verify, and `clientkeys` `checkCancel` refuses to build it. Since the merge the token takes only the UA forms (`CancelUAOrder`, `CancelUAWrapOrder`; `CancelOrder` and `CancelWrapOrder` are in `legacy/ua-mtx-merge/`). Views `cancelOrderDigest(UATradeOrder)` and, on the DEX, `cancelDexOrderDigest(sellToken, TradeOrder)` replace the views over a digest (a nested struct hashes the struct); the cancel carries no deadline of its own (`UACancelNonce` and the owner ops are the typed structs that do). The node's job takes the cancel as the named entry `mtxCancelOrder` (the token) or `mtxCancelOrders` (the DEX) ([NODE-JOB-0020](../node/job-api.md#NODE-JOB-0020)).

## 4. The DEX's side: `mtxSettle`

<a id="CTR-DEX-0016"></a>**CTR-DEX-0016** — **Everything goes through the DEX, and the DEX ends every settlement with
unchanged balances** (owner).

```solidity
struct DexLeg { address sellToken; uint8 shape; TradeOrder order; UATradeOrder uaOrder; bytes sig; UASig auth; uint256 fill; }  // fill = sellFill of this leg in this call; shape: CTR-DEX-0026; the members of the other shape stay zero (typed-signing C6, Appendix X row 20; was `Leg` with opaque `bytes order`)
struct Settlement { bytes32 ref; DexLeg taker; DexLeg[] makers; }               // ref: chosen by the submitter, echoed in events only
function mtxSettle(Settlement[] calldata s) external nonReentrant returns (bool[] memory ok); // each settlement atomic (low-level self-call)
```

`taker`/`makers` is a call-time arrangement — one taker against many makers — chosen by the node or the submitter, not
a property of the orders. Each settlement runs atomically (a failing one reverts only itself and emits `MatchFailed(ref,
reason)`); if none succeeds the whole call reverts, so the relayer's simulation catches it.

1. **Check.** Every leg's `relayer` is 0 or `msg.sender` (`WrongRelayer`); each maker's `sellToken` is the taker's
   `receiveToken` and vice versa (`TokenMismatch`); no self-trade: a maker's `from` is not the taker's, compared as ids, makers may share a signer (`SelfTrade(bytes32)`); on a DEX
   with closed markets ([CTR-DEX-0032](#CTR-DEX-0032)) the market is listed (`MarketNotListed`); with open markets, the default, any pair.
2. **Match first.** Fills at each maker's signed price, rounded in that maker's favour; **every** order meets its
   minimum fill ([CTR-DEX-0014](#CTR-DEX-0014), `BelowMinFill`); no order hash twice in one
   settlement (`DuplicateOrder`; across settlements of one call the token's own fill accounting applies).
3. **Pull** every leg into the DEX: SCaaS sell tokens through their `mtxTrade` (Path A with the exact fill and fee
   figures, Path B whole); outside sell tokens per [CTR-DEX-0018](#CTR-DEX-0018). The DEX decides which is which from the
   factory at use ([CTR-DEX-0018](#CTR-DEX-0018)), never from the leg or a listing.
4. **Pay** out of what was pulled, in the same call: each party's `destination` (or `from`) receives `receiveFill −
   dexFee` in its `receiveToken`; each `dexFee` is split per [CTR-DEX-0017](#CTR-DEX-0017); Path B remainders are refunded
   to `from`. Emit `LegSettled(ref, orderHash, from, destination, sold, received, dexFee, refund, relayerShare,
   treasuryShare)` per leg.
5. **Invariant**, asserted at the end of each settlement: the DEX's balance of every token touched is unchanged
   (`ConservationBroken(token)`).

<a id="settle-outcome"></a>**The outcome rule** (owner 2026-11-12, [decisions](../decisions.md#ctr-dex-0016--mtxsettle-everything-through-the-dex-balances-unchanged);
BUILT on branch `ua-mtx-fix2-dex`, UNAUDITED). Each signer only cares that it sells what it signed and gets at least
its price; a token's transfer fee does not stop a match that still meets that. The matching, the fills and the price
checks above are unchanged, and the contract does not require the submitter to compute transfer fees; the minimum fill
([CTR-DEX-0014](#CTR-DEX-0014)) stays on the fill, the seller's signed side, never on what arrived. (a) Every pull is measured
at the seller (`balanceOf`): its balance falls by at most what it signed to sell (the fill), else
`SellerOverDebited(orderHash)`; on every path. (Only outside tokens are measured, below: a derived seller exists only on a
SCaaS token and an outside leg with `ESCROW` (Path B) is refused `BadFlags`, so the code's `balanceOfUA` and whole-`amount`
arms in the measured pull are not reached from `SCaaSDex` today; kept, their removal is a size lever for the owner, Fable
fix2 N-1.) (b) On `mtxSettle`, what
**arrived** of each token over the pulls is paid out in full, pro rata to the match's amounts (A: each maker's receive
and the taker's Path B refund; B: the taker's receive and each maker's Path B refund), the dust to the last nonzero share,
each `dexFee` recomputed on its share ([CTR-DEX-0017](#CTR-DEX-0017)); so step 5 still holds exactly. (c) Every payout to a
party is measured around **its own** transfer (not the whole settlement, where a recipient that is also the submitter or
the treasury would count fee shares): the recipient's delta must reach its signed floor, `⌈sold · receiveAmount /
amount⌉` less its fee on that amount, else `InsufficientOutput(receiveToken)`; a Path B refund must arrive in full; the
fee shares carry no floor. With exact tokens nothing changes (every settle test keeps its amounts). A symmetric or a
`transfer`-only fee token settles when the price leaves room for the fee and reverts when it does not; a token that
credits more is paid out. **Only outside tokens are measured** (owner 2026-11-12): a token the factory reports SCaaS at
use moves exactly what it is asked on every path the DEX uses (the pull, a payout, a refund, a derived UA's ledger
credit: one rule body for every kind, `_regMove` a `view` check, no fee, burn or rebase on those paths; the tax of the
regulated kinds is only on their pay entries), so (a), (b) and (c) are skipped for it and conservation stays; test
`test/merge/ScaasExactMoves.t.sol` holds every kind to it (the pulls measured at the seller and the DEX, a payout, a derived UA's credit on every kind with a ledger, a derived seller's pull and refund on the PQZ kinds, kind 8 with `TAX` on at 1 %), so a future inexact kind turns it red. **A hybrid's book legs**
(option (b), owner 2026-11-12): (a) and (c) apply (each maker's payout against its signed floor; the taker, a book party,
against its signed floor too); an outside B the makers sell may arrive short, and the taker's share is what arrived (its
receive and B's floors lowered by the shortfall, its fee recomputed); more than was pulled is refused; A, which the taker
sells into the route, must still arrive exactly, since the route's amounts are fixed by the plan (`ConservationBroken`;
an A with a transfer fee could not pay the makers their exact price anyway). **The submitter** (the caller of `mtxSettle`, `mtxHybrid*`, `mtxExchange*`,
`mtxLiquidity`): the contract does not require it to compute transfer fees; how an operator picks fills (simulate and
drop, fee-aware matching, or refusing fee tokens) is the operator's policy, not a contract rule. An outside token's
transfer fee can change at any time (its admin, per address, per amount, even between simulation and inclusion), so only
the measurement at execution is trusted (owner 2026-11-12); a failed match, a fee change after simulation included,
costs only the submitter's gas (`MatchFailed` or a revert), the signers lose nothing and their orders stay open; its
reward is `relayerShare` (owner 2026-11-12).

**Transitional (BUILT, P2b-1, P2b-2).** `SCaaSDex` (`src/dex/SCaaSDex.sol`, a clone; namespace `scaas.dex`; salted
domain) builds this: each settlement in a `settleOne` self-call, outside legs per [CTR-DEX-0018](#CTR-DEX-0018). Also
`SelfTrade`, `DuplicateOrder`, `NoMakers`, `FillMismatch`, `NothingSettled`; a maker receives `ceil(fill · receiveAmount
/ amount)`; `MatchFailed` keeps the first 256 bytes of the revert data, `SigCheckGasStarved` reverts the whole call. A listed
outside token, or a party's contract `destination` through a hook token, cannot forge it (or `UAVerifyGas`): every call
the DEX makes into a token (the puller's `transferFrom`, every payout `transfer`, every balance read; the first two by `TokenCall.ok`, gas-capped at `TOKEN_GAS` = 500,000, review C6-1)
drops that token's revert data and reverts `SafeERC20FailedOperation(token)`, so only the DEX, a SCaaS token or the
registry can raise the two errors. This covers SCaaS tokens' payouts and balance reads too, so a regulated payout's
`Frozen` / `NotEligible` / `TokenPaused` also reads `SafeERC20FailedOperation(token)` in `MatchFailed` (the venue's
pre-check, [NODE-DEX-0011](../node/dex-venue.md#NODE-DEX-0011), attributes those). A token call that returns no data (it
ran out of gas) still reverts empty, so the reason stays empty, the node's `out_of_gas` (5g review F1). (Controller
proposal, review W-O, 2026-10-19; owner may override; it replaces the
earlier ruling that hook tokens are never listed, and a test with a forging token, `test_forgedStarvationFromAnOutsideToken_isOnlyMatchFailed`,
shows the forged settlement only `MatchFailed`). A gas threshold on the DEX frame was not used: a real `UAVerifyGas`
can come back with most of the gas (a 5.95 M `mldsa65` hold refused early), so no threshold separates it from a forged
one under the 16.78 M transaction cap. Before it: [`SCaaSDexV1`](#transitional-built).

**Gas cap on outside-token calls (review C6-1; controller proposal, owner may override).** A listed hook token, or an
upgradeable or hostile one, can burn every gas it is given, and 63/64 of the settlement's gas is then gone before a later
capped verify (a `SmartKeyAccount` 400 k check, an `mldsa65` UA leg up to 5.95 M) runs. So every call the DEX or its
puller makes into any token (`balanceOf`, `transferFrom`, `transfer`; `TokenCall`) is
forwarded at most `TOKEN_GAS = 500,000` gas (a transfer into a fresh account is about 130 k, a hook token needs room
above that); running out inside it is an ordinary failed call with empty return data, so the settlement is `MatchFailed`
with an empty reason (the node's `out_of_gas`) and the next settlement keeps its gas. Under EIP-8037
([ARCH-POS-0033](../decisions.md#ARCH-POS-0033), owner 2026-11-30) `TOKEN_GAS` caps the call's **regular** gas only: the
callee's state gas comes from the transaction's reservoir first, which no call can cap (measured on anvil 1.9.0 and the
local Nethermind copy: a token under the cap drew 3,035,520 state gas at `tx.gas` 30 M,
`smartcontracts/evm/runs/2026-11-30-gas8037-sites-summary.txt`); the total stays bounded by the gas limit the sender sets,
and the node bounds it per settlement job (its state-gas allowance, [docs/node/dex-venue.md](../node/dex-venue.md)). The
settlement still fails closed (`MatchFailed`), and the DEX stays open to any token. A submitter budgets the worst case, at
most `500,000` regular gas per outside-token call of the settlement plus the state gas it allows, on top of what the
verifies need. A per-settlement gas
field (`Settlement.gas`, held as `gas · 64/63 + margin`) was not built: it changes the `Settlement` ABI the node and
clientkeys encode; the cap needs no wire change.

| Leg | Pulled into the DEX | Bounds checked by |
|---|---|---|
| SCaaS token, Path A, any role | exactly `sellFill` | the signer's token, against the fill figures the DEX passes (amount, minimum fill, price, `fee`) |
| SCaaS token, Path B, any role | all of `amount`; the remainder refunded in the same call | the DEX, on the matched part, against the signed order |
| outside token, any role | exactly the fill, by `DexPuller.pull` under the party's allowance to the puller ([CTR-DEX-0022](#CTR-DEX-0022)) | the DEX, against the `DexOrder` ([CTR-DEX-0018](#CTR-DEX-0018)) |

Why everything goes through the DEX: (a) one choke point — a single contract sees every unit that enters and leaves a
settlement and makes every payment, instead of a token trusting a `receiveFill` it cannot see arrive elsewhere; (b) one
simple invariant — no dust, no donated tokens paid out, nothing stuck; (c) the token stays minimal — one recipient, no
fee splitting, no route chosen by the caller; a signer reads one address to know where its funds can go. The cost is
two transfers per leg instead of one. In Path A the signer relies on the named DEX for delivery; in Path B, chosen by
`ESCROW`, for price as well. Each payout is checked at its recipient against the signer's own floor, around that payout's transfer only, so shared
addresses (two makers with one `destination`, a relayer or treasury that is also a `destination`) do not misfire; a
token that credits less or more than it was told to move is handled by [the outcome rule](#settle-outcome) (a hook
(ERC-777) token's calls are gas-capped, see above). `SCaaSDex` keeps its book semantics (price-time
priority, limit + IOC/FOK, partial fills of at least `minFill`); the execution price is each maker's signed
price, rounded in the maker's favour, and the node only emits matches that pass the same checks as the contract.

<a id="ua-legs"></a>
<a id="CTR-DEX-0026"></a>**CTR-DEX-0026** — **UA legs: `SCaaSDex` takes tagged legs, one book for UA and native orders**
(owner 2026-10-13: extended in place, not a second DEX; nothing is deployed, so the `Leg` and `ExchangeLeg` ABI
change). A leg names its order's shape:

```solidity
struct DexLeg      { address sellToken; uint8 shape; TradeOrder order; UATradeOrder uaOrder; bytes sig; UASig auth; uint256 fill; }
struct ExchangeLeg { address sellToken; uint8 shape; TradeOrder order; UATradeOrder uaOrder; bytes sig; UASig auth; uint256 sellFill; uint256 receiveFill; }
// shape 0: order = an outside token's TradeOrder, sig = its DexOrder signature; on a SCaaS sell token LegShapeUnknown(0)
// shape 1: uaOrder = a SCaaS token's UATradeOrder, auth = the registry auth (derived) or the native signature in auth.signature
// (typed-signing C6: the opaque `bytes order` / `bytes sig` became these members; a dirty address word in a leg now reverts the whole mtxSettle at the outer re-encoding)
event UALegSettled(bytes32 indexed ref, bytes32 indexed orderHash, bytes32 indexed from, bytes32 destination,
                   uint256 sold, uint256 received, uint256 dexFee, uint256 refund, uint256 relayerShare, uint256 treasuryShare);
event UAExchangeLegSettled(bytes32 indexed ref, bytes32 indexed orderHash, bytes32 indexed from, bytes32 destination,
                   uint256 sold, uint256 receivedFloor, uint256 surplus, uint256 dexFee, uint256 refund, uint256 limitReceive);
```

The DEX decodes each leg into one internal form with ids as `bytes32` and runs the logic of
[CTR-DEX-0016](#CTR-DEX-0016) and [CTR-DEX-0020](#CTR-DEX-0020) on it; a UA order can match a native one.

| Step | Shape 1 |
|---|---|
| leg kind | `sellToken` SCaaS by the factory at use ([CTR-DEX-0018](#CTR-DEX-0018)), else `UALegNotLedger(sellToken)`; a derived seller needs its ledger on (`registry() ≠ 0`), a native one does not; never a `DexOrder`, never the `DexPuller` (a UA holds no outside token). Every SCaaS leg is shape 1 since the merge (ua-mtx-merge T6): a shape-0 leg on a SCaaS sell token reverts `LegShapeUnknown(0)` |
| pull | `mtxTrade(o, auth, f)` on the sell token, which verifies ([CTR-DEX-0025](#CTR-DEX-0025)) |
| self-trade | over ids: a native order and its padded id are one party (`SelfTrade`) |
| payout | `to = destination == 0 ? from : destination`; a derived `to` is paid by `IUALedger(receiveToken).transferToUA(to, amount)` from the DEX's own balance (`receiveToken` a SCaaS ledger token by the factory at use, else `UAReceiveNotLedger(receiveToken)`), a native one by `_send` (`trySafeTransfer`, W-O) |
| Path B refund | to a derived `from` by `transferToUA` on the sell token |
| fee shares, conservation | unchanged: relayer and treasury are addresses; `transferToUA` lowers the DEX's own `balanceOf` as `safeTransfer` does |
| events | `UALegSettled` / `UAExchangeLegSettled` for a shape-1 leg, so for every SCaaS leg; `LegSettled` / `ExchangeLegSettled` for an outside leg |

- **Gas starvation.** The registry reverts `UAVerifyGas` when less than `cap + cap/63 + margin` is left; `mtxSettle`
  re-raises it as a whole-call revert, exactly as `SigCheckGasStarved` ([CTR-DEX-0008](#CTR-DEX-0008)), so a starved
  submitter never turns a valid UA order into `MatchFailed` and the node never drops it
  ([NODE-DEX-0006](../node/dex-venue.md#NODE-DEX-0006)).
- **Interactions.** The merged `mtxTrade`'s selector and the two retired ones (the address `mtxTrade` and `uaTrade`, which
  a token of an earlier release keeps) are refused in every interaction ([CTR-DEX-0023](#CTR-DEX-0023)): an interaction runs as
  the DEX, which is `o.dex` of every order.
- **Packing by the caps.** A shape-1 leg costs its kind's verify (the registry holds the full cap before each call),
  its leg work (measured below) and its signature calldata; one transaction is bounded by the
  EIP-7825 cap 16,777,216 (Hedera: 15 M), ≈ 0.17 M of settlement base. Every settlement of one `mtxSettle` shares that
  cap, so the node packs settlements by the leg kinds' caps ([accounts.md](accounts.md#CTR-UA-0023)):

| Leg kind | Cap (gas) | Sig calldata | Legs of that kind per transaction (16.78 M) | Hedera (15 M) |
|---|---|---|---|---|
| `mldsa65` (cached key) | 5,950,000 | 3,309 B | 2 | 2 |
| `mldsa44` (cached key) | 4,250,000 | 2,420 B | 3 | 3 |
| `fndsa512` | 2,500,000 | 666 B | 6 | 5 |
| `slhdsa128s` | 1,400,000 | 7,856 B | 10 | 9 |
| `ed25519` | 210,000 | 96 B | ≈ 50 | ≈ 45 |
| `p256`, `webauthn-p256` | 400,000 (the registry's, `DeployBase`; owner 2026-11-10) | ≤ 400 B | ≈ 31 | ≈ 28 |
| classical (`bip340`, `secp256k1`, native) | ≤ 50,000 | ≤ 400 B | > 90 (settlement work bounds it) | > 80 |
| `msig` at `verifyBudget` | up to 12,000,000 | Σ members | 1, plus classical legs | 1 |

A PQ taker against one PQ maker fits everywhere; against two `mldsa65` makers it does not, and the node splits it. A
resting order's second fill verifies nothing ([CTR-DEX-0015](#CTR-DEX-0015) step 4). Status **BUILT** (UA-5b; the shapes per token kind ua-mtx-merge T6): `ISCaaSDex`,
`SCaaSDex` (one internal form, ids as `bytes32`: a shape-0 `TradeOrder` read with its addresses zero-padded, the hash over
the typed fields; a shape other than 0 or 1, or shape 0 on a SCaaS sell token, reverts `LegShapeUnknown(shape)`; "ledger on" is the listing,
`tokenKind == SCaaS` and `IUALedger(token).registry() ≠ 0`; a derived destination is checked by the receive token's own
`transferToUA` at the payout, so an unregistered one fails that settlement as `MatchFailed`); `test/ua/UADex.t.sol`,
`UADexInvariant.t.sol` (conservation with UA handlers, 0 reverts), `UATradeVectors.t.sol`; the P2b suites build their
legs through `test/helpers/DexLegs.sol`. `SCaaSDex`'s runtime size is its `size-baseline/` row (a ratchet; ceiling 131,072 B, [CTR-GOV-0019](../decisions.md#ctr-gov-0019--build-first-on-the-scaas-testnet-at-a-higher-code-size-ceiling-reduce-later)).

Measured before the merge (forge, osaka; one taker × one maker, `mtxSettle` execution gas; SCaaS tokens on both sides):
shape 0 × 0 354,530; shape 1 × 1 with
padded native ids 351,582; a derived taker × a native maker with the real verifiers 386,507 (`p256`), 387,276
(`bip340`), 400,190 (`webauthn-p256`), 404,950 (`schnorr-bn254`), 417,097 (`schnorr-bls12381`), 511,919
(`bls-bn254-minsig`), 535,411 (`bls12381-minsig`), 545,870 (`ed25519`). Two `mldsa65` legs in one settlement:
12,124,252 transaction gas (11,988,900 execution, 8,452 B calldata = 114,352 gas), under 16,777,216; three revert the
whole call with `UAVerifyGas` (17,955,669 needed).

## 5. Fees and governance

<a id="relayer-fee"></a>
<a id="CTR-DEX-0017"></a>**CTR-DEX-0017** — **One fee: the signed `fee` rate, collected and distributed by the DEX in the
same call** (owner). `fee` is the DEX fee rate (ppm, ≤ 1 %) the signer agrees to pay on what it receives, whatever
role the order plays. The DEX charges `dexFee = ceil(receiveFill · fee / 10⁶)` ([CTR-DEX-0011](#CTR-DEX-0011)) — never
more; on `mtxSettle` `receiveFill` is the order's share of what arrived ([the outcome rule](#settle-outcome)) — **once per order per settlement, on its aggregate `receiveFill`** (a taker filled by several makers is charged
once on the total; a sum of per-maker ceilings could exceed the bound its token checks), in the `receiveToken`, deducts
it before paying `destination`, and splits it at once: `relayerShare = floor(dexFee · relayerSharePpm / 10⁶)` to the
relayer that submitted the settlement (`msg.sender`), the rest to `treasury`. There is **no separate relayer fee**: the
relayer is paid from its share. With `relayer = 0`, whoever submits earns the share of **every** fee in the
settlement — a taker that submits its own match is rebated part of the maker's fee, and a pending `mtxSettle` can be
copied from the mempool for the share; clients therefore default `relayer` to the venue node. Role-based pricing (maker
vs taker rates) is the node's intake policy — it does not match an order whose signed `fee` is below its venue's rate
for the role the order would play — not an on-chain setting. Fees never stay in the DEX (`FeeWouldStick` if the split
would leave a remainder there). P2b-1: `FeeWouldStick` is not built — `FeeSplitInvalid` refuses a treasury of 0 or the
DEX at `initialize`/`setFeeSplit`, so no share can stay (conservation backstops; controller ruling, pending the owner).

<a id="CTR-DEX-0011"></a>**CTR-DEX-0011** — **The DEX fee rounds up.** `dexFee = Math.mulDiv(receiveFill, fee, PPM,
Math.Rounding.Ceil)` (non-EVM: `(fill·ppm + PPM − 1) / PPM` on a double-width integer), and the token's
`FeeAboveSigned` bound uses the same ceiling. A floor lets an order split into fills `< PPM/ppm` units (e.g. ≤ 333
units at 0.3 %) pay a fee of 0, and on a private chain with zero gas price splitting costs nothing. The signed `fee`
bounds the **rate**; rounding up adds less than one smallest unit per order and settlement — that is the cap's meaning,
stated in NatSpec. `fee ≤ MAX_FEE_PPM` (1 %) < `PPM` ⇒ `dexFee ≤ receiveFill`, so `receiveFill − dexFee` cannot
underflow; a 1-unit receive pays a fee of 1 (its receiver gets 0) — the price of a dust order. Non-EVM programs round
their per-fill DEX fee the same way (today a floor: Sui `dex.move:250-251`, Aptos `dex.move:247-248`, Solana
`dex.rs:208-210`, GRAM `dex.tolk` `feeFor`). Tests: `fee = 3_000`, receive 333 ⇒ fee 1 (was 0); receive 1 ⇒ fee 1, receiver
0; an exact multiple ⇒ fee as before; one fill of 1 000 vs ten fills of 100 ⇒ the ten fees total ≥ the one; fuzz
`receiveFill`, `fee ≤ MAX_FEE_PPM` ⇒ `dexFee ≤ receiveFill` and `dexFee · PPM ≥ receiveFill · fee`; `dexFee` in
`LegSettled` equals the amount split; each non-EVM family gets the equivalent test (a dust fill pays fee 1). Status
**SPECIFIED** (EVM: with the rebuild; non-EVM: new program versions).

<a id="admin"></a>
<a id="CTR-DEX-0003"></a>**CTR-DEX-0003** — The DEX is on `GovernanceBase` ([CTR-GOV-0001](../decisions.md#ctr-gov-0001--governancebase-on-every-token-kind-and-the-dex)): one `owner`, a UA id (`bytes32`), set at
creation ([CTR-DEX-0024](#CTR-DEX-0024)), with a two-step `transferAdmin(newAdmin, chainUid_)` / `acceptAdmin` and a `renounceAdmin(chainUid_)`
(the DEX's own chain word after the admin check, `ChainUidMismatch`: chain-bound as a token's, [token-wrappers.md](token-wrappers.md#factory),
owner 2026-11-12, Fable recheck-2 P3-1); in
production a Safe, a multisig, or a derived UA (a PQ key, an `msig`) acting through the chain's `GovernanceRouter`
([CTR-GOV-0015](../decisions.md#ctr-gov-0015--no-operator-delay-on-a-governance-holder)). Every governance check and every power reads
`_govSubject()`: the native id of `msg.sender`, or the router's authenticated subject when `msg.sender` is the release's
`GOV_ROUTER`. A native caller that is an EIP-7702 designator is refused at every governance entry (`_caller()` reverts
`CallerDelegated`, owner ruling D2, 2026-10-30): it clears its delegation first. The order
`relayer` binding, the settle submitter and solver interaction targets are not checked for a designator (owner rulings D3 /
D4: open roles and solver-chosen targets, conservation-checked). Holders of bit 11 `LISTING` can do three things: list or delist a market
(`setMarket(base, quote, listed, chainUid_)`, `base ≠ quote`, neither 0, else `BadMarket(base, quote)` (review C6-9), which also records each token's kind, [CTR-DEX-0018](#CTR-DEX-0018); emit
`MarketSet(base, quote, listed)`), list or delist an exchange target or
executor (`setExchangeTarget(target, listed, chainUid_)`; emit `ExchangeTargetSet`), and switch the DEX-wide listed-only mode
(`setListedOnly(on, chainUid_)`, default off; emit `ListedOnlySet`) ([CTR-DEX-0023](#CTR-DEX-0023)). Whether a listing is required at all is
bit 29 `CLOSED_MARKETS`, a capability set at creation ([CTR-DEX-0032](#CTR-DEX-0032)). Holders of bit 12 `FEE_ROUTING` can set the fee split
(`setFeeSplit(relayerSharePpm, treasury, chainUid_)`, `treasury ∉ {0, DEX}` unless the share is 100 %; emit
`FeeSplitSet(relayerSharePpm, treasury)`). `initialize` gives a non-zero owner both bits; a handover needs `revokeRole` for
the old owner, and a new holder of either bit waits `grantDelay` (two calls, CTR-GOV-0004). They change who receives fees and in
what proportion, **never the amount**: the amount comes only from the signed `fee`. No access to funds, no upgrade, no
sweep (strays: [CTR-DEX-0020](#CTR-DEX-0020)'s sweep rule, `SCaaSDex.rescue` and `DexPuller.rescue` to the immutable `rescueTo`, by anyone, [CTR-DEX-0022](#CTR-DEX-0022)), no global pause (on a DEX with closed markets, [CTR-DEX-0032](#CTR-DEX-0032), delisting a market stops that pair on `mtxSettle` and the hybrids, and the exchange path checks only that each token is known, [CTR-DEX-0020](#CTR-DEX-0020), so an exchange-only pair keeps working: review C6-6; with open markets, the default, a delisting stops nothing). No
governance entry has an `mtx*` or `ua*` twin on the DEX: a gas-less owner signs through the router. No timelock on a use of a
power: there is nothing to wait for — no signed order can be charged more than it signed. Status: **BUILT** on branch `governance` (T3 `7825361b`: bits, guard, `supportsInterface`; T7 `c2525e28`:
`grantDelay`; T10b `ac29de05`: owner and holders as UA ids; T11 `ea9f4e9d`: the router's DEX ops).

<a id="dex-governance-module"></a>**The four powers: chain word and module** (owner 2026-11-13, O6 and O8; SPECIFIED, round
3zb + 3zc, branch `burner-wrap-caps`; UNAUDITED). Each of the four power entries takes a trailing
`bytes32 chainUid_`, the DEX's own word ([CTR-GOV-0028](../decisions.md#CTR-GOV-0028)'s Change): a caller without the bit keeps
its refusal by name (`MissingRole`, `FeatureNotSet`), a holder with another word gets `ChainUidMismatch` before any write and
before a `LIMITED` grant is debited (`_power(bit, chainUid_)` = `GovernanceUse.use(bit, _holderOnChain(bit, chainUid_), 0)`).
The router ops `mtxSetMarket`, `mtxSetExchangeTarget`, `mtxSetListedOnly`, `mtxSetFeeSplit` sign `bytes32 chainUid` as the last
op field and forward it. The four bodies and `_power` run in `SCaaSDexGovernanceModule` by DELEGATECALL
([CTR-TOK-0030](../decisions.md#ctr-tok-0030--body-modules-every-body-but-the-erc-20-core-runs-in-a-delegatecall-module-of-its-kind)'s Change, by the owner's word, not by the size gate); the DEX keeps one explicit stub
per entry (`_forward()`: the transient guard's check, the DELEGATECALL, the revert and return data verbatim), so the ABI,
the selectors the router calls, the events' emitter (the DEX) and the storage (`scaas.dex`, `scaas.governance`, at the DEX's
slots) are unchanged by the move; the module inherits `SCaaSDexCore` for `_pair`, `_setFeeSplit` and `_classify` (one
definition for both sides) and refuses a direct call (`NotDelegated`). What stays in the main contract: the views
(`marketListed`, `listedOnly`, …), `initialize` (its `FeeSplitSet`), `rescue`. The module's 26 entries:

| Group | Entries |
|---|---|
| governance views | `GOV_ROUTER`, `features`, `lockedFeatures`, `admin`, `pendingAdmin`, `hasRole`, `validBits`, `holderCount`, `grantDelay`, `lastProposedAt`, `pendingGrant`, `grantOf`, `bitLabel` |
| governance writes | `grantRole`, `setGrant`, `cancelGrant`, `revokeRole`, `renounceRole`, `disableFeature`, `transferAdmin`, `acceptAdmin`, `renounceAdmin` |
| the powers (build 3zb + 3zc) | `setMarket(address base, address quote, bool listed, bytes32 chainUid_)`, `setExchangeTarget(address target, bool listed, bytes32 chainUid_)`, `setListedOnly(bool on, bytes32 chainUid_)` (bit 11); `setFeeSplit(uint32 relayerSharePpm, address treasury, bytes32 chainUid_)` (bit 12) |

The module's own `moduleGroup()` and `factory()` are not forwarded entries.

<a id="CTR-DEX-0032"></a>**CTR-DEX-0032** — **Markets are open by default; bit 29 `CLOSED_MARKETS` closes them** (owner 2026-11-12,
[decisions](../decisions.md#ctr-dex-0032--markets-open-by-default-bit-29-closed_markets-closes-them)). Off, the default: `mtxSettle` and the
hybrids settle any pair, listed or not, and the exchange path takes any token. On: today's rule, a listed pair only
(`MarketNotListed`) and known tokens only on the exchange path (`TokenNotKnown`). `setMarket` stays: it lists a pair for
the views (`marketListed`, `tokenKnown`, `tokenKind`) and, on a closed DEX, for trading. The bit is a capability of the
DEX (no holder) in `DexConfig.features` at creation, lockable by `DexConfig.lockedFeatures`; it is never switched on after
creation (bit 29 is not one of `enableFeature`'s bits, and the DEX has no `enableFeature`); the admin's
`disableFeature(29, chainUid_)` opens a closed DEX for good, refused when the bit is locked (`FeatureLocked(29)`), and by
the DEX's chain word ([CTR-GOV-0028](../decisions.md#CTR-GOV-0028): a native admin's direct call made for a sibling with the same
chain id is void, `ChainUidMismatch`; every governance admin entry of the DEX carries the word). The exchange path is
open by default too: `DexConfig.listedOnly` is false in every script and example, and `setListedOnly` stays for an
operator who wants it ([CTR-DEX-0023](#CTR-DEX-0023)). The kind of every token is the factory's at use
([CTR-DEX-0018](#CTR-DEX-0018)), so an unlisted pair needs no record. Self-trade, the relayer binding and every other check are
unchanged. A closed DEX created with `admin` 0 can never trade (no `LISTING` holder, no admin to `disableFeature(29)`):
every settle and hybrid is `MarketNotListed`, every exchange `TokenNotKnown`, for good; it harms only its creator, who chose
the config (Fable fix2 N-4, noted, not refused). With open markets the guard against a token that credits less than it was told to move (fee-on-transfer,
rebasing) is conservation (`ConservationBroken`, or a payout that cannot be made) and, on the exchange path, the
recipient's delta ([CTR-DEX-0021](#CTR-DEX-0021)), and on the book path [the outcome rule](#settle-outcome): fail closed. Status **BUILT** (branch `ua-mtx-fix2-dex`, UNAUDITED); tests `test/v2/DexMarkets.t.sol`.

<a id="CTR-DEX-0024"></a>**CTR-DEX-0024** — **`OpenFactory.createDex(version, initArgs, salt)` makes an `SCaaSDex` clone; `owner` is set by
`initialize`; the `DexPuller` is deployed by `initialize`; `isDex(addr)` is advisory: tokens never consult it** (owner).

```solidity
struct DexConfig { bytes32 owner; uint32 relayerSharePpm; address treasury; bool listedOnly; uint64 grantDelay; address rescueTo;
    uint256 features; uint256 lockedFeatures; } // features: bit 29 CLOSED_MARKETS or 0 (CTR-DEX-0032); 11 and 12 always set
function createDex(uint64 version, bytes calldata initArgs, bytes32 salt) external returns (address); // initArgs = abi.encode(DexConfig)
// event DexCreated(address indexed dex, bytes32 indexed creatorId, uint64 version, address implementation, bytes32 owner)
// owner: a UA id (a native account: its address padded to 32 bytes; CTR-GOV-0001 Change, owner 2026-11-04)
```

- **Clone.** `CREATE3` of an EIP-1167 clone with its `ChainEnv` appended to its code and `initialize(creatorId, version, initArgs)` in the same call, as for tokens
  ([CTR-TOK-0025](token-wrappers.md#CTR-TOK-0025)); the implementation locks its own `initialize`. `initialize` writes the owner
  and gives it `LISTING` and `FEE_ROUTING`; it moves by `transferAdmin` ([CTR-DEX-0003](#CTR-DEX-0003)); `grantDelay` (≤ 30
  days) and `rescueTo` are immutable after it; the `DexPuller` is deployed by `initialize` with `rescueTo`; the EIP-712 `verifyingContract` is the clone.
- **Registry.** The factory keeps `isDex(addr)` and `dexVersionOf(addr)` (`versionOf` is the token one), both read from
  the DEX's record in the factory index (class 2, kind 0, [CTR-TOK-0027](token-wrappers.md#CTR-TOK-0027)). Clients and
  the node use them with the implementation version to warn about or refuse an unlisted `dex`; tokens do not consult them.
  The DEX's chain values come from its clone's code (`chainEnv()`, `SMART_KEY_ACCOUNT_IMPL()`, `GOV_ROUTER()`), its
  release takes `(factory_, implArgs)` only ([CTR-TOK-0029](token-wrappers.md#CTR-TOK-0029); BUILT, T71–T72).

**Transitional (BUILT, P2b-1; 5g-Z2).** Built: `publishDexEnv(envVersion, Env)` and
`deployDexImplementation(version, envVersion, initcode, implArgs, chainUid_)` (registrar; the word chain-bound, [token-wrappers.md](token-wrappers.md#factory); the factory deploys the release on the
DEX env it names — the `SmartKeyAccount` implementation, `hedera`, the linked `TradeLib` by code hash; the factory and
`chainUid` reach the clone through its appended `ChainEnv` since T71 — as for tokens, [CTR-TOK-0003](token-wrappers.md#release-env); append-only; the release answers `factory()` and
`chainUid()`; usable after the notice period: `DexVersionNotYetUsable`), `dexReleaseOf`, `dexImplementationOf`,
`latestDexVersion`, `createDex`, `isDex`, `dexVersionOf`, `DexImplementationDeployed` (env version and hash, init-code
and code hashes), `DexCreated` (controller ruling, pending the owner); the scripts deploy the implementation
(`dex_implementation`), no clone. The constructor is `(uint16 envVersion, Env env, bytes implArgs)`.
`deprecateDex(version, chainUid_, reason)` (registrar, chain-bound as [token-wrappers.md](token-wrappers.md#factory) says, immediate, `DexImplementationDeprecated`) makes `createDex` refuse that version
(`DexVersionDeprecated`); DEXes already made keep working (owner 2026-10-20, plan 5g-Z1; `isDexDeprecated`).

## 6. Outside-token legs

<a id="CTR-DEX-0018"></a>**CTR-DEX-0018** — **A leg in a token that is not a SCaaS token is the same `TradeOrder`, checked
by the DEX** (a contract SCaaS does not control cannot verify it):

| Item | Rule |
|---|---|
| Classification | read **at use**, on every path (settle, exchange, hybrid, the ledger rule of a derived party, liquidity; fix2-dex 2026-11-12: a pair never passed to `setMarket` has no record, [CTR-DEX-0032](#CTR-DEX-0032); was a snapshot at `setMarket`): **SCaaS** iff the chain's `OpenFactory` reports it made the token from a registered release (`versionOf`, version ≠ 0, as [CTR-TND-0007](tender.md#CTR-TND-0007)), else **outside**; one factory read per decision. **The DEX never reads a release's deprecation** (owner 2026-11-12, [decisions](../decisions.md#ctr-dex-0018--outside-token-legs-the-same-order-checked-by-the-dex)): a SCaaS token's leg is trusted to the token's own verify (`mtxTrade`, `mtxLiquidityPull` verify `h` themselves), deprecated or not; deprecation is the factory's concern (new tokens of that release). `setMarket` still records the kind, for the `tokenKind` view only. Never taken from the leg: a submitter-chosen kind could send a fallback-only "token" down the `mtxTrade` path |
| Signed struct | the same `TradeOrder`, signed in the **DEX's** domain `("SCaaS Dex","1", chainId, DEX, chain_uid)` as `DexOrder(address sellToken,TradeOrder order)TradeOrder(…)`; `o.dex == address(this)` is required (the domain already binds the DEX; a different `dex` field would be a second, conflicting truth) |
| Fill state | on the DEX: `pulled[h]` and `minNonce[from][batch]`, `h` = the `DexOrder` digest |
| Checks | the full [CTR-DEX-0015](#CTR-DEX-0015) list, enforced by the DEX: relayer binding, expiry, nonce, flags, zero amounts, `minFill ≤ amount`, fee cap, signature (`SigCheck.isValid` with the ERC-1271 cap, [CTR-DEX-0008](#CTR-DEX-0008)), `p < amount`, `sellFill > 0`, overfill, the signer's minimum fill, price, fee bound |
| Flags | `IOC` allowed; **`ESCROW` refused** (`BadFlags`) — the fill is already pulled exactly into the DEX |
| Pull | `DexPuller.pull(token, from, sellFill)` = `safeTransferFrom(from, DEX, sellFill)` under the party's allowance to the **puller**, never to the DEX ([CTR-DEX-0022](#CTR-DEX-0022)); an EOA may approve a contract on a token SCaaS does not control |
| Cancel | `mtxCancelOrders(DexOrder[] orders, bytes[] sigs)` (`CancelDexOrder(DexOrder order)` in the DEX domain, nested since typed-signing C6; closed or bad-signature items skipped, no revert of the batch) and `mtxInvalidateNonces(from, batch, newMin, sig)` (`InvalidateNonces(address from,uint256 batch,uint256 minNonce)` in the DEX domain) |
| Backstop | conservation ([CTR-DEX-0016](#CTR-DEX-0016)); on the exchange path (an exchange leg, a hybrid's taker) also **the recipient's delta** (owner 2026-11-12, closes review C6-4): the DEX reads the recipient's balance of the receive token before and after its payout (`balanceOf`, or `balanceOfUA` of a derived id; an outside receive token only: a SCaaS token moves exactly, [the outcome rule](#settle-outcome)) and requires a rise of at least `receiveFill − dexFee` (a hybrid's taker: its signed floor), else `InsufficientOutput(receiveToken)`; a receive-only outside token with a transfer fee therefore fails closed unless the surplus covers its fee. A book payout (`mtxSettle`, a hybrid's makers): [the outcome rule](#settle-outcome) |
| Parties | native only: a UA holds no outside token ([CTR-UA-0027](accounts.md#CTR-UA-0027)); a shape-1 leg in an outside token reverts `UALegNotLedger` ([CTR-DEX-0026](#CTR-DEX-0026)) |
| Transitional (BUILT, P2b-2) | on the DEX: `dexOrderDigest(sellToken, o)`, `cancelOrderDigest`, `invalidateNoncesDigest`, `pulled`, `minNonce`, `puller()`; `TradeLib`'s checks on the DEX's own `scaas.trade` state, the leg's token as the sell token (`SelfOrder` if `from` is it); `BadSignature(digest)`, `LengthMismatch`; payouts by `SafeERC20`; no `checkOrder`: the [section 10](#10-intake-reads-and-invariants) reads are the intake (controller ruling, pending the owner); limitation: no HIP-632 branch on DEX signatures, so a Hedera ED25519 account cannot sign a `DexOrder` or a DEX cancel |

## 7. Exchange settlement

<a id="exchange"></a>
<a id="CTR-DEX-0020"></a>**CTR-DEX-0020** — **`mtxExchange` executes `TradeOrder`s against outside liquidity — AMM pools,
multi-hop routes, cycles — instead of `makers[]`; the same order, no new signature** (owner). Beside `mtxSettle`:

```solidity
struct ExchangeLeg  { address sellToken; uint8 shape; TradeOrder order; UATradeOrder uaOrder; bytes sig; UASig auth; uint256 sellFill; uint256 receiveFill; } // receiveFill = floor; tagged (CTR-DEX-0026; explicit members since typed-signing C6)
struct Interaction  { address target; bytes data; }                       // no value: the DEX holds no native coin
struct ExchangePlan { bytes32 ref; ExchangeLeg[] legs; address[] extraTokens; } // extraTokens: intermediate hop tokens
function mtxExchange(ExchangePlan calldata p, Interaction[] calldata interactions) external nonReentrant;  // (a) DEX calls
function mtxExchangeVia(ExchangePlan calldata p, address executor, bytes calldata data) external nonReentrant; // (b) executor
interface IExchangeExecutor { function exchangeCallback(bytes32 ref, address[] calldata tokensOut, uint256[] calldata
    amountsOut, address[] calldata tokensIn, uint256[] calldata amountsIn, bytes calldata data) external; }
```

A plan is atomic (no `try`: one plan is one route). Steps: (1) **check** each leg — `relayer` 0 or `msg.sender`
(`WrongRelayer`); on a DEX with closed markets ([CTR-DEX-0032](#CTR-DEX-0032)) `sellToken` and `o.receiveToken` both
**known** (a side of a listed market, `TokenNotKnown`), with open markets, the default, any token; distinct `from`s (`SelfTrade`); price `sellFill · receiveAmount ≤ receiveFill · amount`
(`PriceLimit`); the minimum fill of [CTR-DEX-0014](#CTR-DEX-0014) (`BelowMinFill`); `dexFee = ceil(receiveFill · fee / 10⁶)`
on the floor ([CTR-DEX-0011](#CTR-DEX-0011)); (2) **snapshot** the DEX's balance of every leg token and `extraTokens`;
(3) **pull** each leg as in `mtxSettle` (SCaaS: `mtxTrade` with the floor figures, Path A or B; outside: the puller,
[CTR-DEX-0022](#CTR-DEX-0022)); (4) **execute** — (a) each interaction under [CTR-DEX-0023](#CTR-DEX-0023), then
`target.call(data)`, a failure reverts `InteractionFailed(index, target, reason)` with at most 256 bytes of the target's
revert data and no return data is copied on success ([CTR-DEX-0028](#CTR-DEX-0028); it replaces the earlier "reverts with its
data", which let a hostile target forge a starvation error); (b) `transfer` the pulled sell tokens to `executor` and call
`exchangeCallback` with, per receive token, the minimum it must send back (Σ floors); the executor may do anything
(pool callbacks, flash swaps, its own inventory) and pays the DEX before returning; (5) distribute the surplus
([CTR-DEX-0021](#CTR-DEX-0021)), pay each `destination` `receiveFill − dexFee + share`, split each fee per
[CTR-DEX-0017](#CTR-DEX-0017) (relayer share to `msg.sender`), refund Path B remainders; (6) **conservation** over every
snapshotted token (`ConservationBroken`) and per leg `ExchangeLegSettled(ref, orderHash, from, destination, sold,
receivedFloor, surplus, dexFee, refund, limitReceive)`, `limitReceive = ceil(sellFill · receiveAmount / amount)`, so a
client checks what the signer got against what it signed without trusting the submitter. **The DEX holds nothing
between calls (sweep rule)** (controller proposal, review W-Q, 2026-10-19; owner may override): a balance that reaches
the DEX outside a running settlement or plan (a mistaken transfer, a fee an interaction earns, such as `mtxWrap`'s
submitter fee minted to the DEX) belongs to nobody: the plan tokens' end balances must equal their snapshots, so a
plan cannot take it in those tokens, but an interaction may move any other token the DEX holds, so the next
exchange-path submitter can sweep it. Clients and the node never send tokens to a DEX; no on-chain accounting is kept.
The liquidity path ([CTR-DEX-0030](#CTR-DEX-0030)) is one such plan too: its tokens need no listing and conservation covers
only the plan's named tokens. **`SCaaSDex.rescue(token)`** (fix2 2026-11-12, Fable review D P3-5, the owner's call; was a
documented limit): anyone sends the DEX's whole balance of an ERC-20 `token` to the puller's immutable `rescueTo`
(`DexConfig.rescueTo`; 0 = the constant dev address `SCAAS_DEV_RESCUE`, a `RescueVault`, [CTR-GOV-0025](../decisions.md#CTR-GOV-0025)), `IRescuable.Rescued`, the puller's rule ([CTR-DEX-0022](#CTR-DEX-0022)),
under the DEX's entry guard (`nonReentrant`), so nothing inside a running settlement or plan reaches it. Anyone may
send a stray there; until then the sweep above stands (the rescue and a submitter's plan race). Tests
`test_dexRescueWholeBalance`, `test_dexRescueNotReentrant` (`test/governance/GovRescue.t.sol`). Status **BUILT** (branch
`ua-mtx-fix2-contracts`).
Not to be confused with
`ExchangeOffer.exchange` ([CTR-AS-0013](asset-suite.md#CTR-AS-0013)), another contract. EVM only. Status **BUILT** (P2c; Transitional after [CTR-DEX-0023](#CTR-DEX-0023)). Independent plans can share one transaction
([CTR-DEX-0028](#CTR-DEX-0028)), and a taker can take the book and a route in one call ([CTR-DEX-0027](#CTR-DEX-0027)).

<a id="CTR-DEX-0021"></a>**CTR-DEX-0021** — **The surplus goes to the signers, on chain** (owner). After step 4, for each
receive token `T`: `excess_T = balance_T − snapshot_T − Σ receiveFill(legs receiving T) − Σ refund(Path B legs
selling T)`; `< 0` ⇒ `InsufficientOutput(T)`; otherwise leg `i` receiving `T` gets `floor(excess_T · receiveFill_i /
Σ receiveFill)`, the last such leg also the rounding remainder. Any other snapshotted token (sold only, intermediate)
must end at its snapshot plus the refunds still to pay, else `ConservationBroken` — a leftover is a route bug, not
something to assign. The surplus carries no DEX fee; with (b) everything the executor sends is distributed the same
way. What the contract cannot see is a swap whose recipient was set outside the DEX: that part is the submitter's
policy ([NODE-DEX-0018](../node/dex-venue.md#NODE-DEX-0018)), measurable through `ExchangeLegSettled`. A **receive-only** outside token with a transfer fee, which conservation cannot see (the fee comes out of the recipient's side), is caught at the payout (owner 2026-11-12, closes review C6-4): each leg's recipient balance of its receive token must rise by at least `receiveFill − dexFee` (measured by `balanceOf`, or `balanceOfUA` for a derived id), else `InsufficientOutput(receiveToken)`; the surplus may absorb the token's fee. A sell token is checked at the pull (`ConservationBroken`).

<a id="puller"></a>
<a id="CTR-DEX-0022"></a>**CTR-DEX-0022** — **`DexPuller`: the DEX holds no user allowance.** An immutable contract deployed
by the DEX's `initialize`, `pull(token, from, amount)` callable only by the DEX (`safeTransferFrom(from, dex, amount)`).
Holders of an **outside** token approve the puller, never the DEX; the DEX calls `pull` only after its own checks of the
`DexOrder`, for `mtxSettle` and the exchange path alike. Why: an interaction runs as the DEX, so any allowance the DEX
held could be spent by `outsideToken.transferFrom(victim, attacker, x)`. SCaaS tokens need no allowance at all.
`DexPuller.rescue(token)`, callable by anyone, sends the puller's whole balance of `token` to its immutable `rescueTo`
(`DexConfig.rescueTo`; 0 = the constant dev address `SCAAS_DEV_RESCUE`, a `RescueVault`, [CTR-GOV-0025](../decisions.md#CTR-GOV-0025); never `UA_POOL`, `SHIELD_POOL`, the DEX or the puller, `RescueConfigInvalid` at `initialize`); it calls only `balanceOf` and `transfer`, so no allowance is spent
([CTR-GOV-0006](../decisions.md#ctr-gov-0006--rescue-to-an-immutable-rescueto); BUILT on branch `governance`, T10 `dc9bfde0`). `SCaaSDex.rescue(token)` applies the same rule to a stray at the DEX ([CTR-DEX-0020](#CTR-DEX-0020); fix2 2026-11-12).
Change (2026-11-10, [CTR-DEX-0030](#CTR-DEX-0030)): the puller also pulls a given ERC-721 position by its unchanged `pull(manager, from, id)` (ERC-721 `transferFrom` shares ERC-20's selector); the DEX then checks `ownerOf(id) == DEX`, so the selector's double meaning decides nothing. BUILT.

<a id="CTR-DEX-0023"></a>**CTR-DEX-0023** — **What an interaction may call; listed targets** (owner). (a) refuses an
interaction unless `target ∉ {DEX, puller}` (`ForbiddenTarget`), `data.length ≥ 4` and `bytes4(data) ∉
{mtxTrade.selector, restorePulled(TradeOrder,uint256).selector, restorePulled(UATradeOrder,uint256).selector}` and not
the two retired trade entries a token of an earlier release keeps (the address `mtxTrade(TradeOrder,bytes,TradeFill)`
`0xfe49c984` and `uaTrade` `0x6a4e2056`; ua-mtx-merge T6, [CTR-DEX-0026](#CTR-DEX-0026)) for **every** target (`ForbiddenSelector`; else an interaction could pull a victim's resting order
that names this DEX with an invented `receiveFill` and move the same amount out, and conservation would balance; and `restorePulled` would lower the fill state of a leg pulled in the same transaction, [CTR-DEX-0027](#CTR-DEX-0027)), and,
when any leg sets `LISTED_POOLS` **or** the DEX's listed-only mode (`LISTING`) is on, `exchangeTarget[target]`
(`TargetNotListed`). (b) needs no blocklist — an executor that re-enters hits `nonReentrant`, calls `mtxTrade` is not
`o.dex`, calls the puller is not the DEX — and the same listing condition applies to `executor`. Default: any target
(owner). Interactions may `approve` routers (both are contracts, [CTR-TOK-0001](token-wrappers.md#CTR-TOK-0001)); a
residual allowance moves nothing, because between calls the DEX holds no user funds. Grief (a target that reverts or
burns gas) fails only its own plan.
**Transitional (BUILT, P2c).** `SCaaSDex`: `mtxExchange`, `mtxExchangeVia`, `IExchangeExecutor`, `setExchangeTarget`, `setListedOnly`, `exchangeTarget`, `tokenKnown` (a side of at least one listed market, counted per market; a delisted token is unknown, its recorded kind stays); `NoLegs`, `TokenNotKnown`, `ForbiddenTarget`, `ForbiddenSelector(target, selector)` (`bytes4(data)`, zero-padded: 0 for empty `data`), `TargetNotListed`, `InsufficientOutput`. Path A bounds are checked at the pull by the token (by `TradeLib` on the DEX for an outside leg), Path B bounds by the DEX, as in `mtxSettle`; after the pulls each sell token's balance must have risen by exactly what was pulled (`ConservationBroken`: a fee-on-transfer or rebasing sell token fails before any interaction); a sold-only or intermediate leftover fails the final conservation check; every allowance an `approve` interaction granted is set back to 0 after the last interaction, by a gas-capped call that drops the token's revert data (W-O, as every other token call of the DEX; DEX round final fix); `increaseAllowance` and Permit2 `approve` are refused as `ForbiddenSelector` too (controller ruling, pending the owner); other allowance-raising calls (e.g. `increaseApproval`) are neither refused nor reset, so a holder of `LISTING` lists only targets whose flows do not need them, and conservation still bounds a call; under the listing condition a token an interaction calls (`approve`, `transfer`) is a target and must be listed too; `receivedFloor` is the gross floor (controller ruling, pending the owner). The fork test with real Uniswap bytecode is built, opt-in ([CTR-DEX-0029](#CTR-DEX-0029)).
Change (2026-11-10, [CTR-DEX-0030](#CTR-DEX-0030)): `mtxLiquidityPull` (`0x85fdfd38`) and ERC-721 `setApprovalForAll` (`0xa22cb465`) are refused in **every** interaction of every DEX entry (the shared `_interact`, `SCaaSDexCore`); `mtxLiquidity`'s own loop also refuses an `approve` aimed at the position manager. The DEX holds no key and implements no ERC-1271, so no signature-based grant (`permit`, `permitForAll`, Permit2 `permit`) can succeed for it (an invariant of the build, pinned by a test). BUILT.

<a id="hybrid"></a>
<a id="CTR-DEX-0027"></a>**CTR-DEX-0027** — **`mtxHybrid` / `mtxHybridVia`: one listed-market taker against the book's makers at
their own prices and the rest of its sell routed outside, in one atomic call; the taker's unsold remainder is refunded
and its capacity restored** (owner 2026-10-29, research note `research/dex-matching-modes.md` §8.1; refund and
capacity, owner 2026-10-30). A hybrid is matching mode 3: it takes the book first and sends only what the book cannot
absorb to an AMM route, so an IOC or FOK taker is pulled once and a resting order is never settled in two transactions.

```solidity
struct HybridPlan {
    bytes32 ref;            // the submitter's, echoed in events only
    Leg taker;              // sells A (= taker.sellToken), receives B (= its order's receiveToken); fill = Σ maker receive + outsideSell
    Leg[] makers;           // each sells B, receives A; fill = the maker's sellFill; may be empty
    uint256 outsideSell;    // A sent to the route; may be 0 (then the book alone: use mtxSettle, which is cheaper)
    uint256 outsideFloor;   // B the route must return at least
    address[] extraTokens;  // intermediate hop tokens that pass through the DEX (snapshotted; must end at the snapshot)
}
function mtxHybrid(HybridPlan calldata p, Interaction[] calldata interactions) external nonReentrant;        // (a) DEX calls
function mtxHybridVia(HybridPlan calldata p, address executor, bytes calldata data) external nonReentrant;   // (b) executor
```

`Leg`, `Interaction` and `IExchangeExecutor` are the existing types ([CTR-DEX-0016](#CTR-DEX-0016), [-20](#CTR-DEX-0020),
[-26](#CTR-DEX-0026)); shape 0 and shape 1 legs, SCaaS Path A / Path B and outside-token (`DexOrder`) legs all work as in
`mtxSettle`. **No new signed struct** (owner 2026-10-29: no extra signature): plans are submitter-built over the signed
`TradeOrder` / `UATradeOrder` / `DexOrder`; `trade_kat.json` and `uatrade_kat.json` do not move. Steps, in order:

1. **Check.** `A = taker.sellToken`, `B = taker.receiveToken`; `A ≠ B` (`TokenMismatch`) and, on a DEX with closed
   markets ([CTR-DEX-0032](#CTR-DEX-0032)), the pair listed (`MarketNotListed`). Each maker sells B and receives A (`TokenMismatch`); no maker's `from` equals the taker's
   (`SelfTrade`; makers may share a signer, as in `mtxSettle`); no order hash twice (`DuplicateOrder`); each maker's
   receive is `⌈fill · receiveAmount / amount⌉` at its own signed price, with the relayer binding (`WrongRelayer`), `dex`
   (`DexMismatch`), Path B checks on the matched part and its fee `⌈receive · fee / 10⁶⌉`. The taker: `taker.fill ==
   Σ maker receive + outsideSell` (`FillMismatch(expected, got)`); its floor is `Σ maker sold + outsideFloor` and its
   fee is charged **once on that floor**. Pool listing (`LISTED_POOLS`, [CTR-DEX-0023](#CTR-DEX-0023)) is read from the
   **taker's** order or the DEX's `listedOnly` only: the route cannot change what a maker gets.
2. **Snapshot** the DEX's balance of A, B and each `extraTokens`.
3. **Pull** the taker and every maker exactly as `mtxSettle`; the token checks the Path A bounds (for the taker its
   price limit over `Σ maker sold + outsideFloor`, its `minFill`, its fee bound); each pulled token's balance must have
   risen by exactly what was pulled (`ConservationBroken`).
4. **Route.** (a) each interaction under [CTR-DEX-0023](#CTR-DEX-0023), a failure reverting `InteractionFailed`
   ([CTR-DEX-0028](#CTR-DEX-0028)), `approve` allowances reset to 0 after the last one; (b) `transfer` `outsideSell` of A to
   `executor` (listed when pool listing is on) and call `exchangeCallback`.
5. **Outside output, then the taker's unsold remainder, in this order.** (i) `out = bal(B) − snap(B) − Σ maker sold −
   Σ Path B refunds in B`; `out < outsideFloor` ⇒ `InsufficientOutput(B)`. (ii) `leftover = bal(A) − (snap(A) + Σ maker
   receive + the taker's Path B remainder)`; `bal(A)` below that base, or `leftover > outsideSell` (the route cannot hand
   back more of A than it was given), ⇒ `ConservationBroken(A)`. (iii) With `leftover > 0` the taker's sold part `sold =
   taker.fill − leftover` must still satisfy **its own signed order**, else the whole hybrid reverts: `sold > 0`
   (`ZeroFill`), `sold ≥ minFill` (`BelowMinFill`; the remainder clause cannot apply because `sold < taker.fill ≤
   amount − pulled`, so a fill-or-kill taker can never be refunded), `sold · receiveAmount ≤ (floor + surplus) · amount`
   (`PriceLimit`; `floor` the taker's receive, lowered by hybrid (b)'s shortfall of an outside B, and `surplus` B's excess,
   which the taker is sent too (Fable fix2 F-3: without the surplus a 1-unit leftover refused a taker its
   measured payout would satisfy); implied by the token's check at the pull when nothing was lowered, asserted in one
   internal function `_takerSoldCheck`; the measured payout is then held to the signed floor of `sold`). The errors carry the taker's order hash. There is no partial-refund path. (iv) Each maker's
   `minFill` and limit were checked at its pull on its exact fill; **the leftover never reaches a maker**.
6. **Pay.** Makers as `mtxSettle` (`recv − dexFee` to the destination, fee split, Path B refund, `LegSettled` /
   `UALegSettled`). The taker receives `floor − dexFee + (out − outsideFloor)`: **all output above `outsideFloor` goes to
   the taker** (B has one receiver, so [CTR-DEX-0021](#CTR-DEX-0021) gives it the whole excess), the surplus carries no fee;
   the leftover of A goes back to the taker's `from`, fee-free (for a SCaaS taker that is not IOC, by the token's
   `restorePulled` in step 7, not by the DEX). The taker's event is the existing `ExchangeLegSettled` /
   `UAExchangeLegSettled` with `sold = taker.fill − leftover`, `receivedFloor = Σ maker sold + outsideFloor`, `surplus =
   out − outsideFloor`, `refund` = what the DEX paid back (the leftover included, except a SCaaS taker's restored
   leftover, which the token's `PullRestored(h, amount)` reports), `limitReceive = ⌈sold · receiveAmount / amount⌉`: no new event,
   the makers' `LegSettled` / `UALegSettled` are read by the watcher and indexer today; the taker's `ExchangeLegSettled`
   / `UAExchangeLegSettled` come with P7 / the `OrderRouter` ([NODE-DEX-0004](../node/dex-venue.md#NODE-DEX-0004),
   SPECIFIED). The relayer
   share of every fee goes to `msg.sender` ([CTR-DEX-0017](#CTR-DEX-0017)).
7. **Restore capacity** (owner 2026-10-30, follow-up: the refunded part is fillable again under the same signed order).
   After paying the taker the DEX calls the sell token's `restorePulled(UATradeOrder o, uint256 amount)` (on the DEX's
   own state, with the DEX's own refund, for an outside-token taker; skipped for an IOC taker, which stays closed and
   is refunded by the DEX, and Path B is always IOC). The token requires `msg.sender == o.dex` (`NotDex`) and `amount ≤`
   the amount this DEX pulled for the order hash **in this transaction** (a transient EIP-1153 counter that `TradeLib`
   bumps on every pull, `RestoreExceedsPull(h)`), then lowers `pulled[h]` and the counter alike, **moves `amount` from
   `o.dex` back to `o.from`** (the restore is the refund) and emits `PullRestored(h, amount)`.
   Change (2026-11-11, Fable review B P2-1; controller call under the owner's leave; status: BUILT on branch
   `ua-mtx-fix-contracts`, UNAUDITED): until now the restore moved no token and the DEX paid the leftover itself; a
   hostile `o.dex` could loop pull, restore, pull in one transaction and take more than the signed `amount`
   ([CTR-DEX-0019](#CTR-DEX-0019)). Capacity and tokens now move together, and `SCaaSDex` no longer pays a SCaaS taker's
   restored leftover (test `test_restorePulled_hostileLoopBounded`). A cancel clears the counter (even a no-op cancel), so a cancel in the same transaction can never be undone.
   A remainder below `minFill` stays closable by the remainder clause ([CTR-DEX-0014](#CTR-DEX-0014)). **Both `restorePulled`
   selectors are `ForbiddenSelector` in every interaction** (`0x58c18f87` for the `TradeOrder` form, `0x8c4a5df6` for the
   `UATradeOrder` form; controller security ruling at the T4 review, the same reason as `mtxTrade` in
   [CTR-DEX-0023](#CTR-DEX-0023)): an interaction runs as the DEX, which is `o.dex`, so a submitter's interaction could
   otherwise lower `pulled[h]` of a leg pulled in the same transaction and over-sell it. A wrapper (the `o.dex` of an
   underlying order) has no code path that calls `restorePulled`. Without the restore a refunded part would stay counted
   in `pulled[h]` and a submitter could close a resting taker's order after selling only its `minFill`.
8. **Conservation** over every snapshotted token (`ConservationBroken`).

A hybrid is one plan: no `try`, any failure reverts the transaction, starvation errors included (nothing to isolate).
A maker that cancels or empties its balance between the node's simulation and inclusion reverts the whole plan at the
relayer's gas; the revert names the order and the node drops it ([NODE-DEX-0002](../node/dex-venue.md#NODE-DEX-0002)).
New errors and events: none beyond [CTR-DEX-0028](#CTR-DEX-0028)'s `InteractionFailed` and the token's `RestoreExceedsPull`
and `PullRestored`; the refund checks reuse `ZeroFill`, `BelowMinFill`, `PriceLimit`, `ConservationBroken`.

**Rules the entries follow unchanged.** *EIP-7702* (owner rulings D1–D5, 2026-10-30,
[CTR-UA-0024](accounts.md#CTR-UA-0024)): no new guard on any new entry; a designator signs with its own key only, the
submitter and the order `relayer` are open roles compared without a designator check, interaction targets and the
executor are solver-chosen and bounded by conservation and the floors, and there is no admin function. *Relayable, fee
may be 0*: a relayer entry over user signatures, paid only by its share of each signed `fee`, which may be 0; nothing
assumes gas price 0 or a chain's own block limit — the bound is EIP-7825 per transaction. *Non-EVM families*: unchanged
(none had the floor, none has an exchange path; 1 × N follows with the `OrderRouter`). *Deployment*: redeploy, no migration
(all chains are test-only): a new `TradeLib` means new token releases (a release pins the library's code hash) and a
new `SCaaSDex` a new DEX release; tokens made before keep the 50 % floor until redeployed. *Code size*: no
micro-optimisation and no `via_ir` (it would move every CREATE2-derived vector); `SCaaSDex` has a `size-baseline/`
entry, its current runtime size (a ratchet; the six token kinds' entries moved +0.7–0.8 KB with the new token
functions of that round), ceiling 131,072 B ([CTR-GOV-0019](../decisions.md#ctr-gov-0019--build-first-on-the-scaas-testnet-at-a-higher-code-size-ceiling-reduce-later)).

Why: the owner wanted the hybrid in the contract, not only as an `mtxExchange` plan (research §8.1): the contract
computes each maker's price as `mtxSettle` does, so a submitter cannot choose the makers' floors, and the whole surplus
goes to the taker. Mode 3 can still be expressed as an `mtxExchange` plan (makers at submitter floors, pro-rata
surplus) for shapes the entry cannot take, such as a hybrid mixed with CoW counterparts. Status **BUILT** (DEX round,
2026-10-30, `dex-round`): `SCaaSDex`, `ISCaaSDex`, `TradeLib`, `ITradeToken`, `ERC20MetaTx`; `test/v2/DexHybrid.t.sol`
(every error and the refund cases, 51 tests), `DexModes.t.sol` (modes 3 and 4 through `mtxExchange` plans, 13 tests),
`DexInvariant.t.sol` ([section 14](#14-conformance)). Measured (forge, osaka, `vm.lastCallGas` regular gas; the state
gas of the isolate is counted apart): `mtxHybrid` one taker × one maker + one hop **407,134**, one taker × two makers
**481,385**; `mtxSettle` one × one in the same setup 306,813 (CTR-DEX-0026's 354,530 was measured in an older setup).

<a id="batch"></a>
<a id="CTR-DEX-0028"></a>**CTR-DEX-0028** — **`mtxExchangeBatch`: independent exchange plans in one transaction, a failing plan
isolated; and `InteractionFailed`, the wrapped failure of a path (a) interaction** (owner 2026-10-29 research §7.2,
§8.3: batch now; form and failure wrapping confirmed by the owner 2026-10-30).

```solidity
function mtxExchangeBatch(ExchangePlan[] calldata ps, Interaction[][] calldata xs)
    external nonReentrant returns (bool[] memory ok);
function exchangeOne(ExchangePlan calldata p, Interaction[] calldata xs, address submitter) external; // self only (NotSelf)
event ExchangeFailed(bytes32 indexed ref, bytes reason);               // at most 256 bytes of the plan's revert data
error InteractionFailed(uint256 index, address target, bytes reason);  // at most 256 bytes of the target's revert data
```

**Form.** Path (a) plans only, in **parallel arrays** (the owner's sketch); no `mtxHybridBatch` and no executor items
(add them when the planner shows the need), so a hybrid or an executor plan is one transaction. **Semantics: per item,
not all-or-nothing** (an all-or-nothing batch is one plan with more legs, which `mtxExchange` already is): (1)
`ps.length == xs.length` (`LengthMismatch`). (2) For each plan a low-level self-call `exchangeOne(ps[i], xs[i],
msg.sender)` with all remaining gas, the revert data copied at most 256 bytes (as `mtxSettle`; one private loop helper
serves both). Success ⇒ `ok[i] = true`; `SigCheckGasStarved` or `UAVerifyGas` ⇒ the whole call reverts with it (the
submitter's gas failed, not the order, [CTR-DEX-0008](#CTR-DEX-0008), [-26](#CTR-DEX-0026)); anything else ⇒
`ExchangeFailed(ps[i].ref, reason)` and the next plan runs. (3) No plan succeeded ⇒ `NothingSettled`.
`exchangeOne` is `mtxExchange`'s body with `submitter` passed explicitly (relayer binding, fee share follow the batch's
caller); it is not `nonReentrant` itself (the batch holds the guard) and a target cannot call it (`ForbiddenTarget`: the
DEX). A later plan sees the state earlier plans left (`pulled`, balances); the token's fill accounting refuses a replayed
order (`OrderClosed` / `Overfill`) in that plan only.

**The wrapped failure.** Every path (a) entry — `mtxExchange`, `mtxHybrid`, the batch — reverts `InteractionFailed(index,
target, reason)` when an interaction fails, with at most 256 bytes of the target's revert data, and copies **no return
data on success**. This changes [CTR-DEX-0020](#CTR-DEX-0020) step (4) ("a failure reverts with its data"): bubbling the
data would let a hostile target revert with the `SigCheckGasStarved` selector and take a whole batch down (only the
DEX, a SCaaS token or the registry may raise the starvation errors; token calls already drop revert data), and a
returnbomb could drain a plan's frame. Executor (path (b)) failures are not wrapped. A gas-burning target's
out-of-gas reads `InteractionFailed(i, target, "")`; the node's classifier (`revert_name` →
`guard::reason_is_out_of_gas`) reads it and an empty reason as `out_of_gas`, and the `ExchangeFailed` watcher is
SPECIFIED ([NODE-DEX-0004](../node/dex-venue.md#NODE-DEX-0004)).

**Gas bounds.** No count limit in the contract; the transaction is bounded by EIP-7825 (2^24 = 16,777,216 gas; Hedera
15 M). Each plan gets 63/64 of what is left, so a gas-burning target exhausts its own plan and leaves 1/64 for the rest;
later plans then fail `ExchangeFailed(ref, …)` empty or `InteractionFailed(i, target, "")` — at the relayer's cost only.
The node packs plans from the simulation's per-plan gas plus each leg kind's verify cap ([CTR-DEX-0026](#CTR-DEX-0026)'s
table) and puts plans with untried targets last. A per-plan gas field is not added ([CTR-DEX-0016](#CTR-DEX-0016)'s ruling
stands). Status **BUILT** (DEX round, 2026-10-30): `SCaaSDex`, `ISCaaSDex`; `test/v2/DexBatch.t.sol` (13 tests: `ok =
[true, false, true]`, `NothingSettled`, a real `SigCheckGasStarved` and `UAVerifyGas` reverting the whole call, a target
forging the starvation selector failing only its plan, a returnbomb, `LengthMismatch`, `NotSelf`, relayer binding and
fee share by the batch's caller, a later plan seeing an earlier plan's `pulled`, `restorePulled` forbidden, a token whose allowance reset forges the starvation selector failing only its plan), the four
`InteractionFailed` tests of `DexExchange.t.sol`. Measured: batch overhead **7,298** gas per plan (a one-plan batch
301,719 against `mtxExchange` 294,421).

<a id="uniswap-executor"></a>
<a id="CTR-DEX-0029"></a>**CTR-DEX-0029** — **`UniswapExecutor`, the reference executor for `mtxExchangeVia` / `mtxHybridVia`, and the opt-in Uniswap
fork test** (controller proposal, owner may override; owner constraint: no paid RPC in CI and no secrets).

```solidity
contract UniswapExecutor is IExchangeExecutor {
    address public immutable DEX;
    address public immutable V3_FACTORY;             // 0 = v3 hops off
    bytes32 public immutable V3_POOL_INIT_CODE_HASH; // the factory's pool init-code hash (per chain / fork / mock)
    address public immutable V4_POOL_MANAGER;        // 0 = v4 hops off
    constructor(address dex, address v3Factory, bytes32 v3PoolInitCodeHash, address v4PoolManager); // contracts only (CTR-UA-0024)
    struct Hop { uint8 kind; bytes args; } // 1 = v3: (address tokenIn, address tokenOut, uint24 fee); 2 = v4: (PoolKey, bool zeroForOne)
    function exchangeCallback(bytes32 ref, address[] calldata tokensOut, uint256[] calldata amountsOut,
        address[] calldata tokensIn, uint256[] calldata amountsIn, bytes calldata data) external; // data = abi.encode(Hop[]); only DEX
    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external; // only the CREATE2 pool
    function unlockCallback(bytes calldata data) external returns (bytes memory);                          // only V4_POOL_MANAGER
}
```

**The executor.** `exchangeCallback` only from `DEX` (`NotDex`). Hops run in order, exact-input; a hop's input is the
executor's **whole** balance of its input token, so a chain of hops needs no predicted intermediate amounts (it absorbs
the intermediate rounding). v3: `pool.swap(this, zeroForOne, int256(amountIn), limit, data)`; the callback checks
`msg.sender` is `CREATE2(V3_FACTORY, keccak(token0, token1, fee), V3_POOL_INIT_CODE_HASH)` (`NotPool`) and pays the
positive delta. v4: all v4 hops in one `unlock`; per hop `swap`, then `sync` / `transfer` / `settle` the input and
`take` the output; a native currency (address 0) is refused (`NativeCurrency`: the DEX holds no native coin). At the end
it transfers its whole balance of each `tokensIn` to the DEX (everything above the floors is the signers' surplus) **and
returns any unspent balance of each `tokensOut` too** — the taker's unsold sell token among them, because the refund of a
hybrid taker's remainder ([CTR-DEX-0027](#CTR-DEX-0027)) is assigned by the DEX, whose conservation check stays the guard
(controller ruling at the build, owner may override: the earlier text required a zero `tokensOut` balance, which would
make that refund impossible through an executor) — and requires a zero balance of every intermediate hop token
(`Leftover(token)`), so it holds nothing between calls and ends at 0 in every token. No admin, no owner, no upgrade, no
sweep, no approvals; a stray balance sent to it becomes surplus at its next use. A holder of `LISTING` lists it with
`setExchangeTarget` where listed-only mode or `LISTED_POOLS` asks; the node names it in `order_router.executor`.
Deployed per chain only where Uniswap exists (a `uniswap_executor` key in `deployments/<key>.json` when deployed);
not on the SCaaS testnet (no Uniswap there), and **no deploy script yet**: it comes with the first chain that has Uniswap. v2 and v3
routers stay on path (a). Status **BUILT** (`src/dex/UniswapExecutor.sol`, `src/dex/uniswap/IUniswapV3.sol`,
`IUniswapV4.sol` — minimal in-repo interfaces, no Uniswap source vendored; 5,536 B runtime, 6,109 B init, no
`size-baseline/` entry asked); `test/v2/UniswapExecutor.t.sol` (12 tests with a mock v3 factory that creates pools
through CREATE2 with its own init-code hash and a mock `PoolManager`).

**The fork test** (`smartcontracts/evm/test/fork/UniswapFork.t.sol`, **BUILT, opt-in**). The RPC URL comes only from
`SCAAS_FORK_RPC_URL`; unset ⇒ the suite is skipped (`vm.skip(true)` in `setUp`, one skipped `setUp()` in the report),
and CI never runs it. The URL is never in the repo, a commit or a run log (the log records the block and the outcome
only); any archive endpoint that serves state at the pinned block works, and foundry caches the forked state per block,
so a re-run needs the network only for state not yet read. Pinned block `FORK_BLOCK = 22_000_000` (Ethereum mainnet,
2025-03-08, five weeks after Uniswap v4's mainnet launch), so quotes and pool states are deterministic; the Uniswap
addresses (v2 `Router02`, v3 `SwapRouter02` and factory with its pool init-code hash, v4 `PoolManager`, WETH, USDC, USDT,
Permit2) are constants whose code is checked at the block. The SCaaS stack (`OpenFactory`, `Catalogue`, a `NormalToken`,
an `SCaaSDex` clone) is deployed before the fork is selected and kept with `vm.makePersistent` (the fork block's 36 M
per-call gas cap cannot hold the code deposits), then `vm.setEvmVersion("amsterdam")`. Nine cases, all against real
Uniswap bytecode: outside legs WETH → USDC through v3 `SwapRouter02.exactInputSingle` and through v2 `Router02` (surplus
above the floor paid to the signers); `mtxExchangeVia` through `UniswapExecutor` on a two-hop v3 route and a v3 + one v4
hop (the v4 hop on the deep USDC/USDT pool; native-ETH pools are refused); `mtxHybrid` with two makers and the remainder
through v3, and the same through `mtxHybridVia`; a SCaaS-token leg sold into a real v2 pair created on the fork; a
partial CoW of two outside orders with the net imbalance through v3; Universal Router via Permit2 refused on path (a)
(`ForbiddenSelector(PERMIT2, 0x87517c45)`). Every case ends with the DEX and the executor holding 0 of every token and
no allowance. Run 2026-10-30: 9 passed, 0 failed, rc 0 —
`smartcontracts/evm/runs/2026-10-30-dex-round-fork.txt`. Real Uniswap is the point of the test and CI cannot depend on a
paid RPC; the mocks of `DexExchange.t.sol` and the executor's unit tests stay the CI coverage.

## 7a. Liquidity

<a id="CTR-DEX-0030"></a>**CTR-DEX-0030** — **`mtxLiquidity` executes one signed `LiquidityOrder` against AMM pools through the DEX,
outcomes only** (owner 2026-11-10, the rulings of the [liquidity spec](../superpowers/specs/2026-11-10-dex-liquidity.md) §2).
The signer signs one typed `LiquidityOrder` in the DEX's own salted domain (`"SCaaS Dex"`, `"1"`, the clone, `chain_uid`;
the UA form, a native signer zero-padded): up to eight ERC-20 inputs with a maximum each, up to eight ERC-20 outputs with a
minimum each, optionally a position given (`positionIn`) and one received (`positionPool`, its range, `minLiquidity`, read
by a listed reader, [CTR-DEX-0031](#CTR-DEX-0031)), a recipient, the fee rate, the relayer, the lane, the nonce and the
deadline. Anyone submits `mtxLiquidity(LiquidityPlan, Interaction[])`; the plan names the pulls (`0 < pull[i] ≤ max`), the
received position's id and the extra hop tokens. The stub holds the DEX's transient guard and DELEGATECALLs the liquidity
module `SCaaSDexLiquidityModule` (group 11; an S1 variant: the modifier around a DELEGATECALL with a normal return). Steps,
atomic, no `try`: (1) check — shape (`LiquidityShape` 1–5: an input and an output, at most eight each, distinct and
disjoint non-zero tokens, the position fields consistent, `positionId ≠ 0` iff one is received, a recipient that is not
the DEX, its puller, a plan token or the manager), relayer, expiry, `nonce < 2^128`, the DEX's lane, `flags ⊆
LISTED_POOLS`, fee ≤ 1 %, one-shot (`pulled[h] = 1` on the DEX's `TradeLib` map), the pull bounds, the kinds from the
factory at use ([CTR-DEX-0018](#CTR-DEX-0018)), the UA rules of [CTR-UA-0027](accounts.md#CTR-UA-0027) (a derived signer gives only SCaaS inputs with the ledger on and
no position; a derived recipient receives only such outputs and no position), and the DEX's own verify of `h` when any input
is outside or a position is given; (2) snapshot (a token without code yet holds 0: only the plan can create it, a v2 pair);
(3) pull — a SCaaS input by its token's `mtxLiquidityPull` ([CTR-DEX-0015](#CTR-DEX-0015)), an outside input and a given
position by the puller ([CTR-DEX-0022](#CTR-DEX-0022)), each balance up by exactly its pull; (4) the interactions under
[CTR-DEX-0023](#CTR-DEX-0023), and no `approve` aimed at the position manager; (5) the received position (owned by the DEX,
the reader listed and bound to the manager, the signed pool and range, not encumbered, at least `minLiquidity`), moved to
the recipient by `transferFrom`; a given position not received back is **spent whole** (bounded by the output minima; one
the DEX still owns goes back to `from`, a reverting `ownerOf` is burnt); (6) every output measured **at the DEX**: `got −
⌈got · fee / 10⁶⌉ ≥ min`, paid to the recipient, the recipient's delta ≥ min too (the fee-on-transfer backstop, before the
fee shares), then the shares ([CTR-DEX-0017](#CTR-DEX-0017)); (7) every input's leftover to `from`, fee-free, **with no
upper bound** (a position's collected fees may exceed the pull); (8) conservation of every plan token and of the DEX's
position balance; (9) `LiquiditySettled`. No `RelayFeeRouter` wrap of `mtxLiquidity` in this round (C10): it is relayed
directly at its signed `relayer` and `fee`, `fee = 0` included. Cancel by a lane (the DEX's `mtxInvalidateNonces`, or an
input token's) or expiry. Status **BUILT** on EVM: `src/dex/SCaaSDexLiquidityModule.sol`, `SCaaSDexCore.sol`,
`src/trade/LiquidityLib.sol`; tests `test/liquidity/` (UNAUDITED; the `mldsa65` two-input fit, `DexLiquidityMldsa.t.sol`,
signs through `vm.ffi` and runs with `--ffi` and `MLDSA_CLIENTKEYS`: 12,143,505 regular gas within 2^24). Size (owner 2026-11-10, spec §9.3's lever (b)): the
DEX-domain cancels `mtxCancelOrders`, `mtxInvalidateNonces` and their digest views run in the liquidity module too, behind
typed stubs (the same rules, [CTR-DEX-0018](#CTR-DEX-0018)); `SCaaSDex` 32,809 B (its margin 33,594 B), the module 19,055 B; after fix2 (2026-11-12: `rescue`, the live read) 33,238 B and 19,487 B; after fix2-dex (the kind at use, no deprecation read, bit 29) 33,061 B and 19,158 B (measured at `a18e9464`: 33,222 B and 19,487 B); with the exchange path's recipient-balance check (owner 2026-11-12) `SCaaSDex` 33,461 B; with the settle outcome rule 34,359 B (over its 33,594 B notice line, accepted by the owner); with no measuring of SCaaS tokens and the hybrid's option (b) 34,893 B, its `size-baseline/` row moved each time.
**Deprecation is not the DEX's** (owner 2026-11-12, superseding the live read of Fable review D P3-4, whose code and test
are in `smartcontracts/evm/legacy/ua-mtx-fix2-dex/`): the kind is the factory's at use ([CTR-DEX-0018](#CTR-DEX-0018)), never
a release's deprecation. A SCaaS input is pulled by its token's `mtxLiquidityPull`, which verifies `h` itself, deprecated
or not; the DEX verifies `h` itself only when an input is outside or a position is given. Test
`test_deprecatedRelease_tokenStillVerifies` (`test/liquidity/DexLiquidity.t.sol`). Status **BUILT** (branch
`ua-mtx-fix2-dex`).

<a id="CTR-DEX-0031"></a>**CTR-DEX-0031** — **A received position is bound by a signed, listed, read-only reader** (owner
2026-11-10, Q1 = A). `IPositionReader { manager(); position(id) → (poolId, tickLower, tickUpper, liquidity, encumbered) }`, one
per position-manager family (`V3PositionReader`, `V4PositionReader`), no state, no admin. The order signs the reader; the
DEX requires `exchangeTarget[reader]` and `reader.manager() == positionManager`, reads `position(id)` gas-capped with its
revert data dropped and at least five words (`PositionUnreadable`), compares each word raw (`PositionMismatch`) and the
liquidity (`PositionBelowMin`). In a fixed pool and range, liquidity is a value bound as strong as an LP minimum.
`exchangeTarget` carries three roles (interaction target, executor, position reader): a holder of `LISTING` lists one with
the others; safe, since a contract that is no reader answers no `manager()` and a reader called as a target is a view.
Status **BUILT** (the readers' Uniswap layouts are [inference] until the opt-in fork test checks them).

## 8. The named `dex`

<a id="CTR-DEX-0019"></a>**CTR-DEX-0019** — **`dex` must be a contract, nothing more: an owner-accepted residual risk with
off-chain mitigations** (owner). The token checks only `msg.sender == o.dex` and `_isContract(o.dex)`; the token consults no DEX registry and no codehash allowlist (the factory's `isDex`, [CTR-DEX-0024](#CTR-DEX-0024), is advisory, for clients and the node). A phishing contract named as `dex` can report any `receiveFill` and
take the signed `amount`. Mitigations: the app, `clientkeys` and the portal warn about, and **by default refuse to build
or sign**, a `TradeOrder` whose `dex` is not on the chain profile's DEX list (for `mtxWrap`: not a registered wrapper of
that underlying); the wallet's EIP-712 view shows `dex`; the node routes orders only to DEXes on the chain profile's
DEX list and never for an unlisted `dex` ([node/dex-venue.md](../node/dex-venue.md)). A contract is not proof of
honesty; the rule only guarantees that an EOA can never be granted a pull ([CTR-TOK-0001](token-wrappers.md#CTR-TOK-0001)).
The bound "the signed `amount`" holds against every entry the dex may call: `restorePulled` gives capacity back only
with the tokens ([CTR-DEX-0027](#CTR-DEX-0027) step 7, Change 2026-11-11, Fable review B P2-1).
`isDex` ([CTR-DEX-0024](#CTR-DEX-0024)) feeds the client and node checks; tokens do not consult it, so the factory admin gains no power over trades (owner).

## 9. Signature checks

<a id="erc1271-cap"></a>
<a id="CTR-DEX-0008"></a>**CTR-DEX-0008** — **`SCaaSDex` caps the ERC-1271 call by codehash.** `SigCheck.isValid`'s contract
branch (outside-token legs and DEX-domain cancels) is an assembly `staticcall` with cap `_cap(signer)` = 400 k
if `signer.codehash` is the `SmartKeyAccount` clone codehash (immutable at deployment, as the token's `_erc1271Gas`
does, [CTR-ACC-0005](accounts.md#CTR-ACC-0005)), else 50 k; at most 32 bytes of returndata are copied; before the call it
requires `gasleft() ≥ cap · 64/63 + margin`, otherwise the whole transaction reverts (EIP-150: a relayer must not
starve the call to turn a valid signature into an invalid one). `mtxCancelOrders` needs no `try`: a capped check
only returns `false` ⇒ the item is skipped. Not built (Q2 open): the node not restoring an ERC-1271 order whose
settlement failed out of gas; today it restores every failed leg still open and funded. Why: the v1 DEX called `SignatureChecker` without a cap (`SCaaSDexV1.sol:383-384`, `legacy/p5/`), so a contract maker
that answers correctly under `eth_call` but burns gas or returns huge returndata in the real block breaks a whole
`settle` batch (the remaining 1/64 gas is not enough for the next pairs) and **every** `cancel` batch. SCaaS legs get
the same cap inside their token. Status **BUILT** (P2b-2).

## 10. Intake reads and invariants

Intake reads one `eth_call` per order: for a SCaaS leg the sell token's `tradeOrderDigest`, `pulled`, `minNonce` and
`balanceOf` (no allowance exists to read); for an outside leg the DEX's `pulled`/`minNonce` and the party's balance and
allowance to the DEX's puller. The DEX never reads or writes the token's meta-tx nonces, and the token's meta-tx lanes never
touch order lanes: a hanging or cancelled order never blocks a `pay`, and `pay`/`cancelNonce` never invalidate an order.

Invariants: `pulled[h] ≤ amount` always; the DEX's balance of every token is unchanged across one settlement; each
token's Σ balances is unchanged; a settlement that violates price, minimum fill, overfill, expiry, cancel, nonce or
signature ⇒ only that settlement fails; per leg `received + dexFee == receiveFill` and `relayerShare + treasuryShare ==
dexFee`.

## 11. Non-EVM DEX programs

The book, matcher, client booking and gateway are shared (nothing EVM-specific beyond addresses and hashes). Each
family provides a settlement program with the same invariants and keeps its own leg shape ([networks/README.md](../networks/README.md)):
orders signed with domain separation (network + DEX contract + every order field), checked on chain with the subject's
key (no account sequence; nonce/`filled` kept by the DEX program); `filled[orderHash]`, no overfill, cross-multiplied
price, `maxFeePpm` in the order, cap 1 %; cancel closes `filled` by the owner's signature and raises `minNonce`; funds
move person → person in the same transaction (Soroban two `require_auth`; Sui two `Account<T>` legs; Cosmos CW20
`TransferFrom` with an allowance to the DEX contract; GRAM escrow — the only one that holds funds briefly, because
jettons have no `transferFrom`); events equivalent to `OrderFilled/Matched/MatchFailed`.

<a id="bound-settler"></a>
<a id="CTR-DEX-0009"></a>**CTR-DEX-0009** — **Non-EVM settlement is bound to the relayer.** An order carries `relayer`
(0 = open) and the program checks the submitter. Sui, Aptos, Solana, NEAR and Algorand already do; **Cosmos** (`Settle` does not check
`info.sender`, `OrderParams` has no relayer), **Soroban** (`require_auth_for_args((order,))` binds only the order, not
the counterparty, `maker_fill` or the submitter) and **GRAM** (`receive(Match)` is open) do not, so a mempool observer
can copy an auth entry, insert its own pair and take the taker's price improvement. Fix: Cosmos adds `relayer` to
`OrderParams` and requires `info.sender == relayer` when set; Soroban adds `relayer: Address` to `Order` +
`relayer.require_auth()`; GRAM adds an optional `relayer` to `TradeParams`, compared with `sender()` at `Match` and on
the hint path. **Soroban has no open form** ([NET-SOR-0010](../networks/soroban.md#NET-SOR-0010)): `Order.relayer: Address`
is mandatory, because with an open form anyone who sees a pending `settle` can resubmit the two auth entries with
`maker_fill = 1` ⇒ two nonces burnt for a dust fill and the real `settle` fails. Tests: a third party settling on
Cosmos/Soroban/TON fails; a Soroban order without `relayer` cannot be built / is refused. Status **SPECIFIED**.

<a id="min-nonce-cap"></a>
<a id="CTR-DEX-0010"></a>**CTR-DEX-0010** — **`min_nonce` is capped by the family's nonce width**: `min_nonce < 2^(w−1)` with
`w` = the nonce width (Sui/Aptos `u128`, `w = 128`; Solana `u64`, `w = 64`), as on EVM. Today those three accept
`u128::MAX`/`u64::MAX`, so one mistaken signature locks a maker out of the market forever. Test per family. Status
**SPECIFIED**.

Accepted differences that the adapter, the matcher and clients must know:

| Difference | Family |
|---|---|
| No partial fills (FOK orders only) | Cosmos, GRAM |
| No `minNonce` (bulk cancel) | Cosmos, Soroban, GRAM |
| IOC closed at the first match (one maker) | Sui, Aptos, Solana |
| One fee recipient for the whole DEX, not per market | Cosmos (`InstantiateMsg`), Soroban (`Key::FeeRecipient`) |
| One `fee_ppm`, no maker/taker split | Solana |
| Minimum received computed **after** the DEX fee (EVM: `receiveAmount` gross) | Cosmos, GRAM |
| No on-chain self-trade check (the node still skips them) | Cosmos, Soroban |
| No partial fills (FOK only); a failed counter-leg closes the maker's order (funds back), so clients bind orders to a relayer by default (through the router: the bound lane's own relay, the DEX checks the signer); no DEX fee | NEAR ([NET-NEAR-0016](../networks/near.md#NET-NEAR-0016)) |
| No partial fills (FOK only), both legs atomic in one `settle`; no DEX fee; a passkey-msig leg's auth carried by `carry` | Algorand ([NET-ALG-0011](../networks/algorand.md#NET-ALG-0011)) |
| DEX-signed maker/taker orders over allowances or escrow, a separate relayer fee | every non-EVM family |

## 12. Managed markets

<a id="managed-markets"></a>
<a id="CTR-DEX-0012"></a>**CTR-DEX-0012** — **A managed market is a market on an `SCaaSDex` instance whose `owner` (and holder of
`LISTING`) is the licensed venue operator's multisig** ([CTR-DEX-0003](#CTR-DEX-0003)): the operator deploys its own instance and lists
only managed pairs; its listing power covers only its venue; the contract is unchanged. On chain the regulated
token's own checks are the arbiter ([asset-suite.md](asset-suite.md#regulated)): a settlement that slipped through
intake fails alone (`MatchFailed`). The node side (home-bound orders only, the fee rules on regulated legs, eligibility of both parties at intake, no gossip by default) is
[NODE-DEX-0011](../node/dex-venue.md#NODE-DEX-0011).

- Node configuration per market: `dex_market.managed = 1`, `unbound = 0` (forced), `gossip = 0` (default),
  `eligibility_tokens` (the regulated legs; read from `versionOf(token).kind`). A venue-level registry for pairs of
  two unregulated tokens is PLANNED only (no requester).
- Wallets show managed markets with the venue name, the regulated legs' disclosures and the user's eligibility result
  before signing.
- Securities on such a market are regulated tokens; coupons and dividends are Merkle distributions; redemptions,
  buybacks and splits are exchange offers ([asset-suite.md](asset-suite.md)). The DEX already provides signed limit
  orders, price-time priority off chain, partial fills, IOC/FOK, `pulled[orderHash]` and fees capped at 1 %.

## <a id="transitional-built"></a>13. Transitional (BUILT)

<a id="legacy-metatxdex"></a><a id="relayer-fee-rounding"></a>

`SCaaSDexV1` (DEX-signed `Order(address maker,address taker,address sellToken,address buyToken,uint256 sellAmount,uint256 buyAmount,uint256 nonce,uint256 expiry,uint32 maxFeePpm,uint8 flags,address relayer,uint8 feeMode,uint256 fee,address feeToken,address feeRecipient)` over allowances to the DEX, `settle(Match[])` pair by pair, a market fee per side
rounded down plus a separate relayer fee in `feeToken`, `checkOrder`, `cancel`, `invalidateNonces`, an uncapped ERC-1271
check) and the legacy `MetaTxDex` (two `MetaTransaction` legs with the token's `trade` op; the 68-byte `approve` op) left the build in P5 with the
v1 token line (`smartcontracts/evm/legacy/p5/`, with their tests and the vector `dex_kat.json`; owner: backup, not
delete); the node's venue moved to `SCaaSDex` in the same release. The rebuild (`SCaaSDex`, P2b-1, P2b-2, P2c) dropped
the trade and approve ops, renamed `settle`/`cancel`/`invalidateNonces` to `mtxSettle`/`mtxCancelOrders`/`mtxInvalidateNonces`,
keeps the DEX-domain `Order` only as `DexOrder`, allowances only to the `DexPuller`, the relayer fee only as its share
of the signed DEX fee, and adds the exchange path ([CTR-DEX-0020](#CTR-DEX-0020)…[-23](#CTR-DEX-0023)).

## 14. Conformance

| Layer | Tests |
|---|---|
| forge | Path A and Path B, one taker × many makers; `mtxTrade` on a closed, cancelled or IOC-pulled order and with `sellFill = 0` reverts; Path B `sellFill ≠ amount` reverts; `dex` = EOA refused; caller ≠ `dex` refused; every `mtxTrade` error; minimum fill (`minFill`) for taker and makers incl. the remainder close, `minFill = 0`, a fill below half of `amount` settling (no protocol floor, CTR-DEX-0014) and `minFill > amount`; FOK via `minFill = amount`; taker fee charged once on the aggregate; split rounding; conservation (unit + invariant: the DEX holds 0 after every handler sequence; for the new DEX the unit tests are built in `test/v2/Dex.t.sol` (P2b-1: settle with two makers, maker rounding, aggregate fee, Path B fee, signed `minFill` and refund, Path A figures seen by the token, isolated failure, arrangement checks, `createDex` and the DEX catalogue, registry, fee split, salted domain) and `test/v2/DexOutside.t.sol` (P2b-2: outside legs through the puller, `DexOrder` digest, `ESCROW` refused, DEX cancels, the ERC-1271 cap by codehash, hostile 1271 signers in settle and cancel batches, the bounded `MatchFailed` reason, a starved check reverting the call, fee-on-transfer, rebasing and no-return tokens) and `test/v2/DexExchange.t.sol` (P2c: routes through mock routers, v2-style pairs and executors, cycles, Path B and outside legs, surplus and remainder, leftovers, `InsufficientOutput`, the interaction blocklist, `LISTED_POOLS` × `setListedOnly`, hostile targets and executors, allowances reset, a fee-on-transfer sell token; the opt-in Uniswap fork test is built, [CTR-DEX-0029](#CTR-DEX-0029)), `test/v2/DexHybrid.t.sol`, `DexBatch.t.sol`, `DexModes.t.sol`, `UniswapExecutor.t.sol`, `DexInvariant.t.sol` (see the next row), and the minimum-fill cases of `Trade.t.sol`; `DexOrder` legs incl. a fallback-only "token" classified outside and `ESCROW` refused; cancel per token and per DEX (signature, replay, lane cap); ERC-1271 maker under the 400 k cap; a 1271 maker that burns gas or returns a returndata bomb inside a multi-settlement call (the others still settle) and inside a cancel batch; replay of an order on another token, another DEX or another chain fails; salted-domain KATs for `TradeOrder`, `CancelOrder`, `InvalidateNonces` → `test/vectors/trade_kat.json` (built, P2a); `DexOrder`, the DEX cancels and the `mtxSettle` calldata → `test/vectors/dex_order_kat.json` (built, P5; read by the node and clientkeys); the fee round-up cases above; exchange path: an interaction calling `mtxTrade` of a resting order, targeting the DEX or the puller, or `transferFrom(victim, …)` (all refused or failing); surplus split over several legs receiving one token, remainder to the last; a sold-only or intermediate leftover reverts; `InsufficientOutput`; a profitable cycle X→X; multi-hop through mock Uniswap v2/v3 and the opt-in fork test with real Uniswap bytecode (next rows); `LISTED_POOLS` × `setListedOnly` on both entry points; an executor returning less (revert) or more (distributed), re-entering, calling `mtxTrade` or the puller; `receiveToken == this` on the token; a Path B leg; an outside leg through the puller in `mtxSettle` and `mtxExchange`; a reverting and a gas-burning target; invariant: between calls the DEX holds 0 of every token and residual allowances move nothing |
| forge (DEX round) | `mtxHybrid` / `mtxHybridVia` (`DexHybrid.t.sol`): makers at `⌈fill · receiveAmount / amount⌉`, `LegSettled` per maker, the taker's `ExchangeLegSettled` with floor and surplus, all output above `outsideFloor` to the taker and none to a maker; the refund checks in order (sold part ≥ `minFill` at its limit settles and refunds fee-free, below `minFill` ⇒ `BelowMinFill`, a fill-or-kill taker with any leftover ⇒ `BelowMinFill`, sold 0 ⇒ `ZeroFill`, worse price ⇒ `PriceLimit` through a harness, leftover above `outsideSell` ⇒ `ConservationBroken`, the refund through an executor); capacity restored (a resting taker refills later), `restorePulled` bounded by this transaction's pull, only `o.dex`, no carry across transactions, closed for IOC, both selectors `ForbiddenSelector` in an interaction; `FillMismatch`, `MarketNotListed`, `SelfTrade`, `DuplicateOrder`, UA taker and maker, outside-token maker, `extraTokens` hop, fee-on-transfer sell token. `mtxExchangeBatch` (`DexBatch.t.sol`, [CTR-DEX-0028](#CTR-DEX-0028)) and `InteractionFailed` (`DexExchange.t.sol`). Modes 3 and 4 through `mtxExchange` plans (`DexModes.t.sol`): hybrid with node-set floors, partial CoW with the clearing price, a three-token ring with the remainder to the last receiver, a leg filled below half. `UniswapExecutor` (`UniswapExecutor.t.sol`). Invariant suite (`DexInvariant.t.sol`, runs 128, depth 64, 0 reverts): handlers for `mtxSettle`, `mtxExchange`, `mtxHybrid` and `mtxExchangeBatch` over SCaaS, outside and UA legs; between calls the DEX holds 0 of every token and no allowance, `pulled[h] ≤ amount`, every order receives at least its signed limit. `DexKat.t.sol` (`dex_order_kat.json` regenerated, three new calldata keys, round trip), `DexGas.t.sol` (the figures above, with bounds), `size_gate` (`SCaaSDex` 26,967 B baseline) |
| fork (opt-in) | `test/fork/UniswapFork.t.sol`, `SCAAS_FORK_RPC_URL`, `FORK_BLOCK = 22_000_000`: nine cases on real Uniswap bytecode ([CTR-DEX-0029](#CTR-DEX-0029)); skipped when unset, never in CI; run log `runs/2026-10-30-dex-round-fork.txt` |
| non-EVM | a third party settling on Cosmos/Soroban/TON fails; `min_nonce` above the cap refused; a dust fill pays fee 1 |
| e2e (anvil 31950–31959, gateway 18650–18659) | two orders through the gateway → partial match → settle job → balances, no `approve` for SCaaS tokens; a fill below half an order settles through the venue; cancel ⇒ settle never runs; venue restart ⇒ book intact |
| managed markets (forge) | one e2e with a regulated equity and an unregulated stablecoin: frozen maker, ineligible taker, ineligible fee recipient, an eligible pair settles |
