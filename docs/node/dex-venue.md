# DEX venue

The DEX venue is the node's off-chain order book in front of a `SCaaSDex` clone ([contracts/dex.md](../contracts/dex.md)):
it admits signed orders at the gateway, matches them price-time, and settles each match — one taker against one or
more makers — with `mtxSettle` jobs in `~dex`. The contracts are the arbiter of every fill; the venue only decides
which matches are worth sending. Status: book, matcher, intake, routes and watcher **BUILT** (book persisted in the
legacy client); token-verified orders and `mtxSettle` ([trade orders](#trade-orders)) **BUILT** (P5); the `OrderRouter`
(P7), the store-backed book **SPECIFIED**; book gossip and managed markets
**SPECIFIED**; non-EVM books **PLANNED**.

**Contents**

1. [Order book](#1-order-book)
   - 1.1 [Markets and sides](#11-markets-and-sides)
2. [Matching](#2-matching)
3. [Token-verified orders](#3-token-verified-orders)
4. [OrderRouter](#4-orderrouter)
5. [Intake](#intake)
6. [Routes](#routes)
7. [Watcher](#7-watcher)
8. [Persistence](#persistence)
9. [Gossip](#gossip)
10. [Managed markets](#managed-markets)
11. [Tests](#tests)

## 1. Order book

<a id="order-book"></a><a id="NODE-DEX-0001"></a>**NODE-DEX-0001** — **A durable off-chain book, price-time priority,
partial fills.** The venue keeps one book per market, with limit (GTC), IOC and FOK orders and partial fills; the book
survives restarts ([NODE-DEX-0014](#NODE-DEX-0014)); settlement goes through the node's ordinary job path (claim CAS,
journal before send, replacement, gap-fill — no second send channel). The DEX contract itself is
[CTR-DEX-0001](../contracts/dex.md#CTR-DEX-0001); what the venue sends it is [NODE-DEX-0015](#NODE-DEX-0015).

**Single writer**: the node (one process per chain, book under a `tokio::Mutex`). A client never edits `remaining`; it
only mirrors order and trade states from feed items ([persistence](#persistence)).

### 1.1 Markets and sides

<a id="markets"></a>Markets `(base, quote)` are admin configuration (`/v1/admin/dex/markets`), cross-checked with the
on-chain `markets(key)` at load and on every poll.

<a id="NODE-DEX-0008"></a>**NODE-DEX-0008** — **The on-chain market is re-checked every poll** (≤ 30 s); a mismatch
(listing, fee, recipient) ⇒ the market stops being served (no matching, no intake) until it matches again. Test:
`setMarket` raises the ppm ⇒ the market stops being served within one poll. Status: today checked only at venue start;
the per-poll check is **SPECIFIED**. With token-verified orders the DEX holds no fee rate (the rate is each order's
signed `fee`), so the check covers the listing, each token's recorded kind and the fee split (`relayerSharePpm`,
`treasury`); a split the venue's configuration does not expect (e.g. a relayer share of 0 where the operator priced
one) also stops the market.

A sell order of `base` is an **ask**, price `buyAmount/sellAmount` (quote/base); a sell order of `quote` is a **bid**,
price `sellAmount/buyAmount` (for a `TradeOrder`, `sellAmount` = `amount` and `buyAmount` = `receiveAmount`). Prices are compared by `U256` cross-multiplication (amounts at intake `< 2^128` ⇒ no
overflow). Each side is a `Vec` sorted by (best price, increasing `seq`); `seq` is assigned monotonically at intake,
stored, and kept on reload (time priority survives restarts).

## 2. Matching

<a id="matching"></a>Pure, no I/O. An incoming order `O` walks the opposite side in order; against a resting order `R`
(maker) with `R.rem` left: `x = min(R.rem, floor(O.rem · R.sell / R.buy))`, `y = ceil(x · R.buy / R.sell)`; `x = 0` ⇒
stop; check `limits_ok(R, O, x, y)` **exactly** as the contract does (`y` the maker's ceiling); if it fails (rounding
pushes `y` past O's limit at tiny amounts), never emit a pair the contract would refuse. Resting orders of the same
maker are **skipped** (self-trade prevention; the contract refuses them too).

<a id="NODE-DEX-0005"></a>**NODE-DEX-0005** — **Rounding dust: skip and remove dust makers.** Who is the dust decides the
next step: `x == R.rem` ⇒ the **maker** is dust ⇒ skip R (`i += 1; continue`) and keep matching deeper orders; `x <
R.rem` ⇒ the **taker** is dust ⇒ stop, O's remainder rests. A maker with `R.rem · R.buy < R.sell` (cannot buy one unit at
its own price) is **removed from the book** (state `filled`, note `dust`; on chain the remainder is worthless). Test: a
dust ask at the head + a deeper ask ⇒ an incoming bid matches the deeper ask; the dust is removed at first touch.

- **GTC limit:** the remainder rests in the book.
- **IOC:** match what can be matched, cancel the rest (never rests). On EVM the contract closes the IOC remainder at the
  token's pull (`pulled = amount`), whatever the makers; a short `validUntil` (≤ 60 s) is the second layer.
- **FOK:** a `TradeOrder` with `minFill = amount`, checked **on chain** by the effective minimum fill: one settlement
  (one taker, several makers) is atomic, so FOK aggregates the makers it crosses or settles nothing, and its remainder
  never rests. Partial fill is the default for every other kind. A remainder that still crosses after matching (its
  makers' minimum fills could not be met) is cancelled, never left as a locked crossed book; an order handed back that
  may not take (signed fee under the taker rate) rests. Built (P5), [NODE-DEX-0015](#NODE-DEX-0015).
- Resting orders are never FOK/IOC (they do not rest).

<a id="NODE-DEX-0009"></a>**NODE-DEX-0009** — **IOC matches a single maker on Move and Solana.** Sui, Aptos and Solana close
an IOC at its **first** fill, so the matcher has a per-family flag `ioc_single_maker` (on for Sui/Aptos/Solana) that
treats IOC like FOK's single counterpart. Required before non-EVM books are served. Cargo test.

<a id="NODE-DEX-0007"></a>**NODE-DEX-0007** — **The committed balance includes unsettled fills.** At intake, Σ
`remaining` of every open order of the same (maker, sellToken) **plus the new
order**, **plus fills already matched whose trade is not yet `settled`/`failed`** (funds not yet moved but `remaining`
already reduced) must be `<= fundable`; cleared when the trade completes. Otherwise a balance of 100 could place 50
orders of 100. Test: balance 100, ask #1 100 matched and pending ⇒ ask #2 100 refused. (Today `Book::committed`
counts only resting orders.)

The venue computes no DEX fee: the fee is each order's signed `fee` rate, charged by the DEX once per order per
settlement on what it receives and rounded up ([CTR-DEX-0011](../contracts/dex.md#CTR-DEX-0011)), so `fundable` is the sold
side alone; the venue applies its per-role rates at intake ([NODE-DEX-0015](#NODE-DEX-0015)).


## 3. Token-verified orders

<a id="trade-orders"></a><a id="NODE-DEX-0015"></a>**NODE-DEX-0015** — **The venue settles role-free `TradeOrder`s with
`mtxSettle`, one taker against one or more makers, and arranges the roles itself.** Status: **BUILT** (P5). The
contract side — the struct, the token's checks, the DEX's payout and conservation — is
[contracts/dex.md](../contracts/dex.md) and [contracts/metatx.md](../contracts/metatx.md); this rule is what the venue
does with it.

- **Two order forms, chosen by the DEX's listing.** When the sell token is a SCaaS token the order is a `TradeOrder`
  (`from`, `receiveToken`, `amount`, `receiveAmount`, `minFill`, `fee`, `relayer`, `dex`, `destination`, `flags`,
  `batch`, `nonce`, `validUntil`) signed in the **sell token's** EIP-712 domain (`salt = chain_uid`); the token verifies
  it and moves funds only into `dex`, with no allowance. When the sell token is an outside token the same struct is
  signed in the DEX's domain as a `DexOrder` (`dex` = the DEX, `ESCROW` refused) and pulled under the holder's
  allowance to the DEX's `DexPuller` ([CTR-DEX-0022](../contracts/dex.md#CTR-DEX-0022)); intake reads `allowance(from, puller)`. The venue takes each token's form from the DEX's factory: SCaaS (the token-verified `TradeOrder`, shape 1) iff
  `versionOf(token).version != 0` on `factory()`, else outside (shape 0); never from the order, the client, the DEX's
  `tokenKind` (0 for a pair never listed) or a release's deprecation.
- <a id="closed-markets"></a><a id="NODE-DEX-0020"></a>**NODE-DEX-0020** — **Which markets are served: bit 29**
  ([CTR-DEX-0032](../decisions/CTR-DEX-0032.md)). The venue
  reads the DEX's `features()` at start: bit 29 `CLOSED_MARKETS` set, a client market is served only when the DEX lists
  the pair (`marketListed(base, quote)`), the others wait; clear, every client market is served (open markets, the
  default). An unread bit serves nothing (fail closed). A market whose own check is unread at start (a transport error on
  `marketListed` or `versionOf`) is not served and is read again each watcher round (a node without the indexer module runs no watcher: a restart there); read
  on a closed DEX that does not list it, it waits. The DEX's own `FeatureDisabled(29)` log (the bit is set only at
  creation and only ever cleared; the watcher reads it from the DEX only, never from a token) makes the waiting markets
  unread ones: the bit and their own checks are read each round until, open, they are served. A
  market served late gets the start loads first: each token's shape by the factory, its regulated legs
  ([NODE-DEX-0011](#NODE-DEX-0011): pause, list halt, eligibility alert), the client's resting rows of it and their
  unmined fills; with any of it unread they are put off to the next round, and the round goes on for the open markets. A failover
  endpoint's answer counts as unread here, and at the start it fails the start (`FAILOVER_ANSWER`,
  [ARCH-POS-0015](../decisions/ARCH-POS-0015.md)): the venue keeps what it read. On a closed DEX the exchange path's tokens
  must be `tokenKnown` (the DEX's own check; the venue plans no exchange). The liquidity guard classifies inputs the same
  way (`versionOf` on the DEX's factory). Tests `market_rule_follows_bit_29_and_the_factory`,
  `feature_disabled_29_opens_the_waiting_markets` (an encoded log through the watcher's filter, `accepted` and
  `encode_event`), `a_market_unread_at_start_is_read_again_each_round`, `a_market_opening_on_a_failover_answer_is_put_off`,
  `a_start_on_a_failover_answer_fails_by_name` (`scaas-node/src/dex/venue.rs`); mutants 8/8
  killed, `scaas-node/runs/2026-11-12-fix2-node-mutants.{py,txt}`. Status **BUILT** (branch `ua-mtx-fix2-contracts`),
  UNAUDITED.
- **No role in the order.** The book keeps price-time priority over orders as they arrive; an incoming order that
  crosses is the **taker** of the settlement the venue builds, the resting orders it crosses are its **makers**, and an
  order that rests may later be a maker. One settlement is atomic; one `mtxSettle` call carries one or more
  settlements, each tried on its own. The venue binds a settlement to its own lane: `relayer` of every leg is 0 or that
  lane (home-bound markets require the lane, [intake](#intake)).
- **Minimum fill** ([CTR-DEX-0014](../contracts/dex.md#CTR-DEX-0014), owner 2026-10-29: no protocol floor). Every order
  in a settlement fills at least its signed `minFill` unless the fill closes its remainder (once every earlier fill is
  mined): a maker joins only with a fill ≥ its `minFill` (or its whole remainder), else deeper makers are tried; a
  settlement needs the taker's `minFill`, else an IOC taker is cancelled and a GTC taker rests. An order fills in any
  number of settlements; the dust rule ([NODE-DEX-0005](#NODE-DEX-0005)) applies to remainders. **Junk fills are venue
  policy:** no maker leg whose base-token amount is below the market's `min_base_amount` ([intake](#intake)) unless it
  closes the order, no settlement worth less than its gas; `depth` / `ticker` keep an order whose minimum fill in base units (an ask's `minFill`, a bid's `ceil(minFill · receiveAmount / amount)`, [CLI-SGN-0035](../clients/signers-clientkeys.md#CLI-SGN-0035))
  exceeds `min_base_amount` in a separate `min_fill` bucket, never in best bid / ask. Status **BUILT** (DEX round,
  2026-10-30, T11, `dex.rs`, `dex/venue.rs`): `min_fill` returns the signed `minFill`; the matcher skips a maker
  leg whose base amount is below the market's `min_base_amount` unless the leg closes the order on chain; `Book::depth`
  keeps the normal levels and `Book::depth_min_fill` the bucket, which the `depth` JSON returns as `min_fill:
  {bids, asks}` (the ticker reads only the normal levels). **Still SPECIFIED** (built with the `OrderRouter`, TODO step 6,
  because it needs plan pricing): "no settlement worth less than its gas", for hybrids and plans on every chain.
- **IOC, FOK, escrow.** `IOC` (flag 1): the token closes the order at its single pull, so nothing of it rests. FOK:
  `minFill = amount`. `ESCROW` (flag 2, implies IOC): the whole `amount` is pulled into the DEX and the unmatched part
  refunded in the same call; the DEX, not the token, enforces price, minimum and fee on it.
- **Fees.** An order signs one `fee` (ppm, ≤ 1 %): the DEX fee rate it accepts on what it receives, whatever role it
  plays. The DEX charges `ceil(receiveFill · fee / 10⁶)` once per order per settlement and pays it out in the same call
  per its admin's split — the relayer share to the lane that submitted, the rest to the treasury
  ([CTR-DEX-0003](../contracts/dex.md#CTR-DEX-0003), [CTR-DEX-0011](../contracts/dex.md#CTR-DEX-0011)). Maker and taker
  pricing is venue policy: per market `maker_fee_ppm` and `taker_fee_ppm`; an order whose signed `fee` is below the
  rate of the role it would play is not matched in that role (an incoming order below the taker rate that would cross
  is refused at intake, `FEE_TOO_LOW`; a resting order below the maker rate is never selected as a maker). There is no
  separate relayer fee: the lane's income is its share. On managed markets each split recipient must be eligible for
  the regulated legs ([NODE-DEX-0011](#NODE-DEX-0011)).
- **Fill state and cancels.** A `TradeOrder`'s fill state (`pulled[orderHash]`) and its cancels live on the sell
  token: `mtxCancelOrder` per order, `mtxInvalidateNonces` per order lane (`batch` of the order, which is not the
  meta-transaction lane of the same name); a `DexOrder`'s on the DEX (`mtxCancelOrders`, `mtxInvalidateNonces`).
  Cancels never expire. The venue removes a cancelled order from the book at once and submits the on-chain cancel on
  the right contract ([routes](#routes)); the watcher closes it on the mined event.
- **Committed balance.** [NODE-DEX-0007](#NODE-DEX-0007) counts `amount − pulled` of every open order of the same
  `(from, sell token)` plus unsettled fills; the fee is on the received side, so it adds nothing there.
- **Simulation and attribution.** Before the job is written the venue simulates the whole `mtxSettle` from its lane;
  token and DEX errors carry the `orderHash` (`BelowMinFill`, `PriceLimit`, `OrderClosed`, `WrongRelayer`, …), so the
  order at fault is known ([NODE-DEX-0002](#NODE-DEX-0002)); a failing settlement fails alone. BUILT: named orders and
  unhealthy makers (signature checked as `SigCheck` does) drop in one round, else each SCaaS leg's `mtxTrade` is probed;
  no evidence ⇒ `503` (drops written first), never the taker's `400`. A remainder closes only with no fill unmined.

Why: the token verifies the signer's own limits against the fill figures, so a maker needs no allowance and an EOA
never grants one ([CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)); orders without roles let the same signed
order rest and later take. Cost: two transfers per leg (into the DEX, out to the destination). An order fills in any
number of settlements, each at least its `minFill` ([CTR-DEX-0014](../contracts/dex.md#CTR-DEX-0014)).

Built (P5, `dex.rs`, `dex/venue.rs`): `ESCROW` is refused at intake (Path B is not built by the venue); the gas of
every `mtxSettle` job is sized by a simulation that settles each planned settlement (an empty `MatchFailed` is gas);
the venue's own `SCaaSDexV1` line is in `legacy/p5/`. Not built: the per-poll market re-check (NODE-DEX-0008).

<a id="NODE-DEX-0016"></a>**NODE-DEX-0016** — **The venue serves only DEXes on the chain profile's DEX list.** Status:
**BUILT** (P5) for the chain's `dex` (one per chain). An order whose `dex` is not on the chain's DEX list ([NET-ALL-0024](../networks/README.md#NET-ALL-0024)) is
refused at intake (`422 DEX_NOT_LISTED`), whatever the market (a listed DEX is `isDex` and of a non-deprecated version, [CTR-DEX-0024](../contracts/dex.md#CTR-DEX-0024)); an order for a listed DEX that this venue does not run
is answered with that DEX's home ([gossip](#gossip)) or refused. The node never builds, simulates or submits
`mtxSettle` for an unlisted DEX, never relays an `mtxWrap` whose wrapper is not a registered wrapper of that
underlying, never routes or replicates a gossiped order naming an unlisted `dex` (validation V4, Ignore), and never
lists one in depth or homes. A cancel (`mtxCancelOrder`, `mtxInvalidateNonces`) is relayed whatever the `dex`, since it
only protects the signer. Why: the token requires only that `dex` is a contract, so a contract written to look like a
DEX can report any fill and take the signed `amount`; the owner accepted that residual risk (2026-10-08) and placed
the defence off chain — clients refuse to sign for an unlisted `dex` ([CLI-SGN-0035](../clients/signers-clientkeys.md#CLI-SGN-0035))
and the node never carries such an order. Cost: a new DEX needs a chain-profile entry before the venue serves it.

<a id="NODE-DEX-0083"></a>**NODE-DEX-0083** — **A settlement job's state gas is bounded: under Amsterdam its gas limit is at most
2^24 + `DEX_SETTLE_STATE_GAS` (2^24)** ([ARCH-POS-0033](../decisions/ARCH-POS-0033.md) (1), owner 2026-11-30; the allowance's
value a controller call). `TokenCall`'s `TOKEN_GAS` caps an outside-token call's regular gas only
([dex.md](../contracts/dex.md)): under EIP-8037 the callee draws state gas from the transaction's reservoir, which no call
caps, and the reservoir is the gas limit above 2^24. So `mtxSettle`'s sizing ([NODE-LANE-0023](submit-lanes.md#NODE-LANE-0023):
the estimate + 20 %, raised x 1.5 until every settlement settles) never goes past `MAX_TX_GAS + DEX_SETTLE_STATE_GAS`,
whatever `max_gas_per_tx` and the block allow: a hostile token draws at most that allowance from the reservoir, and the
relayer pays at most that gas limit for the job. A settlement that settles only above it is refused with the failing
settlements named, nothing sent; the contract still fails it closed (`MatchFailed`) if it lands short, and the DEX stays
open to any token. Before Amsterdam 2^24 caps the whole limit, as for every job. Why the value: about 171 new slots of
state, far above a settlement's own (about one new slot per transfer into a fresh account; the T1 probe's SCaaS transfer
129,014 with its state, `smartcontracts/evm/runs/2026-11-30-gas8037-sites-summary.txt`). Status: BUILT (`guard::DEX_SETTLE_STATE_GAS`, `guard::gas_capped`;
`submit::tests::the_guard_derives_its_facts_from_the_chain_and_the_config`).

## 4. OrderRouter

<a id="order-router"></a><a id="4-tradeengine"></a><a id="trade-engine"></a><a id="NODE-DEX-0017"></a>**NODE-DEX-0017** — **The `OrderRouter` executes orders against AMMs through
`mtxExchange`/`mtxExchangeVia`** ([CTR-DEX-0020](../contracts/dex.md#CTR-DEX-0020)); off unless the chain enables it. It
routes one order to the best liquidity: the book, AMMs, or both in one hybrid call. For the book it calls the matching
engine ([§2](#2-matching)), a separate part that is built; the Soroban relay-fee router and `RelayFeeRouter` are other
things. Named `OrderRouter` by the owner on 2026-11-03 (before: TradeEngine). Status:
**SPECIFIED** (the planner, quoter, routes, jobs and `GET /v1/dex/exchanges/{ref}` are built in TODO step 6, `OrderRouter`
EVM; the contracts it drives — [CTR-DEX-0027](../contracts/dex.md#CTR-DEX-0027), [-28](../contracts/dex.md#CTR-DEX-0028),
[-29](../contracts/dex.md#CTR-DEX-0029) — and the node's ABI and call-table rows for the three new entries are built).
Off unless the chain enables it (`order_router.enabled`). Intake: an order on a listed market enters the book; one whose
pair is no listed market, or whose `receiveToken` is its sell token (a cycle), is exchange-only — never in the book, both
tokens known, else `TOKEN_NOT_SERVED`. Each tick (`order_router.tick`; also the CoW window):

1. **Listed-market orders, book first.** An incoming order that the book absorbs within every order's `minFill` is
   settled by `mtxSettle` (mode 1). If the book is short and a route reaches the order's limit, the makers and the
   route go in **one** `mtxHybrid` / `mtxHybridVia` call (mode 3): makers at their own price, `outsideFloor` = quote ×
   (1 − `buffer`). Never `mtxSettle` and then an AMM call in a later transaction for the same incoming order: IOC
   closes at its single pull and FOK cannot span two calls. A resting GTC order is also filled through a route when one
   reaches its limit (`amm_fill`), as its own matching event.
2. **Exchange-only orders: CoW / ring, then outside.** Pairs of opposite orders and rings across pairs among the
   window's exchange-only orders are netted in one `mtxExchange` plan, each order one leg, floors at one clearing price
   per pair (AMM marginal price when a pool exists, else the midpoint of the two limits), the net imbalance routed
   outside in the same plan (mode 4). What is left takes a route (mode 2): at most `max_hops` (3) hops, splits, cycles
   for X→X; path (a) when routers suffice, (b) through the listed executor for callbacks.
3. A listed-market order's outside remainder may be netted with exchange-only counterparts only inside one
   `mtxExchange` plan (makers then at node-set floors ≥ their limits, [CTR-DEX-0021](../contracts/dex.md#CTR-DEX-0021)).
4. Floors never below the signed limit; the buffer costs the signer nothing (the surplus comes back). Independent plans
   of a tick go in one `mtxExchangeBatch` (a failing plan only `ExchangeFailed`); hybrids and executor plans one per
   transaction. Simulate, submit as a `call` job, watch the final events (`LegSettled`, `ExchangeLegSettled`,
   `ExchangeFailed`), attribute failures by the `orderHash` in the revert ([NODE-DEX-0002](#NODE-DEX-0002)).

Fees by role: an exchange-only order and a hybrid taker pay `taker_fee_ppm`, a maker (book or hybrid) and a resting order
filled through a route `maker_fee_ppm` (below ⇒ `FEE_TOO_LOW` / not selected). MEV: a private relay where one exists;
floors bound any loss to surplus; netted flows never reach a pool; the SCaaS testnet has no public mempool. Config:
`enabled`, `amm` (`{kind: univ2|univ3|univ4, factory, quoter, router}`), `max_hops`, `executor`, `tick`, `buffer`. EVM
only. A hybrid whose route leaves part of the taker's sell unspent is refunded to the taker if its sold part still meets
its `minFill` and limit ([CTR-DEX-0027](../contracts/dex.md#CTR-DEX-0027)); the planner sizes `outsideSell` so this is the
exception.

<a id="NODE-DEX-0018"></a>**NODE-DEX-0018** — **The node keeps no surplus: its income is the relayer share of the signed fee**
(owner). Every swap the engine builds sends its output to the DEX, so the contract pays all of it to the signers;
`GET /v1/dex/exchanges/{ref}` returns the quote at decision time beside the settled `ExchangeLegSettled` figures. With
`relayer = 0` another submitter may exchange the order; the signed limit still holds and only output it routes outside
the DEX depends on its honesty — clients therefore keep `relayer` = the venue node.

<a id="NODE-DEX-0019"></a>**NODE-DEX-0019** — **Liquidity plans are built by the submitter; the node relays them as named fields**
(spec 2026-11-10-dex-liquidity.md §11). In this round a client or a namespace with `allow_call` builds the `LiquidityPlan`
and its interactions; the node checks and relays it (`mtxLiquidity`, [CTR-DEX-0030](../contracts/dex.md#CTR-DEX-0030)); the
`OrderRouter`'s liquidity planner (quotes, routes, the default `relayer` binding) is PLANNED. The node keeps no surplus
([NODE-DEX-0018](#NODE-DEX-0018)). A note for relayers: a signer can take proceeds as a fee-free refund by listing the proceeds
token as an input with a tiny pull (the refund of step 7 carries no fee); the fee is the signer's own rate, so nothing is
stolen, but a relayer that lives on the DEX fee looks at the shape before relaying. A revert `NotLiquidityDex(dex)` from a
DEX that carries the liquidity mark is gas starvation of the token's capability check: a retry with more gas, never a
wrong DEX. An order the DEX already pulled is `consumed`, never `dead` (`LIQUIDITY_ORDER_CLOSED`, G6). No `RelayFeeRouter`
wrap of `mtxLiquidity` is built (C10). Status: the row, the pre-checks of spec §11 (the codes in
[job-api.md](job-api.md)), the liquidity
mark (read by the guard) and the retry BUILT (`guard.rs` `check_liquidity`, `liquidity_pre_checks`; through the RPC on
anvil, `tests/e2e.rs` `liquidity_pre_checks_on_a_chain`, which also found the starved revert unnamed, fixed in `abi.rs`); completion by
`LiquiditySettled` and the indexer rows SPECIFIED.

## <a id="intake"></a>5. Intake

Spam controls at the door: body ≤ 64 KiB; amounts `0 < amount < 2^128`; `nonce < 2^128` (the chain refuses a larger one, `NonceAboveCap`, review C6-5); `validUntil ∈ (now + 5 s, now + 30 days]`; a
per-market minimum (`min_base_amount`: an ask compares `amount`, a bid `receiveAmount`); at most
`MAX_OPEN_PER_MAKER = 50` open orders per maker per chain; a whole-book cap `MAX_RESTING = 10 000`; a duplicate hash ⇒
refused; the chain reads: the order open on chain (`pulled`, `minNonce`), its signature valid, the committed-balance rule above
(the DEX has no view that answers these at once, [dex.md](../contracts/dex.md#10-intake-reads-and-invariants)).

- **Relayer binding**: by default (home-bound markets) an order must name this node's relayer; `relayer = 0` is refused
  at the door — an open order anyone can settle lets a mempool watcher insert its own pair at the worst price within
  the user's limit (MEV), and another relayer can settle an IOC remainder or an order cancelled off-chain. The contract
  still allows `relayer = 0` (open relayers); markets that opt in (`unbound = 1`) accept relayer-unbound resting GTC
  orders, whose makers accept that exposure ([gossip](#gossip)).
- **DEX listing**: `dex` must be on the chain's DEX list and run by this venue for the market
  ([NODE-DEX-0016](#NODE-DEX-0016)); a signed `fee` below the venue's rate for the order's role ⇒ `FEE_TOO_LOW`
  ([NODE-DEX-0015](#NODE-DEX-0015)).
- **On-chain cancel** (costs relayer gas): only for orders in the book, at the next poll: an `mtxCancelOrder` job per
  SCaaS order on its sell token, one `mtxCancelOrders` call on the DEX per market (≤ 50); at most 20 on-chain cancels per maker per hour — beyond the cap the order is still removed from the
  book at once (this relayer is the only one that can settle it) but no gas is spent. Cancel-all only when the maker
  still has ≥ 1 open order.
- **Breaker open** (controller call 2027-01-02; owner: no): `POST /v1/dex/orders` answers the other doors' 503 before the
  order is checked or stored; cancel, cancel-all and the reads stay open, and the job of a cancel or of an earlier match
  waits `queued` like any row.

<a id="fault-attribution"></a><a id="NODE-DEX-0002"></a>**NODE-DEX-0002** — **Failed matches are attributed by evidence,
and never guessed.** An `mtxSettle` settlement that fails in simulation is attributed from the revert data of
`eth_call settleOne(s, relayer)` with `from = DEX`: an `orderHash` in it (token and DEX errors carry one,
[NODE-DEX-0015](#NODE-DEX-0015)) names the order; without one, each maker's on-chain state is read (open amount, nonce,
balance or allowance to the puller, signature) and a maker that can no longer settle is the one at fault; failing
both, each SCaaS leg's own `mtxTrade` called as the DEX calls it (outside legs name themselves); no evidence ⇒ a
prefix of the makers, else `503` ([NODE-DEX-0084](#NODE-DEX-0084)).
Built (P5). A `SigCheckGasStarved` revert of one settlement is its own failure, never retried with more gas (CTR-DEX-0008); of several, they are [added one by one](#rematch). Only a reason that points at the new order
answers `400`, and the three refusals of [NODE-DEX-0084](#NODE-DEX-0084) that need no such reason
(`MIN_FILL_NOT_REACHED_FOR_GAS`, `TAKER_CHECK_TOO_HEAVY`, `MIN_FILL_OVER_MAKER_LIMIT`); a revert of the whole `mtxSettle` call
that does not name the new order is the `503` with its text; one that points at the maker ⇒ the maker is dropped (`invalid`) and matching retries (≤ 3 rounds). Not
built: removing a maker that fails in 2 pairs with 2 different takers; the settlement round (`sync_once`) leaves out every leg of a re-matched
settlement that does not simulate (planned: only the side at fault).

<a id="taker-prefix"></a><a id="NODE-DEX-0084"></a>**NODE-DEX-0084** — **A match that does not fit one job for gas
settles its longest clean prefix of makers, and a maker rests only if an ordinary taker still fits beside it**
(controller call 2027-01-01, revised 2027-01-02; owner: no, the owner may override; BUILT 2027-01-02). An intake match
is one settlement with every maker the taker crosses, at most 128 (point 9), simulated at the job's gas
(`guard::settle_cap`). Without this rule a whole that does not fit gives the taker `400`
(`UAVerifyGas`) or `503` with nobody at fault: two heavy makers at the top of a book refuse every taker that reaches both,
and so does a large taker over many small makers.

1. **When.** Only when the whole settlement fails and [NODE-DEX-0002](#NODE-DEX-0002)'s evidence names no order: the
   call reverts `UAVerifyGas`, runs out of gas, or fails with nobody at fault. Then no order is blamed, no maker is
   dropped and none is marked `invalid`. Evidence against an order is handled as before, first. The search runs on any
   such failure, but a refusal for good (`400`, points 5 and 6) needs gas as the shown cause of the last simulation: the
   call reverted `UAVerifyGas` or ran out of gas, or `settleOne`, asked from the DEX at `pending` with the job's gas,
   answers with no revert data or `UAVerifyGas`. Only the first endpoint's answer counts: no answer, or a failover
   endpoint's, shows nothing, and the answer is the `503`. Otherwise the answer is the `503`: a settlement may fail at `pending`
   for a maker that reads healthy at `latest`.
2. **What settles.** The venue settles a prefix of the makers in the book's order, each with the fill the whole match
   gave it, never a later maker before an earlier one. The prefix taken is always one that was itself simulated
   clean: success is not monotonic in gas, so no length is inferred from another.
3. **The search, bounded.** The simulations run under the book's lock, so there are at most 5 beyond the whole's, and
   at most 8 in one intake: two rounds that evidence ends ([NODE-DEX-0002](#NODE-DEX-0002)), a whole and its 5 prefixes.
   The `settleOne` of point 1 is asked once beside them. The lengths tried, in this order,
   each once: the longest prefix for which the taker's own check, as measured, the makers' checks at their caps
   (CTR-DEX-0026's table, `guard::verify_cap`; a maker without a row counts as an ordinary taker) and the settlement's own
   work sum to the regular cap; then half of it, a quarter, an eighth; then one maker. Each length is raised to the fewest
   makers that reach the taker's minimum (point 5), and none is the whole. The first
   that simulates clean is taken. It is the longest of those tried, not always the longest there is.
4. **The taker's remainder** is handed back as the existing case of a remainder that would rest crossed: it does
   not rest, and the reply tells the fill, the remainder and the reason `MATCH_SPLIT`, so that a client sends
   the same order again. Sent before the first fill is mined, an order whose rest is under its own minimum cannot close
   yet: no error, nothing fills, and the reply says `EARLIER_FILL_NOT_MINED` beside `handed_back`; send it again then. (Simpler for a
   client, not written here: the node keeps the remainder and settles it in its next jobs by itself.)
5. **The same rules for a prefix as for a whole match:** the taker's and each maker's minimum fill, the closing rule
   and the fees. A prefix below the taker's minimum that does not close it settles nothing, so none is tried: in the
   place of the first length below it, the fewest makers that reach the minimum (or close the order) are simulated. Only
   when that one fails, for gas, is the order refused by name, `MIN_FILL_NOT_REACHED_FOR_GAS`; the makers stay as they
   were.
6. **One maker and the taker do not fit.** The rule is at the maker's own intake, not a penalty after the fact: an
   order rests only if its own check, simulated alone and its gas measured, leaves room under the regular cap
   (`settle_cap`, at most 2^24) for an ordinary taker and a one-maker settlement's own work. An ordinary taker is the
   largest single-key row of CTR-DEX-0026's table of which two, with the settlement's own work
   (`guard::SETTLEMENT_BASE_GAS`, 1,000,000), fit the cap: 5,950,000 (`mldsa65`, cached key) at 2^24, where a maker's
   room is 9,827,216; 400,000 (P-256) at 3,000,000, where the room is 1,600,000. Where no row fits twice, below a cap
   of 1,100,000, the ordinary taker is the classical row, 50,000, and the room is what the cap leaves above it and the
   work, down to none: then no order rests. A heavier maker is refused at intake, `MAKER_CHECK_TOO_HEAVY`, with its
   figure and the room; it may still take, as an immediate-or-cancel order. No kind is disabled: at a cap of 2^24 every
   single-key kind of the table rests (two of the heaviest and the work are 12,900,000 of 16,777,216), and only an
   `msig` whose own check is above the room does not. A taker heavier than ordinary that does not fit beside the first
   maker, where one maker reaches its minimum, is refused by name, `TAKER_CHECK_TOO_HEAVY`, `400`: the weight is its
   own; where its minimum needs more makers the refusal is point 5's. A check that no transaction
   holds is its own evidence, without point 1's. Orders that rest above the room, stored before this rule or under a higher
   cap, stay; the node warns at start with their count and the cap that admits them. A taker of ordinary weight that
   still does not fit with one maker (a token's own work) gets today's `503` with no order blamed.
7. **Cancels.** The DEX's `mtxCancelOrders` takes up to 50 cancels of different makers, and one ERC-1271 check
   starved of gas reverts them all. A cancel whose maker has code that is not the `SmartKeyAccount` clone goes in a
   job of its own; the others stay batched.
8. **Operators.** A lane left at the default `max_gas_per_tx` of 3,000,000 on a DEX chain matches only what one job of
   3,000,000 gas holds: the kinds whose check is at most 1,600,000 (classical, `ed25519`, P-256, `slhdsa128s`), no
   `fndsa512`, `mldsa44` or `mldsa65` order at all, and by point 6 no `msig` whose check is above that room. The node
   says so in one line at start-up for each DEX chain, with the cap and the kinds that cannot trade under it.
9. **At most 128 makers** in one intake match (`MAX_MAKERS`): a match that fails reads every maker several times under
   the book's lock, and a refused order costs its sender nothing. 128 makers of the cheapest kind are about 9,700,000 gas
   (74,251 a further maker, [CTR-DEX-0027](../contracts/dex.md#CTR-DEX-0027)). The cut is a split as for gas:
   `MATCH_SPLIT` and `handed_back`. An order whose minimum needs more makers is refused by name,
   `MIN_FILL_OVER_MAKER_LIMIT`. The makers' evidence and kinds are read side by side, at most 16 at once, and judged
   in the book's order, whichever read answers first. A failed settlement's hand-back ([re-match](#rematch)) is not cut.

*As built:* in point 3 a maker of a kind without a row counts as an ordinary taker (its measured gas is not kept); the
first length is only where the search starts, and is at most one maker fewer than the whole. In point 4 the remainder
is the reply's `handed_back`. Point 6's ordinary taker and room are `guard::ordinary_taker(cap)`. At 3,000,000 two
`slhdsa128s` orders do not fit together (2,800,000 and the work, 1,000,000), so such an order rests but trades only
with a taker of a cheaper kind. Below a cap of 1,100,000 the venue still starts and its line names every kind; at
intake every order that would rest is refused, `MAKER_CHECK_TOO_HEAVY`, and an immediate-or-cancel one is settled or
refused by its own simulation. A kind with a row is taken at its cap; only a kind without one is measured.

*Tests (required), each with its control:* a taker over makers that fit one job settles whole, with one simulation
(the control of all below); over makers that do not fit it settles a prefix in the book's order, no maker is dropped or
`invalid`, and the reply has the fill, the remainder and the reason; the prefix taken is one the recorder saw
simulated clean, with a chain whose success is not monotonic in the number of makers; never more than 8 simulations of
one intake; a failure that is not gas's refuses neither a minimum nor the taker's weight, beside each way to run out of
gas; the fewest makers at the minimum are simulated before its refusal; over 128 makers a split, the minimum above it
refused by name, a bound on the reads of one refused order and on those open at once, and the blame in the book's order
with slow answers; the first length where the kinds are heavy, and the 2^24 of point 6 past Amsterdam; a failure with evidence against a maker still drops that maker and searches no prefix; a prefix under the
taker's minimum settles nothing and is refused by name, and one that closes the taker settles; the same order sent
again after a split fills from the next maker and counts its unmined fill; a maker above the room is refused at intake
with its figure and the same order as immediate-or-cancel is taken; every single-key kind of the table rests at a cap
of 2^24; 50 cancels with one maker of foreign code make two jobs and a starved check there fails its own job alone;
the start-up line is printed at the default cap and not at a cap of 2^24. *Mutants:* a later maker before an earlier
one; a length taken without its own simulation; the bound on simulations dropped; a maker dropped on a failure for gas;
the remainder left resting crossed; the reason left out; the minimum fill not applied to a prefix; the intake's room
check dropped; the cancels of foreign code left in the batch; gas taken as the cause unasked; the fewest makers at the minimum
not tried; the bound on makers dropped; the answers taken as they come; more than 16 reads at once; 2^24 not applied.

<a id="oog-pairs"></a><a id="NODE-DEX-0006"></a>**NODE-DEX-0006** — **ERC-1271 orders whose check ran out of gas are never
restored (PLANNED, Q2 open).** The contract caps an ERC-1271 check ([CTR-DEX-0008](../contracts/dex.md#CTR-DEX-0008)); built:
the venue checks signatures with that cap and restores every failed leg still open and funded. (`_erc1271Gas(signer)`:
400k for the `SmartKeyAccount` clone codehash, else 50k; exactly 32 bytes of return data; a 7702 designator signs with its own key only, its delegate is never called — `chain::is_contract`, CTR-UA-0024, owner ruling D1 of 2026-10-30.)

## <a id="routes"></a>6. Routes

<a id="routes"></a>On the gateway listener (gateway auth applies, [gateway.md](gateway.md)); `dex_routes()` returns its
own `Router` merged into the gateway router, so the auth layer wraps it without knowing the DEX routes.

| Route | Does |
|---|---|
| `POST /v1/dex/orders` `{chain, sellToken, order, signature}` | place ⇒ `{order_hash, status: resting/partial/filled/cancelled, fills[], remaining}`, a split match also `reason: "MATCH_SPLIT"` and `handed_back`, the part neither filled nor resting, or `reason: "EARLIER_FILL_NOT_MINED"` ([NODE-DEX-0084](#NODE-DEX-0084)); `order` is a `TradeOrder`, signed in the sell token's domain (SCaaS) or as a `DexOrder` in the DEX's (outside token), per the DEX's listing |
| `POST /v1/dex/cancel` `{chain, orderHash, signature}` | `CancelOrder` (where the order lives) ⇒ removed from the book **at once**; on chain at the next poll: `mtxCancelOrder` on the sell token, or the DEX's `mtxCancelOrders` |
| `POST /v1/dex/cancel-all` `{chain, sellToken, from, batch, minNonce, signature}` | `InvalidateNonces` in the sell token's domain (its SCaaS orders) or the DEX's (outside tokens) ⇒ the lane's orders with `nonce < minNonce` removed + `mtxInvalidateNonces` job; already in force on chain ⇒ no job |
| `GET /v1/dex/markets?chain` | markets + fees |
| `GET /v1/dex/depth?chain&market&levels` | aggregated price levels of both sides (levels ≤ 200); prices are decimal strings scaled by both tokens' `decimals`, never a raw integer division |
| `GET /v1/dex/trades?chain&market` | recent fills (ring of 200 in memory; history from the feed) |
| `GET /v1/dex/ticker?chain&market` | last price, best bid/ask, volume in the ring |
| `GET /v1/dex/orders?chain&maker` | open orders of one wallet |
| `GET /v1/dex/exchanges/{ref}` | an exchange plan's quote at decision time and its settled `ExchangeLegSettled` figures ([NODE-DEX-0018](#NODE-DEX-0018)); SPECIFIED |
| `GET /v1/dex/depth?…&scope=network`, `GET /v1/dex/homes?chain&market` | network depth and DEX homes ([gossip](#gossip)) |

<a id="NODE-DEX-0003"></a>**NODE-DEX-0003** — **No WebSocket; clients poll** `depth`/`trades`. A WebSocket server would add
a dependency for no need at the volumes served.

## 7. Watcher

<a id="watcher"></a><a id="NODE-DEX-0004"></a>**NODE-DEX-0004** — **The DEX watcher has its own cursor.** One task per
chain with the same finality helpers as the indexer (`finality::{safe_head, next_range, quorum_ok}`) and a **separate
cursor** (`dex_cursor`) reads, **by emitter** (review C6-3: a log from any other address, a listed outside token included, is dropped, never acted on): leg and failure events from the DEX only, cancel and invalidation from the DEX (outside tokens' orders) or a SCaaS token (only the orders it sells), `UANoncesInvalidated(pad(addr), batch, minNonce)` (review C6-7; it drops the dead shape-0 orders of that lane from the in-memory book; the client store is not sent it) from a SCaaS token (**residual:** `UANoncesInvalidated` updates the in-memory book only; after a restart the dead orders return from the client store until a failed match heals them, bounded per order, gas only, no funds; the cheap closure, checking the nonce floor on chain when the book loads, is not built); the DEX's `LegSettled`, `MatchFailed` (an empty reason reported `out_of_gas`), `ExchangeFailed(ref, reason)` of a failing plan in an `mtxExchangeBatch` ([CTR-DEX-0028](../contracts/dex.md#CTR-DEX-0028)) — **SPECIFIED**: the ABI declares the event but no watcher decodes it yet; built with the `OrderRouter`, TODO step 6. **Built** (DEX round): `guard::reason_is_out_of_gas`, used by the venue's `revert_name`: an empty reason, or `InteractionFailed(_, _, "")` (a target that ran out of gas), reads as `out_of_gas`, `OrderCancelled`,
`NoncesInvalidated` and the market tokens' `OrderCancelled`, `NoncesInvalidated` (BUILT, P5; `UALegSettled`, a shape-1
leg's `LegSettled` with ids, read the same way, BUILT with UA-5b ([CTR-DEX-0026](../contracts/dex.md#CTR-DEX-0026)); the
venue itself sends shape-0 legs until its UA order intake (UA F5); `ExchangeLegSettled` with P7,
[indexer-feeds.md#event-normalization](indexer-feeds.md#event-normalization)), writes `dex_range` feed items and advances `dex_cursor`, then removes from the book every order
closed on chain (cancelled through any relayer, too). `settled` is final: a later `MatchFailed` does not flip it. A
separate cursor means a DEX ingest fault never blocks payment booking and vice versa.

## <a id="persistence"></a>8. Persistence

<a id="persistence"></a><a id="book-store"></a><a id="NODE-DEX-0014"></a>**NODE-DEX-0014** — **The DEX book lives in the
node store** (`dex_market`, `dex_order`, `dex_trade`); markets are admin config; settle/cancel/invalidate are `job`
rows in `~dex`; client order/trade records are seq-guarded mirrors fed by `dex_*` feed items, kept for accounting
([INT-ERP-0012](../integration.md#INT-ERP-0012)). The venue is the book's only writer; persisting it next to its settle jobs
makes "matched but no job" impossible locally. A DEX chain cuts over with its markets paused
([runbooks.md#cutover](runbooks.md#cutover)).

```sql
CREATE TABLE dex_market (id INTEGER PRIMARY KEY, chain_key TEXT NOT NULL, namespace TEXT NOT NULL,
  base TEXT NOT NULL, quote TEXT NOT NULL, fee_ppm INTEGER NOT NULL, fee_recipient TEXT,
  state TEXT NOT NULL CHECK (state IN ('active', 'paused')), body TEXT NOT NULL,   -- MarketCfg (dex.rs:187)
  gossip INTEGER NOT NULL DEFAULT 0, unbound INTEGER NOT NULL DEFAULT 0,          -- book gossip
  managed INTEGER NOT NULL DEFAULT 0);                                            -- managed markets
CREATE TABLE dex_order (order_hash BLOB PRIMARY KEY, market_id INTEGER NOT NULL, seq BIGINT NOT NULL,
  state TEXT NOT NULL, remaining TEXT NOT NULL, row TEXT NOT NULL);              -- Row (dex.rs:229)
CREATE TABLE dex_trade (tag BLOB PRIMARY KEY, market_id INTEGER NOT NULL, maker BLOB NOT NULL, taker BLOB NOT NULL,
  maker_fill TEXT NOT NULL, taker_fill TEXT NOT NULL, job_uid BIGINT,
  state TEXT NOT NULL CHECK (state IN ('pending', 'settled', 'failed')), restored INTEGER NOT NULL DEFAULT 0);
CREATE TABLE dex_cursor (chain_key TEXT PRIMARY KEY, indexed_block BIGINT NOT NULL);           -- NODE-DEX-0004
```

(`remaining`/fills are uint256 decimal text; they are never aggregated or ordered by the store.)

Transitional (BUILT): the book lives in the client database. At start `dex_book_load(chain)` loads every
`open/partial` order (signature, `remaining`, `seq`) and rebuilds price-time order; an order is matched on a **copy**
of the book, `mtxSettle` simulated, then `dex_book_commit` (orders + trade + job) runs; only on success is the in-memory
book replaced. A failed commit (a timeout included: the client may have committed) reloads the whole book and answers
`503`; `trade_ref` UNIQUE blocks double writes. A failed trade (job `dead/reverted`, or a final `MatchFailed`) is set
`failed` by the client and the node's `dex_sync` loop restores eligible orders (IOC never). The book-location
choice (<!-- example:odoo -->first phrased "Odoo hay SQLite"<!-- /example -->) was first recorded in the DEX design note `2026-10-03-dex-design.md`; the target is the node store.

Lifecycle in the venue:

1. **Start:** `Venue::start` loads markets from the config snapshot and the book from `dex_order` (every `open/partial`
   order with its signature, `remaining` and `seq`) ⇒ rebuilds price-time order (`seq` is the time); the on-chain market
   cross-check stays.
2. **Place:** door checks ([intake](#intake)) ⇒ match on a **copy** of the book ⇒ simulate `mtxSettle` ⇒ a failing
   settlement: the order at fault ([NODE-DEX-0002](#NODE-DEX-0002)) is dropped (persisted `invalid`), retry (≤ 3 rounds)
   ⇒ **one transaction** (orders upsert + trades + settle `job` INSERT in `~dex` with origin key `keccak(calldata)` +
   `feed_item(dex_order/dex_trade)` in the market's namespace) ⇒ only then replace the in-memory book. A trade tag is
   unique, so a trade is never recorded twice.
3. **Failed trade** (settle job `dead`/`reverted`, or a final `MatchFailed`): the venue marks the trades `failed` and
   restores fills in the same transaction. IOC orders are **never** restored (they do not rest); a regular order still
   open and funded on chain gets its `fill` back, makers first, and **goes through the matcher again** with its old `seq`
   (time priority kept) — not inserted directly: if both sides are healthy (the job died for a relayer reason), a direct
   insert would leave a crossed book; through the matcher they match again into a **new** trade (tag salted per
   process + counter, never a replay of the old tag), simulated and committed. Otherwise the order is dropped. Orders
   cancelled on chain (also through another relayer) arrive as final `OrderCancelled/NoncesInvalidated` and are
   removed from the book.
4. **Final:** the watcher sees `LegSettled`/`MatchFailed` in a final range ⇒ trade `settled` ⇒ booked by the
   client.

<a id="NODE-DEX-0010"></a>**NODE-DEX-0010** — **A late settled trade debits a restored order.** If a trade marked
`failed` and restored later turns out `settled` (a late `LegSettled` after recovery), the venue subtracts that amount from
the restored order's `remaining` on the next pass (a `dex_trade` item settled late ⇒ `remaining` reduced). Test: a late
`LegSettled` after recovery ⇒ no phantom liquidity left in the book.

Transitional (BUILT): the book is persisted in the legacy client over the pull protocol (`dex_markets`,
`dex_book_load`, `dex_book_commit` with a full reload on commit failure or timeout, `dex_sync` for failed trades,
`dex_fill_ingest` with the indexer key, `dex_cursor`); on cutover the transitional node imports open orders once
through the legacy `dex_book_load`, then resumes markets in the node.

## <a id="gossip"></a>9. Gossip

<a id="gossip"></a><a id="NODE-DEX-0012"></a>**NODE-DEX-0012** — **DEX book gossip, two order modes per market.**
**Home-bound** (default; `dex.rs` l.552–554): an order bound to relayer `r` is matched and settled **only by the home** that proved `r` in
its announce ([gossip.md#announce](gossip.md#announce)); `TradeLib.precheck` (`relayer ∈ {0, submitter}`; `SCaaSDexV1` l.263, l.267 before P5) makes this
**hard**, and with `pulled + fill ≤ amount` and each settlement in its own self-call (`MatchFailed`) **no fill can be
settled twice in either mode**; the rules below only keep honest nodes from wasting gas and showing phantom fills. Other nodes keep read-only replicas — a home register (highest `home_seq` wins) joined with chain facts
(`filled = max`, `closed = or`) — and replicate/advertise only **DEX-trusted homes**. **Relayer-unbound**
(`dex_market.unbound = 1`, maker opts in per order with `relayer = 0`): resting GTC orders only; one deterministic
**claimant** may match during `claim_ms`, then any node matches its own (bound) takers against it; cancel is final only
when mined. In both modes `filled[orderHash]` (no overfill, pair-isolated `MatchFailed`) is the arbiter. Topics per
market. Bound liquidity is fragmented per home; unbound makers accept execution by **anyone** (not only nodes) within
their limit, and an off-chain cancel does not bind until mined.

Roles:

- **Home** of a home-bound order = the node that alone proved the order's `relayer` in its live announce. Only the home
  holds it in its venue (`dex_order`) and matches/settles it. Our venue accepts bound orders only for our relayer.
- **DEX-trusted homes** ([NODE-DEX-0013](#NODE-DEX-0013)): admin pre-trusted (`gossip_trusted.dex = 1`) or automatically
  trusted, and not blocked (`dex = -1`) or demoted. Untrusted homes are replicated only within their small caps (beyond
  them `UNTRUSTED_HOME`: forwarded, not stored) so their settles can be credited, and are never shown to wallets by
  default: a taker who signs an order bound to an untrusted home gives that home a free option until expiry.
- **Claimant** of an unbound order (`relayer = 0`, market `unbound = 1`) = the node that won the deterministic claim;
  every node may later match it.
- **Replica** = `dex_replica` rows ([store.md#gossip-tables](store.md#gossip-tables)) for orders we do not hold as
  home. Bound replicas are read-only; unbound replicas that passed our own [intake](#intake) reads are matchable in our venue.
- RPC-less nodes keep no replica: they forward dex traffic only (replicas need chain events).

Messages (`scaas-dex/1`, wire format in [gossip.md#wire](gossip.md#wire)):

| `type` | From | Effect at the home / claimant | Effect elsewhere |
|---|---|---|---|
| `route_order` | anyone: a gateway that received a **bound** order for another home | intake exactly as `POST /v1/dex/orders` (the chain reads, per-maker caps, cumulative commitment) | forward only |
| `route_cancel`, `route_invalidate` | anyone | bound: as `POST /v1/dex/cancel` / `cancel-all` (remove now, on-chain job). Unbound: stop matching it now, submit the on-chain cancel | bound: replica `closed` only after the home's `book` or the chain event. Unbound: stop matching it now (honest nodes); `closed` only when `OrderCancelled`/`NoncesInvalidated` is mined |
| `book` | home / claimant only, on every change: rest, partial fill, close (fill, cancel, expiry, IOC rest) | — | replica merge |
| `head` | home / claimant, every 30 s per market | — | compare `max_home_seq` then `digest` ⇒ `/scaas/sync/1` `book` when different |

`digest = SHA-256(concat over open orders sorted by order_hash of order_hash ‖ home_filled(32) ‖ u8(home_closed))`,
computed over the **home register only** (no chain facts, no wall clock), so a replica that has every update
reproduces it exactly. Immediately-filled taker orders are not published as `book` (only resting state is book state).
Publish-side rule: the gateway never publishes `route_*` for `sig_kind = erc1271` (receivers cannot verify it without
RPC); it answers the wallet with the home's gateway URL instead.

Merge and convergence:

```
on book(upd)  if upd.home_seq > rep.home_seq:            # home register: highest home_seq wins
                  rep.home_seq, rep.home_filled, rep.home_closed = upd.home_seq, upd.filled_total, upd.state == closed
on chain(ev)  rep.chain_filled = max(rep.chain_filled, ev.filledTotal)       # OrderFilled (DEX watcher)
              rep.chain_closed = rep.chain_closed or ev is OrderCancelled / NoncesInvalidated covering it
view          filled_total = max(rep.chain_filled, rep.home_filled)
              closed       = rep.chain_closed or rep.home_closed or now > expiry
```

The home register is last-writer-wins on a total order (`home_seq`, assigned by the single home); the chain part is
`max`/`or`. Both are commutative, associative and idempotent, so any two replicas that have seen the same set of
updates hold the same state whatever the delivery order; `head`/sync supplies missing updates. For **bound** orders the
home publishes a `book` for a fill when the settle job is `signed` (optimistic), and once more when it is `mined`; if
the settle fails (`dead`/`reverted`, restore) it publishes `state = resting` with the restored `filled_total` at a
higher `home_seq`. For **unbound** orders fills are published **only at `mined`** (several nodes may race; nobody shows
a phantom fill). A chain `closed` is final. `home_seq` is restart-safe: `home_seq = max(stored + 1, unix_ms)` (as the
announce `version`), so a restored store never goes backwards.

Validation (dex topic):

- V0 (8 KiB), V1 (canonical bytes), V2 (topic = chain/dex/market; the order's `base`/`quote` match the topic pair).
- V3: `book` with `home_seq ≤ stored` ⇒ Ignore; `route_*` whose `order_hash` is already in our venue or replica ⇒
  Ignore.
- V4 deterministic ⇒ Reject: maker EIP-712 recover for `sig_kind = eoa` (low-s); `pubkey ↔ home` and the Ed25519
  signature over `dexbook_msg`/`dexhead_msg`; `claim_until ≠ 0` on a bound order or `= 0` on an unbound one.
- V4 state-dependent ⇒ Ignore: `home` is not the sole prover of `order.relayer` (`NOT_HOME`); home not DEX-trusted
  (`UNTRUSTED_HOME`, forwarded, not stored); unbound order in a market that is not `unbound` for us; unbound claimant
  that loses the claim (`NOT_CLAIMANT`, forwarded, not stored); `erc1271` order outside a home/claimant `book`; an
  order whose `dex` is not on our chain profile's DEX list (`DEX_NOT_LISTED`, neither stored nor forwarded,
  [NODE-DEX-0016](#NODE-DEX-0016)).
- V6: per-maker 5/s; per home ≤ 10 000 replica orders, ≤ 50 open per (home, maker) (`MAX_OPEN_PER_MAKER`); per
  claimant ≤ 1 000 unbound orders.
- V7: market unknown to us ⇒ forward, do not store.

Matching, settling, routing (home-bound):

- Only the home matches and settles (settle `job` in `~dex`).
- Gateway `GET /v1/dex/depth?…&scope=network` aggregates our book and **DEX-trusted** replicas per home (levels tagged
  with `home`, `trusted` and the home's gateway URL from the announce); `GET /v1/dex/homes?chain&market` lists trusted
  homes with their relayer addresses. `&include_untrusted=1` adds untrusted homes, tagged `trusted: false` with their
  credit progress. A wallet that wants a replica's liquidity signs a taker order with `relayer =` that home's relayer
  and posts it to that home's gateway directly (preferred: not visible on gossip before matching) or to any gateway,
  which publishes `route_order`.
- **Routed expiries** (taker order bound to another home): trusted home — default and max 300 s; untrusted home —
  default 60 s, max 120 s (**arbitrary**); the gateway refuses longer ones. Wallet requirement: before signing for an
  untrusted home, show a blocking warning "this venue is not yet trusted; it holds a free option on your order until it
  expires (≤ 2 min)".
- A firm quote exists only at the home; replica depth is indicative (lag ≤ gossip latency, ≤ 30 s after a missed
  update via `head`).

Relayer-unbound orders (market option `unbound = 1`; requires `gossip = 1` and a public chain):

1. **What may be unbound.** Only resting GTC maker orders. Unbound IOC/FOK orders are refused at intake (they are
   takers: bound to the matching node) and are never gossiped. A maker chooses per order (`relayer = 0`) and only where
   the market allows it.
2. **Intake** at any node: the [intake](#intake) checks, the chain reads among them. The node then publishes a `book` with
   `claim_until = published_at + claim_ms` (default 10 s, arbitrary) and becomes a **candidate claimant**.
3. **Deterministic claim.** Several nodes may receive the same order (the wallet posted it twice). Every node keeps, per
   `order_hash`, the candidate with the **lowest** `claim_rank = SHA-256(order_hash ‖ peer_id)` among valid `book`s
   seen within `claim_grace = 2 s` (≥ gossip p99) of its own `first_seen_ms`. No node matches an unbound order before
   `first_seen_ms + claim_grace`. Each node independently computes the same winner from the same set of candidates; a
   candidate arriving after the grace is ignored.
4. **Claim window.** Until `claim_until`, only the claimant matches the order (honest nodes). After it, any node with
   the order in its replica and `checked_ok = 1` (its own intake reads, within budget) loads it into its venue and
   matches its **own bound** takers against it; settle simulation (`eth_call settle`) must succeed before sending. Two
   nodes that match the same maker in one block: the second pair fails `Overfill`/`MatchFailed` on chain, the loser
   restores its taker; a batch with no surviving pair reverts `NothingSettled`, which the simulation usually catches.
5. **Cancel is on-chain only.** An unbound order is `closed` only when `OrderCancelled` (or `NoncesInvalidated`) is
   mined. On a maker-signed cancel every honest node stops matching at once and the receiving node submits the
   on-chain `cancel` at once; the per-maker 20/h cap does not apply to unbound orders (bounded by
   `MAX_OPEN_PER_MAKER`). The API and wallet say "cancel final when mined".
6. **What makers accept** (stated in the wallet before signing `relayer = 0`): `settle` is permissionless, so
   **anyone** — not only nodes — may settle the order at any price within its limit until it is cancelled on chain or
   expires; with `feeRecipient = 0` the relayer fee goes to whoever settles (target: whoever submits `mtxSettle` earns
   the relayer share of every fee in that settlement). The claim window binds only honest nodes.
7. Fees, `maxFeePpm` (target: the signed `fee`), partial fills and price checks are the contract's, unchanged.

<a id="home-trust"></a><a id="NODE-DEX-0013"></a>**NODE-DEX-0013** — **DEX homes become trusted automatically** after
`dex_trust_min_settles = 20` **credited settles** in a `dex_trust_window = 14 d` involving ≥
`dex_trust_min_counterparties = 5` distinct maker/taker addresses (all three **arbitrary**); admins may pre-trust or
block (block wins). Credit comes only from chain facts the home cannot fabricate for free. A determined farmer with 5
funded EOAs and 20 cheap settles in 14 days gains trust; bounded by demotion and short routed expiries. `# ponytail:
counterparty-count heuristic; add funding-graph analysis if farming shows up.`

Inputs come from our DEX watcher (`Matched`, `OrderFilled`, `MatchFailed`) plus one `eth_getTransactionByHash` per
settle tx of a candidate home (within the RPC budget of the intake reads).

- **Credited settle** (one row per settled pair `ref` in `dex_home_credit`), all of: (1) the settle tx's `from` (=
  `msg.sender`) is a relayer address that **only** this home proves (a shared lane credits nobody); (2) the maker order
  of the pair appeared in a valid home-signed `book` we received ≥ 60 s before the settle block (liquidity was visible
  to the network before it was hit); (3) neither maker nor taker is one of the home's proved lane/relayer addresses,
  and maker ≠ taker (the contract already refuses `M.maker == T.maker`); (4) the pair settled (not `MatchFailed`) and
  the block is final.
- **Trusted** when, inside the window: credited settles ≥ 20 **and** distinct counterparty addresses (makers ∪ takers
  of credited pairs) ≥ 5. Re-evaluated hourly and on each credit; trust lapses when the window no longer satisfies the
  rule (no permanent trust from history alone).
- **Demotion** (30 d, counters cleared, `dex_home_state.demoted_until`, metric + audit), on proof only: (1) a
  home-signed `book` contradicted by the chain at finality — `home_closed = 0` for an order the chain shows closed, or
  `home_filled` below the chain's final `filledTotal` — and not corrected by a higher `home_seq` within 120 s; (2) ≥ 3
  `MatchFailed` in 24 h on settle txs sent by the home's relayer whose reason is a limit violation (price, overfill,
  FOK, expiry, nonce, `maxFeePpm`): matching outside order limits; (3) two valid home-signed `book`s with the same
  `home_seq` and different content (equivocation). An admin block (`dex = -1`) overrides everything; an admin
  pre-trust (`dex = 1`) skips the counters but not demotion by proof.
- Not provable, and therefore bounded rather than detected: a home that sits on a crossing routed taker (free option).
  Short routed expiries bound it.

Gossip of the book is built after the store-backed venue; non-EVM books (Sui, Aptos, Solana, Cosmos, Soroban, GRAM:
relayer-bound settlement, [networks/README.md](../networks/README.md)) are **PLANNED**.

## <a id="managed-markets"></a>10. Managed markets

<a id="managed-markets"></a><a id="NODE-DEX-0011"></a>**NODE-DEX-0011** — **Managed markets are home-bound and check
eligibility at intake.** A licensed operator runs its own `SCaaSDex` instance with managed pairs
([CTR-DEX-0012](../contracts/dex.md#CTR-DEX-0012)). Node config per market: `dex_market.managed = 1`, `unbound = 0`
(forced), `gossip = 0` (default), `eligibility_tokens` (the regulated legs, read from `versionOf(token).kind`). Group 3s
([CTR-AS-0031](../contracts/asset-suite.md#CTR-AS-0031); BUILT, UNAUDITED): the registry check runs under `KYC` (controls bit 6, both
masks); under a list that is on, intake reads `listFlagsOf` of the seller, the DEX, its puller and the receiver (`NOT_ALLOWED`,
`DENIED`). The watcher reads the lists live, once per leg and round (one `regulatedConfig`), **before** the client ingests the range
and before the book lock; a transport error, or a failover endpoint's answer, fails the round, so the same range is read again (fail
closed, never skipped). A token's own odd answer does not (below).
`DeniedSet(on)` / `AllowedSet(off)` of an account, while its bit is on in the leg's live `controls`, drops that account's orders of
the leg, both sides, only if its live `listFlagsOf` refuses it; `FeatureEnabled(8 | 9)` re-reads every maker and receiver the same
way. The leg's list halt is computed, never toggled: `halt = !L(DEX) || !L(puller)` from the live `controls` and both live flags,
at start (and so after a restart), on every list event naming the DEX or its puller and on `FeatureEnabled(8 | 9)`, from the first
endpoint's answers only (`a_halt_on_a_failover_answer_is_not_kept`). The bits 8 and 9 are never cleared, so no other event changes it. A
halt declared after the start is seen once its block is final, by a node that runs the indexer module; intake reads the lists live meanwhile.
<a id="odd-token"></a>**A token's own odd answer halts its own markets only** ([the rule](indexer-feeds.md#token-answer-never-stops);
controller call 2027-01-01; BUILT, UNAUDITED). A SCaaS token that reverts, halts within the view's 10,000,000 gas or answers what does not
decode, at start, when a market opens, in the list reads of a round or in the read of an order's unmined fill: its markets halt,
alerted `TOKEN_ANSWER_ODD` with its address, and intake refuses by that name. The answer is never read as "admitted" and drops no order;
the round, the start and every other market go on. Only the endpoint's failure stops them. **What ends it:** the venue's loop reads
each such token again at every poll, with or without a new block, an event or an indexer module: its interface and config, its halt,
the list flag of every maker and receiver of its orders (the list events of meanwhile) and its unmined fills. The halt ends when all of it is
read from the first endpoint and stored; the accounts refused then leave the book as above. *Known limit:* a maker refused while its
failed trade waited is not in the book then: its order rests again until a match or the token refuses it, and never settles. A frozen account's orders leave by
`AccountFrozen` meanwhile too. A token of a regulated kind that does not answer this node's interface id (below) is read again the
same way. At the settlement round a failed trade whose token does not answer waits unacked and holds no other. The registry's answers are not a
token's: an unread one refuses the order with 503, or is named in the alert. Tests: `a_tokens_odd_list_answer_halts_its_own_markets_only`,
`a_tokens_odd_answer_at_start_halts_its_own_markets_only`, `a_tokens_odd_answer_holds_its_own_failed_trades_only`.

<a id="rematch"></a>**Failed trades of one market go back in one job only if that job fits** (review E-1, 2027-01-01; BUILT, UNAUDITED).
The re-match is simulated market by market, as the one `mtxSettle` its job is, with the gas that job may have
([NODE-DEX-0083](#NODE-DEX-0083)). If that call is not clean (`UAVerifyGas` and `SigCheckGasStarved` revert it whole, and a settlement
may starve behind the others), the market's trades are added one by one, each kept if the call of all the kept ones and it passes. A trade
whose settlement fails on its own is acked and its orders are left out. One that only does not fit beside the others waits unacked and is tried
first, so alone, in the next round; one that fits no transaction waits behind all the others until its orders expire. A round asks one
simulation per market with failed trades and at most 24 more (`SPLIT_SIMULATIONS`; they run under the book's lock); what is left over keeps
its place for the next round. The order is kept in memory: after a restart it is the client's. *Known limit:* an endpoint that ends a
simulation by its own time limit answers as a failed transport, and the round is read again. Tests:
`failed_trades_too_heavy_together_settle_in_turn`, `a_bad_failed_trade_holds_no_good_one`.

On a regulated leg `FeatureEnabled(28)` reruns the venue's `VENUE_NOT_ELIGIBLE` alert (tests `list_effects_follow_the_live_bit`,
`list_halt_is_computed_from_live_reads`, `an_unreadable_list_fails_the_round_before_the_cursor`; Fable review of ua-mtx-merge,
venue P2-1, P2-2, P3-1, P3-2). *Known limits* (recheck R-3, R-4; PLANNED, open): the drops of a round (lists and
`AccountFrozen`) are applied after the client ingested the range; if `dex_book_commit` then fails, the book is reloaded from the
client and those orders rest again until a match fails at simulation (the halt, in memory, is kept); target: keep the round's
drops pending and apply them again next round. The live reads are at `latest` while the events are final: an edit undone at an
unfinalized block that is later reorged out leaves the leg open (or a maker resting, or the reverse, a leg halted) until the
next list event or a restart; the token stays the arbiter and intake reads live.

| Point | Check | Refusal |
|---|---|---|
| Order intake | `relayer == our lane` (mandatory for managed); relayer `feeMode == NONE` on regulated legs (the relayer fee recipient would need an eligibility record); for each regulated leg: maker not frozen, `canReceive(maker)` for the token the maker buys, token not paused | `NOT_ELIGIBLE {reason}`, `UNBOUND_FORBIDDEN`, `FEE_FORBIDDEN`, `PAUSED` |
| Expiry | `expiry ≤ min(now + 30 d, receiver attestation validUntil)` | `ATTESTATION_SHORTER` |
| Before each settle simulation | the regulated-token pre-check for maker → taker and taker → maker on each regulated leg; market fee recipient `canReceive` | pair dropped, both orders re-checked |
| Events | `AccountFrozen` (maker ⇒ drop the maker's orders), `Paused` (stop matching the market until `pausedUntil`), `Attested` with flags 0 or `AttesterSet(…, false)` (drop affected makers) | — |

On chain the token is the arbiter regardless: a pair that slipped through fails alone (`MatchFailed`).

Status (ua-mtx-merge T35, regulated-kinds spec §7). **BUILT** (`dex/venue.rs`) on every market with a regulated leg (a SCaaS
leg answering `type(IRegulatedToken).interfaceId`, read at start), managed or not: the intake pre-check, read live on each
regulated leg — `PAUSED` (`regulatedConfig().pausedUntil`; the market halts), `FROZEN` (`isFrozen` of the seller on the token
it sells), `VENUE_NOT_ELIGIBLE` (the DEX's own `R` on the leg), `NOT_ELIGIBLE` (the receiver, `destination` or else `from`,
on the token it buys, with `canReceive`'s reason 1–4), `ATTESTATION_SHORTER` (an order's `validUntil` past the receiver's
attestation, with `ALLOWLIST` on); `R` is computed with `scaas_ua::regulated::can_receive` over the registry's
`complianceOf` and `kycProviderEnabled`, on the chain's `compliance_registry` only (`REGISTRY_NOT_CONFIGURED`,
`REGISTRY_MISMATCH` otherwise; its code hash checked when the venue loads, which fails closed). Events: `AccountFrozen`
drops the account's orders selling that token (`invalid` to the client store; its orders buying it stay), `Paused` halts
the market until `pausedUntil`, `Unpaused` reopens it, and it reopens at `pausedUntil` with no event; a failed trade on a
halted market waits unacked. A settlement or leg probe that reverts `TokenPaused` blames no order: the market halts until
the revert's `until` and the taker is refused `PAUSED` (F-16). The venue never assumes its own `ELIGIBLE_CONTRACT` rows (an
operator step of the registry admin, owner 2026-11-06, [ops.md](ops.md#regulated-legs)): at load it alerts
`VENUE_NOT_ELIGIBLE` for the DEX and its puller by name, and intake refuses as above. A token of a regulated kind by the factory
(`versionOf(token).kind` 8 to 13) that does not answer that id is of a release this node does not know: its markets halt, the load
alerts and intake refuses `REGULATED_INTERFACE_UNKNOWN`; it is never taken for a plain token. Tests: `dex::venue::tests::{
an_unknown_regulated_interface_is_refused_by_name, market_halts_on_paused_and_reopens, token_paused_not_grief_scored, regulated_leg_precheck_refuses_by_name,
account_frozen_drops_the_makers_orders}`. **Still SPECIFIED:** the managed-market config (`managed`, `unbound`, `gossip`,
`eligibility_tokens`, `UNBOUND_FORBIDDEN`, `FEE_FORBIDDEN`), the fee-split recipients' `canReceive`, the explicit
pre-settle re-check (the settlement simulation is the check today), drops on `Attested` with flags 0 and on
`AttesterSet(…, false)`, and the gossip rules. Open (for the owner): the reason table of asset-suite §2.3 numbers `4` frozen,
`5` paused, `6` balance, while `canReceive` (spec §3.1) returns `4` for denied; the venue names each refusal instead of one
number.

Gossip: managed markets are **not gossiped** by default: wallets post to the venue's gateway; `route_order` for a
managed market is refused (`MANAGED_LOCAL`). If the operator enables gossip (`gossip = 1`): home-bound replicas only,
listed only for homes with `gossip_trusted.dex = 1` (admin pre-trust); automatic trust ([NODE-DEX-0013](#NODE-DEX-0013)) is
not computed for managed markets (a settle history is not a licence); depth is indicative; `unbound` stays 0.
Private-profile chains: managed markets are never on gossip ([gossip.md#private-isolation](gossip.md#private-isolation)).

| Abuse | Outcome |
|---|---|
| Third party settles two eligible makers' signed unbound orders | our wallets never sign `relayer = 0` for managed markets and intake refuses them; a maker who signs one elsewhere accepts it; the token still enforces eligibility |
| KYC revoked between intake and settle | pre-settle re-check; else the pair fails on chain |
| Resting-order privacy | not gossiped by default; fills are public on chain as for any trade |
| Venue or relayer fee to an ineligible recipient | relayer fees `NONE` on regulated legs; the venue's market fee wallet carries ordinary eligibility flags for its operator |
| Wash trades by the venue | out of scope of the contract (venue licence, surveillance); every fill is on chain |

## <a id="tests"></a>11. Tests

<a id="tests"></a>cargo: price-time matching, partial fills, IOC, FOK, match limits == contract, snapshot/reload
(durable), spam controls, digest KAT, event decoding; dust maker at the head + deeper maker ⇒ the taker matches the
deeper maker; a poisoned-`feeToken` maker with "healthy maker, failed pair" blocks neither other takers nor recovery;
an empty `MatchFailed` reported `out_of_gas`; `min_nonce < 2^(w−1)` per network (Sui/Aptos `w = 128`, Solana `w = 64`); over-commitment while a trade is pending; an on-chain market fee raise ⇒ the market stops
being served within one poll; IOC single maker on the Move/Solana families; a late `Matched` after recovery debits the
book. e2e (anvil ports 31950–31959, gateway 18650–18659, a `SCaaSDex` clone): orders through the gateway, no
allowance → partial match → `mtxSettle` job → balances, fee split; restart ⇒ book intact; cancels on the token and
cancel-all; an outside-token `DexOrder` through the puller. Built (P5) in `dex.rs`: two makers in one settlement; a
maker offered less than its minimum is skipped; FOK filled across two makers; an IOC remainder never rests; `ESCROW` refused;
signed `fee` below the taker rate ⇒ `FEE_TOO_LOW`; `dex` off the chain's list ⇒ `DEX_NOT_LISTED` at intake and never
replicated; cancel on the sell token closes the order on the mined `OrderCancelled`; the DEX's balances unchanged after
every settlement. DEX round (BUILT, 2026-10-30): `min_fill` is the signed `minFill`; a maker filled at a fraction of its order; a leg below `min_base_amount` skipped unless it closes the order; a large `minFill` in the `min_fill` depth bucket and out of the ticker; the call table pins `mtxHybrid`, `mtxHybridVia` and `mtxExchangeBatch` (19 rows, only a listed DEX) with their selectors and an encode / decode round trip against the three new `dex_order_kat.json` keys; a wrapped empty `InteractionFailed` is `out_of_gas`; e2e on anvil: a fill below half an order settles through the gateway. `OrderRouter`: route finder (hops, cycles), coincidence of wants, quote → plan → simulation,
exchange-only intake split, `amm_fill` on resting orders, fee-by-role refusal, `/v1/dex/exchanges/{ref}`. Managed markets: intake refusals
per reason; drop on `AccountFrozen`/`Paused`/revocation/attester disable; pre-settle re-check; unbound and fee refusals;
gossip refusal and admin-trust-only listing. Book gossip: merge commutativity/idempotence (proptest over update orders ⇒
equal replicas and equal `head` digest); restore at higher `home_seq`; `home_seq` after store restore > before; spoofed
`book` (bad key ⇒ Reject; not the sole prover ⇒ Ignore); untrusted home stored within its small cap, not listed by
default, listed `trusted: false` with `include_untrusted=1`; credit rules (settle from a non-sole or foreign relayer,
order not seen in a book ≥ 60 s earlier, counterparty = home lane ⇒ no credit); 20 credited / 5 counterparties ⇒
trusted; each demotion proof ⇒ demoted 30 d; admin block wins over auto-trust; routed expiry caps 300 s / 120 s;
unbound claimant tie-break identical over permuted arrival orders within the grace, late candidate ignored; unbound
IOC/FOK refused at intake; unbound fills published only at `mined`.
