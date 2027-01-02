//! DEX venue: the I/O around `Book` (NODE-DEX-0001, -0015, -0016). One venue per chain and DEX, the book's ONLY writer.
//!
//! - Persisted in the client over `/json/2` (RS5-2): every book change is ONE `dex_book_commit` (orders + trades +
//!   jobs); only success replaces the book in memory; a failure reloads the book from the client (review D20).
//! - Settlements go through the client outbox like every job: `mtxSettle` and the DEX-side cancels as `call` jobs to
//!   the DEX, the token-side cancel and invalidation as `ua_metatx` jobs naming their `entry` (job-api.md, CTR-MTX-0030).
//! - Intake reads the order's state where it lives (NODE-DEX-0015, dex.md §10): a SCaaS sell token keeps a
//!   `UATradeOrder`'s fill state and cancels (`tradeOrderDigest`, `pulled`, `minNonce` by id, `balanceOf` or a derived
//!   id's `balanceOfUA`), the DEX keeps an outside token's `DexOrder` (`dexOrderDigest`, `pulled`, `minNonce`, and
//!   `allowance(from, puller)`).
//! - A shape-1 order is authorized as the token's `authorize` does (ua-mtx-merge T17, R12): a native id by its own key
//!   (`SigCheck`, `keyData` and `members` empty, R17), a derived id by the registry's `requireAuthorized` under `trade`.
//! - The final-event watcher has its own cursor (RS5-8): a DEX failure never blocks payment finality.
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use alloy::eips::BlockNumberOrTag;
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::{Filter, Log, TransactionRequest};
use alloy::signers::Signature;
use alloy::sol_types::{SolCall, SolError, SolEvent};
use anyhow::{anyhow, bail, Context, Result};
use futures::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tracing::{info, warn};

use super::{
    auth_of, dex_closed, hex_of, kind_by_factory, order_of, pair, trade_of, ua_sig_json, Auth,
    Book, DexOrder, ISCaaSDex, MarketCfg, Placement, PlannedSettlement, Resting, Row, UATradeOrder,
    WireOrder, CLOSED_MARKETS, FLAG_IOC, KIND_OUTSIDE, KIND_SCAAS, MAX_MAKERS, PURPOSE_TRADE,
};
use crate::abi::{
    IComplianceRegistry, IMtxIds, IRegulatedToken, IToken, IUALedger, IUARegistry, TradeFill,
    IERC165,
};
use crate::chain::{classify, classify_sim, is_contract, Chain, SimError};
use crate::external_pull::ExternalPull;
use crate::finality::{next_range, quorum_ok, safe_head, Mode};
use crate::guard::may_keep;
use crate::metatx::native;
use crate::submit::now;

/// Rounds of "drop the maker at fault and match again" before giving up (NODE-DEX-0002).
const MAX_ROUNDS: usize = 3;
/// Simulations of one sync round beyond the first of each market (they run under the book's lock): what is left over waits for the next.
const SPLIT_SIMULATIONS: usize = 24;
/// Reads of one intake's makers asked side by side.
const READS_AT_ONCE: usize = 16;
const RECENT_TRADES: usize = 200;
/// On-chain cancels cost relayer gas: at most this many per signer per hour (review D14).
const ONCHAIN_CANCELS_PER_HOUR: usize = 20;
const CANCEL_BATCH: usize = 50;
const MAX_LOG_SPAN: u64 = 1000;
/// Cancels and invalidations never expire on chain; the job carrying one is given a day.
const CANCEL_JOB_SECS: u64 = 86_400;
/// `SigCheck.ERC1271_GAS` and `SCaaSDex.SMART_KEY_1271_GAS` (CTR-DEX-0008, CTR-ACC-0005).
const ERC1271_GAS: u64 = 50_000;
const SMART_KEY_1271_GAS: u64 = 400_000;
const MAGIC_1271: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];
const PPM: u64 = 1_000_000;

/// Error for the client: `Bad` = 400 (the order's fault), `Unavailable` = 503 (RPC or client store).
#[derive(Debug)]
pub enum VenueError {
    Bad(String),
    Unavailable(String),
}

impl std::fmt::Display for VenueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VenueError::Bad(s) | VenueError::Unavailable(s) => f.write_str(s),
        }
    }
}

fn bad(e: impl std::fmt::Display) -> VenueError {
    VenueError::Bad(e.to_string())
}

fn down(e: impl std::fmt::Display) -> VenueError {
    VenueError::Unavailable(e.to_string())
}

/// One settlement's simulation at intake.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Sim {
    Clean,
    /// The call reverted for its gas, or burnt it.
    Gas,
    /// The settlement failed inside the call, which does not say why.
    Failed,
}

/// The answers of `reads`, in their own order whichever comes first, [`READS_AT_ONCE`] asked side by side.
fn in_order<F: Future>(reads: Vec<F>) -> impl stream::Stream<Item = F::Output> {
    stream::iter(reads).buffered(READS_AT_ONCE)
}

#[derive(Debug, Clone, Serialize)]
pub struct TradeView {
    pub market_id: i64,
    pub tag: String,
    pub price: String,
    pub base_amount: String,
    pub taker_side: &'static str,
    pub at: u64,
}

#[derive(Debug, Serialize)]
pub struct PlaceReply {
    pub order_hash: String,
    pub status: &'static str,
    pub fills: Vec<Value>,
    pub remaining: String,
    /// `MATCH_SPLIT` (NODE-DEX-0084): the match did not fit one job or had too many makers; `handed_back` neither filled nor rests, send the order again.
    /// `EARLIER_FILL_NOT_MINED`: what is left is under the order's minimum and closes it only once its earlier fill is mined; then again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handed_back: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MarketsReply {
    dex: Address,
    markets: Vec<MarketCfg>,
}

#[derive(Debug, Deserialize)]
struct LoadReply {
    rows: Vec<Row>,
}

/// One leg of a failed trade; `row` None = the order is closed in the client (cancelled/expired/invalid): never
/// handed back (review I3).
#[derive(Debug, Deserialize)]
struct FailedLeg {
    row: Option<Row>,
    fill: String,
}

#[derive(Debug, Deserialize)]
struct FailedTrade {
    tag: String,
    taker: FailedLeg,
    makers: Vec<FailedLeg>,
}

/// Failed trades of one market matched again ([`Venue::rematch`]): the book after it, what settles and the orders handed back.
struct Rematch {
    book: Book,
    settlements: Vec<PlannedSettlement>,
    touched: Vec<(i64, Resting)>,
}

#[derive(Debug, Deserialize)]
struct SyncReply {
    failed: Vec<FailedTrade>,
}

#[derive(Debug, Deserialize)]
struct CursorReply {
    indexed_block: u64,
}

/// One book change, written to the client in ONE transaction (`dex_book_commit`).
#[derive(Debug, Default, Serialize)]
pub struct Commit {
    pub orders: Vec<Value>,
    pub trades: Vec<Value>,
    pub jobs: Vec<Value>,
    pub acks: Vec<String>,
}

impl Commit {
    fn is_empty(&self) -> bool {
        self.orders.is_empty()
            && self.trades.is_empty()
            && self.jobs.is_empty()
            && self.acks.is_empty()
    }

    fn order(&mut self, market_id: i64, r: &Resting, state: &str) {
        let row = Row::of(r);
        self.orders.push(json!({
            "market_id": market_id, "order_hash": row.order_hash, "sell_token": row.sell_token, "order": row.order,
            "signature": row.signature, "auth": row.auth, "remaining": row.remaining, "seq": row.seq, "state": state,
        }));
    }
}

fn state_of(r: &Resting) -> &'static str {
    if r.remaining.is_zero() {
        "filled"
    } else if r.remaining < r.order.amount {
        "partial"
    } else {
        "open"
    }
}

/// An on-chain cancel waiting for the next sync: `(market, the order as it rested with the CANCEL's signature in `auth`, the
/// sell token's contract kind, the signer runs code of its own)`; the shape says where it goes.
type PendingCancel = (i64, Resting, &'static str, bool);

#[derive(Default)]
struct CancelQueue {
    // ponytail: in memory — a node that dies before the flush has the order out of the book (the client records
    // `cancelled`) but not closed on chain; with RS5-9 only this relayer can settle it, so it is safe. Durable: keep
    // the cancel signature on the client's order row and flush from there.
    pending: Vec<PendingCancel>,
    recent: HashMap<B256, Vec<u64>>,
}

impl CancelQueue {
    /// May `from` cancel on chain once more this hour (and record it if so).
    fn allow(&mut self, from: B256, at: u64) -> bool {
        let v = self.recent.entry(from).or_default();
        v.retain(|t| at < t + 3600);
        if v.len() >= ONCHAIN_CANCELS_PER_HOUR {
            return false;
        }
        v.push(at);
        true
    }
}

/// An order's state on chain: what is left to fill and what the signer can still deliver.
struct OnChain {
    remaining: U256,
    fundable: U256,
}

pub struct Venue {
    pub chain: Arc<Chain>,
    relay: ExternalPull,
    indexer: Option<ExternalPull>,
    pub dex: Address,
    puller: Address,
    /// The leg shape per token of a served market, from the DEX's factory (`versionOf`, CTR-DEX-0032; never from the order, the
    /// client, the DEX's `tokenKind` or a deprecation). Grows when a closed DEX opens.
    kinds: std::sync::RwLock<HashMap<Address, u8>>,
    /// The DEX's factory, the source of [`kind_by_factory`].
    factory: Address,
    /// CTR-DEX-0032: the client's markets a closed DEX does not list, not served; served from the `FeatureDisabled(29)` that
    /// opens the DEX on (the bit is never enabled later).
    waiting: std::sync::Mutex<Vec<MarketCfg>>,
    /// The client's markets whose check at start was unread (a transport error): not served, read again each watcher round.
    unread: std::sync::Mutex<Vec<MarketCfg>>,
    /// EIP-1167 runtime codehash of this chain's `SmartKeyAccount` clones (the DEX's `SMART_KEY_ACCOUNT_IMPL`): the one
    /// ERC-1271 signer given 400 k gas (CTR-DEX-0008). `None` = no implementation on this chain.
    clone_codehash: Option<B256>,
    book: Mutex<Book>,
    /// The book's markets, by id: written where the book gets one (the start, [`Venue::open_markets`]), read without the book's lock, which an
    /// admission or a round holds over its RPC calls.
    served: std::sync::RwLock<Vec<MarketCfg>>,
    trades: std::sync::Mutex<VecDeque<TradeView>>,
    cancels: std::sync::Mutex<CancelQueue>,
    /// The regulated legs (kinds 8-13: ERC-165 at start) and the `pausedUntil` last seen of each (regulated-kinds spec §7,
    /// NODE-DEX-0011): a market with a regulated leg halts while it is in the future.
    regulated: std::sync::Mutex<HashMap<Address, u64>>,
    /// Round 3s (spec 2026-11-10-token-lists.md §9, Fable R-7, P2-1): the regulated legs whose live list refuses the DEX or its
    /// puller ([`venue_halts`], computed at start and on each list event naming one or `FeatureEnabled(8 | 9)`): their markets halt.
    list_halted: std::sync::Mutex<HashSet<Address>>,
    /// The SCaaS tokens whose own answer could not be read, each with its alert's name: their markets halt, nothing of them is dropped,
    /// until [`Venue::read_odd`] reads the whole leg.
    odd: std::sync::Mutex<HashMap<Address, &'static str>>,
    /// The tags of the failed trades that waited in the last sync round, the first to be tried first.
    waited: std::sync::Mutex<Vec<String>>,
    /// The chain's `compliance_registry`, its code hash checked when the chain was loaded (fail closed); `None`: a regulated
    /// leg with a list on is refused `REGISTRY_NOT_CONFIGURED`.
    registry: Option<Address>,
}

impl Venue {
    /// Load the markets and the book from the client; serve the markets the DEX takes ([NODE-DEX-0020]: every one when bit 29
    /// is clear, the listed ones when set), each token's shape by the factory. A closed DEX's other markets wait for its
    /// `FeatureDisabled(29)`; a market whose check is unread is read again each watcher round; neither is served meanwhile.
    /// All of it is kept, so a start that a failover endpoint answered fails ([`first_only`]); the lanes before it needed the first.
    pub async fn start(
        chain: Arc<Chain>,
        relay: ExternalPull,
        indexer: Option<ExternalPull>,
        dex: Address,
    ) -> Result<Arc<Self>> {
        let n = chain.number;
        let mark = chain.failover_answers();
        let mr: MarketsReply = relay
            .call(
                "blockchain.dex.market",
                "dex_markets",
                json!({"evm_chain_number": n}),
            )
            .await
            .context("dex_markets")?;
        if mr.dex != dex {
            bail!(
                "chain {n}: client DEX {:#x} != node config {dex:#x}",
                mr.dex
            );
        }
        let puller = view(&chain, dex, ISCaaSDex::pullerCall {})
            .await
            .context("puller()")?;
        let ska = view(&chain, dex, ISCaaSDex::SMART_KEY_ACCOUNT_IMPLCall {})
            .await
            .context("SMART_KEY_ACCOUNT_IMPL()")?;
        let factory = view(&chain, dex, ISCaaSDex::factoryCall {})
            .await
            .context("factory()")?;
        // CTR-DEX-0032: fail closed, an unread bit 29 serves nothing
        let closed = dex_closed(&chain, dex)
            .await
            .map_err(|e| anyhow!("{e}"))
            .context("features(): bit 29 CLOSED_MARKETS")?;
        let mut markets = vec![];
        let mut kinds = HashMap::new();
        let (mut waiting, mut unread) = (vec![], vec![]);
        for m in mr.markets {
            match onchain_market(&chain, dex, factory, closed, &m).await {
                Ok(Some((kb, kq))) => {
                    kinds.insert(m.base, kb);
                    kinds.insert(m.quote, kq);
                    markets.push(m);
                }
                Ok(None) => {
                    warn!(
                        chain = n,
                        market = m.id,
                        "market not listed on a closed DEX; not served until it opens"
                    );
                    waiting.push(m);
                }
                Err(e) => {
                    warn!(
                        chain = n,
                        market = m.id,
                        "market check: {e:#}; not served, read again each round"
                    );
                    unread.push(m);
                }
            }
        }
        let load: LoadReply = relay
            .call(
                "blockchain.dex.order",
                "dex_book_load",
                json!({"evm_chain_number": n}),
            )
            .await
            .context("dex_book_load")?;
        let book = Book::load(markets, &load.rows)?;
        info!(chain = n, orders = book.len(), "dex book loaded");
        // fail closed: a configured registry whose code is not the pinned one stops the venue
        let me_registry = chain
            .compliance_registry()
            .await
            .context("compliance_registry")?;
        let me = Arc::new(Self {
            chain,
            relay,
            indexer,
            dex,
            puller,
            kinds: std::sync::RwLock::new(kinds),
            factory,
            waiting: std::sync::Mutex::new(waiting),
            unread: std::sync::Mutex::new(unread),
            clone_codehash: clone_codehash(ska),
            served: std::sync::RwLock::new(markets_of(&book)),
            book: Mutex::new(book),
            trades: Default::default(),
            cancels: Default::default(),
            regulated: Default::default(),
            list_halted: Default::default(),
            odd: Default::default(),
            waited: Default::default(),
            registry: me_registry,
        });
        me.load_pending(&mut *me.book.lock().await)
            .await
            .context("pending fills")?;
        me.load_regulated(me.scaas_tokens())
            .await
            .context("regulated legs")?;
        first_only(&me.chain, mark)?;
        if let Ok(cap) = me.regular_cap().await {
            let left_out = crate::guard::kinds_left_out(cap);
            for line in left_out.into_iter().chain(me.heavy_resting(cap).await) {
                warn!(chain = n, "DEX: {line} (NODE-DEX-0084)");
            }
        }
        Ok(me)
    }

    /// The orders that rest though their check is above the room a job of `cap` regular gas leaves (NODE-DEX-0084 point 6), stored before the
    /// rule or under a higher cap: how many, and the cap that admits them. They stay.
    async fn heavy_resting(&self, cap: u64) -> Option<String> {
        let (taker, room) = crate::guard::ordinary_taker(cap);
        let all: Vec<Resting> = self.book.lock().await.all().cloned().collect();
        let mut gas = vec![];
        for part in all.chunks(MAX_MAKERS) {
            let asked = part.iter();
            let asked = asked.map(|r| self.check_gas(r.sell, &r.order, r.hash, &r.auth));
            gas.extend(in_order(asked.collect()).collect::<Vec<_>>().await);
        }
        let gas: Vec<_> = gas
            .into_iter()
            .filter_map(|g| match g {
                Ok(gas) => Some(gas),
                Err(SimError::Revert(e)) if e.starts_with("over the 2^24") => {
                    Some(crate::guard::MAX_TX_GAS)
                }
                Err(_) => None,
            })
            .collect();
        let unread = all.len() - gas.len();
        let heavy: Vec<u64> = gas.into_iter().filter(|g| *g > room).collect();
        let most = heavy.iter().max()?;
        let admits = match crate::guard::cap_with_room(*most, cap) {
            Some(c) => format!("a job of {c} gas (max_gas_per_tx) admits them"),
            None => "no job of up to 2^24 gas admits them all".into(),
        };
        Some(format!(
            "{} resting orders have a check above {room} gas, the room beside a taker of {taker}: an ordinary taker that reaches one \
             is refused until it leaves the book; {admits} ({unread} orders not measured)",
            heavy.len()
        ))
    }

    /// The unmined part of each partly filled order, from the chain: `amount − pulled` there minus the book's
    /// `remaining` (review T3 I1). After a restart or reload an unmined remainder is still never planned as closing.
    async fn load_pending(&self, book: &mut Book) -> Result<()> {
        let mark = self.chain.failover_answers();
        for r in partly_filled(book, |_| true) {
            if self.odd_answer(r.sell).is_some() {
                continue; // read with the rest of the leg ([`Venue::read_odd`])
            }
            match self.remaining(r.sell, r.hash, &r.order).await {
                Ok(left) => set_pending(book, &r, left),
                Err(e)
                    if is_odd(&e)
                        && self.kind(r.sell) == KIND_SCAAS
                        && may_keep(&self.chain, mark) =>
                {
                    self.set_odd(r.sell, TOKEN_ANSWER_ODD, &e)
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn relayer(&self) -> Address {
        self.chain.address()
    }

    /// A SCaaS token's kind for a job's typed digest, from its EIP-712 domain (`eip712Domain()`, immutable). Unreadable is an
    /// error, never `token`: a seller's cancel under the wrong domain dies `BAD_SIGNATURE` on the lane.
    async fn contract_of(&self, token: Address) -> std::result::Result<&'static str, VenueError> {
        Ok(
            match view(&self.chain, token, IToken::eip712DomainCall {})
                .await
                .map_err(down)?
                .name
                .as_str()
            {
                "SCaaS ZetherToken" => "zether",
                "SCaaS PqzToken" => "pqz",
                _ => "token",
            },
        )
    }

    fn kind(&self, token: Address) -> u8 {
        self.kinds
            .read()
            .map(|k| k.get(&token).copied().unwrap_or_default())
            .unwrap_or_default()
    }

    /// The SCaaS tokens of the served markets.
    fn scaas_tokens(&self) -> Vec<Address> {
        self.kinds
            .read()
            .map(|k| {
                k.iter()
                    .filter(|(_, v)| **v == KIND_SCAAS)
                    .map(|(t, _)| *t)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// [NODE-DEX-0020]: the markets served from this round, before the cursor moves and before the book lock. A `FeatureDisabled(29)`
    /// of the DEX in `events` makes the waiting markets unread ones, which each round reads until they are served. An unread value, or
    /// a failover endpoint's, puts them off to the next round: the open markets go on. `None`: nothing opens.
    async fn read_reopen(&self, events: &[Value]) -> Option<Book> {
        let dex = format!("{:#x}", self.dex);
        let seen = events.iter().any(|e| {
            e["event"] == "FeatureDisabled"
                && e["bit"].as_u64() == Some(CLOSED_MARKETS as u64)
                && e["contract"]
                    .as_str()
                    .is_some_and(|c| c.eq_ignore_ascii_case(&dex))
        });
        if seen {
            if let (Ok(mut u), Ok(mut w)) = (self.unread.lock(), self.waiting.lock()) {
                u.append(&mut w);
            }
        }
        let unread = self.unread.lock().map(|u| u.clone()).unwrap_or_default();
        if unread.is_empty() {
            return None;
        }
        self.load_unread(unread).await.unwrap_or_else(|e| {
            warn!(
                chain = self.chain.number,
                "markets not opened, read again next round: {e:#}"
            );
            None
        })
    }

    /// Those of `unread` that the DEX takes (a closed DEX's unlisted one moves to the waiting) with the start loads of each
    /// ([`Venue::start`]): the factory's shapes, the regulated legs, the client's rows and their unmined fills, as a book.
    async fn load_unread(&self, unread: Vec<MarketCfg>) -> Result<Option<Book>> {
        let mark = self.chain.failover_answers();
        let closed = dex_closed(&self.chain, self.dex)
            .await
            .map_err(|e| anyhow!("features(): {e}"))?;
        first_only(&self.chain, mark)?;
        let mut out = vec![];
        for m in unread {
            match onchain_market(&self.chain, self.dex, self.factory, closed, &m).await {
                Ok(Some(k)) => out.push((m, k)),
                Ok(None) => {
                    warn!(
                        chain = self.chain.number,
                        market = m.id,
                        "market not listed on a closed DEX; not served until it opens"
                    );
                    if let (Ok(mut u), Ok(mut w)) = (self.unread.lock(), self.waiting.lock()) {
                        u.retain(|x| x.id != m.id);
                        w.push(m);
                    }
                }
                Err(e) => warn!(
                    chain = self.chain.number,
                    market = m.id,
                    "market check: {e:#}; not served, read again next round"
                ),
            }
        }
        if out.is_empty() {
            return Ok(None);
        }
        if let Ok(mut k) = self.kinds.write() {
            for (m, (kb, kq)) in &out {
                k.insert(m.base, *kb);
                k.insert(m.quote, *kq);
            }
        }
        let fresh = out
            .iter()
            .flat_map(|(m, (kb, kq))| [(m.base, *kb), (m.quote, *kq)])
            .filter(|(_, k)| *k == KIND_SCAAS)
            .map(|(t, _)| t)
            .collect();
        self.load_regulated(fresh).await.context("regulated legs")?;
        let load: LoadReply = self
            .relay
            .call(
                "blockchain.dex.order",
                "dex_book_load",
                json!({"evm_chain_number": self.chain.number}),
            )
            .await
            .context("dex_book_load")?;
        let mut opened = Book::load(out.into_iter().map(|(m, _)| m).collect(), &load.rows)?;
        let mark = self.chain.failover_answers();
        self.load_pending(&mut opened)
            .await
            .context("pending fills")?;
        first_only(&self.chain, mark)?;
        Ok(Some(opened))
    }

    /// The markets [`Venue::read_reopen`] loaded, served from now on with their rows; no longer waiting or unread.
    fn open_markets(&self, book: &mut Book, opened: Book) {
        let ids: HashSet<i64> = opened.markets().map(|m| m.id).collect();
        for list in [&self.waiting, &self.unread] {
            if let Ok(mut l) = list.lock() {
                l.retain(|m| !ids.contains(&m.id));
            }
        }
        for m in opened.markets() {
            info!(
                chain = self.chain.number,
                market = m.id,
                "market served from now on (NODE-DEX-20)"
            );
        }
        book.add_markets(opened);
        if let Ok(mut s) = self.served.write() {
            *s = markets_of(book);
        }
    }

    // ------------------------------------------------------------------------------ regulated legs (NODE-DEX-0011)

    /// The SCaaS legs that answer `type(IRegulatedToken).interfaceId` (M-10), each with its `pausedUntil`; for each, the venue's
    /// own eligibility, alerted by name, never assumed: the registry admin attests the DEX and its puller `ELIGIBLE_CONTRACT`
    /// (an operator step, owner 2026-11-06); until then intake refuses `VENUE_NOT_ELIGIBLE` on a listed leg. A leg of a regulated
    /// kind by the factory that does not answer that id is never taken for a plain one: halted, alerted
    /// (`REGULATED_INTERFACE_UNKNOWN`), refused at intake. A leg is set from the first endpoint's answers only ([`first_only`]).
    ///
    /// A token whose own answer cannot be read (a revert, a halt within the view's gas, no such word) halts its own markets by name and stops
    /// no other's ([`Venue::read_odd`] reads it again); only the endpoint's failure is an error.
    async fn load_regulated(&self, tokens: Vec<Address>) -> Result<()> {
        for t in tokens {
            let mark = self.chain.failover_answers();
            let read = async {
                let c = self.regulated_config(t).await?;
                // Fable P2-1 (c): the list halt from live reads at start too, never only from events seen since
                let halt = match &c {
                    Some(c) => self.venue_halted(t, c.controls).await?,
                    None => false,
                };
                Ok(c.map(|c| (c, halt)))
            };
            let read = match read.await {
                Err(e) if !is_odd(&e) => return Err(e),
                read => read,
            };
            first_only(&self.chain, mark)?;
            match read {
                Ok(None) => {}
                Ok(Some((c, halt))) => {
                    self.set_paused(t, c.pausedUntil);
                    self.set_list_halt(t, halt);
                    self.alert_eligibility(t, &c).await;
                }
                Err(e) => self.set_odd(t, odd_name(&e), &e),
            }
        }
        Ok(())
    }

    /// `t`'s `regulatedConfig`, `None` for a token of no regulated kind. A token of a regulated kind by the factory that does not answer
    /// this node's `IRegulatedToken` id is an odd answer ([`UnknownInterface`]): its records may have another shape, so none is read.
    async fn regulated_config(
        &self,
        t: Address,
    ) -> Result<Option<IRegulatedToken::RegulatedConfig>> {
        let call = IERC165::supportsInterfaceCall {
            id: crate::abi::regulated_interface_id().into(),
        };
        let regulated = match self.chain.call_view(t, call).await {
            Ok(yes) => yes,
            Err(SimError::Revert(_)) => false,
            Err(SimError::Transport(e)) => bail!("supportsInterface of {t:#x}: {e}"),
        };
        if regulated {
            return view(&self.chain, t, IRegulatedToken::regulatedConfigCall {})
                .await
                .map(Some);
        }
        let token = crate::abi::IOpenFactory::versionOfCall { token: t };
        // the factory's answer, never the token's
        let kind = view(&self.chain, self.factory, token).await;
        let kind = kind.map_err(|e| anyhow!("versionOf({t:#x}): {e}"))?.kind;
        if REGULATED_KINDS.contains(&kind) {
            return Err(anyhow::Error::msg(UnknownInterface(kind)));
        }
        Ok(None)
    }

    /// The alert's name while `token`'s markets are halted for its own odd answer.
    fn odd_answer(&self, token: Address) -> Option<&'static str> {
        self.odd.lock().ok()?.get(&token).copied()
    }

    /// Halt `token`'s markets for its own odd answer `e`, alerted once by `name`.
    fn set_odd(&self, token: Address, name: &'static str, e: &anyhow::Error) {
        if self
            .odd
            .lock()
            .is_ok_and(|mut o| o.insert(token, name).is_none())
        {
            warn!(chain = self.chain.number, %token, alert = name,
                "the token's own answer cannot be read: its markets are halted and it is read again each round: {e:#}");
        }
    }

    /// Each round of [`Venue::run_loops`], with or without a new block or an indexer: every token halted for its own odd answer is read
    /// again, the only way out of that halt. One token's failure is its own.
    async fn read_odd(&self) {
        let odd: Vec<Address> = self
            .odd
            .lock()
            .map(|o| o.keys().copied().collect())
            .unwrap_or_default();
        for t in odd {
            match self.read_odd_leg(t).await {
                Ok(()) => {
                    info!(chain = self.chain.number, token = %t, "the token answers again: no longer halted for its answer")
                }
                Err(e) if is_odd(&e) => {}
                Err(e) => {
                    warn!(chain = self.chain.number, token = %t, "halted token unread: {e:#}")
                }
            }
        }
    }

    /// The whole leg of `t`, as at start, and what its halt left unread: every maker's and receiver's list flag (the list events of
    /// meanwhile) and the unmined fills. The halt ends only when all of it is read, from the first endpoint, and stored.
    async fn read_odd_leg(&self, t: Address) -> Result<()> {
        let mark = self.chain.failover_answers();
        let c = self.regulated_config(t).await?;
        let plan = match &c {
            Some(c) => self.read_leg(t, c, &[], true).await?,
            None => ListPlan::default(),
        };
        let partial = partly_filled(&*self.book.lock().await, |r| r.sell == t);
        let mut left = vec![];
        for r in partial {
            left.push((self.remaining(t, r.hash, &r.order).await?, r));
        }
        first_only(&self.chain, mark)?;
        let mut book = self.book.lock().await;
        for (left, r) in &left {
            set_pending(&mut book, r, *left);
        }
        if let Some(c) = &c {
            self.set_paused(t, c.pausedUntil);
        }
        let gone = self.apply_lists(&mut book, &plan);
        self.commit_gone(&mut book, &gone).await?;
        if let Ok(mut o) = self.odd.lock() {
            o.remove(&t);
        }
        drop(book);
        if let Some(c) = &c {
            self.alert_eligibility(t, c).await;
        }
        Ok(())
    }

    /// The venue's own eligibility on regulated leg `t`, alerted by name (`VENUE_NOT_ELIGIBLE`), never assumed: at start and on
    /// the leg's `FeatureEnabled(KYC)` (spec 2026-11-10-token-lists.md §9, Fable P3-2).
    async fn alert_eligibility(&self, t: Address, c: &IRegulatedToken::RegulatedConfig) {
        for (who, name) in [(self.dex, "venue"), (self.puller, "puller")] {
            match self.leg_receivable(t, c, who.into_word(), now()).await {
                Ok((true, ..)) => {}
                Ok((false, reason, _)) => {
                    warn!(chain = self.chain.number, token = %t, %who, reason, alert = "VENUE_NOT_ELIGIBLE",
                    "the {name} is not eligible on a regulated leg: the registry admin attests [venue, venue.puller()] as \
                     ELIGIBLE_CONTRACT (8, validUntil 2^64-1); until then orders on it are refused")
                }
                Err(e) => {
                    warn!(chain = self.chain.number, token = %t, %who, alert = "VENUE_NOT_ELIGIBLE", "{name}: {e}")
                }
            }
        }
    }

    /// Fable P2-1: leg `t`'s list halt, computed from its live `controls` and the DEX's and the puller's live flags
    /// ([`venue_halts`]), never toggled by one event; both lists off, no read. An unread flag is an error, the token's or the endpoint's.
    async fn venue_halted(&self, t: Address, controls: u8) -> Result<bool> {
        if controls & (C_ALLOW | C_DENY) == 0 {
            return Ok(false);
        }
        let flags = |v: Address| {
            view(
                &self.chain,
                t,
                IRegulatedToken::listFlagsOfCall {
                    account: v.into_word(),
                },
            )
        };
        let (d, p) = (
            flags(self.dex)
                .await
                .context("LIST_UNREAD: listFlagsOf(DEX)")?,
            flags(self.puller)
                .await
                .context("LIST_UNREAD: listFlagsOf(puller)")?,
        );
        Ok(venue_halts(controls, d, p))
    }

    fn set_paused(&self, token: Address, until: u64) {
        if let Ok(mut m) = self.regulated.lock() {
            m.insert(token, until);
        }
    }

    /// `Some(pausedUntil)` while a regulated `token` is paused at `at` (a market with it halts); reopens at `pausedUntil`.
    fn halted(&self, token: Address, at: u64) -> Option<u64> {
        if self.odd_answer(token).is_some()
            || self.list_halted.lock().is_ok_and(|h| h.contains(&token))
        {
            return Some(u64::MAX); // round 3s: until a live read admits the DEX and its puller again (Fable P2-1)
        }
        self.regulated
            .lock()
            .ok()?
            .get(&token)
            .copied()
            .filter(|u| *u > at)
    }

    fn set_list_halt(&self, token: Address, on: bool) {
        if let Ok(mut h) = self.list_halted.lock() {
            if on {
                h.insert(token);
            } else {
                h.remove(&token);
            }
        }
    }

    /// Round 3s (spec 2026-11-10-token-lists.md §4.2, §9): `L(who)` on a regulated leg, read live: under `ALLOWLIST` not
    /// `ALLOWED` `NOT_ALLOWED`, under `DENYLIST` `DENIED`; both lists off, no read.
    async fn leg_listed(
        &self,
        token: Address,
        c: &IRegulatedToken::RegulatedConfig,
        who: B256,
    ) -> std::result::Result<(), VenueError> {
        if c.controls & (C_ALLOW | C_DENY) == 0 {
            return Ok(());
        }
        let f = view(
            &self.chain,
            token,
            IRegulatedToken::listFlagsOfCall { account: who },
        )
        .await
        .map_err(down)?;
        if !list_admits(c.controls, f) {
            let name = if c.controls & C_ALLOW != 0 && f & 1 == 0 {
                "NOT_ALLOWED"
            } else {
                "DENIED"
            };
            return Err(bad(format!("{name}: {who:#x} on {token:#x}")));
        }
        Ok(())
    }

    fn is_regulated(&self, token: Address) -> bool {
        self.regulated.lock().is_ok_and(|m| m.contains_key(&token))
    }

    /// `R(who)` on a regulated leg as its `canReceive` answers it under `KYC` (`scaas_ua::regulated::can_receive` over the
    /// registry's `complianceOf` and `kycProviderEnabled`, both masks; round 3s), with the row's `validUntil`; `KYC` off:
    /// `(true, 0, u64::MAX)`.
    /// The leg's registry must be the configured one: `REGISTRY_NOT_CONFIGURED`, `REGISTRY_MISMATCH` otherwise.
    async fn leg_receivable(
        &self,
        token: Address,
        c: &IRegulatedToken::RegulatedConfig,
        who: B256,
        at: u64,
    ) -> std::result::Result<(bool, u8, u64), VenueError> {
        if c.controls & C_KYC == 0 {
            return Ok((true, 0, u64::MAX));
        }
        let (req, den) = (Some(c.requiredFlags), Some(c.deniedFlags));
        let reg = match self.registry {
            None => return Err(bad(format!("REGISTRY_NOT_CONFIGURED: {token:#x} reads registry {:#x}; set compliance_registry", c.complianceRegistry))),
            Some(r) if r != c.complianceRegistry => {
                return Err(bad(format!("REGISTRY_MISMATCH: {token:#x} reads registry {:#x}, not compliance_registry {r:#x}", c.complianceRegistry)))
            }
            Some(r) => r,
        };
        let a = view(
            &self.chain,
            reg,
            IComplianceRegistry::complianceOfCall { account: who },
        )
        .await
        .map_err(down)?;
        let on = view(
            &self.chain,
            reg,
            IComplianceRegistry::kycProviderEnabledCall { id: a.providerId },
        )
        .await
        .map_err(down)?;
        let att = scaas_ua::regulated::Attestation {
            flags: a.flags,
            valid_until: a.validUntil,
            attester_enabled: on,
        };
        let (ok, reason) = scaas_ua::regulated::can_receive(req, den, &att, at);
        Ok((ok, reason, a.validUntil))
    }

    /// NODE-DEX-0011's intake pre-check of an order on each regulated leg, read live (the token is the arbiter regardless):
    /// `PAUSED` (and the market halts), the seller `FROZEN` on the token it sells, the venue `VENUE_NOT_ELIGIBLE`, the receiver
    /// `NOT_ELIGIBLE` on the token it buys, an order outliving its receiver's attestation `ATTESTATION_SHORTER`.
    async fn precheck(
        &self,
        sell: Address,
        o: &UATradeOrder,
    ) -> std::result::Result<(), VenueError> {
        let at = now();
        for t in [sell, o.receiveToken] {
            match self.odd_answer(t) {
                Some(REGULATED_INTERFACE_UNKNOWN) => return Err(bad(format!("{REGULATED_INTERFACE_UNKNOWN}: {t:#x} is of a regulated kind and does not answer this node's IRegulatedToken"))),
                Some(name) => return Err(bad(format!("{name}: {t:#x} does not answer as its kind does; its markets are halted until it does"))),
                None if !self.is_regulated(t) => continue,
                None => {}
            }
            let mark = self.chain.failover_answers();
            let c = view(&self.chain, t, IRegulatedToken::regulatedConfigCall {})
                .await
                .map_err(down)?;
            if may_keep(&self.chain, mark) {
                self.set_paused(t, c.pausedUntil);
            }
            if c.pausedUntil > at {
                return Err(bad(format!("PAUSED: {t:#x} until {}", c.pausedUntil)));
            }
            if t == sell
                && view(
                    &self.chain,
                    t,
                    IRegulatedToken::isFrozenCall { account: o.from },
                )
                .await
                .map_err(down)?
            {
                return Err(bad(format!("FROZEN: {:#x} on {t:#x}", o.from)));
            }
            // round 3s: the lists, both parties (the seller on the leg it sells, the venue and its puller on every leg, the
            // receiver on the leg it buys)
            if t == sell {
                self.leg_listed(t, &c, o.from).await?;
            }
            for v in [self.dex, self.puller] {
                self.leg_listed(t, &c, v.into_word()).await?;
            }
            if t == o.receiveToken {
                self.leg_listed(
                    t,
                    &c,
                    if o.destination.is_zero() {
                        o.from
                    } else {
                        o.destination
                    },
                )
                .await?;
            }
            // the venue receives every leg of a regulated token: pulled in, then paid out
            if let (false, reason, _) = self.leg_receivable(t, &c, self.dex.into_word(), at).await?
            {
                return Err(bad(format!("VENUE_NOT_ELIGIBLE: the DEX {:#x} on {t:#x}, reason {reason}: the registry admin attests \
                    [venue, venue.puller()] as ELIGIBLE_CONTRACT", self.dex)));
            }
            if t == o.receiveToken {
                let who = if o.destination.is_zero() {
                    o.from
                } else {
                    o.destination
                };
                let (ok, reason, until) = self.leg_receivable(t, &c, who, at).await?;
                if !ok {
                    return Err(bad(format!(
                        "NOT_ELIGIBLE: {who:#x} on {t:#x}, reason {reason}"
                    )));
                }
                if o.validUntil > U256::from(until) {
                    return Err(bad(format!("ATTESTATION_SHORTER: the order runs to {}, {who:#x}'s attestation to {until}", o.validUntil)));
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------ chain reads

    /// A settlement is simulated at `pending`. What refuses an order, blames one or closes it is read at `latest`: a transaction in the
    /// pool may be dropped, and the order would be out of the book for nothing.
    async fn call(
        &self,
        from: Address,
        to: Address,
        data: Vec<u8>,
        at: BlockNumberOrTag,
    ) -> std::result::Result<Bytes, SimError> {
        self.chain
            .call_tx(
                TransactionRequest::default()
                    .from(from)
                    .to(to)
                    .input(data.into()),
                at,
            )
            .await
    }

    /// The order's hash where it is checked: the sell token (`UATradeOrder`) or the DEX (`DexOrder`).
    async fn order_hash(&self, sell: Address, o: &UATradeOrder) -> Result<B256> {
        match self.kind(sell) {
            KIND_SCAAS => {
                view(
                    &self.chain,
                    sell,
                    IToken::tradeOrderDigestCall { o: o.clone() },
                )
                .await
            }
            KIND_OUTSIDE => {
                view(
                    &self.chain,
                    self.dex,
                    ISCaaSDex::dexOrderDigestCall {
                        sellToken: sell,
                        o: trade_of(o),
                    },
                )
                .await
            }
            _ => bail!("TOKEN_NOT_SERVED: {sell:#x} is not a side of a listed market"),
        }
    }

    /// `amount − pulled` (0 when the lane's `minNonce` passed the order), from the contract that keeps the order.
    async fn remaining(&self, sell: Address, h: B256, o: &UATradeOrder) -> Result<U256> {
        let (pulled, min) = if self.kind(sell) == KIND_OUTSIDE {
            let from = Address::from_word(o.from);
            (
                view(
                    &self.chain,
                    self.dex,
                    ISCaaSDex::pulledCall { orderHash: h },
                )
                .await?,
                view(
                    &self.chain,
                    self.dex,
                    ISCaaSDex::minNonceCall {
                        from,
                        batch: o.batch,
                    },
                )
                .await?,
            )
        } else {
            (
                view(&self.chain, sell, IToken::pulledCall { orderHash: h }).await?,
                view(
                    &self.chain,
                    sell,
                    IToken::minNonceCall {
                        from: o.from,
                        batch: o.batch,
                    },
                )
                .await?,
            )
        };
        Ok(if o.nonce < min {
            U256::ZERO
        } else {
            o.amount.saturating_sub(pulled)
        })
    }

    /// [`Venue::remaining`] and the signer's deliverable balance: an address's `balanceOf` (and, for an outside token, its allowance to
    /// the puller), a derived id's `balanceOfUA` on the token.
    async fn on_chain(&self, sell: Address, h: B256, o: &UATradeOrder) -> Result<OnChain> {
        let remaining = self.remaining(sell, h, o).await?;
        let fundable = match native(&o.from) {
            None => view(&self.chain, sell, IUALedger::balanceOfUACall { ua: o.from }).await?,
            Some(who) if self.kind(sell) == KIND_OUTSIDE => {
                view(&self.chain, sell, IToken::balanceOfCall { who })
                    .await?
                    .min(
                        view(
                            &self.chain,
                            sell,
                            IToken::allowanceCall {
                                owner: who,
                                spender: self.puller,
                            },
                        )
                        .await?,
                    )
            }
            Some(who) => view(&self.chain, sell, IToken::balanceOfCall { who }).await?,
        };
        Ok(OnChain {
            remaining,
            fundable,
        })
    }

    /// The signer of `from` authorized `digest` as the contract that holds the order checks it: a shape-0 signature on the DEX
    /// (`SigCheck`, CTR-UA-0024); a shape-1 `UASig` as the token's `authorize` under the purpose `trade` — a native id by its own key
    /// with `keyData` and `members` empty (R17), a derived one by the token's registry (`requireAuthorized`; none = refused,
    /// `UALedgerOff`). `Err` = the RPC, never a verdict.
    async fn authorized(
        &self,
        sell: Address,
        from: B256,
        digest: B256,
        auth: &Auth,
    ) -> Result<bool> {
        let a = match auth {
            Auth::Sig(sig) => {
                return self
                    .valid_sig(self.dex, Address::from_word(from), digest, sig)
                    .await
            }
            Auth::Ua(a) => a,
        };
        if let Some(signer) = native(&from) {
            let r17 = a.keyData.is_empty() && a.members.is_empty();
            return Ok(r17
                && signer != Address::ZERO
                && self.valid_sig(sell, signer, digest, &a.signature).await?);
        }
        let registry = view(&self.chain, sell, IUALedger::registryCall {}).await?;
        if registry == Address::ZERO {
            return Ok(false);
        }
        let call = IUARegistry::requireAuthorizedCall {
            ua: from,
            purposeTag: PURPOSE_TRADE,
            digest,
            auth: a.clone(),
        };
        match self
            .call(sell, registry, call.abi_encode(), BlockNumberOrTag::Latest)
            .await
        {
            Ok(_) => Ok(true),
            Err(SimError::Revert(_)) => Ok(false),
            Err(SimError::Transport(e)) => Err(anyhow!("rpc: {e}")),
        }
    }

    /// A resting order can still settle `r.remaining`: open on chain for that much, funded, signature valid.
    async fn healthy(&self, r: &Resting) -> Result<bool> {
        let c = self.on_chain(r.sell, r.hash, &r.order).await?;
        Ok(c.remaining >= r.remaining
            && c.fundable >= r.remaining
            && self
                .authorized(r.sell, r.order.from, r.hash, &r.auth)
                .await?)
    }

    /// Those of `rs` that cannot settle any more, in their order.
    /// Fable recheck 4 R4-1: a `false` read while a failover endpoint answered is no verdict (it may be a block behind the
    /// maker's funding or approval): `Err`, the RPC's, so nobody is blamed. The reads run side by side, so an answer of one counts for all.
    async fn unhealthy(&self, rs: &[&Resting]) -> Result<Vec<B256>> {
        let mark = self.chain.failover_answers();
        let asked = rs.iter().map(|r| self.healthy(r)).collect();
        let read: Vec<_> = in_order(asked).collect().await;
        let failed_over = self.chain.failover_answers() != mark;
        let mut out = vec![];
        for (r, ok) in rs.iter().zip(read) {
            if ok? {
                continue;
            }
            if failed_over {
                return Err(anyhow!(
                    "rpc: order {:#x} read unhealthy on a failover endpoint only",
                    r.hash
                ));
            }
            out.push(r.hash);
        }
        Ok(out)
    }

    /// The gas an `mtxSettle` job may have now.
    async fn settle_cap(&self) -> std::result::Result<u64, SimError> {
        let block = self.chain.block_gas().await;
        let block = block.map_err(|e| SimError::Transport(format!("block gas limit: {e:#}")))?;
        Ok(crate::guard::settle_cap(self.chain.max_gas_per_tx, block))
    }

    /// ... of which its checks may take, regular gas: at most 2^24 on every chain.
    async fn regular_cap(&self) -> std::result::Result<u64, SimError> {
        Ok(self.settle_cap().await?.min(crate::guard::MAX_TX_GAS))
    }

    /// The cap of `from`'s check as a leg selling `sell` (CTR-DEX-0026's table, CTR-DEX-0008); `None`: a kind without a row.
    async fn check_cap(
        &self,
        sell: Address,
        from: B256,
    ) -> std::result::Result<Option<u64>, SimError> {
        let Some(who) = native(&from) else {
            let registry = IUALedger::registryCall {};
            let registry = self.chain.call_view(sell, registry).await?;
            let kind = crate::abi::IUAKindOf::kindOfCall { ua: from };
            return match self.chain.call_view(registry, kind).await {
                Ok(k) => Ok(crate::guard::verify_cap(k)),
                Err(SimError::Revert(_)) => Ok(None),
                Err(e) => Err(e),
            };
        };
        let code = self.code(who).await?;
        Ok(if is_contract(&code) {
            Some(sig_cap(&code, self.clone_codehash))
        } else {
            crate::guard::verify_cap(0)
        })
    }

    async fn code(&self, who: Address) -> std::result::Result<Bytes, SimError> {
        let code = self
            .chain
            .read_at(|p| async move { p.get_code_at(who).await.map_err(|e| classify(&e)) })
            .await?;
        Ok(code.0)
    }

    /// What the check of order `h` takes: its cap, or for a kind without a row the registry's check of it, simulated alone and measured.
    async fn check_gas(
        &self,
        sell: Address,
        o: &UATradeOrder,
        h: B256,
        auth: &Auth,
    ) -> std::result::Result<u64, SimError> {
        if let Some(cap) = self.check_cap(sell, o.from).await? {
            return Ok(cap);
        }
        let Auth::Ua(auth) = auth else {
            return Ok(ERC1271_GAS); // an outside leg's signer is an address, with a cap above
        };
        let registry = IUALedger::registryCall {};
        let registry = self.chain.call_view(sell, registry).await?;
        let call = IUARegistry::requireAuthorizedCall {
            ua: o.from,
            purposeTag: PURPOSE_TRADE,
            digest: h,
            auth: auth.clone(),
        };
        // at the latest block, as all that refuses an order
        let tx = TransactionRequest::default()
            .from(sell)
            .to(registry)
            .input(call.abi_encode().into());
        let gas = self.chain.read_at(|p| {
            let tx = tx.clone();
            async move {
                let gas = p.estimate_gas(tx).block(BlockNumberOrTag::Latest.into());
                // without a gas field: what no transaction holds is the check's own answer, not the endpoint's
                gas.await.map_err(|e| classify_sim(&e))
            }
        });
        Ok(gas.await?.0)
    }

    /// NODE-DEX-0084 point 6: an order rests only if its own check leaves an ordinary taker room in one job.
    async fn maker_fits(
        &self,
        sell: Address,
        o: &UATradeOrder,
        h: B256,
        auth: &Auth,
    ) -> std::result::Result<(), VenueError> {
        let cap = self.regular_cap().await.map_err(down)?;
        let (taker, room) = crate::guard::ordinary_taker(cap);
        let heavy = |gas: String| {
            bad(format!(
                "MAKER_CHECK_TOO_HEAVY: this order's own check takes {gas} gas, the room beside a taker of {taker} is {room}; \
                 immediate-or-cancel only"
            ))
        };
        match self.check_gas(sell, o, h, auth).await {
            Ok(gas) if gas <= room => Ok(()),
            Ok(gas) => Err(heavy(gas.to_string())),
            // more than any transaction holds
            Err(SimError::Revert(e)) => {
                Err(heavy(format!("more than one transaction holds ({e})")))
            }
            Err(SimError::Transport(e)) => Err(down(format!("rpc: {e}"))),
        }
    }

    /// One settlement's simulation at intake. One that fails is nobody's fault by itself.
    async fn settles(&self, s: &PlannedSettlement) -> std::result::Result<Sim, VenueError> {
        match self.simulate(std::slice::from_ref(s)).await {
            Ok(ok) if ok.first() == Some(&true) => Ok(Sim::Clean),
            Ok(_) => Ok(Sim::Failed),
            Err(SimError::Revert(r)) if r.starts_with("UAVerifyGas") => Ok(Sim::Gas),
            Err(SimError::Transport(r)) if crate::chain::halted(&r) => Ok(Sim::Gas),
            // the whole call reverted: the taker's own fault only if it names the taker's order (NODE-DEX-0002)
            Err(SimError::Revert(r)) => {
                let named = r.contains(&format!("{:x}", s.taker.hash));
                let text = format!("settlement simulation: {r}");
                Err(if named { bad(text) } else { down(text) })
            }
            Err(SimError::Transport(r)) => Err(down(format!("rpc: {r}"))),
        }
    }

    /// Gas is why `s` does not settle: its simulation says so, or its own `settleOne`, asked as the DEX at the simulation's block with the
    /// job's gas, runs out (no revert data) or reverts `UAVerifyGas`. No answer, or a failover endpoint's, shows nothing.
    async fn lacks_gas(&self, s: &PlannedSettlement, sim: Sim) -> bool {
        if sim == Sim::Gas {
            return true;
        }
        let Ok(cap) = self.settle_cap().await else {
            return false;
        };
        let tx = self.settle_one(s).gas_limit(cap);
        let asked = self.chain.read_at(|p| {
            let tx = tx.clone();
            async move {
                let Err(e) = p.call(tx).block(BlockNumberOrTag::Pending.into()).await else {
                    return Ok(false);
                };
                let Some(r) = e.as_error_resp() else {
                    return Err(SimError::Transport(e.to_string()));
                };
                Ok(match r.as_revert_data() {
                    Some(d) => d.is_empty() || d.starts_with(&ISCaaSDex::UAVerifyGas::SELECTOR),
                    None => {
                        crate::chain::halted(&r.message)
                            || r.message.trim_end().ends_with("revert")
                            || r.message.trim_end().ends_with("reverted")
                    }
                })
            }
        });
        matches!(asked.await, Ok((true, 0)))
    }

    /// [NODE-DEX-0084]: `whole` does not settle (`sim`) and nobody is at fault: the first prefix of its makers that simulates clean, of at
    /// most 5 lengths, none under the taker's minimum. The first length is a guess from the checks' caps; only its own simulation decides.
    async fn settle_prefix(
        &self,
        book: &Book,
        whole: &PlannedSettlement,
        sim: Sim,
    ) -> std::result::Result<(Book, Placement), VenueError> {
        let t = &whole.taker;
        let rpc = |e: SimError| down(format!("rpc: {e}"));
        let cap = self.regular_cap().await.map_err(rpc)?;
        let (ordinary, _) = crate::guard::ordinary_taker(cap);
        let own = match self.check_gas(t.sell, &t.order, t.hash, &t.auth).await {
            Err(SimError::Revert(e)) => return Err(bad(format!(
                "TAKER_CHECK_TOO_HEAVY: this order's own check takes more than one transaction holds ({e})"
            ))),
            own => own.map_err(rpc)?,
        };
        let mut guess = 0;
        let mut sum = own + crate::guard::SETTLEMENT_BASE_GAS;
        // ponytail: two reads a maker, until the sum is over the cap; keep the kinds with the book if they ever show
        let asked = whole.makers.iter();
        let asked = asked.map(|(m, _, _)| self.check_cap(m.sell, m.order.from));
        let mut checks = std::pin::pin!(in_order(asked.collect()));
        while let Some(check) = checks.next().await {
            sum += check.map_err(rpc)?.unwrap_or(ordinary);
            if sum > cap {
                break;
            }
            guess += 1;
        }
        let shorter = whole.makers.len() - 1;
        let first = guess.clamp(1, shorter.max(1));
        let least = whole.fewest_makers();
        let mut lengths = [first, first / 2, first / 4, first / 8, 1]
            .map(|n| n.max(least))
            .to_vec();
        lengths.dedup();
        lengths.retain(|n| *n <= shorter);
        let mut last = (whole.clone(), sim);
        for n in lengths {
            let mut trial = book.clone();
            let placed = trial.place_up_to(
                n,
                t.hash,
                t.sell,
                t.order.clone(),
                t.auth.clone(),
                t.remaining,
            );
            let Some(s) = &placed.settlement else {
                break;
            };
            match self.settles(s).await? {
                Sim::Clean => return Ok((trial, placed)),
                sim => last = (s.clone(), sim),
            }
        }
        // the shortest that may settle was simulated last; a refusal for good needs gas as its cause
        let (s, sim) = last;
        if s.makers.len() == least && (least > 1 || own > ordinary) && self.lacks_gas(&s, sim).await
        {
            return Err(bad(if least > 1 {
                format!(
                    "MIN_FILL_NOT_REACHED_FOR_GAS: a settlement with the first {least} makers, the fewest that reach this order's minimum \
                     fill, does not fit one job"
                )
            } else {
                format!(
                    "TAKER_CHECK_TOO_HEAVY: this order's own check takes {own} gas and does not fit one job with the first maker; an \
                     ordinary one takes {ordinary} at most"
                )
            }));
        }
        Err(down(
            "settlement simulation failed with no evidence against an order; retry",
        ))
    }

    /// Simulate `mtxSettle` from the lane with the gas its job may have: `Ok(ok per settlement)`; all failed ⇒ `NothingSettled` ⇒
    /// all `false`. A `SigCheckGasStarved` of one settlement (CTR-DEX-0008) is its own failure, never retried with more gas: a party's
    /// hook-token destination can forge that selector (P2b-2 H5). Of several, it is an error, as `UAVerifyGas` is: no verdict on any.
    async fn simulate(&self, ps: &[PlannedSettlement]) -> std::result::Result<Vec<bool>, SimError> {
        let s = ps.iter().map(PlannedSettlement::to_settlement).collect();
        let tx = TransactionRequest::default()
            .from(self.relayer())
            .to(self.dex)
            .input(ISCaaSDex::mtxSettleCall { s }.abi_encode().into())
            .gas_limit(self.settle_cap().await?);
        match self.chain.call_tx(tx, BlockNumberOrTag::Pending).await {
            Ok(out) => ISCaaSDex::mtxSettleCall::abi_decode_returns(&out)
                .map_err(|e| SimError::Revert(format!("decode: {e}"))),
            Err(SimError::Revert(r)) if r.starts_with("NothingSettled") => {
                Ok(vec![false; ps.len()])
            }
            Err(SimError::Revert(r)) if r.starts_with("SigCheckGasStarved") && ps.len() == 1 => {
                Ok(vec![false])
            }
            Err(e) => Err(e),
        }
    }

    /// Match `trades` of one market again on `base`, its job's one `mtxSettle` simulated within `left` simulations. A settlement that fails
    /// on its own leaves its orders out, in `skip` (still acked): one bad order never jams the chain (review I3). `None`: no verdict, the trades
    /// wait: the call halts or reverts as a whole, a settlement fails beside the others only (their gas), or `left` is used up.
    // ponytail: drops the healthy legs of a bad settlement too; split per leg if that ever costs real fills.
    async fn rematch(
        &self,
        base: &Book,
        trades: &[&FailedTrade],
        chain: &HashMap<B256, OnChain>,
        skip: &mut Vec<B256>,
        left: &mut usize,
    ) -> Result<Option<Rematch>> {
        let mut round = 0;
        loop {
            let give_up = round >= MAX_ROUNDS; // the last round hands nothing back: ack, never jam
            if give_up && trades.len() > 1 {
                return Ok(None); // the last trade's own, never the others' loss
            }
            let mut out = Rematch {
                book: base.clone(),
                settlements: vec![],
                touched: vec![],
            };
            for ft in trades {
                // makers first: each goes back as it rested, then the taker takes again in its original role
                for leg in ft.makers.iter().chain(std::iter::once(&ft.taker)) {
                    let Some(row) = &leg.row else { continue };
                    let r = row.resting()?;
                    let fill = crate::metatx::uint(&leg.fill)?;
                    let next = &mut out.book;
                    next.settled(r.hash, fill); // a failed fill is never mined: no longer pending
                    if give_up
                        || skip.contains(&r.hash)
                        || r.order.flags & FLAG_IOC != 0
                        || r.order.validUntil < U256::from(now())
                    {
                        continue;
                    }
                    let Some(market_id) =
                        next.market_of(r.sell, r.order.receiveToken).map(|m| m.id)
                    else {
                        continue;
                    };
                    let in_book = next.get(r.hash).map(|x| x.remaining).unwrap_or_default();
                    let Some(c) = chain.get(&r.hash) else {
                        continue;
                    };
                    let add = restorable(fill, c.remaining, in_book, next.pending_of(r.hash));
                    if add.is_zero() || c.fundable < in_book + add {
                        continue;
                    }
                    // Through the matcher: two healthy sides trade again, never a crossed book.
                    out.settlements
                        .extend(next.restore(r.clone(), add).settlement);
                    out.touched.push((market_id, r));
                }
            }
            let ss = &out.settlements;
            if ss.is_empty() {
                return Ok(Some(out));
            }
            let Some(ok) = self.verdicts(ss, left).await? else {
                return Ok(None);
            };
            if ok.iter().all(|ok| *ok) {
                return Ok(Some(out));
            }
            for (s, _) in ss.iter().zip(&ok).filter(|(_, ok)| !**ok) {
                if ss.len() > 1
                    && self.verdicts(std::slice::from_ref(s), left).await? != Some(vec![false])
                {
                    return Ok(None);
                }
                warn!(chain = self.chain.number, market = s.market_id, taker = %s.taker.hash, "a re-matched settlement does not simulate; not restoring its orders");
                skip.extend(
                    s.makers
                        .iter()
                        .map(|(m, _, _)| m.hash)
                        .chain([s.taker.hash]),
                );
            }
            round += 1;
        }
    }

    /// [`Venue::simulate`] as one of the `left` simulations; `None`: no verdict, or none left. Only the endpoint's failure is an error.
    async fn verdicts(
        &self,
        ss: &[PlannedSettlement],
        left: &mut usize,
    ) -> Result<Option<Vec<bool>>> {
        if *left == 0 {
            return Ok(None);
        }
        *left -= 1;
        match self.simulate(ss).await {
            Ok(v) => Ok(Some(v)),
            Err(SimError::Transport(e)) if !crate::chain::halted(&e) => {
                bail!("re-match simulation: transport: {e}")
            }
            Err(e) => {
                info!(
                    chain = self.chain.number,
                    market = ss[0].market_id,
                    n = ss.len(),
                    "re-match simulation: {e}"
                );
                Ok(None)
            }
        }
    }

    /// `settleOne(s, lane)` as the DEX calls itself.
    fn settle_one(&self, p: &PlannedSettlement) -> TransactionRequest {
        let data = ISCaaSDex::settleOneCall {
            s: p.to_settlement(),
            submitter: self.relayer(),
        }
        .abi_encode();
        TransactionRequest::default()
            .from(self.dex)
            .to(self.dex)
            .input(data.into())
    }

    /// Every order a failed settlement names: the order hashes in the revert data of `settleOne(s, lane)` called as
    /// the DEX (token and DEX errors carry one, NODE-DEX-0015); empty when it names none of them.
    async fn fault(&self, p: &PlannedSettlement) -> Vec<B256> {
        let tx = self.settle_one(p);
        // Fable recheck 2 P3-4: through `Chain::read`; the revert data of an error answer, nothing on a success; recheck 3 R3-1:
        // evidence from the first endpoint only (a failover endpoint's revert blames nobody)
        let raw = self
            .chain
            .read_at(|p| {
                let tx = tx.clone();
                async move {
                    match p.call(tx).latest().await {
                        Ok(_) => Ok(None),
                        Err(e) => match e.as_error_resp() {
                            Some(r) => Ok(r.as_revert_data()),
                            None => Err(SimError::Transport(e.to_string())),
                        },
                    }
                }
            })
            .await;
        let Ok((Some(raw), 0)) = raw else {
            return vec![];
        };
        let legs: Vec<B256> = p
            .makers
            .iter()
            .map(|(m, _, _)| m.hash)
            .chain([p.taker.hash])
            .collect();
        let mut named: Vec<B256> = vec![];
        for w in raw
            .get(4..)
            .unwrap_or_default()
            .as_chunks::<32>()
            .0
            .iter()
            .copied()
            .map(B256::from)
        {
            if legs.contains(&w) && !named.contains(&w) {
                named.push(w);
            }
        }
        named
    }

    /// Evidence when a failed settlement names no order (a SCaaS token reports a bad signature as
    /// `MetaTxBadSignature()`, no hash): each SCaaS leg's own `mtxTrade(o, auth, fill)`, called alone as the DEX calls it.
    /// A leg whose own pull reverts is at fault. Outside legs name their hash themselves (`BadSignature(h)`, `TradeLib`).
    /// Review T3 C1, N8: no leg is blamed without this evidence.
    async fn leg_faults(
        &self,
        p: &PlannedSettlement,
    ) -> std::result::Result<Vec<B256>, VenueError> {
        let fee =
            |recv: U256, o: &UATradeOrder| (recv * o.fee + U256::from(PPM - 1)) / U256::from(PPM);
        let legs = p.makers.iter().map(|(m, x, y)| (m, *x, *y)).chain([(
            &p.taker,
            p.taker_fill,
            p.taker_receives(),
        )]);
        let legs: Vec<_> = legs
            .filter(|(r, ..)| self.kind(r.sell) == KIND_SCAAS)
            .collect();
        let asked = legs.iter().map(|&(r, sold, recv)| async move {
            let Auth::Ua(auth) = &r.auth else {
                return None; // a SCaaS leg in shape 0: `LegShapeUnknown(0)` on chain
            };
            let f = TradeFill {
                sellFill: sold,
                receiveFill: recv,
                dexFee: fee(recv, &r.order),
                submitter: self.relayer(),
            };
            let data = IToken::mtxTradeCall {
                o: r.order.clone(),
                auth: auth.clone(),
                f,
            }
            .abi_encode();
            let tx = TransactionRequest::default()
                .from(self.dex)
                .to(r.sell)
                .input(data.into());
            // Fable recheck 2 P3-4: through `Chain::read`; `Some(revert data)` when the leg's own pull reverts
            let leg = self
                .chain
                .read_at(|p| {
                    let tx = tx.clone();
                    async move {
                        match p.call(tx).latest().await {
                            Ok(_) => Ok(None),
                            Err(e) => match classify(&e) {
                                SimError::Revert(_) => {
                                    Ok(Some(e.as_error_resp().and_then(|x| x.as_revert_data())))
                                }
                                SimError::Transport(t) => Err(SimError::Transport(t)),
                            },
                        }
                    }
                })
                .await;
            Some(leg)
        });
        let read: Vec<_> = in_order(asked.collect()).collect().await;
        let mut out = vec![];
        for ((r, ..), leg) in legs.iter().zip(read) {
            let Some(leg) = leg else {
                out.push(r.hash);
                continue;
            };
            match leg {
                Ok((None, _)) => {}
                // Fable recheck 3 R3-1: a failover endpoint's revert is no evidence against a leg
                Ok((Some(_), i)) if i > 0 => {
                    return Err(down(format!(
                        "rpc: leg {:#x} reverted on failover endpoint {i} only",
                        r.hash
                    )))
                }
                Ok((Some(raw), _)) => {
                    // F-16: a pause is no leg's fault; the market halts until it ends, nobody is blamed
                    let paused = raw.filter(|_| self.is_regulated(r.sell)).and_then(|raw| {
                        <IRegulatedToken::TokenPaused as alloy::sol_types::SolError>::abi_decode(
                            &raw,
                        )
                        .ok()
                    });
                    if let Some(p) = paused {
                        self.set_paused(r.sell, p.until);
                        return Err(bad(format!("PAUSED: {:#x} until {}", r.sell, p.until)));
                    }
                    out.push(r.hash);
                }
                Err(e) => {
                    return Err(down(format!(
                        "rpc: {}",
                        e.to_string().trim_start_matches("transport: ")
                    )))
                }
            }
        }
        Ok(out)
    }

    /// `SigCheck.isValid` exactly as `verifier` (the order's token, or the DEX) runs it (CTR-MTX-0025, review T3 C1; CTR-UA-0024
    /// on every path, owner ruling 2026-10-30, D1): no code or an EIP-7702 designator (an EOA) ⇒ ECDSA by its own key
    /// only, the delegate is never asked; a contract ⇒ ERC-1271 called from `verifier` with the cap by codehash as the
    /// callee's gas, accepted only as exactly 32 bytes equal to the magic word. `Err` = the RPC, never a verdict.
    async fn valid_sig(
        &self,
        verifier: Address,
        signer: Address,
        digest: B256,
        sig: &Bytes,
    ) -> Result<bool> {
        // Fable recheck 3 R3-1: no code read on a failover endpoint (it may lag the signer's deploy): an ECDSA verdict from the
        // first endpoint's answer only
        let (code, at) = self
            .chain
            .read_at(|p| async move { p.get_code_at(signer).await.map_err(|e| classify(&e)) })
            .await
            .map_err(|e| anyhow!("{e}"))?;
        if !is_contract(&code) {
            if at > 0 && !ecdsa_ok(signer, digest, sig) {
                return Err(anyhow!(
                    "rpc: {signer:#x} has no code on failover endpoint {at} only"
                ));
            }
            return Ok(ecdsa_ok(signer, digest, sig));
        }
        alloy::sol! {
            function isValidSignature(bytes32 hash, bytes signature) external view returns (bytes4);
        }
        let data = isValidSignatureCall {
            hash: digest,
            signature: sig.clone(),
        }
        .abi_encode();
        // the callee of a top-level call gets `gas − intrinsic`: exactly the cap `staticcall` gives it
        let gas = sig_cap(&code, self.clone_codehash) + intrinsic(&data);
        let tx = TransactionRequest::default()
            .from(verifier)
            .to(signer)
            .input(data.into())
            .gas_limit(gas);
        // Fable recheck 2 P3-4: through `Chain::read`; recheck 3 R3-1: a `false` from a failover endpoint is no verdict
        let (ok, at) = self
            .chain
            .read_at(|p| {
                let tx = tx.clone();
                async move {
                    match p.call(tx).latest().await {
                        Ok(out) => Ok(magic_ok(&out)),
                        // the EVM's answer (a revert, out of gas inside the cap) is `false`, as a failed `staticcall` is; Fable recheck 3
                        // R3-6: by the shared classifier (a node's own limit is transport)
                        Err(e) => match classify_sim(&e) {
                            SimError::Revert(_) => Ok(false),
                            t => Err(t),
                        },
                    }
                }
            })
            .await
            .map_err(|e| anyhow!("{e}"))?;
        if !ok && at > 0 {
            return Err(anyhow!(
                "rpc: ERC-1271 of {signer:#x} refused on failover endpoint {at} only"
            ));
        }
        Ok(ok)
    }

    // ------------------------------------------------------------------------------ intake

    /// `POST /v1/dex/orders {chain, sellToken, order, auth | signature}`, by the DEX's listing (CTR-DEX-0026): a SCaaS sell
    /// token's order is a `UATradeOrder` (`from`, `destination` ids) with `auth` (a `UASig`), an outside token's a `TradeOrder`
    /// (signed as a `DexOrder`) with `signature`; the other form is refused by name.
    ///
    /// Fable recheck 5 R5-4: a refusal (400) read while a failover endpoint answered is no verdict: 503, the client retries.
    pub async fn place(
        &self,
        sell: Address,
        wire: &WireOrder,
        signature: Option<&str>,
        auth: Option<&Value>,
    ) -> std::result::Result<PlaceReply, VenueError> {
        let mark = self.chain.failover_answers();
        self.no_verdict_on_failover(mark, self.place_checked(sell, wire, signature, auth).await)
    }

    async fn place_checked(
        &self,
        sell: Address,
        wire: &WireOrder,
        signature: Option<&str>,
        auth: Option<&Value>,
    ) -> std::result::Result<PlaceReply, VenueError> {
        let kind = self.kind(sell);
        let sig = auth_of(kind, signature, auth).map_err(bad)?;
        let o = order_of(kind, wire).map_err(bad)?;
        let h = self.order_hash(sell, &o).await.map_err(down)?;
        if !self.authorized(sell, o.from, h, &sig).await.map_err(down)? {
            return Err(bad("bad order signature"));
        }
        self.precheck(sell, &o).await?;
        if o.flags & FLAG_IOC == 0 {
            self.maker_fits(sell, &o, h, &sig).await?;
        }
        let c = self.on_chain(sell, h, &o).await.map_err(down)?;
        let mut book = self.book.lock().await;
        book.purge(now());
        // an order handed in again while a fill of it is unmined: that fill is not on chain yet (never over-credit)
        let rem = c.remaining.saturating_sub(book.pending_of(h));
        book.admit(
            h,
            sell,
            &o,
            rem,
            c.fundable,
            self.relayer(),
            self.dex,
            now(),
        )
        .map_err(bad)?;

        let mut commit = Commit::default();
        let mut dropped: Vec<B256> = vec![];
        let matched: std::result::Result<(Book, Placement), VenueError> = async {
            let mut round = 0;
            loop {
                let mut trial = book.clone();
                for d in &dropped {
                    trial.remove(*d);
                }
                let placed = trial.place(h, sell, o.clone(), sig.clone(), rem);
                let Some(s) = placed.settlement.clone() else {
                    if placed.cut {
                        return Err(bad(format!(
                            "MIN_FILL_OVER_MAKER_LIMIT: the first {MAX_MAKERS} makers do not reach this order's minimum fill, and one match \
                             takes no more"
                        )));
                    }
                    break Ok((trial, placed));
                };
                let sim = self.settles(&s).await?;
                if sim == Sim::Clean {
                    break Ok((trial, placed));
                }
                // NODE-DEX-0002, N8: blame by evidence only. Every order hash the revert names, and every maker of the
                // settlement whose state or signature can no longer settle; failing both, each leg's own pull.
                let mut at_fault = self.fault(&s).await;
                if at_fault.contains(&h) {
                    return Err(bad("settlement simulation refused this order"));
                }
                let unnamed: Vec<&Resting> = s
                    .makers
                    .iter()
                    .map(|(m, _, _)| m)
                    .filter(|m| !at_fault.contains(&m.hash))
                    .collect();
                at_fault.extend(self.unhealthy(&unnamed).await.map_err(down)?);
                if at_fault.is_empty() {
                    at_fault = self.leg_faults(&s).await?;
                    if at_fault.contains(&h) {
                        return Err(bad("settlement simulation refused this order"));
                    }
                }
                if at_fault.is_empty() {
                    // no evidence against anyone: never the taker's 400 (NODE-DEX-0002), fewer makers instead
                    let mut base = book.clone();
                    for d in &dropped {
                        base.remove(*d);
                    }
                    break self.settle_prefix(&base, &s, sim).await;
                }
                for f in at_fault {
                    if let Some((m, _, _)) = s.makers.iter().find(|(m, _, _)| m.hash == f) {
                        commit.order(s.market_id, m, "invalid");
                    }
                    dropped.push(f);
                }
                round += 1;
                if round >= MAX_ROUNDS {
                    return Err(down("order book unstable; retry"));
                }
            }
        }
        .await;
        let (trial, placed) = match matched {
            Ok(x) => x,
            Err(e) => {
                // review T3 I2: the evidence is kept — the makers found at fault leave the book and the client first
                if !commit.is_empty() {
                    let mut next = book.clone();
                    for d in &dropped {
                        next.remove(*d);
                    }
                    self.commit_or_reload(&mut book, next, commit).await?;
                }
                return Err(e);
            }
        };

        let (market_id, base) = book
            .market_of(sell, o.receiveToken)
            .map(|m| (m.id, m.base))
            .ok_or_else(|| bad("no market"))?;
        for d in &placed.dust {
            commit.order(
                market_id,
                &Resting {
                    remaining: U256::ZERO,
                    ..d.clone()
                },
                "filled",
            );
        }
        let settlement: Vec<PlannedSettlement> = placed.settlement.iter().cloned().collect();
        self.add_settlements(&mut commit, &trial, &settlement);
        let filled_here = placed
            .settlement
            .as_ref()
            .map(|s| s.taker_fill)
            .unwrap_or_default();
        let taker_after = Resting {
            hash: h,
            sell,
            order: o.clone(),
            auth: sig.clone(),
            remaining: rem - filled_here,
            seq: placed.seq,
        };
        let taker_state = match (&placed.rested, placed.dropped.is_zero()) {
            (Some(_), _) => state_of(&taker_after),
            (None, true) => "filled",
            (None, false) => "cancelled", // IOC, or a remainder that would rest crossed
        };
        commit.order(market_id, &taker_after, taker_state);
        self.commit_or_reload(&mut book, trial, commit).await?;
        drop(book);

        let fills: Vec<Value> = placed
            .settlement
            .iter()
            .flat_map(|s| {
                s.makers.iter().map(move |(m, x, y)| {
                    json!({"tag": format!("{:#x}", s.tag), "maker_hash": format!("{:#x}", m.hash),
                       "maker_fill": x.to_string(), "taker_fill": y.to_string()})
                })
            })
            .collect();
        self.remember(&settlement, base);
        let status = match (
            placed.rested.is_some(),
            placed.settlement.is_none(),
            placed.dropped.is_zero(),
        ) {
            (true, true, _) => "resting",
            (true, false, _) => "partial",
            (false, _, true) => "filled",
            (false, _, false) => "cancelled",
        };
        let reason = match (placed.cut, placed.waits) {
            (true, _) => Some("MATCH_SPLIT"),
            (_, true) => Some("EARLIER_FILL_NOT_MINED"),
            _ => None,
        };
        Ok(PlaceReply {
            order_hash: format!("{h:#x}"),
            status,
            fills,
            remaining: placed
                .rested
                .map(|r| r.remaining)
                .unwrap_or_default()
                .to_string(),
            reason,
            handed_back: reason.map(|_| placed.dropped.to_string()),
        })
    }

    /// The makers after matching, one trade per settlement, and one `mtxSettle` job per market.
    fn add_settlements(&self, commit: &mut Commit, after: &Book, ss: &[PlannedSettlement]) {
        for s in ss {
            for (m, _, _) in &s.makers {
                let now_m = after.get(m.hash).cloned().unwrap_or_else(|| Resting {
                    remaining: U256::ZERO,
                    ..m.clone()
                });
                commit.order(s.market_id, &now_m, state_of(&now_m));
            }
            commit.trades.push(json!({
                "tag": format!("{:#x}", s.tag), "market_id": s.market_id,
                "taker_hash": format!("{:#x}", s.taker.hash), "taker_fill": s.taker_fill.to_string(),
                "makers": s.makers.iter().map(|(m, x, _)| json!({"hash": format!("{:#x}", m.hash), "fill": x.to_string()}))
                    .collect::<Vec<_>>(),
            }));
        }
        commit.jobs.extend(settle_jobs(self.dex, ss));
    }

    async fn commit_or_reload(
        &self,
        book: &mut Book,
        next: Book,
        commit: Commit,
    ) -> std::result::Result<(), VenueError> {
        if commit.is_empty() {
            *book = next;
            return Ok(());
        }
        let mut body = serde_json::to_value(&commit).map_err(down)?;
        body["evm_chain_number"] = json!(self.chain.number);
        match self
            .relay
            .call::<Value>("blockchain.dex.order", "dex_book_commit", body)
            .await
        {
            Ok(_) => {
                *book = next;
                Ok(())
            }
            Err(e) => {
                // A timeout may be "the client committed": never guess, reload the truth (review D20).
                warn!(
                    chain = self.chain.number,
                    "dex_book_commit: {e:#}; reloading the book from the client"
                );
                if let Err(e2) = self.reload(book).await {
                    warn!(chain = self.chain.number, "reload: {e2:#}");
                }
                Err(down(format!("order book store unavailable: {e}")))
            }
        }
    }

    async fn reload(&self, book: &mut Book) -> Result<()> {
        let load: LoadReply = self
            .relay
            .call(
                "blockchain.dex.order",
                "dex_book_load",
                json!({"evm_chain_number": self.chain.number}),
            )
            .await?;
        *book = Book::load(book.markets().cloned().collect(), &load.rows)?;
        self.load_pending(book).await
    }

    fn remember(&self, ss: &[PlannedSettlement], base: Address) {
        let Ok(mut t) = self.trades.lock() else {
            return;
        };
        for s in ss {
            t.push_front(trade_view(s, base, now()));
            t.truncate(RECENT_TRADES);
        }
    }

    // ------------------------------------------------------------------------------ cancel

    /// Cancel one order with its cancel signed in its own form: `CancelUAOrder` with `auth` in the sell token's domain (a SCaaS
    /// order), `CancelDexOrder` with `signature` in the DEX's (an outside one); out of the book NOW, closed on chain at the
    /// next sync.
    pub async fn cancel(
        &self,
        h: B256,
        signature: Option<&str>,
        auth: Option<&Value>,
    ) -> std::result::Result<(), VenueError> {
        let mark = self.chain.failover_answers();
        self.no_verdict_on_failover(mark, self.cancel_checked(h, signature, auth).await)
    }

    /// Fable recheck 5 R5-4, recheck 6 R6-3: a refusal (400) read while a failover endpoint answered is no verdict: 503
    /// `FAILOVER_ANSWER`, the client retries (order intake and both cancels).
    fn no_verdict_on_failover<T>(
        &self,
        mark: u64,
        r: std::result::Result<T, VenueError>,
    ) -> std::result::Result<T, VenueError> {
        match r {
            Err(VenueError::Bad(m)) if self.chain.failover_answers() != mark => Err(
                VenueError::Unavailable(crate::adapters::evm::failover_answer(&m)),
            ),
            r => r,
        }
    }

    async fn cancel_checked(
        &self,
        h: B256,
        signature: Option<&str>,
        auth: Option<&Value>,
    ) -> std::result::Result<(), VenueError> {
        let mut book = self.book.lock().await;
        let r = book
            .get(h)
            .cloned()
            .ok_or_else(|| bad("order is not in the book"))?;
        let kind = self.kind(r.sell);
        let sig = auth_of(kind, signature, auth).map_err(bad)?;
        let digest = match kind {
            KIND_SCAAS => {
                view(
                    &self.chain,
                    r.sell,
                    IToken::cancelOrderDigestCall { o: r.order.clone() },
                )
                .await
            }
            _ => {
                view(
                    &self.chain,
                    self.dex,
                    ISCaaSDex::cancelDexOrderDigestCall {
                        sellToken: r.sell,
                        o: trade_of(&r.order),
                    },
                )
                .await
            }
        }
        .map_err(down)?;
        if !self
            .authorized(r.sell, r.order.from, digest, &sig)
            .await
            .map_err(down)?
        {
            return Err(bad("bad cancel signature"));
        }
        // before the book moves: an order off the book with no way to close it on chain is the failure to avoid
        let contract = if kind == KIND_SCAAS {
            self.contract_of(r.sell).await?
        } else {
            "dex"
        };
        // its ERC-1271 check may starve: never in one job with others' cancels (NODE-DEX-0084 point 7)
        let own_code = match native(&r.order.from) {
            Some(who) if kind == KIND_OUTSIDE => {
                let code = self.code(who).await.map_err(down)?;
                is_contract(&code) && sig_cap(&code, self.clone_codehash) == ERC1271_GAS
            }
            _ => false,
        };
        let market_id = book
            .market_of(r.sell, r.order.receiveToken)
            .map(|m| m.id)
            .unwrap_or_default();
        let mut next = book.clone();
        next.remove(h);
        let mut commit = Commit::default();
        commit.order(market_id, &r, "cancelled");
        self.commit_or_reload(&mut book, next, commit).await?;
        if let Ok(mut q) = self.cancels.lock() {
            if q.allow(r.order.from, now()) {
                q.pending
                    .push((market_id, Resting { auth: sig, ..r }, contract, own_code));
            }
        }
        Ok(())
    }

    /// Cancel-all of a lane: `UAInvalidateNonces(from, batch, minNonce)` with `auth` in the sell token's domain (its SCaaS
    /// orders; `from` an id) or `InvalidateNonces` with `signature` in the DEX's (every outside-token order; `from` an
    /// address). Only while the signer has an open order there (gas spam).
    pub async fn cancel_all(
        &self,
        sell: Address,
        from: &str,
        batch: U256,
        min: U256,
        signature: Option<&str>,
        auth: Option<&Value>,
    ) -> std::result::Result<usize, VenueError> {
        let mark = self.chain.failover_answers();
        self.no_verdict_on_failover(
            mark,
            self.cancel_all_checked(sell, from, batch, min, signature, auth)
                .await,
        )
    }

    async fn cancel_all_checked(
        &self,
        sell: Address,
        from: &str,
        batch: U256,
        min: U256,
        signature: Option<&str>,
        auth: Option<&Value>,
    ) -> std::result::Result<usize, VenueError> {
        let kind = self.kind(sell);
        let sig = auth_of(kind, signature, auth).map_err(bad)?;
        let outside = kind == KIND_OUTSIDE;
        let id = if outside {
            crate::metatx::addr(from).map(|a| a.into_word())
        } else {
            crate::metatx::b32(from)
        }
        .map_err(bad)?;
        let in_scope = |s: Address| {
            if outside {
                self.kind(s) == KIND_OUTSIDE
            } else {
                s == sell
            }
        };
        let mut book = self.book.lock().await;
        let open: Vec<Resting> = book
            .open_of(id)
            .into_iter()
            .filter(|r| r.order.batch == batch && in_scope(r.sell))
            .cloned()
            .collect();
        let Some(first) = open.first() else {
            return Err(bad("no open order of this signer on that lane"));
        };
        let market_id = book
            .market_of(first.sell, first.order.receiveToken)
            .map(|m| m.id)
            .unwrap_or_default();
        let (target, digest, call) = match &sig {
            Auth::Sig(s) => {
                let from = Address::from_word(id);
                (
                    self.dex,
                    view(
                        &self.chain,
                        self.dex,
                        ISCaaSDex::invalidateNoncesDigestCall {
                            from,
                            batch,
                            newMin: min,
                        },
                    )
                    .await,
                    ISCaaSDex::mtxInvalidateNoncesCall {
                        from,
                        batch,
                        newMin: min,
                        sig: s.clone(),
                    }
                    .abi_encode(),
                )
            }
            Auth::Ua(a) => (
                sell,
                view(
                    &self.chain,
                    sell,
                    IToken::invalidateNoncesDigestCall {
                        from: id,
                        batch,
                        newMin: min,
                    },
                )
                .await,
                IMtxIds::mtxInvalidateNoncesCall {
                    from: id,
                    batch,
                    newMin: min,
                    auth: a.clone(),
                }
                .abi_encode(),
            ),
        };
        if !self
            .authorized(sell, id, digest.map_err(down)?, &sig)
            .await
            .map_err(down)?
        {
            return Err(bad("bad invalidate signature"));
        }
        // already at or past `min` on chain (MinNonceNotIncreasing): the orders are closed, no job needed
        let job_needed = match self
            .call(
                self.relayer(),
                target,
                call.clone(),
                BlockNumberOrTag::Latest,
            )
            .await
        {
            Ok(_) => true,
            Err(SimError::Revert(r)) if r.starts_with("MinNonceNotIncreasing(") => false,
            Err(SimError::Revert(r)) => {
                return Err(bad(format!("mtxInvalidateNonces refused: {r}")))
            }
            // Fable recheck 6 R6-3: the chain did not answer: 503, never the client's 400
            Err(SimError::Transport(t)) => {
                return Err(down(format!("mtxInvalidateNonces unread: rpc: {t}")))
            }
        };
        let contract = if outside {
            "dex"
        } else {
            self.contract_of(sell).await?
        };
        let mut next = book.clone();
        let gone = next.drop_below(id, batch, min, &in_scope);
        let mut commit = Commit::default();
        for r in &gone {
            commit.order(
                book.market_of(r.sell, r.order.receiveToken)
                    .map(|m| m.id)
                    .unwrap_or_default(),
                r,
                "cancelled",
            );
        }
        let allowed = self
            .cancels
            .lock()
            .map(|mut q| q.allow(id, now()))
            .unwrap_or(false);
        if job_needed && allowed {
            let valid_until = (now() + CANCEL_JOB_SECS).to_string();
            commit.jobs.push(invalidate_job(
                market_id,
                contract,
                target,
                id,
                batch,
                min,
                &sig,
                &valid_until,
            ));
        }
        self.commit_or_reload(&mut book, next, commit).await?;
        Ok(gone.len())
    }

    // ------------------------------------------------------------------------------ loops

    /// Failed trades back to the book; pending cancels to the chain; expired orders out of memory.
    pub async fn sync_once(&self) -> Result<()> {
        let sr: SyncReply = self
            .relay
            .call(
                "blockchain.dex.trade",
                "dex_sync",
                json!({"evm_chain_number": self.chain.number}),
            )
            .await?;
        let mut book = self.book.lock().await;
        book.purge(now());
        let mut commit = Commit::default();
        // a failed trade on a halted market (a regulated leg paused) waits, unacked, until the market reopens
        let at = now();
        let open = |ft: &&FailedTrade| {
            !ft.makers
                .iter()
                .chain(std::iter::once(&ft.taker))
                .filter_map(|l| l.row.as_ref()?.resting().ok())
                .any(|r| {
                    self.halted(r.sell, at).is_some()
                        || self.halted(r.order.receiveToken, at).is_some()
                })
        };
        // what each leg that may go back has on chain; a trade with a token that does not answer waits, unacked, and holds no other
        let (mut failed, mut chain) = (Vec::<&FailedTrade>::new(), HashMap::new());
        'trades: for ft in sr.failed.iter().filter(open) {
            for leg in ft.makers.iter().chain(std::iter::once(&ft.taker)) {
                let Some(row) = &leg.row else { continue };
                let r = row.resting()?;
                if chain.contains_key(&r.hash)
                    || r.order.flags & FLAG_IOC != 0
                    || r.order.validUntil < U256::from(at)
                    || book.market_of(r.sell, r.order.receiveToken).is_none()
                {
                    continue;
                }
                match self.on_chain(r.sell, r.hash, &r.order).await {
                    Ok(c) => _ = chain.insert(r.hash, c),
                    Err(e) if is_odd(&e) => {
                        warn!(chain = self.chain.number, token = %r.sell, tag = %ft.tag, alert = TOKEN_ANSWER_ODD,
                            "a failed trade waits for its token's answer: {e:#}");
                        continue 'trades;
                    }
                    Err(e) => return Err(e),
                }
            }
            failed.push(ft);
        }
        // the trades that waited before, in their order, then the new ones
        if let Ok(w) = self.waited.lock() {
            failed.sort_by_key(|ft| w.iter().position(|t| *t == ft.tag).unwrap_or(w.len()));
        }
        let mut markets: Vec<(Option<i64>, Vec<&FailedTrade>)> = vec![];
        for ft in failed {
            let market = ft
                .makers
                .iter()
                .chain(std::iter::once(&ft.taker))
                .filter_map(|l| l.row.as_ref()?.resting().ok())
                .find_map(|r| Some(book.market_of(r.sell, r.order.receiveToken)?.id));
            match markets.iter_mut().find(|(m, _)| *m == market) {
                Some((_, trades)) => trades.push(ft),
                None => markets.push((market, vec![ft])),
            }
        }
        // Each market alone, as its job is: one simulation of all its trades, and if that is not clean, trade by trade: each is kept if the
        // call of all the kept ones and it passes, which is the job's own.
        let mut next = book.clone();
        let mut settlements = Vec::<PlannedSettlement>::new();
        let mut touched = Vec::<(i64, Resting)>::new();
        let (mut wait, mut wait_last) = (vec![], vec![]);
        let mut left = SPLIT_SIMULATIONS;
        for (market, trades) in markets {
            let mut done = None;
            let (mut kept, mut skip) = (vec![], vec![]);
            if trades.len() > 1 {
                done = self
                    .rematch(&next, &trades, &chain, &mut vec![], &mut 1)
                    .await?;
            }
            if done.is_some() {
                kept = trades;
            } else {
                for ft in trades {
                    let alone = kept.is_empty() && left > 0;
                    let skipped = skip.len();
                    kept.push(ft);
                    match self
                        .rematch(&next, &kept, &chain, &mut skip, &mut left)
                        .await?
                    {
                        Some(r) => done = Some(r),
                        None => {
                            kept.pop();
                            skip.truncate(skipped);
                            warn!(chain = self.chain.number, market, tag = %ft.tag, alone, "a failed trade waits for the next round");
                            // refused beside others or not tried: among the first next time, so alone; refused alone: behind them
                            if alone { &mut wait_last } else { &mut wait }.push(ft.tag.clone());
                        }
                    }
                }
            }
            if let Some(r) = done {
                next = r.book;
                settlements.extend(r.settlements);
                touched.extend(r.touched);
            }
            commit.acks.extend(kept.iter().map(|ft| ft.tag.clone()));
        }
        if let Ok(mut w) = self.waited.lock() {
            wait.append(&mut wait_last);
            *w = wait;
        }
        self.add_settlements(&mut commit, &next, &settlements);
        // Every order handed back (re-matched or not) is written to the client, or a restart loses it.
        for (market_id, r) in &touched {
            let now_r = next.get(r.hash).cloned().unwrap_or_else(|| Resting {
                remaining: U256::ZERO,
                ..r.clone()
            });
            commit.order(*market_id, &now_r, state_of(&now_r));
        }
        let pending: Vec<PendingCancel> = self
            .cancels
            .lock()
            .map(|mut q| std::mem::take(&mut q.pending))
            .unwrap_or_default();
        commit.jobs.extend(cancel_jobs(self.dex, &pending));
        let res = self.commit_or_reload(&mut book, next, commit).await;
        if res.is_err() && !pending.is_empty() {
            // Never lose an on-chain cancel when the client store fails; a duplicate is a no-op on chain.
            if let Ok(mut q) = self.cancels.lock() {
                q.pending.extend(pending);
            }
        }
        res.map_err(|e| anyhow!("{e}"))
    }

    /// C6-3: the encoded events of `logs` whose emitter may say them. A SCaaS token's order events (`UAOrderCancelled`,
    /// `UANoncesInvalidated`, R18) from a SCaaS token only (`apply_events` keeps it to the orders it sells); every other
    /// (leg, failure, an outside order's cancel and invalidation) from the DEX only. A listed outside token is not a
    /// source of any of them.
    fn accepted(&self, logs: &[alloy::rpc::types::Log]) -> Vec<Value> {
        logs.iter()
            .filter(|l| {
                let (a, Some(t)) = (l.address(), l.topic0()) else {
                    return false;
                };
                if *t == IToken::UAOrderCancelled::SIGNATURE_HASH
                    || *t == IToken::UANoncesInvalidated::SIGNATURE_HASH
                {
                    self.kind(a) == KIND_SCAAS
                } else if REGULATED_TOPICS.contains(t) {
                    // a halted token's frozen makers leave too: no later read finds them
                    self.is_regulated(a)
                        || (*t == IRegulatedToken::AccountFrozen::SIGNATURE_HASH
                            && self.odd_answer(a).is_some())
                } else {
                    a == self.dex
                }
            })
            .filter_map(encode_event)
            .collect()
    }

    /// Apply accepted events to the in-memory book; the orders an `AccountFrozen` dropped, for the client store.
    fn apply_events(&self, book: &mut Book, events: &[Value]) -> Vec<Resting> {
        let mut frozen_out = vec![];
        for e in events {
            let addr_of = |k: &str| e[k].as_str().unwrap_or_default().parse::<Address>();
            match e["event"].as_str() {
                // a planned fill is final on chain: no longer pending (review T3 I1)
                Some("LegSettled" | "UALegSettled") => {
                    if let (Ok(h), Ok(sold)) = (
                        e["order_hash"].as_str().unwrap_or_default().parse::<B256>(),
                        crate::metatx::uint(e["sold"].as_str().unwrap_or_default()),
                    ) {
                        book.settled(h, sold);
                    }
                }
                Some("OrderCancelled") => {
                    // C6-3: the DEX cancels outside tokens' orders, a SCaaS token (`UAOrderCancelled`) only the orders it sells
                    let c = addr_of("contract").unwrap_or_default();
                    if let Ok(h) = e["order_hash"].as_str().unwrap_or_default().parse::<B256>() {
                        if book.get(h).is_some_and(|r| {
                            if c == self.dex {
                                self.kind(r.sell) == KIND_OUTSIDE
                            } else {
                                r.sell == c
                            }
                        }) {
                            book.remove(h);
                        }
                    }
                }
                // regulated-kinds spec §7, NODE-DEX-0011: the market halts while a leg is paused and reopens on `Unpaused` or at
                // `pausedUntil`; a frozen account cannot send, so its orders selling that token leave the book
                Some("Paused") => self.set_paused(
                    addr_of("contract").unwrap_or_default(),
                    e["until"].as_u64().unwrap_or(u64::MAX),
                ),
                Some("Unpaused") => self.set_paused(addr_of("contract").unwrap_or_default(), 0),
                Some("AccountFrozen") => {
                    let (t, a) = (
                        addr_of("contract").unwrap_or_default(),
                        e["account"].as_str().unwrap_or_default().parse::<B256>(),
                    );
                    if let Ok(a) = a {
                        let gone: Vec<B256> = book
                            .all()
                            .filter(|r| r.sell == t && r.order.from == a)
                            .map(|r| r.hash)
                            .collect();
                        frozen_out.extend(gone.into_iter().filter_map(|h| book.remove(h)));
                    }
                }
                Some("NoncesInvalidated") => {
                    // the DEX's `from` is an address, a SCaaS token's (`UANoncesInvalidated`) an id: the book keys both as ids
                    let f = e["from"].as_str().unwrap_or_default();
                    let from = crate::metatx::b32(f)
                        .or_else(|_| crate::metatx::addr(f).map(|a| a.into_word()));
                    if let (Ok(c), Ok(from), Ok(batch), Ok(min)) = (
                        addr_of("contract"),
                        from,
                        crate::metatx::uint(e["batch"].as_str().unwrap_or_default()),
                        crate::metatx::uint(e["min_nonce"].as_str().unwrap_or_default()),
                    ) {
                        let dex_lane = c == self.dex;
                        book.drop_below(from, batch, min, &|s| {
                            if dex_lane {
                                self.kind(s) == KIND_OUTSIDE
                            } else {
                                s == c
                            }
                        });
                    }
                }
                _ => {}
            }
        }
        frozen_out
    }

    /// Round 3s (spec §9; NODE-DEX-0011; Fable P2-1, P2-2, P3-1, P3-2): what the lists' events of one round do, read live BEFORE the
    /// cursor moves and before the book lock: one `regulatedConfig` per leg; a leg whose event names the DEX or its puller, or
    /// `FeatureEnabled(8 | 9)`, gets its halt recomputed ([`Venue::venue_halted`]); an account a list event refuses, and on
    /// `FeatureEnabled(8 | 9)` every maker and receiver of the leg's orders, is dropped only if its live flag refuses it;
    /// `FeatureEnabled(28)` reruns the venue's eligibility alert. A transport error fails the round: the range is read again. A token's own
    /// odd answer halts that token's markets, drops nobody, and the round goes on; [`Venue::read_odd`] reads what it left.
    /// Fable recheck 5 R5-3: a drop or a halt read while a failover endpoint answered is no verdict: `LIST_UNREAD`, the range
    /// is read again (no maker `invalid` on an answer that may be a block behind).
    async fn read_lists(&self, events: &[Value]) -> Result<ListPlan> {
        let mark = self.chain.failover_answers();
        let mut legs: std::collections::BTreeMap<Address, Vec<&Value>> = Default::default();
        for e in events.iter().filter(|e| {
            matches!(
                e["event"].as_str(),
                Some("AllowedSet" | "DeniedSet" | "FeatureEnabled")
            )
        }) {
            if let Ok(t) = e["contract"]
                .as_str()
                .unwrap_or_default()
                .parse::<Address>()
            {
                legs.entry(t).or_default().push(e);
            }
        }
        let mut plan = ListPlan::default();
        for (t, evs) in legs {
            if self.odd_answer(t).is_some() {
                continue; // its whole leg is read before it reopens
            }
            let read = async {
                let c = view(&self.chain, t, IRegulatedToken::regulatedConfigCall {})
                    .await
                    .with_context(|| format!("LIST_UNREAD: regulatedConfig of {t:#x}"))?;
                self.read_leg(t, &c, &evs, false).await
            };
            match read.await {
                Ok(leg) => {
                    plan.halts.extend(leg.halts);
                    plan.drops.extend(leg.drops);
                }
                Err(e) if is_odd(&e) => plan.odd.push((t, format!("{e:#}"))),
                Err(e) => return Err(e),
            }
        }
        if plan != ListPlan::default() && self.chain.failover_answers() != mark {
            bail!("LIST_UNREAD: a failover endpoint answered the list reads (the first endpoint did not); read again");
        }
        Ok(plan)
    }

    /// Leg `t`'s part of a round's [`ListPlan`] under its live config `c`; `recheck`: its halt and every account, no event asked.
    async fn read_leg(
        &self,
        t: Address,
        c: &IRegulatedToken::RegulatedConfig,
        evs: &[&Value],
        mut recheck: bool,
    ) -> Result<ListPlan> {
        let venue = [self.dex.into_word(), self.puller.into_word()];
        let mut plan = ListPlan::default();
        let (mut halt, mut who) = (recheck, std::collections::BTreeSet::new());
        for e in evs {
            match list_effect(e, c.controls, venue) {
                ListEffect::Drop(a) => _ = who.insert(a),
                ListEffect::Venue => halt = true,
                ListEffect::Recheck => (halt, recheck) = (true, true),
                ListEffect::Kyc => self.alert_eligibility(t, c).await,
                ListEffect::None => {}
            }
        }
        if halt {
            plan.halts
                .push((t, self.venue_halted(t, c.controls).await?));
        }
        if recheck && c.controls & (C_ALLOW | C_DENY) != 0 {
            // the accounts under a short lock, their flags read after it (Fable P2-2: no RPC under the book)
            let book = self.book.lock().await;
            who.extend(
                book.all()
                    .filter(|r| r.sell == t)
                    .map(|r| r.order.from)
                    .chain(
                        book.all()
                            .filter(|r| r.order.receiveToken == t)
                            .map(receiver_of),
                    ),
            );
        }
        for a in who {
            let f = view(
                &self.chain,
                t,
                IRegulatedToken::listFlagsOfCall { account: a },
            )
            .await
            .with_context(|| format!("LIST_UNREAD: listFlagsOf({a:#x}) on {t:#x}"))?;
            if !list_admits(c.controls, f) {
                plan.drops.push((t, a));
            }
        }
        Ok(plan)
    }

    /// Apply a round's [`ListPlan`] under the book lock: the halts, then the refused accounts' orders of that leg, both sides,
    /// leave the book (for the client store, as an `AccountFrozen`'s).
    fn apply_lists(&self, book: &mut Book, plan: &ListPlan) -> Vec<Resting> {
        for &(t, on) in &plan.halts {
            self.set_list_halt(t, on);
        }
        for (t, e) in &plan.odd {
            self.set_odd(*t, TOKEN_ANSWER_ODD, &anyhow!("{e}"));
        }
        let mut out = vec![];
        for &(t, a) in &plan.drops {
            let gone: Vec<B256> = book
                .all()
                .filter(|r| {
                    (r.sell == t && r.order.from == a)
                        || (r.order.receiveToken == t && receiver_of(r) == a)
                })
                .map(|r| r.hash)
                .collect();
            out.extend(gone.into_iter().filter_map(|h| book.remove(h)));
        }
        out
    }

    /// One watcher round: the DEX's and the market tokens' logs in the final range ⇒ `dex_fill_ingest` ⇒ orders
    /// closed on chain leave the book. `true` = progressed.
    pub async fn watch_once(&self) -> Result<bool> {
        let Some(idx) = &self.indexer else {
            return Ok(false);
        };
        let nc = idx.node_config(self.chain.number, None).await?;
        let cur: CursorReply = idx
            .call(
                "blockchain.dex.trade",
                "dex_cursor",
                json!({"evm_chain_number": self.chain.number}),
            )
            .await?;
        let mode = if nc.finality_mode == "tag" {
            Mode::Tag
        } else {
            Mode::Depth(nc.finality_depth)
        };
        let latest = self.chain.primary().get_block_number().await?;
        self.chain.saw_block(latest); // Fable recheck 3 R3-1
        let finalized = if mode == Mode::Tag {
            self.chain.finalized_number().await?
        } else {
            None
        };
        let Some(safe) = safe_head(&mode, latest, finalized) else {
            return Ok(false);
        };
        let Some((from, to)) = next_range(cur.indexed_block, safe, MAX_LOG_SPAN) else {
            return Ok(false);
        };
        let Some(hash) = Chain::block_hash(self.chain.primary(), to).await else {
            return Ok(false);
        };
        let mut others = vec![];
        for p in self.chain.others() {
            others.push(Chain::block_hash(p, to).await);
        }
        if !quorum_ok(hash, &others, nc.finality_quorum) {
            return Ok(false);
        }
        let mut contracts: Vec<Address> = self
            .kinds
            .read()
            .map(|k| k.keys().copied().collect())
            .unwrap_or_default();
        contracts.push(self.dex);
        let f = Filter::new()
            .from_block(from)
            .to_block(to)
            .address(contracts)
            .event_signature(vec![
                ISCaaSDex::LegSettled::SIGNATURE_HASH,
                ISCaaSDex::UALegSettled::SIGNATURE_HASH,
                ISCaaSDex::MatchFailed::SIGNATURE_HASH,
                ISCaaSDex::OrderCancelled::SIGNATURE_HASH,
                ISCaaSDex::NoncesInvalidated::SIGNATURE_HASH,
                IToken::UAOrderCancelled::SIGNATURE_HASH,
                IToken::UANoncesInvalidated::SIGNATURE_HASH,
                IRegulatedToken::Paused::SIGNATURE_HASH,
                IRegulatedToken::Unpaused::SIGNATURE_HASH,
                IRegulatedToken::AccountFrozen::SIGNATURE_HASH,
                IRegulatedToken::AllowedSet::SIGNATURE_HASH,
                IRegulatedToken::DeniedSet::SIGNATURE_HASH,
                crate::abi::IGovernance::FeatureEnabled::SIGNATURE_HASH,
                crate::abi::IGovernance::FeatureDisabled::SIGNATURE_HASH,
            ]);
        let logs = self.chain.primary().get_logs(&f).await?;
        let events = self.accepted(&logs);
        // Fable P2-2: the lists read before the cursor moves and before the book lock; unreadable, the round fails and is retried
        let lists = self.read_lists(&events).await?;
        let opened = self.read_reopen(&events).await;
        // the regulated legs' events are the venue's own (the halt, the frozen makers): the client gets the orders' states
        let fills: Vec<&Value> = events
            .iter()
            .filter(|e| {
                !matches!(
                    e["event"].as_str(),
                    Some(
                        "Paused"
                            | "Unpaused"
                            | "AccountFrozen"
                            | "AllowedSet"
                            | "DeniedSet"
                            | "FeatureEnabled"
                            | "FeatureDisabled"
                    )
                )
            })
            .collect();
        let _: Value = idx
            .call(
                "blockchain.dex.trade",
                "dex_fill_ingest",
                json!({"evm_chain_number": self.chain.number, "from_block": from, "to_block": to,
                       "to_block_hash": format!("{hash:#x}"), "events": fills}),
            )
            .await?;
        // The client closed the orders; the book in memory follows (review D13).
        let mut book = self.book.lock().await;
        let mut frozen = self.apply_events(&mut book, &events);
        frozen.extend(self.apply_lists(&mut book, &lists));
        if let Some(o) = opened {
            self.open_markets(&mut book, o);
        }
        self.commit_gone(&mut book, &frozen).await?;
        Ok(true)
    }

    /// The client's rows of the orders that left the book for their leg's sake: `invalid`.
    async fn commit_gone(&self, book: &mut Book, gone: &[Resting]) -> Result<()> {
        if gone.is_empty() {
            return Ok(());
        }
        let mut commit = Commit::default();
        for r in gone {
            if let Some(m) = book.market_of(r.sell, r.order.receiveToken).map(|m| m.id) {
                commit.order(m, r, "invalid");
            }
        }
        let next = book.clone();
        self.commit_or_reload(book, next, commit)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    pub async fn run_loops(self: Arc<Self>, poll: Duration) {
        loop {
            self.read_odd().await;
            if let Err(e) = self.sync_once().await {
                warn!(chain = self.chain.number, "dex sync: {e:#}");
            }
            loop {
                match self.watch_once().await {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(e) => {
                        warn!(chain = self.chain.number, "dex watcher: {e:#}");
                        break;
                    }
                }
            }
            tokio::time::sleep(poll).await;
        }
    }

    // ------------------------------------------------------------------------------ reads

    /// The markets served now; never waits for the book.
    pub fn markets(&self) -> Vec<MarketCfg> {
        self.served.read().map(|s| s.clone()).unwrap_or_default()
    }

    pub async fn depth(&self, market_id: i64, levels: usize) -> Option<Value> {
        let book = self.book.lock().await;
        let (bids, asks) = book.depth(market_id, levels)?;
        let (mb, ma) = book.depth_min_fill(market_id, levels)?;
        Some(
            json!({"market_id": market_id, "bids": bids, "asks": asks, "min_fill": {"bids": mb, "asks": ma}}),
        )
    }

    pub fn trades(&self, market_id: i64) -> Vec<TradeView> {
        self.trades
            .lock()
            .map(|t| {
                t.iter()
                    .filter(|x| x.market_id == market_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub async fn ticker(&self, market_id: i64) -> Option<Value> {
        let (bids, asks) = self.book.lock().await.depth(market_id, 1)?;
        let trades = self.trades(market_id);
        let volume: U256 = trades
            .iter()
            .filter_map(|t| t.base_amount.parse::<U256>().ok())
            .sum();
        Some(json!({
            "market_id": market_id,
            "best_bid": bids.first().map(|l| l.price.clone()),
            "best_ask": asks.first().map(|l| l.price.clone()),
            "last": trades.first().map(|t| t.price.clone()),
            "recent_base_volume": volume.to_string(),
        }))
    }

    /// `from` is an id: an address's orders of both shapes are under its zero-padded id.
    pub async fn orders_of(&self, from: B256) -> Vec<Value> {
        let book = self.book.lock().await;
        book.open_of(from)
            .into_iter()
            .map(|r| {
                json!({"order_hash": format!("{:#x}", r.hash), "sell_token": format!("{:#x}", r.sell),
                       "order": r.wire(), "remaining": r.remaining.to_string(), "state": state_of(r)})
            })
            .collect()
    }

    /// Tests and operations: the book's rows now.
    pub async fn rows(&self) -> Vec<Row> {
        self.book.lock().await.rows()
    }
}

fn markets_of(book: &Book) -> Vec<MarketCfg> {
    let mut all: Vec<_> = book.markets().cloned().collect();
    all.sort_by_key(|m| m.id);
    all
}

/// What a failed fill may hand back: at most `fill`, and never more than the chain still has open for the order
/// (`amount − pulled`) after what rests in the book and what other planned fills still pull (review T3 I1).
fn restorable(fill: U256, on_chain: U256, in_book: U256, pending: U256) -> U256 {
    fill.min(on_chain.saturating_sub(in_book.saturating_add(pending)))
}

/// The ERC-1271 cap (CTR-DEX-0008): 400 k for this chain's `SmartKeyAccount` clone, by codehash; 50 k for any other.
fn sig_cap(code: &[u8], clone_codehash: Option<B256>) -> u64 {
    if clone_codehash == Some(keccak256(code)) {
        SMART_KEY_1271_GAS
    } else {
        ERC1271_GAS
    }
}

/// `SigCheck`'s ERC-1271 verdict: exactly 32 bytes of returndata, equal to `isValidSignature.selector ‖ 0²⁸`.
fn magic_ok(out: &[u8]) -> bool {
    out.len() == 32 && out[..4] == MAGIC_1271 && out[4..].iter().all(|b| *b == 0)
}

/// `ECDSA.tryRecover` (OpenZeppelin): 65 bytes, `v` 27 or 28, low-s (review I4), recovering exactly `signer`.
fn ecdsa_ok(signer: Address, digest: B256, sig: &[u8]) -> bool {
    sig.len() == 65
        && matches!(sig[64], 27 | 28)
        && Signature::try_from(sig).is_ok_and(|s| {
            s.normalize_s().is_none()
                && s.recover_address_from_prehash(&digest).ok() == Some(signer)
        })
}

/// Intrinsic gas of a call carrying `data`: 21 000 + 4 per zero byte + 16 per other byte. ponytail: no EIP-7623
/// floor; it binds only when calldata gas exceeds the call's execution, never next to a ≥ 50 k cap.
fn intrinsic(data: &[u8]) -> u64 {
    21_000
        + data
            .iter()
            .map(|b| if *b == 0 { 4 } else { 16 })
            .sum::<u64>()
}

/// `SCaaSDex._SMART_KEY_CLONE_CODEHASH`: keccak of the EIP-1167 runtime of a clone of `implementation` (0 = none).
fn clone_codehash(implementation: Address) -> Option<B256> {
    (implementation != Address::ZERO).then(|| keccak256(clone_code(implementation)))
}

fn clone_code(implementation: Address) -> Vec<u8> {
    use alloy::primitives::hex;
    [
        &hex!("363d3d373d3d3d363d73")[..],
        implementation.as_slice(),
        &hex!("5af43d82803e903d91602b57fd5bf3"),
    ]
    .concat()
}

/// The regulated kinds of the factory's `TokenKind` (NORMAL_REGULATED to WRAPPED_PQZ_REGULATED).
const REGULATED_KINDS: std::ops::RangeInclusive<u8> = 8..=13;

async fn view<C: SolCall>(chain: &Chain, to: Address, call: C) -> Result<C::Return> {
    chain.call_view(to, call).await.map_err(anyhow::Error::msg)
}

/// The alert of a token that does not answer as its kind does, and of one of a regulated kind this node does not know.
const TOKEN_ANSWER_ODD: &str = "TOKEN_ANSWER_ODD";
const REGULATED_INTERFACE_UNKNOWN: &str = "REGULATED_INTERFACE_UNKNOWN";

/// A token of regulated kind `.0` that does not answer this node's `IRegulatedToken` id.
#[derive(Debug)]
struct UnknownInterface(u8);

impl std::fmt::Display for UnknownInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "of regulated kind {} and not this node's IRegulatedToken: run a node of its release",
            self.0
        )
    }
}

/// `e`, of [`view`]s of a token, is that token's own answer (a revert, a halt within the view's gas, no such word), never the endpoint's.
fn is_odd(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref(), Some(SimError::Revert(_))) || e.is::<UnknownInterface>()
}

fn odd_name(e: &anyhow::Error) -> &'static str {
    match e.is::<UnknownInterface>() {
        true => REGULATED_INTERFACE_UNKNOWN,
        false => TOKEN_ANSWER_ODD,
    }
}

fn partly_filled(book: &Book, of: impl Fn(&Resting) -> bool) -> Vec<Resting> {
    book.all()
        .filter(|r| r.remaining < r.order.amount && of(r))
        .cloned()
        .collect()
}

/// The unmined part of `r`: what is `left` of it on chain minus what rests.
fn set_pending(book: &mut Book, r: &Resting, left: U256) {
    let p = left.saturating_sub(r.remaining);
    if p.is_zero() {
        book.pending.remove(&r.hash);
    } else {
        book.pending.insert(r.hash, p);
    }
}

/// ARCH-POS-0015: what the venue keeps is the first endpoint's word: `FAILOVER_ANSWER` when a later one answered a read since `mark`.
fn first_only(chain: &Chain, mark: u64) -> Result<()> {
    if !may_keep(chain, mark) {
        let why = "the venue keeps what it read";
        bail!("{}", crate::adapters::evm::failover_answer(why));
    }
    Ok(())
}

/// The market as the DEX takes it (CTR-DEX-0032): on a closed DEX only a listed pair (`marketListed`), on an open one any pair;
/// `Some((shape of base, shape of quote))`, each by the factory ([`kind_by_factory`]), `None` when a closed DEX does not list it.
/// The first endpoint's answers only ([`first_only`]).
async fn onchain_market(
    chain: &Chain,
    dex: Address,
    factory: Address,
    closed: bool,
    m: &MarketCfg,
) -> Result<Option<(u8, u8)>> {
    let mark = chain.failover_answers();
    let (a, b) = pair(m.base, m.quote);
    if closed && !view(chain, dex, ISCaaSDex::marketListedCall { a, b }).await? {
        return first_only(chain, mark).map(|()| None);
    }
    let kb = kind_by_factory(chain, factory, m.base)
        .await
        .map_err(|e| anyhow!("versionOf({:#x}): {e}", m.base))?;
    let kq = kind_by_factory(chain, factory, m.quote)
        .await
        .map_err(|e| anyhow!("versionOf({:#x}): {e}", m.quote))?;
    first_only(chain, mark)?;
    Ok(Some((kb, kq)))
}

/// One line on the tape: quote/base price, base amount, the taker's side. The side is read from the market's base:
/// the makers sell exactly what the taker buys.
fn trade_view(s: &PlannedSettlement, base: Address, at: u64) -> TradeView {
    let taker_buys_base = s.taker.order.receiveToken == base;
    let (quote, base_amt) = if taker_buys_base {
        (s.taker_fill, s.taker_receives())
    } else {
        (s.taker_receives(), s.taker_fill)
    };
    TradeView {
        market_id: s.market_id,
        tag: format!("{:#x}", s.tag),
        price: format!("{quote}/{base_amt}"),
        base_amount: base_amt.to_string(),
        taker_side: if taker_buys_base { "buy" } else { "sell" },
        at,
    }
}

/// By market id, keeping the order inside each market (stable sort).
fn by_market<T: Clone>(items: &[T], market: impl Fn(&T) -> i64) -> Vec<Vec<T>> {
    let mut v = items.to_vec();
    v.sort_by_key(&market);
    v.chunk_by(|a, b| market(a) == market(b))
        .map(<[T]>::to_vec)
        .collect()
}

/// A `mtxInvalidateNonces` job (job-api.md, R43): a token's on ids (`UAInvalidateNonces`, `auth`, a `ua_metatx` job), the
/// DEX's on an address (`InvalidateNonces`, `signature`, a `metatx` job).
#[allow(clippy::too_many_arguments)]
fn invalidate_job(
    market_id: i64,
    contract: &str,
    target: Address,
    id: B256,
    batch: U256,
    min: U256,
    sig: &Auth,
    valid_until: &str,
) -> Value {
    let mut op = json!({"entry": "mtxInvalidateNonces", "contract": contract, "token": format!("{target:#x}"), "validUntil": valid_until,
                        "args": {"batch": batch.to_string(), "minNonce": min.to_string()}});
    let kind = match sig {
        Auth::Ua(a) => {
            (op["args"]["from"], op["auth"]) = (json!(format!("{id:#x}")), ua_sig_json(a));
            "ua_metatx"
        }
        Auth::Sig(s) => {
            (op["args"]["from"], op["signature"]) = (
                json!(format!("{:#x}", Address::from_word(id))),
                json!(hex_of(s)),
            );
            "metatx"
        }
    };
    json!({"kind": kind, "market_id": market_id, "op": op})
}

/// A plain DEX entry as its named op: the job carries fields, never bytes; a table row is what `abi_encode` just wrote.
fn dex_op(dex: Address, data: &[u8], valid_until: &str) -> Value {
    crate::typed::call_op("dex", dex, data, valid_until).expect("a DEX table row")
}

/// One `mtxSettle` job per market: the client attaches a job to its market's company (review agy F3).
fn settle_jobs(dex: Address, ss: &[PlannedSettlement]) -> Vec<Value> {
    by_market(ss, |s| s.market_id)
        .into_iter()
        .map(|ss| {
            let s = ss.iter().map(PlannedSettlement::to_settlement).collect();
            let valid_until = ss.iter().map(PlannedSettlement::valid_until).min().unwrap_or_default();
            json!({
                "kind": "settle", "market_id": ss[0].market_id, "target": format!("{dex:#x}"),
                "op": dex_op(dex, &ISCaaSDex::mtxSettleCall { s }.abi_encode(), &valid_until.to_string()),
                "valid_until": valid_until.to_string(),
                "tags": ss.iter().map(|s| format!("{:#x}", s.tag)).collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// SCaaS-token orders (shape 1): one `mtxCancelOrder` entry job each on the sell token, `CancelUAOrder` with its `auth`, a
/// `ua_metatx` job (R43). Outside-token orders (shape 0): one `mtxCancelOrders` call on the DEX per market, at most
/// `CANCEL_BATCH` orders; that of a signer with code of its own is alone in its call, whose starved check reverts the whole.
fn cancel_jobs(dex: Address, pending: &[PendingCancel]) -> Vec<Value> {
    let valid_until = (now() + CANCEL_JOB_SECS).to_string();
    let mut jobs: Vec<Value> = vec![];
    let mut outside: Vec<(i64, Address, UATradeOrder, Bytes, bool)> = vec![];
    for (m, r, contract, own_code) in pending {
        match &r.auth {
            Auth::Ua(a) => jobs.push(json!({"kind": "ua_metatx", "market_id": m, "op": {"entry": "mtxCancelOrder",
                "struct": "CancelUAOrder", "contract": contract, "token": format!("{:#x}", r.sell),
                "args": {"order": WireOrder::from_ua(&r.order)}, "auth": ua_sig_json(a), "validUntil": valid_until}})),
            Auth::Sig(s) => outside.push((*m, r.sell, r.order.clone(), s.clone(), *own_code)),
        }
    }
    for m in by_market(&outside, |p| p.0) {
        let (alone, batch): (Vec<_>, Vec<_>) = m.into_iter().partition(|p| p.4);
        for chunk in batch.chunks(CANCEL_BATCH).chain(alone.chunks(1)) {
            let orders = chunk
                .iter()
                .map(|(_, s, o, ..)| DexOrder {
                    sellToken: *s,
                    order: trade_of(o),
                })
                .collect();
            let sigs = chunk.iter().map(|p| p.3.clone()).collect();
            jobs.push(json!({
                "kind": "cancel", "market_id": chunk[0].0, "target": format!("{dex:#x}"),
                "op": dex_op(dex, &ISCaaSDex::mtxCancelOrdersCall { orders, sigs }.abi_encode(), &valid_until),
                "valid_until": valid_until, "tags": [],
            }));
        }
    }
    jobs
}

/// Readable DEX error (for `MatchFailed.reason` in the client); an EMPTY reason is the settlement's self-call
/// running out of gas (or an interaction's, wrapped in `InteractionFailed`), never an order's fault (P2b-2: success is not monotonic in gas).
pub fn revert_name(data: &[u8]) -> String {
    if crate::guard::reason_is_out_of_gas(data) {
        return "out_of_gas".into();
    }
    crate::abi::decode_revert(data)
}

/// A DEX or token log ⇒ JSON with the keys `dex_fill_ingest` reads. None = not ours, or a pending log.
pub fn encode_event(log: &Log) -> Option<Value> {
    let mut v = json!({
        "contract": format!("{:#x}", log.address()),
        "block_number": log.block_number?,
        "block_hash": format!("{:#x}", log.block_hash?),
        "tx_hash": format!("{:#x}", log.transaction_hash?),
        "log_index": log.log_index?,
    });
    let topic0 = *log.topic0()?;
    let a = |x: Address| format!("{x:#x}");
    if topic0 == ISCaaSDex::LegSettled::SIGNATURE_HASH {
        let e = log.log_decode::<ISCaaSDex::LegSettled>().ok()?.inner.data;
        v["event"] = json!("LegSettled");
        v["tag"] = json!(format!("{:#x}", e.r#ref));
        v["order_hash"] = json!(format!("{:#x}", e.orderHash));
        v["from"] = json!(a(e.from));
        v["destination"] = json!(a(e.destination));
        v["sold"] = json!(e.sold.to_string());
        v["received"] = json!(e.received.to_string());
        v["dex_fee"] = json!(e.dexFee.to_string());
        v["refund"] = json!(e.refund.to_string());
        v["relayer_share"] = json!(e.relayerShare.to_string());
        v["treasury_share"] = json!(e.treasuryShare.to_string());
    } else if topic0 == ISCaaSDex::UALegSettled::SIGNATURE_HASH {
        // a shape-1 leg (CTR-DEX-0026): `from` / `destination` are ids (32-byte hex)
        let e = log.log_decode::<ISCaaSDex::UALegSettled>().ok()?.inner.data;
        v["event"] = json!("UALegSettled");
        v["tag"] = json!(format!("{:#x}", e.r#ref));
        v["order_hash"] = json!(format!("{:#x}", e.orderHash));
        v["from"] = json!(format!("{:#x}", e.from));
        v["destination"] = json!(format!("{:#x}", e.destination));
        v["sold"] = json!(e.sold.to_string());
        v["received"] = json!(e.received.to_string());
        v["dex_fee"] = json!(e.dexFee.to_string());
        v["refund"] = json!(e.refund.to_string());
        v["relayer_share"] = json!(e.relayerShare.to_string());
        v["treasury_share"] = json!(e.treasuryShare.to_string());
    } else if topic0 == ISCaaSDex::MatchFailed::SIGNATURE_HASH {
        let e = log.log_decode::<ISCaaSDex::MatchFailed>().ok()?.inner.data;
        v["event"] = json!("MatchFailed");
        v["tag"] = json!(format!("{:#x}", e.r#ref));
        v["reason"] = json!(revert_name(&e.reason));
    } else if topic0 == ISCaaSDex::OrderCancelled::SIGNATURE_HASH {
        let e = log
            .log_decode::<ISCaaSDex::OrderCancelled>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("OrderCancelled");
        v["order_hash"] = json!(format!("{:#x}", e.orderHash));
        v["from"] = json!(a(e.from));
    } else if topic0 == IToken::UAOrderCancelled::SIGNATURE_HASH {
        // a SCaaS order's cancel (R18), under the name the client knows; `from` is the id (32-byte hex), as the indexer
        // sends a UA event (decisions.md, node-ua-jobs (9))
        let e = log
            .log_decode::<IToken::UAOrderCancelled>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("OrderCancelled");
        v["order_hash"] = json!(format!("{:#x}", e.orderHash));
        v["from"] = json!(format!("{:#x}", e.from));
    } else if topic0 == ISCaaSDex::NoncesInvalidated::SIGNATURE_HASH {
        let e = log
            .log_decode::<ISCaaSDex::NoncesInvalidated>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("NoncesInvalidated");
        v["from"] = json!(a(e.from));
        v["batch"] = json!(e.batch.to_string());
        v["min_nonce"] = json!(e.minNonce.to_string());
    } else if topic0 == IToken::UANoncesInvalidated::SIGNATURE_HASH {
        // a SCaaS token's lane floor (R18), as `OrderCancelled` above: `NoncesInvalidated` with the id
        let e = log
            .log_decode::<IToken::UANoncesInvalidated>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("NoncesInvalidated");
        v["from"] = json!(format!("{:#x}", e.from));
        v["batch"] = json!(e.batch.to_string());
        v["min_nonce"] = json!(e.minNonce.to_string());
    } else if topic0 == IRegulatedToken::Paused::SIGNATURE_HASH {
        let e = log.log_decode::<IRegulatedToken::Paused>().ok()?.inner.data;
        v["event"] = json!("Paused");
        v["until"] = json!(e.until);
    } else if topic0 == IRegulatedToken::Unpaused::SIGNATURE_HASH {
        log.log_decode::<IRegulatedToken::Unpaused>().ok()?;
        v["event"] = json!("Unpaused");
    } else if topic0 == IRegulatedToken::AccountFrozen::SIGNATURE_HASH {
        let e = log
            .log_decode::<IRegulatedToken::AccountFrozen>()
            .ok()?
            .inner
            .data;
        v["event"] = json!("AccountFrozen");
        v["account"] = json!(format!("{:#x}", e.account));
        v["until"] = json!(e.until);
    } else if topic0 == IRegulatedToken::AllowedSet::SIGNATURE_HASH {
        let e = log
            .log_decode::<IRegulatedToken::AllowedSet>()
            .ok()?
            .inner
            .data;
        (v["event"], v["account"], v["on"]) = (
            json!("AllowedSet"),
            json!(format!("{:#x}", e.account)),
            json!(e.on),
        );
    } else if topic0 == IRegulatedToken::DeniedSet::SIGNATURE_HASH {
        let e = log
            .log_decode::<IRegulatedToken::DeniedSet>()
            .ok()?
            .inner
            .data;
        (v["event"], v["account"], v["on"]) = (
            json!("DeniedSet"),
            json!(format!("{:#x}", e.account)),
            json!(e.on),
        );
    } else if topic0 == crate::abi::IGovernance::FeatureEnabled::SIGNATURE_HASH {
        let e = log
            .log_decode::<crate::abi::IGovernance::FeatureEnabled>()
            .ok()?
            .inner
            .data;
        (v["event"], v["bit"]) = (json!("FeatureEnabled"), json!(e.bit));
    } else if topic0 == crate::abi::IGovernance::FeatureDisabled::SIGNATURE_HASH {
        // the DEX's only ([`Venue::accepted`]): `FeatureDisabled(29)` opens its markets (NODE-DEX-0020)
        let e = log
            .log_decode::<crate::abi::IGovernance::FeatureDisabled>()
            .ok()?
            .inner
            .data;
        (v["event"], v["bit"]) = (json!("FeatureDisabled"), json!(e.bit));
    } else {
        return None;
    }
    Some(v)
}

/// The regulated legs' events the venue reads (NODE-DEX-0011), from a regulated token only; round 3s (spec §9, Fable P2-1): the
/// lists' edits and `FeatureEnabled`.
const REGULATED_TOPICS: [B256; 6] = [
    IRegulatedToken::Paused::SIGNATURE_HASH,
    IRegulatedToken::Unpaused::SIGNATURE_HASH,
    IRegulatedToken::AccountFrozen::SIGNATURE_HASH,
    IRegulatedToken::AllowedSet::SIGNATURE_HASH,
    IRegulatedToken::DeniedSet::SIGNATURE_HASH,
    crate::abi::IGovernance::FeatureEnabled::SIGNATURE_HASH,
];

/// `RegulatedLib`'s `controls`: the lists (bits 8, 9) and `KYC` (bit 28 in byte bit 6), round 3s.
const C_ALLOW: u8 = 1 << 3;
const C_DENY: u8 = 1 << 4;
const C_KYC: u8 = 1 << 6;

/// `L` (spec §4.2) on a `listFlagsOf` byte under `controls`: off the allow list or on the deny list is refused.
fn list_admits(controls: u8, flags: u8) -> bool {
    !(controls & C_ALLOW != 0 && flags & 1 == 0) && !(controls & C_DENY != 0 && flags & 2 != 0)
}

/// Fable P2-1: a leg's markets halt while its live list refuses the DEX or its puller (`L`, spec §4.2, on both).
fn venue_halts(controls: u8, dex: u8, puller: u8) -> bool {
    !list_admits(controls, dex) || !list_admits(controls, puller)
}

/// The account an order pays out to: its `destination`, else its maker.
fn receiver_of(r: &Resting) -> B256 {
    if r.order.destination.is_zero() {
        r.order.from
    } else {
        r.order.destination
    }
}

/// Fable P2-2: a round's list reads, made before the cursor moves and before the book lock ([`Venue::read_lists`]).
#[derive(Debug, Default, PartialEq, Eq)]
struct ListPlan {
    /// Each leg's halt, recomputed from live reads.
    halts: Vec<(Address, bool)>,
    /// (leg, account): the account's live flag refuses it; its orders on that leg leave the book.
    drops: Vec<(Address, B256)>,
    /// The legs whose own answer could not be read, and why: halted, nothing of them applied.
    odd: Vec<(Address, String)>,
}

/// Round 3s (spec §9, Fable P2-1, P3-1, P3-2, R-1, R-7): what one list event asks of its leg, against the leg's live
/// `controls`: `Drop(account)` (a refusing edit of an account while its list is on: the account's live flag is read, its orders
/// leave if it refuses), `Venue` (the DEX or its puller named: the leg's halt is recomputed), `Recheck` (`FeatureEnabled(8 | 9)`:
/// the halt and every maker and receiver of the leg read again), `Kyc` (`FeatureEnabled(28)`: the venue's eligibility alert
/// reruns), or nothing (a dormant list, a relaxing edit of another account, another bit).
#[derive(Debug, PartialEq, Eq)]
enum ListEffect {
    Drop(B256),
    Venue,
    Recheck,
    Kyc,
    None,
}

fn list_effect(e: &Value, controls: u8, venue: [B256; 2]) -> ListEffect {
    let (ev, on) = (
        e["event"].as_str().unwrap_or_default(),
        e["on"].as_bool().unwrap_or(false),
    );
    if ev == "FeatureEnabled" {
        return match e["bit"].as_u64() {
            Some(8 | 9) => ListEffect::Recheck,
            Some(28) => ListEffect::Kyc,
            _ => ListEffect::None,
        };
    }
    let bit = match ev {
        "DeniedSet" => C_DENY,
        "AllowedSet" => C_ALLOW,
        _ => return ListEffect::None,
    };
    let Ok(a) = e["account"].as_str().unwrap_or_default().parse::<B256>() else {
        return ListEffect::None;
    };
    if venue.contains(&a) {
        return ListEffect::Venue; // recomputed from both flags, whatever this one event says (P2-1)
    }
    if controls & bit == 0 {
        return ListEffect::None; // R-1: a dormant list changes nothing on chain, nothing here
    }
    if (ev == "DeniedSet") == on {
        ListEffect::Drop(a)
    } else {
        ListEffect::None
    } // DeniedSet(on) or AllowedSet(off)
}

#[cfg(test)]
mod tests {
    /// Round 3s (spec 2026-11-10-token-lists.md §9, test (13); Fable P2-1, R-1, R-7; M32, M34): a list edit drops a refused
    /// account's orders only while its bit is on (a dormant list drops nothing), the reverse edit drops nothing; an edit
    /// naming the DEX or its puller halts the leg's markets and the reverse reopens them; `FeatureEnabled(8 | 9)` re-reads.
    #[test]
    fn list_effects_follow_the_live_bit() {
        use super::{list_admits, list_effect, ListEffect, C_ALLOW, C_DENY};
        use alloy::primitives::B256;
        use serde_json::json;
        let (a, dex, puller) = (
            B256::repeat_byte(0xa1),
            B256::repeat_byte(0xd1),
            B256::repeat_byte(0xd2),
        );
        let ev = |name: &str, who: B256, on: bool| json!({"event": name, "account": format!("{who:#x}"), "on": on});
        let v = [dex, puller];
        assert_eq!(
            list_effect(&ev("DeniedSet", a, true), C_DENY, v),
            ListEffect::Drop(a)
        );
        assert_eq!(
            list_effect(&ev("DeniedSet", a, true), C_ALLOW, v),
            ListEffect::None,
            "R-1: the deny list dormant"
        );
        assert_eq!(
            list_effect(&ev("DeniedSet", a, false), C_DENY, v),
            ListEffect::None,
            "a relaxing edit"
        );
        assert_eq!(
            list_effect(&ev("AllowedSet", a, false), C_ALLOW, v),
            ListEffect::Drop(a)
        );
        assert_eq!(
            list_effect(&ev("AllowedSet", a, false), C_DENY, v),
            ListEffect::None,
            "R-1: the allow list dormant"
        );
        assert_eq!(
            list_effect(&ev("AllowedSet", a, true), C_ALLOW, v),
            ListEffect::None
        );
        // Fable P2-1: an event naming the venue's contracts never sets the halt itself; it is recomputed from both live flags
        for who in v {
            for (name, on, controls) in [
                ("DeniedSet", true, C_DENY),
                ("DeniedSet", false, C_DENY),
                ("AllowedSet", true, C_ALLOW),
                ("AllowedSet", false, C_ALLOW),
                ("DeniedSet", true, C_ALLOW),
            ] {
                assert_eq!(
                    list_effect(&ev(name, who, on), controls, v),
                    ListEffect::Venue,
                    "R-7: {name}({on})"
                );
            }
        }
        assert_eq!(
            list_effect(&json!({"event": "FeatureEnabled", "bit": 9}), 0, v),
            ListEffect::Recheck
        );
        assert_eq!(
            list_effect(&json!({"event": "FeatureEnabled", "bit": 8}), 0, v),
            ListEffect::Recheck
        );
        assert_eq!(
            list_effect(&json!({"event": "FeatureEnabled", "bit": 28}), 0, v),
            ListEffect::Kyc,
            "Fable P3-2"
        );
        assert_eq!(
            list_effect(&json!({"event": "FeatureEnabled", "bit": 27}), 0, v),
            ListEffect::None
        );
        // the halt: either contract refused halts the leg (P2-1 (b): never the last one read)
        use super::venue_halts;
        assert!(
            !venue_halts(C_DENY, 0, 0) && venue_halts(C_DENY, 2, 0) && venue_halts(C_DENY, 0, 2)
        );
        assert!(
            !venue_halts(C_ALLOW | C_DENY, 1, 1)
                && venue_halts(C_ALLOW | C_DENY, 3, 1)
                && venue_halts(C_ALLOW, 1, 0)
        );
        assert!(
            list_admits(0, 0)
                && list_admits(C_ALLOW, 1)
                && !list_admits(C_ALLOW, 0)
                && !list_admits(C_DENY, 2)
        );
        assert!(list_admits(C_DENY, 1) && !list_admits(C_ALLOW | C_DENY, 3));
    }

    /// T5 minor: an interaction out of gas inside a batch plan is `InteractionFailed(i, target, "")`, read as out_of_gas.
    #[test]
    fn a_wrapped_empty_interaction_revert_is_out_of_gas() {
        let e = |r: &[u8]| {
            ISCaaSDex::InteractionFailed {
                index: alloy::primitives::U256::from(2),
                target: Address::repeat_byte(7),
                reason: r.to_vec().into(),
            }
            .abi_encode()
        };
        assert_eq!(revert_name(&[]), "out_of_gas");
        assert_eq!(revert_name(&e(&[])), "out_of_gas");
        assert!(revert_name(&e(&[1, 2])).starts_with("InteractionFailed"));
    }
    use super::*;
    use crate::abi::UASig;
    use alloy::primitives::LogData;
    use alloy::sol_types::SolError;

    fn log_of(data: LogData) -> Log {
        Log {
            inner: alloy::primitives::Log {
                address: Address::repeat_byte(9),
                data,
            },
            block_hash: Some(B256::repeat_byte(0xb)),
            block_number: Some(5),
            transaction_hash: Some(B256::repeat_byte(0xe)),
            log_index: Some(2),
            ..Default::default()
        }
    }

    #[test]
    fn leg_settled_is_encoded_for_the_client() {
        let ev = ISCaaSDex::LegSettled {
            r#ref: B256::repeat_byte(1),
            orderHash: B256::repeat_byte(2),
            from: Address::repeat_byte(3),
            destination: Address::repeat_byte(4),
            sold: U256::from(100),
            received: U256::from(199),
            dexFee: U256::from(1),
            refund: U256::ZERO,
            relayerShare: U256::ZERO,
            treasuryShare: U256::from(1),
        };
        let v = encode_event(&log_of(ev.encode_log_data())).unwrap();
        assert_eq!(
            (
                v["event"].as_str(),
                v["received"].as_str(),
                v["dex_fee"].as_str()
            ),
            (Some("LegSettled"), Some("199"), Some("1"))
        );
        assert_eq!(v["tag"], format!("{:#x}", B256::repeat_byte(1)));
        assert_eq!(v["from"], format!("{:#x}", Address::repeat_byte(3)));
    }

    /// CTR-DEX-0026: a shape-1 leg's event carries ids; the client reads the same keys as `LegSettled`.
    #[test]
    fn ua_leg_settled_is_encoded_with_ids() {
        let ev = ISCaaSDex::UALegSettled {
            r#ref: B256::repeat_byte(1),
            orderHash: B256::repeat_byte(2),
            from: B256::repeat_byte(3),
            destination: B256::repeat_byte(4),
            sold: U256::from(100),
            received: U256::from(199),
            dexFee: U256::from(1),
            refund: U256::from(5),
            relayerShare: U256::ZERO,
            treasuryShare: U256::from(1),
        };
        let v = encode_event(&log_of(ev.encode_log_data())).unwrap();
        assert_eq!(
            (
                v["event"].as_str(),
                v["sold"].as_str(),
                v["refund"].as_str()
            ),
            (Some("UALegSettled"), Some("100"), Some("5"))
        );
        assert_eq!(v["order_hash"], format!("{:#x}", B256::repeat_byte(2)));
        assert_eq!(v["from"], format!("{:#x}", B256::repeat_byte(3)));
        assert_eq!(v["destination"], format!("{:#x}", B256::repeat_byte(4)));
    }

    #[test]
    fn cancels_invalidations_and_failures_are_encoded() {
        let ev = ISCaaSDex::OrderCancelled {
            orderHash: B256::repeat_byte(7),
            from: Address::repeat_byte(8),
        };
        assert_eq!(
            encode_event(&log_of(ev.encode_log_data())).unwrap()["event"],
            "OrderCancelled"
        );
        let ev = ISCaaSDex::NoncesInvalidated {
            from: Address::repeat_byte(8),
            batch: U256::from(2),
            minNonce: U256::from(9),
        };
        let v = encode_event(&log_of(ev.encode_log_data())).unwrap();
        assert_eq!(
            (v["batch"].as_str(), v["min_nonce"].as_str()),
            (Some("2"), Some("9"))
        );
        let ev = ISCaaSDex::MatchFailed {
            r#ref: B256::ZERO,
            reason: Bytes::from_static(&[1, 2, 3]),
        };
        assert!(
            encode_event(&log_of(ev.encode_log_data())).unwrap()["reason"]
                .as_str()
                .unwrap()
                .starts_with("revert 0x")
        );
        // P2b-2: an empty reason is out of gas inside the settlement, never an order's fault
        let ev = ISCaaSDex::MatchFailed {
            r#ref: B256::ZERO,
            reason: Bytes::new(),
        };
        assert_eq!(
            encode_event(&log_of(ev.encode_log_data())).unwrap()["reason"],
            "out_of_gas"
        );
        let reason = IToken::BelowMinFill {
            orderHash: B256::repeat_byte(5),
        }
        .abi_encode();
        assert!(revert_name(&reason).starts_with("BelowMinFill"));
        // a SCaaS token's order events (R18) under the names the client knows, `from` the id
        let ev = IToken::UAOrderCancelled {
            orderHash: B256::repeat_byte(7),
            from: B256::repeat_byte(8),
        };
        let v = encode_event(&log_of(ev.encode_log_data())).unwrap();
        assert_eq!(
            (v["event"].as_str(), v["from"].clone()),
            (
                Some("OrderCancelled"),
                json!(format!("{:#x}", B256::repeat_byte(8)))
            )
        );
        let ev = IToken::UANoncesInvalidated {
            from: B256::repeat_byte(8),
            batch: U256::from(2),
            minNonce: U256::from(9),
        };
        let v = encode_event(&log_of(ev.encode_log_data())).unwrap();
        assert_eq!(
            (v["event"].as_str(), v["from"].clone()),
            (
                Some("NoncesInvalidated"),
                json!(format!("{:#x}", B256::repeat_byte(8)))
            )
        );
    }

    #[test]
    fn cancel_rate_limit_is_per_signer_and_per_hour() {
        let mut q = CancelQueue::default();
        let m = B256::repeat_byte(1);
        for _ in 0..ONCHAIN_CANCELS_PER_HOUR {
            assert!(q.allow(m, 1000));
        }
        assert!(!q.allow(m, 1000));
        assert!(q.allow(B256::repeat_byte(2), 1000));
        assert!(q.allow(m, 1000 + 3600));
    }

    const BASE: Address = Address::repeat_byte(0xaa);
    const QUOTE: Address = Address::repeat_byte(0xbb);

    fn rest(from: u8, sell: Address, receive: Address) -> Resting {
        let order = UATradeOrder {
            from: Address::repeat_byte(from).into_word(),
            receiveToken: receive,
            amount: U256::from(1000),
            receiveAmount: U256::from(1000),
            minFill: U256::ZERO,
            fee: U256::ZERO,
            relayer: Address::ZERO,
            dex: Address::ZERO,
            destination: B256::ZERO,
            flags: 0,
            batch: U256::ZERO,
            nonce: U256::ZERO,
            validUntil: U256::from(from),
        };
        Resting {
            hash: B256::repeat_byte(from),
            sell,
            order,
            auth: Auth::Ua(ua(Bytes::new())),
            remaining: U256::from(1000),
            seq: 0,
        }
    }

    fn settlement(
        market_id: i64,
        tag: u8,
        maker: Resting,
        taker: Resting,
        x: u64,
        y: u64,
    ) -> PlannedSettlement {
        PlannedSettlement {
            tag: B256::repeat_byte(tag),
            market_id,
            taker,
            taker_fill: U256::from(y),
            makers: vec![(maker, U256::from(x), U256::from(y))],
        }
    }

    #[test]
    fn trade_tape_reads_side_and_price_from_the_market_base() {
        // the taker buys base: the maker sells 10 base for 20 quote ⇒ 20/10, base 10, "buy"
        let buy = settlement(1, 1, rest(1, BASE, QUOTE), rest(2, QUOTE, BASE), 10, 20);
        let t = trade_view(&buy, BASE, 7);
        assert_eq!(
            (t.price.as_str(), t.base_amount.as_str(), t.taker_side),
            ("20/10", "10", "buy")
        );
        // the taker sells base: the maker (a bid) sells 20 quote, the taker gives 10 base ⇒ same price, "sell"
        let sell = settlement(1, 2, rest(1, QUOTE, BASE), rest(2, BASE, QUOTE), 20, 10);
        let t = trade_view(&sell, BASE, 7);
        assert_eq!(
            (t.price.as_str(), t.base_amount.as_str(), t.taker_side),
            ("20/10", "10", "sell")
        );
    }

    #[test]
    fn settle_jobs_are_one_per_market_and_cancels_go_where_the_order_lives() {
        let dex = Address::repeat_byte(0xd);
        let ss = [
            settlement(1, 1, rest(1, BASE, QUOTE), rest(2, QUOTE, BASE), 10, 20),
            settlement(2, 2, rest(3, BASE, QUOTE), rest(4, QUOTE, BASE), 10, 20),
            settlement(1, 3, rest(5, BASE, QUOTE), rest(6, QUOTE, BASE), 10, 20),
        ];
        let jobs = settle_jobs(dex, &ss);
        let seen: Vec<(i64, usize)> = jobs
            .iter()
            .map(|j| {
                (
                    j["market_id"].as_i64().unwrap(),
                    j["tags"].as_array().unwrap().len(),
                )
            })
            .collect();
        assert_eq!(seen, vec![(1, 2), (2, 1)]);
        assert_eq!(jobs[0]["valid_until"], "1", "the earliest leg's deadline");
        // the shape says where a cancel goes: a SCaaS order (shape 1) to its token as `CancelUAOrder` on a `ua_metatx` job, an
        // outside one (shape 0) to the DEX's `mtxCancelOrders`
        let sig = Bytes::from(vec![0x11; 65]);
        let c = |m: i64, from: u8, auth: Auth| {
            (
                m,
                Resting {
                    auth,
                    ..rest(from, BASE, QUOTE)
                },
                "token",
                false,
            )
        };
        let jobs = cancel_jobs(
            dex,
            &[
                c(1, 1, Auth::Ua(ua(sig.clone()))),
                c(2, 2, Auth::Sig(sig.clone())),
                c(1, 3, Auth::Sig(sig.clone())),
            ],
        );
        let kinds: Vec<(&str, i64)> = jobs
            .iter()
            .map(|j| {
                (
                    j["kind"].as_str().unwrap(),
                    j["market_id"].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(kinds, vec![("ua_metatx", 1), ("cancel", 1), ("cancel", 2)]);
        let op = &jobs[0]["op"];
        assert_eq!(
            (
                op["entry"].as_str(),
                op["struct"].as_str(),
                op["token"].as_str()
            ),
            (
                Some("mtxCancelOrder"),
                Some("CancelUAOrder"),
                Some(&*format!("{BASE:#x}"))
            )
        );
        assert_eq!(
            (
                op["args"]["order"]["from"].clone(),
                op["auth"]["signature"].clone()
            ),
            (
                json!(format!("{:#x}", Address::repeat_byte(1).into_word())),
                json!(hex_of(&sig))
            )
        );
        assert!(op.get("signature").is_none(), "no address form");
        assert_eq!(jobs[1]["target"], format!("{dex:#x}"));
        for j in &jobs {
            assert!(j.get("calldata").is_none(), "named fields, never hex");
            let (_, ua) = crate::submit::work_of_op(None, &j["op"], None)
                .unwrap_or_else(|e| panic!("{j}: {e:#}"));
            assert_eq!(
                ua,
                j["kind"] == "ua_metatx",
                "R43: the job kind of the entry, {j}"
            );
        }
    }

    // ------------------------------------------------------------------ the venue on a fake chain (review T3 C1, I2)

    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use alloy::sol_types::SolValue;
    use std::collections::HashSet;

    const DEX: Address = Address::repeat_byte(0xd0);

    /// A chain where each leg's fate is scripted by its order hash (`keccak(abi(order))` of the `UATradeOrder`, as the fake
    /// token's `tradeOrderDigest` answers; a shape-0 leg's `TradeOrder` has the same words). `mtxSettle` fails a settlement holding any failing leg; `settleOne` reverts as the
    /// first failing leg would; `mtxTrade` alone fails only for a bad signature.
    #[derive(Default)]
    struct World {
        codes: HashMap<Address, Bytes>,
        /// `isValidSignature` returndata per contract signer.
        answers: HashMap<Address, Bytes>,
        /// The token reports `MetaTxBadSignature()` (no hash) for the leg, in a settlement and alone.
        bad_sig: HashSet<B256>,
        /// In a settlement only: `MetaTxBadSignature()`, yet its own `mtxTrade` passes (no evidence anywhere).
        silent: HashSet<B256>,
        /// The leg's revert names it: `BelowMinFill(h)`.
        named: HashSet<B256>,
        /// `balanceOf` = 0.
        unfunded: HashSet<Address>,
        /// The token's `eip712Domain().name`; `None`: it does not answer.
        domain: Option<&'static str>,
        /// `(from, to, gas)` of every `isValidSignature` call.
        sig_calls: Vec<(Address, Address, u64)>,
        /// `isValidSignature` of this signer answers this JSON-RPC error instead.
        sig_errors: HashMap<Address, Value>,
        /// In a settlement the leg reverts with words that are no order hash (`MetaTxInsufficientForFee(1, 0)`), and its
        /// own `mtxTrade` reverts too.
        wordy: HashSet<B256>,
        /// Tokens without `mtxTrade` (an outside token): every `mtxTrade` on them reverts.
        no_trade: HashSet<Address>,
        /// `eth_getLogs` answers these whose `topic0` the filter asks for (the watcher's final range is blocks 6..=10).
        logs: Vec<Value>,
        /// The tokens' `registry()` (0 = none).
        registry: Address,
        /// The digests the registry's `requireAuthorized` accepts (any other reverts `UAUnauthorized`).
        authorized: HashSet<B256>,
        /// A regulated token's `regulatedConfig()` (`complianceRegistry` = `REG_REGISTRY`): `(controls, requiredFlags,
        /// deniedFlags, pausedUntil)`.
        reg: HashMap<Address, (u8, u64, u64, u64)>,
        /// `isFrozen` on every regulated token.
        frozen: HashSet<B256>,
        /// Round 3s: `listFlagsOf` on every regulated token (absent: 0).
        lists: HashMap<B256, u8>,
        /// `REG_REGISTRY.complianceOf`: `(flags, validUntil)`, provider 0 (the admin, enabled); absent: `(0, 0)`.
        attest: HashMap<B256, (u64, u64)>,
        /// The leg on this token reverts `TokenPaused(until)`, in a settlement and in its own `mtxTrade` (a pause that lands after
        /// the intake read).
        trade_paused: HashMap<Address, u64>,
        /// Fable P2-2: `regulatedConfig` and `listFlagsOf` answer a transport error (an RPC blip).
        lists_down: bool,
        /// Fable recheck 6 R6-3: `mtxInvalidateNonces` answers a transport error.
        invalidate_down: bool,
        /// CTR-DEX-0032: the DEX's `features()` (`None`: the call reverts); its listed pairs; the tokens `FACTORY`'s `versionOf`
        /// answers a non-zero version for.
        features: Option<U256>,
        listed: HashSet<(Address, Address)>,
        made: HashSet<Address>,
        /// `versionOf` answers the kind of a regulated token for these.
        regulated_kind: HashSet<Address>,
        /// Fable N-3: `versionOf` of these tokens answers a transport error.
        version_down: HashSet<Address>,
        /// The DEX's `features()` answers a transport error.
        features_down: bool,
        /// What a token answers to `regulatedConfig`, and to `listFlagsOf` of any account, instead of its own.
        odd_config: HashMap<Address, Value>,
        odd_flags: HashMap<Address, Value>,
        /// What a token answers to `pulled`.
        odd_pulled: HashMap<Address, Value>,
        /// A settlement with a leg selling one of these burns the call's gas.
        burns: HashSet<Address>,
        /// Orders whose checks fit one transaction one at a time only: a second one in the same `mtxSettle` is `UAVerifyGas`.
        heavy: HashSet<B256>,
        /// ... or a plain out of gas of its own settlement, as of one whose token call starves.
        starves_alone: bool,
        /// Every settlement is heavy.
        all_heavy: bool,
        /// Orders whose settlement reverts the whole call alone too.
        too_heavy: HashSet<B256>,
        /// `mtxSettle` simulations asked.
        settles: usize,
        /// The numbers of makers whose settlement fits one job (`None`: every one); another's is `UAVerifyGas`, or burns the call's gas.
        fits: Option<Vec<usize>>,
        fits_burns: bool,
        /// Instead: a settlement fits when its checks' caps by `kind_of` and the settlement's own work are within the gas it is given.
        weighs: bool,
        /// The makers of each settlement simulated, and whether it settled.
        sims: Vec<(Vec<B256>, bool)>,
        /// `kindOf` of each id, and the gas `eth_estimateGas` gives the registry's check.
        kind_of: HashMap<B256, u16>,
        check_gas: u64,
        /// ... or that it is more than any transaction holds.
        check_over: bool,
        /// A settlement that does not fit runs out inside `mtxSettle` (`NothingSettled`); `settleOne` alone then reverts with no data.
        fits_inside: bool,
        /// The whole `mtxSettle` call of a settlement with at most so many makers reverts with this.
        whole_reverts: Option<(usize, Vec<u8>)>,
        /// The chain is past Amsterdam.
        amsterdam: bool,
        /// Requests asked, open now, and the most open at once.
        calls: usize,
        open: usize,
        peak: usize,
        /// Each answer waits, of several asked at once the first the longest.
        slow: bool,
    }
    const FACTORY: Address = Address::repeat_byte(0xfa);
    const REG_REGISTRY: Address = Address::repeat_byte(0xc0);
    type W = Arc<std::sync::Mutex<World>>;

    fn oh(o: &UATradeOrder) -> B256 {
        keccak256(o.abi_encode())
    }

    /// A native id's `UASig`: its signature only (R17).
    fn ua(signature: Bytes) -> UASig {
        UASig {
            keyData: Bytes::new(),
            signature,
            members: vec![],
        }
    }

    async fn fake_chain(w: World) -> (String, W) {
        use axum::extract::State;
        use axum::Json;
        async fn h(State(s): State<W>, Json(r): Json<Value>) -> Json<Value> {
            let wait = {
                let mut w = s.lock().unwrap();
                (w.calls, w.open) = (w.calls + 1, w.open + 1);
                w.peak = w.peak.max(w.open);
                w.slow.then(|| 40 - 2 * (w.calls as u64 % 20))
            };
            if let Some(ms) = wait {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            let mut w = s.lock().unwrap();
            w.open -= 1;
            answer(&mut w, r)
        }
        fn answer(w: &mut World, r: Value) -> Json<Value> {
            let p = &r["params"];
            let hexs = |b: &[u8]| json!(format!("0x{}", alloy::hex::encode(b)));
            let revert = |e: Vec<u8>| {
                Err(
                    json!({"code": 3, "message": "execution reverted", "data": format!("0x{}", alloy::hex::encode(e))}),
                )
            };
            let out: std::result::Result<Value, Value> = match r["method"].as_str().unwrap() {
                "eth_getCode" => {
                    let a: Address = p[0].as_str().unwrap().parse().unwrap();
                    Ok(hexs(
                        w.codes.get(&a).map(|c| c.as_ref()).unwrap_or_default(),
                    ))
                }
                "eth_blockNumber" => Ok(json!("0xa")),
                "eth_chainId" => Ok(json!("0x7a69")),
                "eth_estimateGas" => {
                    assert_eq!(p[1], "latest");
                    if w.check_over {
                        let e = "gas required exceeds allowance (50000000)";
                        return Json(
                            json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32000, "message": e}}),
                        );
                    }
                    Ok(json!(format!("{:#x}", w.check_gas)))
                }
                "eth_getBlockByNumber" => {
                    let mut b = serde_json::from_str::<Value>(include_str!(
                        "../../tests/vectors/hedera_testnet.json"
                    ))
                    .unwrap()["block"]
                        .clone();
                    // scaas-rpc T13 point 6 (fixture correction): endpoint 0 is identity-checked now: block 0's hash derives the venue's pinned chain_uid (NET-ALL-0022)
                    if p[0] == "0x0" {
                        b["hash"] = json!(format!("{:#x}", B256::repeat_byte(0x24)));
                    }
                    if w.amsterdam {
                        b["blockAccessListHash"] = json!(B256::repeat_byte(1));
                    }
                    Ok(b)
                }
                "eth_getLogs" => {
                    let asked = p[0]["topics"][0].clone();
                    let asked = asked.as_array().cloned().unwrap_or_else(|| vec![asked]);
                    Ok(Value::Array(
                        w.logs
                            .iter()
                            .filter(|l| asked.contains(&l["topics"][0]))
                            .cloned()
                            .collect(),
                    ))
                }
                "eth_call" => {
                    let input = alloy::hex::decode(
                        &p[0]["input"].as_str().or(p[0]["data"].as_str()).unwrap()[2..],
                    )
                    .unwrap();
                    let to: Address = p[0]["to"].as_str().unwrap().parse().unwrap();
                    let from: Address = p[0]["from"]
                        .as_str()
                        .map_or(Address::ZERO, |f| f.parse().unwrap());
                    let sel: [u8; 4] = input[..4].try_into().unwrap();
                    // only a settlement's simulation runs behind the pool; what blames, refuses or closes an order is read at the latest block
                    let settles = sel == ISCaaSDex::mtxSettleCall::SELECTOR
                        || sel == ISCaaSDex::settleOneCall::SELECTOR && p[0]["gas"].is_string();
                    let at = if settles { "pending" } else { "latest" };
                    assert!(p[1] == at || p[1].is_object(), "{sel:02x?} at {}", p[1]);
                    let word = |v: U256| hexs(&v.abi_encode());
                    let odd = match sel {
                        IRegulatedToken::regulatedConfigCall::SELECTOR => w.odd_config.get(&to),
                        IRegulatedToken::listFlagsOfCall::SELECTOR => w.odd_flags.get(&to),
                        IToken::pulledCall::SELECTOR => w.odd_pulled.get(&to),
                        _ => None,
                    };
                    if let (Some(answer), false) = (odd, w.lists_down) {
                        let mut a = answer.clone();
                        (a["jsonrpc"], a["id"]) = (json!("2.0"), r["id"].clone());
                        return Json(a);
                    }
                    let fails = |w: &World, sell: Address, o: &UATradeOrder| -> Option<Vec<u8>> {
                        let h = if sell == BASE || sell == QUOTE {
                            oh(o)
                        } else {
                            B256::ZERO
                        };
                        if let Some(until) = w.trade_paused.get(&sell) {
                            Some(IRegulatedToken::TokenPaused { until: *until }.abi_encode())
                        } else if w.named.contains(&h) {
                            Some(IToken::BelowMinFill { orderHash: h }.abi_encode())
                        } else if w.bad_sig.contains(&h) || w.silent.contains(&h) {
                            Some(IToken::MetaTxBadSignature {}.abi_encode())
                        } else if w.wordy.contains(&h)
                            || w.unfunded.contains(&Address::from_word(o.from))
                        {
                            Some(
                                IToken::MetaTxInsufficientForFee {
                                    needed: U256::from(1),
                                    available: U256::ZERO,
                                }
                                .abi_encode(),
                            )
                        } else {
                            None
                        }
                    };
                    let legs = |s: &crate::abi::Settlement| -> Vec<(Address, UATradeOrder)> {
                        std::iter::once(&s.taker)
                            .chain(&s.makers)
                            .map(|l| {
                                assert!(l.shape <= 1);
                                (
                                    l.sellToken,
                                    if l.shape == 1 {
                                        l.uaOrder.clone()
                                    } else {
                                        super::super::canon(&l.order)
                                    },
                                )
                            })
                            .collect()
                    };
                    let fits = |w: &World, s: &crate::abi::Settlement, gas: u64| {
                        if w.weighs {
                            let all = legs(s);
                            let checks = all.iter().map(|(_, o)| {
                                crate::guard::verify_cap(w.kind_of[&o.from]).unwrap()
                            });
                            checks.sum::<u64>() + crate::guard::SETTLEMENT_BASE_GAS <= gas
                        } else {
                            w.fits.as_ref().is_none_or(|f| f.contains(&s.makers.len()))
                        }
                    };
                    let gas_of =
                        || u64::from_str_radix(&p[0]["gas"].as_str().unwrap()[2..], 16).unwrap();
                    if sel == IToken::tradeOrderDigestCall::SELECTOR {
                        Ok(hexs(
                            oh(&IToken::tradeOrderDigestCall::abi_decode(&input).unwrap().o)
                                .as_slice(),
                        ))
                    } else if sel == IToken::pulledCall::SELECTOR
                        || sel == IToken::minNonceCall::SELECTOR
                        || sel == ISCaaSDex::minNonceCall::SELECTOR
                    {
                        Ok(word(U256::ZERO))
                    } else if sel == IToken::balanceOfCall::SELECTOR {
                        let who = IToken::balanceOfCall::abi_decode(&input).unwrap().who;
                        Ok(word(if w.unfunded.contains(&who) {
                            U256::ZERO
                        } else {
                            U256::from(10u64).pow(U256::from(30))
                        }))
                    } else if sel == IUALedger::balanceOfUACall::SELECTOR
                        || sel == IToken::allowanceCall::SELECTOR
                    {
                        Ok(word(U256::from(10u64).pow(U256::from(30))))
                    } else if sel == ISCaaSDex::cancelDexOrderDigestCall::SELECTOR {
                        let c = ISCaaSDex::cancelDexOrderDigestCall::abi_decode(&input).unwrap();
                        Ok(hexs(keccak256(c.o.abi_encode()).as_slice()))
                    } else if sel == crate::abi::IUAKindOf::kindOfCall::SELECTOR {
                        let ua = crate::abi::IUAKindOf::kindOfCall::abi_decode(&input)
                            .unwrap()
                            .ua;
                        match w.kind_of.get(&ua) {
                            Some(k) => Ok(word(U256::from(*k))),
                            None => revert(vec![]),
                        }
                    } else if sel == IUALedger::registryCall::SELECTOR {
                        Ok(hexs(&w.registry.abi_encode()))
                    } else if sel == IUARegistry::requireAuthorizedCall::SELECTOR {
                        let c = IUARegistry::requireAuthorizedCall::abi_decode(&input).unwrap();
                        assert!(
                            (from == BASE || from == QUOTE) && c.purposeTag == PURPOSE_TRADE,
                            "asked as the token, under trade"
                        );
                        if w.authorized.contains(&c.digest) {
                            Ok(hexs(&[]))
                        } else {
                            revert(IUALedger::UAUnauthorized { ua: c.ua }.abi_encode())
                        }
                    } else if sel == IToken::invalidateNoncesDigestCall::SELECTOR {
                        let c = IToken::invalidateNoncesDigestCall::abi_decode(&input).unwrap();
                        Ok(hexs(
                            keccak256((c.from, c.batch, c.newMin).abi_encode()).as_slice(),
                        ))
                    } else if sel == IMtxIds::mtxInvalidateNoncesCall::SELECTOR {
                        if w.invalidate_down {
                            Err(json!({"code": -32603, "message": "upstream unavailable"}))
                        } else {
                            Ok(hexs(&[]))
                        }
                    } else if sel == IToken::cancelOrderDigestCall::SELECTOR {
                        Ok(word(U256::from_be_bytes(
                            oh(&IToken::cancelOrderDigestCall::abi_decode(&input).unwrap().o).0,
                        )))
                    } else if sel == IToken::eip712DomainCall::SELECTOR {
                        match w.domain {
                            Some(name) => Ok(hexs(&IToken::eip712DomainCall::abi_encode_returns(
                                &IToken::eip712DomainReturn {
                                    fields: alloy::primitives::FixedBytes([0x1f]),
                                    name: name.into(),
                                    version: "1".into(),
                                    chainId: U256::from(22779),
                                    verifyingContract: to,
                                    salt: B256::ZERO,
                                    extensions: vec![],
                                },
                            ))),
                            None => revert(vec![]),
                        }
                    } else if sel == MAGIC_1271 {
                        let gas =
                            u64::from_str_radix(&p[0]["gas"].as_str().unwrap()[2..], 16).unwrap();
                        w.sig_calls.push((from, to, gas));
                        match w.sig_errors.get(&to) {
                            Some(e) => Err(e.clone()),
                            None => Ok(hexs(
                                w.answers.get(&to).map(|b| b.as_ref()).unwrap_or_default(),
                            )),
                        }
                    } else if sel == ISCaaSDex::mtxSettleCall::SELECTOR {
                        let c = ISCaaSDex::mtxSettleCall::abi_decode(&input).unwrap();
                        let whole_reverts = w.whole_reverts.clone();
                        let gas = gas_of();
                        assert!(w.weighs || gas == 1 << 24, "the most its job may have");
                        if c.s
                            .iter()
                            .any(|s| legs(s).iter().any(|(t, _)| w.burns.contains(t)))
                        {
                            return Json(
                                json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32000, "message": "out of gas"}}),
                            );
                        }
                        let has = |s, set: &HashSet<B256>| {
                            legs(s).iter().any(|(_, o)| set.contains(&oh(o)))
                        };
                        let mut heavy = 0;
                        let ok: Vec<bool> = c
                            .s
                            .iter()
                            .map(|s| {
                                heavy += usize::from(w.all_heavy || has(s, &w.heavy));
                                let starved = w.starves_alone && heavy > 1 && has(s, &w.heavy);
                                !starved && legs(s).iter().all(|(t, o)| fails(w, *t, o).is_none())
                            })
                            .collect();
                        let whole = heavy > 1 && !w.starves_alone
                            || c.s.iter().any(|s| has(s, &w.too_heavy));
                        w.settles += 1;
                        let fits = fits(w, &c.s[0], gas);
                        let makers = legs(&c.s[0]).iter().skip(1).map(|(_, o)| oh(o)).collect();
                        w.sims.push((makers, fits && !whole && ok[0]));
                        if let Some((_, e)) =
                            whole_reverts.filter(|(n, _)| c.s[0].makers.len() <= *n)
                        {
                            let Err(e) = revert(e) else { unreachable!() };
                            return Json(json!({"jsonrpc": "2.0", "id": r["id"], "error": e}));
                        }
                        if !fits && w.fits_burns {
                            return Json(
                                json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32000, "message": "out of gas"}}),
                            );
                        }
                        if !fits && w.fits_inside {
                            revert(ISCaaSDex::NothingSettled {}.abi_encode())
                        } else if whole || !fits {
                            revert(ISCaaSDex::UAVerifyGas {}.abi_encode())
                        } else if ok.iter().any(|x| *x) {
                            Ok(hexs(&ok.abi_encode()))
                        } else {
                            revert(ISCaaSDex::NothingSettled {}.abi_encode())
                        }
                    } else if sel == ISCaaSDex::settleOneCall::SELECTOR {
                        assert_eq!((from, to), (DEX, DEX));
                        let c = ISCaaSDex::settleOneCall::abi_decode(&input).unwrap();
                        let named = legs(&c.s).iter().find_map(|(t, o)| fails(w, *t, o));
                        // asked with the job's gas, it runs out as the job does
                        let out = p[0]["gas"].is_string() && !fits(w, &c.s, gas_of());
                        match named.or_else(|| out.then(Vec::new)) {
                            Some(e) => revert(e),
                            None => Ok(hexs(&[])),
                        }
                    } else if sel == IToken::mtxTradeCall::SELECTOR {
                        assert_eq!(from, DEX, "a leg is probed as the DEX pulls it");
                        let h = oh(&IToken::mtxTradeCall::abi_decode(&input).unwrap().o);
                        if let Some(until) = w.trade_paused.get(&to) {
                            revert(IRegulatedToken::TokenPaused { until: *until }.abi_encode())
                        } else if w.bad_sig.contains(&h)
                            || w.wordy.contains(&h)
                            || w.no_trade.contains(&to)
                        {
                            revert(IToken::MetaTxBadSignature {}.abi_encode())
                        } else {
                            Ok(hexs(&[]))
                        }
                    } else if sel == IERC165::supportsInterfaceCall::SELECTOR {
                        Ok(hexs(&w.reg.contains_key(&to).abi_encode()))
                    } else if w.lists_down
                        && (sel == IRegulatedToken::regulatedConfigCall::SELECTOR
                            || sel == IRegulatedToken::listFlagsOfCall::SELECTOR)
                    {
                        Err(json!({"code": -32603, "message": "upstream unavailable"}))
                    } else if sel == IRegulatedToken::regulatedConfigCall::SELECTOR {
                        let (controls, required, denied, paused) = w.reg[&to];
                        Ok(hexs(
                            &IRegulatedToken::regulatedConfigCall::abi_encode_returns(
                                &IRegulatedToken::RegulatedConfig {
                                    complianceRegistry: REG_REGISTRY,
                                    controls,
                                    requiredFlags: required,
                                    deniedFlags: denied,
                                    termsHash: B256::ZERO,
                                    pausedUntil: paused,
                                    pauseCooldownUntil: 0,
                                    pauseRef: B256::ZERO,
                                    pauseAct: 0,
                                },
                            ),
                        ))
                    } else if sel == IRegulatedToken::listFlagsOfCall::SELECTOR {
                        assert!(w.reg.contains_key(&to));
                        let a = IRegulatedToken::listFlagsOfCall::abi_decode(&input)
                            .unwrap()
                            .account;
                        Ok(hexs(
                            &U256::from(w.lists.get(&a).copied().unwrap_or_default()).abi_encode(),
                        ))
                    } else if sel == IRegulatedToken::isFrozenCall::SELECTOR {
                        assert!(w.reg.contains_key(&to));
                        let a = IRegulatedToken::isFrozenCall::abi_decode(&input)
                            .unwrap()
                            .account;
                        Ok(hexs(&w.frozen.contains(&a).abi_encode()))
                    } else if sel == IComplianceRegistry::complianceOfCall::SELECTOR {
                        assert_eq!(to, REG_REGISTRY);
                        let a = IComplianceRegistry::complianceOfCall::abi_decode(&input)
                            .unwrap()
                            .account;
                        let (f, v) = w.attest.get(&a).copied().unwrap_or_default();
                        Ok(hexs(&(f, v, 0u32).abi_encode()))
                    } else if sel == IComplianceRegistry::kycProviderEnabledCall::SELECTOR {
                        Ok(hexs(&true.abi_encode()))
                    } else if sel == ISCaaSDex::featuresCall::SELECTOR {
                        assert_eq!(to, DEX);
                        match w.features {
                            _ if w.features_down => {
                                Err(json!({"code": -32603, "message": "upstream unavailable"}))
                            }
                            Some(f) => Ok(word(f)),
                            None => revert(vec![]),
                        }
                    } else if sel == ISCaaSDex::marketListedCall::SELECTOR {
                        let c = ISCaaSDex::marketListedCall::abi_decode(&input).unwrap();
                        Ok(hexs(&w.listed.contains(&(c.a, c.b)).abi_encode()))
                    } else if sel == ISCaaSDex::factoryCall::SELECTOR {
                        Ok(hexs(&FACTORY.abi_encode()))
                    } else if sel == ISCaaSDex::pullerCall::SELECTOR
                        || sel == ISCaaSDex::SMART_KEY_ACCOUNT_IMPLCall::SELECTOR
                    {
                        Ok(hexs(&Address::ZERO.abi_encode()))
                    } else if sel == crate::abi::IOpenFactory::versionOfCall::SELECTOR {
                        assert_eq!(to, FACTORY);
                        let t = crate::abi::IOpenFactory::versionOfCall::abi_decode(&input)
                            .unwrap()
                            .token;
                        if w.version_down.contains(&t) {
                            return Json(
                                json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32603, "message": "upstream unavailable"}}),
                            );
                        }
                        Ok(hexs(
                            &(
                                U256::from(if w.regulated_kind.contains(&t) { 8 } else { 0 }),
                                U256::from(u64::from(w.made.contains(&t))),
                            )
                                .abi_encode(),
                        ))
                    } else {
                        panic!("unexpected eth_call {}", alloy::hex::encode(sel))
                    }
                }
                m => panic!("unexpected {m}"),
            };
            Json(match out {
                Ok(v) => json!({"jsonrpc": "2.0", "id": r["id"], "result": v}),
                Err(e) => json!({"jsonrpc": "2.0", "id": r["id"], "error": e}),
            })
        }
        let s: W = Arc::new(std::sync::Mutex::new(w));
        let app = axum::Router::new()
            .route("/", axum::routing::post(h))
            .with_state(s.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, s)
    }

    /// `v` on a fresh fake chain of `w` that is its second endpoint, the first down (Fable recheck 3 R3-1).
    async fn on_failover(v: Venue, w: World) -> (Venue, W) {
        let (url, world) = fake_chain(w).await;
        let chain = chain_on(vec!["http://127.0.0.1:9".into(), url]);
        (Venue { chain, ..v }, world)
    }

    fn chain_on(rpc_urls: Vec<String>) -> Arc<Chain> {
        // scaas-rpc T13 point 6 (fixture correction): endpoint 0 is identity-checked now: the word derived from the fake's block 0
        // hash (NET-ALL-0022), as in `venue`
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 31337,
            chain_uid: Some(B256::from(scaas_ua::chain_uid(&[0x24; 32], 31337))),
            rpc_urls,
            max_gas_per_tx: 64_000_000,
            ..Default::default()
        };
        Arc::new(Chain::with_signer(&cfg, relayer_key()).unwrap())
    }

    fn market() -> MarketCfg {
        MarketCfg {
            id: 1,
            base: BASE,
            quote: QUOTE,
            base_decimals: 0,
            quote_decimals: 0,
            maker_fee_ppm: 0,
            taker_fee_ppm: 0,
            min_base_amount: "0".into(),
        }
    }

    fn relayer_key() -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42)).unwrap()
    }

    fn order(
        from: Address,
        receive: Address,
        amount: u64,
        receive_amount: u64,
        nonce: u64,
    ) -> UATradeOrder {
        UATradeOrder {
            from: from.into_word(),
            receiveToken: receive,
            amount: U256::from(amount),
            receiveAmount: U256::from(receive_amount),
            minFill: U256::ZERO,
            fee: U256::ZERO,
            relayer: relayer_key().address(),
            dex: DEX,
            destination: B256::ZERO,
            flags: 0,
            batch: U256::from(1),
            nonce: U256::from(nonce),
            validUntil: U256::from(now() + 300),
        }
    }

    fn sig_of(k: &PrivateKeySigner, h: B256) -> Bytes {
        Bytes::from(k.sign_hash_sync(&h).unwrap().as_bytes().to_vec())
    }

    /// A venue on the fake chain whose book holds `makers` (asks, best first by price as inserted).
    async fn venue(w: World, makers: Vec<(UATradeOrder, Bytes)>) -> (Venue, W) {
        let (url, world) = fake_chain(w).await;
        let cfg = crate::config::ChainCfg {
            family: "evm".into(),
            evm_chain_number: 31337,
            rpc_urls: vec![url],
            max_gas_per_tx: 64_000_000,
            chain_uid: Some(B256::from(scaas_ua::chain_uid(&[0x24; 32], 31337))),
            ..Default::default()
        };
        let chain = Arc::new(Chain::with_signer(&cfg, relayer_key()).unwrap());
        let (relay, _) = crate::adapter::tests::fake_external_pull(Default::default()).await;
        let mut book = Book::new(vec![market()]);
        for (i, (o, sig)) in makers.into_iter().enumerate() {
            book.insert(Resting {
                hash: oh(&o),
                sell: BASE,
                remaining: o.amount,
                order: o,
                auth: Auth::Ua(ua(sig)),
                seq: i as u64 + 1,
            });
        }
        book.next_seq = 100;
        let v = Venue {
            chain,
            relay,
            indexer: None,
            dex: DEX,
            puller: Address::repeat_byte(0x9),
            kinds: std::sync::RwLock::new(
                [(BASE, KIND_SCAAS), (QUOTE, KIND_SCAAS)]
                    .into_iter()
                    .collect(),
            ),
            factory: FACTORY,
            waiting: Default::default(),
            unread: Default::default(),
            clone_codehash: None,
            served: std::sync::RwLock::new(markets_of(&book)),
            book: Mutex::new(book),
            trades: Default::default(),
            cancels: Default::default(),
            regulated: Default::default(),
            list_halted: Default::default(),
            odd: Default::default(),
            waited: Default::default(),
            registry: None,
        };
        (v, world)
    }

    async fn take(
        v: &Venue,
        k: &PrivateKeySigner,
        quote: u64,
        base: u64,
        nonce: u64,
    ) -> std::result::Result<PlaceReply, VenueError> {
        let o = order(k.address(), BASE, quote, base, nonce);
        v.place(
            QUOTE,
            &WireOrder::from_ua(&o),
            None,
            Some(&ua_sig_json(&ua(sig_of(k, oh(&o))))),
        )
        .await
    }

    fn in_book(rows: &[Row], o: &UATradeOrder) -> bool {
        rows.iter().any(|r| r.order_hash == format!("{:#x}", oh(o)))
    }

    fn log_at(addr: Address, data: LogData) -> Log {
        let mut l = log_of(data);
        l.inner.address = addr;
        l
    }

    /// A venue whose BASE is a regulated leg (`controls`, `required`, `denied`, open), on the configured registry.
    async fn regulated_venue(
        mut w: World,
        controls: u8,
        required: u64,
        denied: u64,
        makers: Vec<(UATradeOrder, Bytes)>,
    ) -> (Venue, W) {
        w.reg.insert(BASE, (controls, required, denied, 0));
        let (mut v, world) = venue(w, makers).await;
        v.registry = Some(REG_REGISTRY);
        v.set_paused(BASE, 0);
        (v, world)
    }

    /// Regulated-kinds spec §7 (F-16): a market with a regulated leg halts on `Paused` — intake refuses `PAUSED`, nothing is
    /// matched or simulated, the resting maker stays — and reopens on `Unpaused`, or at `pausedUntil` with no event at all.
    #[tokio::test]
    async fn market_halts_on_paused_and_reopens() {
        let (m, t) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let ask = order(m.address(), QUOTE, 10, 30, 1);
        let (v, w) = regulated_venue(
            World::default(),
            0,
            0,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        let until = now() + 3_600;
        w.lock().unwrap().reg.get_mut(&BASE).unwrap().3 = until;
        let paused = log_at(
            BASE,
            IRegulatedToken::Paused {
                r#ref: B256::repeat_byte(1),
                until,
            }
            .encode_log_data(),
        );
        let events = v.accepted(&[paused]);
        assert_eq!(events.len(), 1, "a regulated leg's Paused is read");
        v.apply_events(&mut *v.book.lock().await, &events);
        assert_eq!(v.halted(BASE, now()), Some(until));
        let err = take(&v, &t, 30, 10, 1).await.unwrap_err();
        assert!(
            matches!(&err, VenueError::Bad(e) if e.starts_with("PAUSED")),
            "{err}"
        );
        assert!(
            in_book(&v.rows().await, &ask),
            "the maker rests through the pause"
        );
        // a failed trade on the halted market waits, unacked, until the market reopens
        let row = Row::of(&Resting {
            hash: oh(&ask),
            sell: BASE,
            order: ask.clone(),
            auth: Auth::Ua(ua(sig_of(&m, oh(&ask)))),
            remaining: ask.amount,
            seq: 1,
        });
        let (relay, store) = crate::adapter::tests::fake_external_pull(crate::adapter::tests::Fake {
            dex_sync: json!({"failed": [{"tag": "0x01", "taker": {"row": null, "fill": "30"}, "makers": [{"row": row, "fill": "10"}]}]}),
            ..Default::default()
        }).await;
        let v = Venue { relay, ..v };
        v.sync_once().await.unwrap();
        assert!(
            store
                .lock()
                .unwrap()
                .commits
                .iter()
                .all(|c| c["acks"].as_array().is_none_or(|a| a.is_empty())),
            "not acked while halted"
        );
        // reopens on Unpaused
        w.lock().unwrap().reg.get_mut(&BASE).unwrap().3 = now();
        let unpaused = log_at(
            BASE,
            IRegulatedToken::Unpaused {
                r#ref: B256::repeat_byte(1),
            }
            .encode_log_data(),
        );
        v.apply_events(&mut *v.book.lock().await, &v.accepted(&[unpaused]));
        assert_eq!(v.halted(BASE, now()), None);
        assert_eq!(take(&v, &t, 30, 10, 2).await.unwrap().status, "filled");
        // and at pausedUntil, passively
        v.set_paused(BASE, now() + 10);
        assert!(v.halted(BASE, now()).is_some() && v.halted(BASE, now() + 10).is_none());
    }

    /// F-16: a settlement that reverts `TokenPaused` (a pause that landed after the intake read) is never the maker's fault:
    /// no order is marked invalid or dropped, the market halts until the revert's `until`, and the taker is refused `PAUSED`.
    #[tokio::test]
    async fn token_paused_not_grief_scored() {
        let (m, t) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let ask = order(m.address(), QUOTE, 10, 30, 1);
        let until = now() + 600;
        let w = World {
            trade_paused: [(BASE, until)].into_iter().collect(),
            ..Default::default()
        };
        let (v, _) = regulated_venue(w, 0, 0, 0, vec![(ask.clone(), sig_of(&m, oh(&ask)))]).await;
        let err = take(&v, &t, 30, 10, 1).await.unwrap_err();
        assert!(
            matches!(&err, VenueError::Bad(e) if e.starts_with("PAUSED")),
            "{err}"
        );
        assert!(in_book(&v.rows().await, &ask), "the maker is not blamed");
        assert_eq!(
            v.halted(BASE, now()),
            Some(until),
            "the market halts until the revert's until"
        );
    }

    /// NODE-DEX-0011's intake pre-check on a regulated leg, each refusal by name, nothing matched: the seller frozen on the token it
    /// sells; the receiver not eligible on the token it buys (`canReceive`'s reason); an order outliving its receiver's
    /// attestation; the venue itself not attested (never assumed: an operator step of the registry admin, owner 2026-11-06);
    /// a list on with no `compliance_registry` configured. An eligible pair trades.
    #[tokio::test]
    async fn regulated_leg_precheck_refuses_by_name() {
        let (m, t) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let (kyc, eligible, max) = (1u64, 8u64, u64::MAX);
        let ask = order(m.address(), QUOTE, 10, 30, 1);
        let attest = |who: &[(Address, u64, u64)]| {
            who.iter()
                .map(|(a, f, v)| (a.into_word(), (*f, *v)))
                .collect::<HashMap<_, _>>()
        };
        let ok_world = || World {
            attest: attest(&[(DEX, eligible, max), (t.address(), kyc, max)]),
            ..Default::default()
        };
        let refused = |r: std::result::Result<PlaceReply, VenueError>| match r {
            Err(VenueError::Bad(e)) => e,
            other => panic!("{:?}", other.map(|p| p.status)),
        };
        // the taker sells QUOTE (plain) and buys BASE (regulated, round 3s: KYC = controls bit 6, KYC required)
        let (v, _) = regulated_venue(
            World {
                attest: attest(&[(DEX, eligible, max)]),
                ..ok_world()
            },
            64,
            kyc,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        let e = refused(take(&v, &t, 30, 10, 1).await);
        assert!(
            e.starts_with("NOT_ELIGIBLE") && e.contains("reason 1"),
            "{e}"
        );
        let (v, _) = regulated_venue(
            World {
                attest: attest(&[(DEX, eligible, max), (t.address(), kyc, now() + 60)]),
                ..ok_world()
            },
            64,
            kyc,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        assert!(refused(take(&v, &t, 30, 10, 1).await).starts_with("ATTESTATION_SHORTER"));
        let (v, _) = regulated_venue(
            World {
                attest: attest(&[(t.address(), kyc, max)]),
                ..ok_world()
            },
            64,
            kyc,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        assert!(refused(take(&v, &t, 30, 10, 1).await).starts_with("VENUE_NOT_ELIGIBLE"));
        let (mut v, _) = regulated_venue(
            ok_world(),
            64,
            kyc,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        v.registry = None;
        assert!(refused(take(&v, &t, 30, 10, 1).await).starts_with("REGISTRY_NOT_CONFIGURED"));
        // a frozen seller of the regulated leg: the taker selling BASE
        let bid = order(m.address(), BASE, 30, 10, 1);
        let (v, _) = regulated_venue(
            World {
                frozen: [t.address().into_word()].into_iter().collect(),
                ..ok_world()
            },
            0,
            0,
            0,
            vec![],
        )
        .await;
        v.book.lock().await.insert(Resting {
            hash: oh(&bid),
            sell: QUOTE,
            remaining: bid.amount,
            order: bid.clone(),
            auth: Auth::Ua(ua(sig_of(&m, oh(&bid)))),
            seq: 1,
        });
        let sell_base = order(t.address(), QUOTE, 10, 30, 1);
        let e = refused(
            v.place(
                BASE,
                &WireOrder::from_ua(&sell_base),
                None,
                Some(&ua_sig_json(&ua(sig_of(&t, oh(&sell_base))))),
            )
            .await,
        );
        assert!(e.starts_with("FROZEN"), "{e}");
        // eligible: trades
        let (v, _) = regulated_venue(
            ok_world(),
            64,
            kyc,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        assert_eq!(take(&v, &t, 30, 10, 1).await.unwrap().status, "filled");
        // round 3s (spec 2026-11-10-token-lists.md §9): the lists, both parties, no registry: the receiver denied on the
        // leg it buys (DENYLIST = 16), the DEX not on the allow list (ALLOWLIST = 8), each refused by name; listed, it trades
        let (v, _) = regulated_venue(
            World {
                lists: [(t.address().into_word(), 2)].into_iter().collect(),
                ..ok_world()
            },
            16,
            0,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        let e = refused(take(&v, &t, 30, 10, 1).await);
        assert!(
            e.starts_with("DENIED") && e.contains(&format!("{:#x}", t.address().into_word())),
            "{e}"
        );
        let (v, _) = regulated_venue(
            World {
                lists: [(t.address().into_word(), 1)].into_iter().collect(),
                ..ok_world()
            },
            8,
            0,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        let e = refused(take(&v, &t, 30, 10, 1).await);
        assert!(
            e.starts_with("NOT_ALLOWED") && e.contains(&format!("{:#x}", DEX.into_word())),
            "{e}"
        );
        let all = [t.address(), DEX, v.puller]
            .iter()
            .map(|a| (a.into_word(), 1u8))
            .collect();
        let (v, _) = regulated_venue(
            World {
                lists: all,
                ..ok_world()
            },
            8,
            0,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        assert_eq!(take(&v, &t, 30, 10, 1).await.unwrap().status, "filled");
    }

    /// Fable P2-1, P2-2, P3-1 (spec 2026-11-10-token-lists.md §9): the list halt is computed from live reads, never toggled by one
    /// event: (a) with both lists on, `AllowedSet(dex, true)` keeps the halt while the DEX is still denied; (b) the puller
    /// relaxed keeps it while the DEX is refused; it reopens once both are admitted; (c) a restart reads it. A refusing edit of
    /// a maker drops its orders only if its live flag refuses it (undone at the next block: it stays).
    #[tokio::test]
    async fn list_halt_is_computed_from_live_reads() {
        let m = PrivateKeySigner::random();
        let ask = order(m.address(), QUOTE, 10, 30, 1);
        let (dex, a) = (DEX.into_word(), m.address().into_word());
        let both = C_ALLOW | C_DENY;
        let w = World {
            lists: [(dex, 3), (Address::repeat_byte(0x9).into_word(), 1)]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let (v, world) =
            regulated_venue(w, both, 0, 0, vec![(ask.clone(), sig_of(&m, oh(&ask)))]).await;
        let v = &v;
        let list = |name: &str, who: B256, on: bool| {
            let d = if name == "AllowedSet" {
                IRegulatedToken::AllowedSet {
                    account: who,
                    by: B256::ZERO,
                    on,
                }
                .encode_log_data()
            } else {
                IRegulatedToken::DeniedSet {
                    account: who,
                    by: B256::ZERO,
                    on,
                }
                .encode_log_data()
            };
            v.accepted(&[log_at(BASE, d)])
        };
        let round = |events: Vec<Value>| async move {
            let plan = v.read_lists(&events).await.unwrap();
            v.apply_lists(&mut *v.book.lock().await, &plan);
        };
        // (c) at start
        v.load_regulated(v.scaas_tokens()).await.unwrap();
        assert_eq!(
            v.halted(BASE, now()),
            Some(u64::MAX),
            "a restart while the DEX is denied keeps the halt"
        );
        // (a) the allow edit of a denied DEX
        round(list("AllowedSet", dex, true)).await;
        assert_eq!(v.halted(BASE, now()), Some(u64::MAX), "(a) still denied");
        // (b) the puller relaxed, the DEX still refused
        round(list(
            "DeniedSet",
            Address::repeat_byte(0x9).into_word(),
            false,
        ))
        .await;
        assert_eq!(
            v.halted(BASE, now()),
            Some(u64::MAX),
            "(b) the DEX still refused"
        );
        world.lock().unwrap().lists.insert(dex, 1);
        round(list("DeniedSet", dex, false)).await;
        assert_eq!(v.halted(BASE, now()), None, "both admitted: reopens");
        // P3-1: a maker's refusing edit undone by the live state stays; refused live, it leaves
        world.lock().unwrap().lists.insert(a, 1);
        round(list("DeniedSet", a, true)).await;
        assert!(in_book(&v.rows().await, &ask), "the live flag admits it");
        world.lock().unwrap().lists.insert(a, 3);
        round(list("DeniedSet", a, true)).await;
        assert!(!in_book(&v.rows().await, &ask), "the live flag refuses it");
    }

    const ODD: Address = Address::repeat_byte(0xbd);

    /// A token's own odd answers: a revert, a halt within the view's gas, no such word. Never the endpoint's.
    fn odd_answers() -> [Value; 3] {
        [
            json!({"error": {"code": 3, "message": "execution reverted", "data": "0x"}}),
            json!({"error": {"code": -32000, "message": "out of gas"}}),
            json!({"result": "0x01"}),
        ]
    }

    /// Two markets, BASE / QUOTE (1) and ODD / QUOTE (2), both bases regulated under `DENYLIST`, one maker of 10 for 30 each.
    async fn two_markets(mut w: World) -> (Venue, W, [PrivateKeySigner; 2], [UATradeOrder; 2]) {
        w.reg.insert(ODD, (C_DENY, 0, 0, 0));
        let makers = [PrivateKeySigner::random(), PrivateKeySigner::random()];
        let asks = [&makers[0], &makers[1]].map(|k| order(k.address(), QUOTE, 10, 30, 1));
        let (v, world) = regulated_venue(w, C_DENY, 0, 0, vec![]).await;
        v.kinds.write().unwrap().insert(ODD, KIND_SCAAS);
        v.set_paused(ODD, 0);
        let second = MarketCfg {
            id: 2,
            base: ODD,
            ..market()
        };
        let mut book = Book::new(vec![market(), second]);
        for (i, sell) in [BASE, ODD].into_iter().enumerate() {
            book.insert(Resting {
                hash: oh(&asks[i]),
                sell,
                remaining: asks[i].amount,
                order: asks[i].clone(),
                auth: Auth::Ua(ua(sig_of(&makers[i], oh(&asks[i])))),
                seq: i as u64 + 1,
            });
        }
        book.next_seq = 100;
        *v.book.lock().await = book;
        (v, world, makers, asks)
    }

    /// A taker of 10 of `base` for 30.
    async fn take_of(v: &Venue, base: Address, nonce: u64) -> String {
        let k = PrivateKeySigner::random();
        let o = order(k.address(), base, 30, 10, nonce);
        let auth = ua_sig_json(&ua(sig_of(&k, oh(&o))));
        match v
            .place(QUOTE, &WireOrder::from_ua(&o), None, Some(&auth))
            .await
        {
            Ok(r) => r.status.into(),
            Err(VenueError::Bad(e)) => e,
            Err(e) => format!("unavailable: {e}"),
        }
    }

    fn denied(who: B256) -> LogData {
        IRegulatedToken::DeniedSet {
            account: who,
            by: B256::ZERO,
            on: true,
        }
        .encode_log_data()
    }

    /// Controller ruling 2027-01-01 (NODE-DEX-0011): a token whose own list answer is odd halts its own markets by name, loses no order and
    /// holds no other market's round; a later read that answers, with no new block, opens it again with the edits of meanwhile. The
    /// controls: an endpoint that fails stops the round before the cursor, and a token that answers halts nothing.
    #[tokio::test]
    async fn a_tokens_odd_list_answer_halts_its_own_markets_only() {
        for odd in odd_answers() {
            for in_config in [true, false] {
                let (v, world, makers, asks) = two_markets(World::default()).await;
                let id = |i: usize| makers[i].address().into_word();
                let allowed = IRegulatedToken::AllowedSet {
                    account: id(1),
                    by: B256::ZERO,
                    on: false,
                };
                let logs = [
                    (ODD, allowed.encode_log_data()),
                    (ODD, denied(id(1))),
                    (BASE, denied(id(0))),
                ];
                let (idx, client) =
                    crate::adapter::tests::fake_external_pull(crate::adapter::tests::Fake {
                        tokens: json!([]),
                        ..Default::default()
                    })
                    .await;
                let v = Venue {
                    indexer: Some(idx),
                    ..v
                };
                {
                    let mut w = world.lock().unwrap();
                    w.logs = logs
                        .map(|(t, d)| serde_json::to_value(log_at(t, d)).unwrap())
                        .into();
                    w.lists = [(id(0), 2), (id(1), 2)].into();
                    w.lists_down = true;
                }
                let e = v.watch_once().await.unwrap_err();
                assert!(
                    format!("{e:#}").contains("LIST_UNREAD"),
                    "the endpoint: {e:#}"
                );
                assert_eq!(client.lock().unwrap().ingests, 1, "the cursor did not move");
                {
                    let mut w = world.lock().unwrap();
                    w.lists_down = false;
                    match in_config {
                        true => w.odd_config.insert(ODD, odd.clone()),
                        false => w.odd_flags.insert(ODD, odd.clone()),
                    };
                }
                let round = v.watch_once().await;
                assert!(
                    round.is_ok(),
                    "{odd}: the round goes on: {:#}",
                    round.unwrap_err()
                );
                let rows = v.rows().await;
                assert!(
                    !in_book(&rows, &asks[0]),
                    "the other token's denied maker left"
                );
                assert!(in_book(&rows, &asks[1]), "an odd answer drops nobody");
                assert_eq!(v.halted(BASE, now()), None);
                assert_eq!(v.halted(ODD, now()), Some(u64::MAX));
                let e = take_of(&v, ODD, 1).await;
                assert!(e.starts_with("TOKEN_ANSWER_ODD"), "{e}");
                assert_eq!(
                    take_of(&v, BASE, 2).await,
                    "resting",
                    "the other market is open"
                );
                // still odd; then an endpoint that fails; neither opens it
                v.read_odd().await;
                assert!(v.halted(ODD, now()).is_some());
                world.lock().unwrap().lists_down = true;
                v.read_odd().await;
                assert!(v.halted(ODD, now()).is_some() && in_book(&v.rows().await, &asks[1]));
                // it answers: open, and the denial of meanwhile applied
                {
                    let mut w = world.lock().unwrap();
                    (w.odd_config, w.odd_flags, w.lists_down) = Default::default();
                }
                v.read_odd().await;
                assert_eq!(v.halted(ODD, now()), None);
                assert!(!in_book(&v.rows().await, &asks[1]), "denied meanwhile");
                assert_eq!(take_of(&v, ODD, 3).await, "resting");
            }
        }
        // the control: both answer, both admitted
        let (v, _, makers, asks) = two_markets(World::default()).await;
        let logs = [log_at(ODD, denied(makers[1].address().into_word()))];
        let plan = v.read_lists(&v.accepted(&logs)).await.unwrap();
        v.apply_lists(&mut *v.book.lock().await, &plan);
        assert_eq!(v.halted(ODD, now()), None);
        assert!(in_book(&v.rows().await, &asks[1]));
    }

    /// The same at start and at a market's opening: the odd token's markets wait, halted, its unmined fills unread; the venue starts.
    #[tokio::test]
    async fn a_tokens_odd_answer_at_start_halts_its_own_markets_only() {
        for odd in odd_answers() {
            let (v, world, makers, asks) = two_markets(World::default()).await;
            let v = Venue {
                regulated: Default::default(),
                ..v
            };
            world.lock().unwrap().odd_config.insert(ODD, odd.clone());
            let start = v.load_regulated(v.scaas_tokens()).await;
            assert!(start.is_ok(), "{odd}: {:#}", start.unwrap_err());
            assert!(v.is_regulated(BASE) && v.halted(BASE, now()).is_none());
            assert!(!v.is_regulated(ODD) && v.halted(ODD, now()).is_some());
            assert!(take_of(&v, ODD, 1).await.starts_with("TOKEN_ANSWER_ODD"));
            assert_eq!(take_of(&v, BASE, 2).await, "filled");
            // the makers it freezes meanwhile leave: the event says so, no answer is asked
            let frozen = IRegulatedToken::AccountFrozen {
                account: makers[1].address().into_word(),
                r#ref: B256::ZERO,
                recordId: B256::ZERO,
                until: u64::MAX,
            };
            let frozen = log_at(ODD, frozen.encode_log_data());
            assert_eq!(v.accepted(&[frozen]).len(), 1);
            world.lock().unwrap().odd_config.clear();
            v.read_odd().await;
            assert!(v.is_regulated(ODD) && v.halted(ODD, now()).is_none());
            assert!(in_book(&v.rows().await, &asks[1]));

            // an unmined fill that cannot be read: 4 of 10 rest, the market waits; read, 6 are pending
            let (v, world, _, asks) = two_markets(World::default()).await;
            let mut book = v.book.lock().await.clone();
            for a in &asks {
                let mut r = book.remove(oh(a)).unwrap();
                r.remaining = U256::from(4);
                book.insert(r);
            }
            world.lock().unwrap().odd_pulled.insert(ODD, odd.clone());
            v.load_pending(&mut book).await.unwrap();
            *v.book.lock().await = book;
            let pending = |b: &Book| [b.pending_of(oh(&asks[0])), b.pending_of(oh(&asks[1]))];
            let six = U256::from(6);
            assert_eq!(pending(&*v.book.lock().await), [six, U256::ZERO]);
            assert!(v.halted(ODD, now()).is_some() && v.halted(BASE, now()).is_none());
            v.read_odd().await;
            assert!(v.halted(ODD, now()).is_some(), "still unread");
            world.lock().unwrap().odd_pulled.clear();
            v.read_odd().await;
            assert_eq!(pending(&*v.book.lock().await), [six, six]);
            assert_eq!(v.halted(ODD, now()), None);
        }
        // review E-2: a failover endpoint's odd answer halts nothing: the read fails as an endpoint's
        for odd in odd_answers() {
            let odd = World {
                odd_pulled: [(ODD, odd)].into(),
                ..Default::default()
            };
            let (v, _, _, asks) = two_markets(World::default()).await;
            let mut book = v.book.lock().await.clone();
            let mut r = book.remove(oh(&asks[1])).unwrap();
            r.remaining = U256::from(4);
            book.insert(r);
            let (v, _) = on_failover(v, odd).await;
            assert!(v.load_pending(&mut book).await.is_err());
            assert_eq!(v.halted(ODD, now()), None);
        }
        // the control: the endpoint fails, the start fails
        let down = World {
            lists_down: true,
            ..Default::default()
        };
        let (v, ..) = two_markets(down).await;
        v.load_regulated(v.scaas_tokens()).await.unwrap_err();
        assert_eq!(v.halted(ODD, now()), None);
    }

    /// The same in the settlement's round: a failed trade whose token does not answer, or whose settlement burns the call's gas, waits
    /// unacked; the other market's goes back to the book and is acked. The control: an endpoint that fails stops the round.
    #[tokio::test]
    async fn a_tokens_odd_answer_holds_its_own_failed_trades_only() {
        let run = |w: World| async move {
            let (v, _, makers, asks) = two_markets(w).await;
            let leg = |sell: Address, k: &PrivateKeySigner, o: &UATradeOrder| {
                let r = Resting {
                    hash: oh(o),
                    sell,
                    order: o.clone(),
                    auth: Auth::Ua(ua(sig_of(k, oh(o)))),
                    remaining: o.amount,
                    seq: 50,
                };
                json!({"row": Row::of(&r), "fill": o.amount.to_string()})
            };
            let mut failed = vec![];
            for (i, base) in [BASE, ODD].into_iter().enumerate() {
                let k = PrivateKeySigner::random();
                let bid = order(k.address(), base, 30, 10, 1);
                v.book.lock().await.remove(oh(&asks[i]));
                failed.push(
                    json!({"tag": format!("0x0{}", i + 1), "taker": leg(QUOTE, &k, &bid),
                    "makers": [leg(base, &makers[i], &asks[i])]}),
                );
            }
            let (relay, client) =
                crate::adapter::tests::fake_external_pull(crate::adapter::tests::Fake {
                    dex_sync: json!({"failed": failed}),
                    ..Default::default()
                })
                .await;
            let v = Venue { relay, ..v };
            let r = v.sync_once().await.map_err(|e| format!("{e:#}"));
            let commits = client.lock().unwrap().commits.clone();
            (r, commits)
        };
        let odd_pulled = |answer: Value| World {
            odd_pulled: [(ODD, answer)].into(),
            ..Default::default()
        };
        let burns = World {
            burns: [ODD].into(),
            ..Default::default()
        };
        for w in odd_answers().map(odd_pulled).into_iter().chain([burns]) {
            let (r, commits) = run(w).await;
            r.unwrap();
            assert_eq!(commits.len(), 1);
            assert_eq!(commits[0]["acks"], json!(["0x01"]), "the other waits");
            assert_eq!(
                commits[0]["trades"].as_array().unwrap().len(),
                1,
                "matched again"
            );
            let orders = commits[0]["orders"].as_array().unwrap();
            assert!(!orders.is_empty() && orders.iter().all(|o| o["market_id"] == 1));
        }
        // the control: both answer, and each market's call is its own
        let heavy = World {
            all_heavy: true,
            ..Default::default()
        };
        let (r, commits) = run(heavy).await;
        r.unwrap();
        assert_eq!(commits[0]["acks"], json!(["0x01", "0x02"]));
        let busy = json!({"error": {"code": -32000, "message": "busy"}});
        let (r, commits) = run(odd_pulled(busy)).await;
        assert!(r.unwrap_err().contains("busy") && commits.is_empty());
    }

    /// A failed trade of a maker (10 base for 30) and a taker, and the maker's order hash.
    fn failed_trade(tag: &str) -> (Value, B256) {
        let [m, t] = [(); 2].map(|()| PrivateKeySigner::random());
        let (ask, bid) = (
            order(m.address(), QUOTE, 10, 30, 1),
            order(t.address(), BASE, 30, 10, 1),
        );
        let leg = |sell: Address, k: &PrivateKeySigner, o: &UATradeOrder| {
            let r = Resting {
                hash: oh(o),
                sell,
                order: o.clone(),
                auth: Auth::Ua(ua(sig_of(k, oh(o)))),
                remaining: o.amount,
                seq: 50,
            };
            json!({"row": Row::of(&r), "fill": o.amount.to_string()})
        };
        (
            json!({"tag": tag, "taker": leg(QUOTE, &t, &bid), "makers": [leg(BASE, &m, &ask)]}),
            oh(&ask),
        )
    }

    /// Settlement rounds of one venue, each given its failed trades: the tags each acked, its trades and its simulations.
    async fn sync_rounds(w: World, rounds: Vec<Vec<Value>>) -> Vec<(Vec<String>, usize, usize)> {
        let (v, world) = venue(w, vec![]).await;
        let (relay, client) =
            crate::adapter::tests::fake_external_pull(crate::adapter::tests::Fake::default()).await;
        let v = Venue { relay, ..v };
        let mut out = vec![];
        for failed in rounds {
            client.lock().unwrap().dex_sync = json!({"failed": failed});
            v.sync_once().await.unwrap();
            let commits = std::mem::take(&mut client.lock().unwrap().commits);
            let all = |k: &str| -> Vec<Value> {
                commits
                    .iter()
                    .flat_map(|c| c[k].as_array().cloned().unwrap_or_default())
                    .collect()
            };
            // the job is the call that was simulated
            assert_eq!(all("jobs").len(), usize::from(!all("trades").is_empty()));
            let acks = all("acks");
            let tags = acks.iter().map(|a| a.as_str().unwrap().into());
            let settles = std::mem::take(&mut world.lock().unwrap().settles);
            out.push((tags.collect(), all("trades").len(), settles));
        }
        out
    }

    /// Review E-1 (NODE-DEX-0011): failed trades of one market that fit a transaction alone and not together settle in turn, the one
    /// that waited first, whether the call reverts whole (`UAVerifyGas`) or the last one starves in its own item; a trade that fits no
    /// transaction waits behind the others.
    #[tokio::test]
    async fn failed_trades_too_heavy_together_settle_in_turn() {
        for starves_alone in [false, true] {
            let [(a, ha), (b, hb), (c, hc), (d, _)] = ["a", "b", "c", "d"].map(failed_trade);
            let w = World {
                heavy: [ha, hb, hc].into(),
                starves_alone,
                ..Default::default()
            };
            let rounds = vec![vec![a, b.clone(), d], vec![c.clone(), b], vec![c]];
            let got = sync_rounds(w, rounds).await;
            let acked: Vec<_> = got.iter().map(|(a, n, _)| (a.join(" "), *n)).collect();
            let want = [("a d", 2), ("b", 1), ("c", 1)].map(|(a, n)| (a.to_string(), n));
            assert_eq!(acked, want, "starves_alone {starves_alone}");
        }
        let [(x, hx), (a, _), (b, _)] = ["x", "a", "b"].map(failed_trade);
        let w = World {
            too_heavy: [hx].into(),
            ..Default::default()
        };
        let got = sync_rounds(w, vec![vec![x.clone(), a], vec![x, b]]).await;
        assert_eq!((&got[0].0[..], got[0].1), (&["a".to_string()][..], 1));
        assert_eq!((&got[1].0[..], got[1].1), (&["b".to_string()][..], 1));
    }

    /// Review E-1, its control and its bound: a bad trade is acked and left out by its own verdict and holds no good one; a round
    /// asks at most one simulation of the market and [`SPLIT_SIMULATIONS`], and trades that fit none hold a good one some rounds at most.
    #[tokio::test]
    async fn a_bad_failed_trade_holds_no_good_one() {
        let [(x, hx), (a, _), (b, _)] = ["x", "a", "b"].map(failed_trade);
        let w = World {
            named: [hx].into(),
            ..Default::default()
        };
        let got = sync_rounds(w, vec![vec![a.clone(), x, b]]).await;
        assert_eq!((got[0].0.join(" "), got[0].1), ("a x b".into(), 2));
        let stuck: Vec<_> = (0..SPLIT_SIMULATIONS * 2)
            .map(|i| failed_trade(&format!("s{i}")))
            .collect();
        let w = World {
            too_heavy: stuck.iter().map(|(_, h)| *h).collect(),
            ..Default::default()
        };
        let failed: Vec<_> = stuck.into_iter().map(|(t, _)| t).chain([a]).collect();
        let got = sync_rounds(w, vec![failed; 3]).await;
        assert!(
            got.iter().all(|r| r.2 <= 1 + SPLIT_SIMULATIONS),
            "{:?}",
            got.iter().map(|r| r.2).collect::<Vec<_>>()
        );
        assert!(got[0].0.is_empty() && got[1].0.is_empty());
        assert_eq!((got[2].0.join(" "), got[2].1), ("a".into(), 1));
    }

    /// `n` makers of 100 base each, the first the best (price 2.01, 2.02, ...), and their orders.
    async fn ladder(w: World, n: u64) -> (Venue, W, Vec<UATradeOrder>) {
        let makers: Vec<_> = (1..=n)
            .map(|i| {
                let k = PrivateKeySigner::random();
                let o = order(k.address(), QUOTE, 100, 200 + i, 1);
                let sig = sig_of(&k, oh(&o));
                (o, sig)
            })
            .collect();
        let asks = makers.iter().map(|(o, _)| o.clone()).collect();
        let (v, world) = venue(w, makers).await;
        (v, world, asks)
    }

    /// A taker of `base` at 3 quote each, signed after `edit`; placed.
    async fn cross(
        v: &Venue,
        k: &PrivateKeySigner,
        base: u64,
        edit: impl Fn(&mut UATradeOrder),
    ) -> std::result::Result<PlaceReply, VenueError> {
        let mut o = order(k.address(), BASE, base * 3, base, 1);
        edit(&mut o);
        let auth = ua_sig_json(&ua(sig_of(k, oh(&o))));
        v.place(QUOTE, &WireOrder::from_ua(&o), None, Some(&auth))
            .await
    }

    fn fits(n: &[usize]) -> World {
        World {
            fits: Some(n.to_vec()),
            ..Default::default()
        }
    }

    /// NODE-DEX-0084 points 1 to 4: a match that does not fit one job settles the first prefix of its makers that was simulated clean
    /// itself, in the book's order; nobody is blamed or dropped; the remainder comes back by name and the same order goes on with the
    /// next maker. The control: a match that fits takes one simulation and no reason.
    #[tokio::test]
    async fn a_match_over_one_jobs_gas_settles_a_clean_prefix() {
        let t = PrivateKeySigner::random();
        // one signed order, sent again below
        let until = U256::from(now() + 300);
        let same = |o: &mut UATradeOrder| o.validUntil = until;
        let (v, world, _) = ladder(World::default(), 10).await;
        let r = cross(&v, &t, 1000, same).await.unwrap();
        assert_eq!((r.fills.len(), r.reason, r.handed_back), (10, None, None));
        assert_eq!(world.lock().unwrap().sims.len(), 1);

        for burns in [false, true] {
            // not monotonic: 2 makers fit, 1 and 4 do not
            let w = World {
                fits_burns: burns,
                ..fits(&[2])
            };
            let (v, world, asks) = ladder(w, 10).await;
            let r = cross(&v, &t, 1000, same).await.unwrap();
            let sims = std::mem::take(&mut world.lock().unwrap().sims);
            let tried: Vec<_> = sims.iter().map(|(m, ok)| (m.len(), *ok)).collect();
            assert_eq!(tried, [(10, false), (9, false), (4, false), (2, true)]);
            let first: Vec<_> = asks.iter().map(oh).collect();
            assert_eq!(sims[3].0, first[..2], "the book's order");
            let (all, sold) = (3000u64, 201u64 + 202);
            assert_eq!((r.status, r.fills.len()), ("cancelled", 2));
            assert_eq!(r.reason, Some("MATCH_SPLIT"));
            assert_eq!(r.handed_back, Some((all - sold).to_string()));
            let rows = v.rows().await;
            assert_eq!(rows.len(), 8, "no maker dropped, no taker resting");
            assert!(asks[2..].iter().all(|a| in_book(&rows, a)));

            // the same order again: its unmined fill counts, the next maker is the first
            world.lock().unwrap().fits = None;
            let r = cross(&v, &t, 1000, same).await.unwrap();
            let next = format!("{:#x}", first[2]);
            assert_eq!(r.fills[0]["maker_hash"], next);
            assert_eq!((r.fills.len(), r.reason), (8, None));
            let taken: u64 = (201..=210).sum();
            assert_eq!(r.remaining, (all - taken).to_string());
        }
    }

    /// ... at most 5 simulations beyond the first, then the refusal of today with nobody blamed; evidence against a maker comes first and
    /// searches no prefix.
    #[tokio::test]
    async fn a_prefix_search_is_bounded_and_evidence_goes_first() {
        let t = PrivateKeySigner::random();
        let (v, world, asks) = ladder(fits(&[]), 20).await;
        let e = cross(&v, &t, 2000, |_| ()).await.unwrap_err();
        assert!(matches!(e, VenueError::Unavailable(_)), "{e}");
        let tried: Vec<_> = world
            .lock()
            .unwrap()
            .sims
            .iter()
            .map(|s| s.0.len())
            .collect();
        assert_eq!(tried, [20, 19, 9, 4, 2, 1]);
        assert_eq!(v.rows().await.len(), asks.len());

        let (v, world, asks) = ladder(World::default(), 3).await;
        world.lock().unwrap().named.insert(oh(&asks[0]));
        let r = cross(&v, &t, 300, |_| ()).await.unwrap();
        assert_eq!((r.fills.len(), r.reason), (2, None));
        assert!(!in_book(&v.rows().await, &asks[0]));
        let tried: Vec<_> = world
            .lock()
            .unwrap()
            .sims
            .iter()
            .map(|s| s.0.len())
            .collect();
        assert_eq!(tried, [3, 2]);
    }

    /// ... and the minimum fill holds for a prefix: below it nothing settles and the order is refused by name, the makers as they were; a
    /// prefix at it settles.
    #[tokio::test]
    async fn a_prefix_keeps_the_takers_minimum() {
        let t = PrivateKeySigner::random();
        let (v, world, asks) = ladder(fits(&[1]), 3).await;
        let e = cross(&v, &t, 300, |o| o.minFill = U256::from(500))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, VenueError::Bad(m) if m.starts_with("MIN_FILL_NOT_REACHED_FOR_GAS")),
            "{e}"
        );
        let rows = v.rows().await;
        assert!(rows.len() == 3 && asks.iter().all(|a| in_book(&rows, a)));
        world.lock().unwrap().sims.clear();
        let r = cross(&v, &t, 300, |o| o.minFill = U256::from(201))
            .await
            .unwrap();
        assert_eq!((r.fills.len(), r.reason.is_some()), (1, true));

        // what is left may be under the minimum: one maker closes it, so the same order again settles whole
        let t = PrivateKeySigner::random();
        let (v, world, _) = ladder(fits(&[1]), 2).await;
        let until = U256::from(now() + 300);
        let small = |o: &mut UATradeOrder| {
            (o.amount, o.receiveAmount, o.validUntil) = (U256::from(250), U256::from(100), until);
            o.minFill = U256::from(201);
        };
        let r = cross(&v, &t, 100, small).await.unwrap();
        assert_eq!(r.handed_back.as_deref(), Some("49"));
        // not before its fill is mined (the closing rule counts mined fills only): said by name, no error
        let r = cross(&v, &t, 100, small).await.unwrap();
        assert_eq!((r.status, r.fills.len()), ("cancelled", 0));
        assert_eq!(r.reason, Some("EARLIER_FILL_NOT_MINED"));
        assert_eq!(r.handed_back.as_deref(), Some("49"));
        let hash: B256 = r.order_hash.parse().unwrap();
        v.book.lock().await.settled(hash, U256::from(201));
        let mined = json!({"result": format!("{:#066x}", U256::from(201))});
        world.lock().unwrap().odd_pulled.insert(QUOTE, mined);
        world.lock().unwrap().sims.clear();
        let r = cross(&v, &t, 100, small).await.unwrap();
        assert_eq!((r.fills.len(), r.reason), (1, None));
        assert_eq!(world.lock().unwrap().sims.len(), 1);
    }

    fn lengths(world: &W) -> Vec<usize> {
        let w = world.lock().unwrap();
        w.sims.iter().map(|s| s.0.len()).collect()
    }

    /// ... and the fewest makers that reach the minimum are simulated before it is refused; the refusal says that, and no count beside.
    #[tokio::test]
    async fn a_prefix_at_the_minimum_is_simulated_before_the_refusal() {
        let t = PrivateKeySigner::random();
        // six makers reach it: 201 + ... + 206
        let least = |o: &mut UATradeOrder| o.minFill = U256::from(1221);
        let (v, world, _) = ladder(fits(&[1, 2, 3, 4, 5, 6, 7, 8]), 12).await;
        let r = cross(&v, &t, 1200, least).await.unwrap();
        assert_eq!((r.fills.len(), r.reason.is_some()), (6, true));
        assert_eq!(lengths(&world), [12, 11, 6]);
        let (v, world, _) = ladder(fits(&[1, 2, 3, 4, 5]), 12).await;
        let e = cross(&v, &t, 1200, least).await.unwrap_err();
        assert_eq!(lengths(&world), [12, 11, 6]);
        let text = e.to_string();
        assert!(
            matches!(e, VenueError::Bad(_)) && text.contains("the first 6 makers"),
            "{text}"
        );
        assert!(!text.contains("11") && !text.contains("12"), "{text}");
    }

    /// Review A-1: a settlement may fail at `pending` for another reason than gas with no evidence at `latest`: then neither a minimum nor
    /// the taker's own weight is refused for good. The controls: the same two orders when gas is the cause, as each way of running out says.
    #[tokio::test]
    async fn a_prefix_refusal_for_good_needs_gas_as_the_cause() {
        let t = PrivateKeySigner::random();
        let least = |o: &mut UATradeOrder| o.minFill = U256::from(500);
        let id = B256::repeat_byte(0xa7);
        let bid = UATradeOrder {
            from: id,
            flags: FLAG_IOC,
            ..order(Address::ZERO, BASE, 900, 300, 1)
        };
        let auth = ua_sig_json(&UASig {
            keyData: Bytes::from_static(&[1, 2]),
            signature: Bytes::from_static(&[3; 64]),
            members: vec![],
        });
        let heavy = |w: World| World {
            registry: Address::repeat_byte(0x5c),
            authorized: [oh(&bid)].into(),
            check_gas: crate::guard::MAX_TX_GAS,
            ..w
        };
        let (out, inside) = (
            || fits(&[]),
            || World {
                fits_inside: true,
                ..fits(&[])
            },
        );
        let burns = || World {
            fits_burns: true,
            ..fits(&[])
        };
        for (what, w, gas) in [
            ("silent", World::default as fn() -> World, false),
            ("UAVerifyGas", out, true),
            ("inside", inside, true),
            ("burns", burns, true),
        ] {
            let (v, world, asks) = ladder(w(), 3).await;
            if !gas {
                world.lock().unwrap().silent.insert(oh(&asks[0]));
            }
            let e = cross(&v, &t, 300, least).await.unwrap_err();
            let text = e.to_string();
            assert_eq!(matches!(e, VenueError::Bad(_)), gas, "{what}: {text}");
            assert_eq!(text.starts_with("MIN_FILL_NOT_REACHED_FOR_GAS"), gas);

            let (v, world, asks) = ladder(heavy(w()), 3).await;
            if !gas {
                world.lock().unwrap().silent.insert(oh(&asks[0]));
            }
            let wire = WireOrder::from_ua(&bid);
            let e = v.place(QUOTE, &wire, None, Some(&auth)).await.unwrap_err();
            let text = e.to_string();
            assert_eq!(matches!(e, VenueError::Bad(_)), gas, "{what}: {text}");
            assert_eq!(text.starts_with("TAKER_CHECK_TOO_HEAVY"), gas, "{text}");
            assert_eq!(v.rows().await.len(), 3, "{what}: nobody is blamed");
        }
    }

    /// One match takes at most 128 makers: what is beyond comes back as a split's remainder, and a minimum that needs more is refused by
    /// name without a simulation. The control: 128 makers settle whole.
    #[tokio::test]
    async fn a_match_takes_a_bounded_number_of_makers() {
        let t = PrivateKeySigner::random();
        let all = |n: u64| (201..=200 + n).sum::<u64>();
        let (v, world, _) = ladder(World::default(), 130).await;
        // at 5 quote each, every maker of the ladder crosses
        let at = |base: u64, least: u64| {
            move |o: &mut UATradeOrder| {
                (o.amount, o.minFill) = (U256::from(base * 5), U256::from(least));
            }
        };
        let e = cross(&v, &t, 13_000, at(13_000, all(128) + 1))
            .await
            .unwrap_err();
        assert!(
            matches!(&e, VenueError::Bad(m) if m.starts_with("MIN_FILL_OVER_MAKER_LIMIT") && m.contains("128")),
            "{e}"
        );
        assert!(lengths(&world).is_empty());
        let r = cross(&v, &t, 13_000, at(13_000, all(128))).await.unwrap();
        assert_eq!((r.status, r.fills.len()), ("cancelled", 128));
        assert_eq!(r.reason, Some("MATCH_SPLIT"));
        assert_eq!(r.handed_back, Some((65_000 - all(128)).to_string()));
        assert_eq!((lengths(&world), v.rows().await.len()), (vec![128], 2));

        let (v, world, _) = ladder(World::default(), 128).await;
        let r = cross(&v, &t, 12_800, at(12_800, 0)).await.unwrap();
        assert_eq!((r.fills.len(), r.reason), (128, None));
        assert_eq!(lengths(&world), [128]);
    }

    /// ... so one refused order reads a bounded number of times under the book's lock, at most 16 side by side.
    #[tokio::test]
    async fn a_refused_order_reads_a_bounded_number_of_times() {
        let t = PrivateKeySigner::random();
        let w = World {
            fits_inside: true,
            slow: true,
            ..fits(&[])
        };
        let (v, world, _) = ladder(w, 140).await;
        let e = cross(&v, &t, 14_000, |o| o.amount = U256::from(70_000))
            .await
            .unwrap_err();
        assert!(matches!(e, VenueError::Unavailable(_)), "{e}");
        assert_eq!(lengths(&world), [128, 127, 63, 31, 15, 1]);
        let w = world.lock().unwrap();
        // a maker: `pulled`, `minNonce`, its balance, its code, its own pull, and its code again for its kind
        assert!(w.calls <= 128 * 6 + 40, "{}", w.calls);
        assert!(w.peak > 1 && w.peak <= 16, "{}", w.peak);
    }

    /// ... and who is blamed, and in which order, is the book's, whichever read answers first.
    #[tokio::test]
    async fn the_blame_is_in_the_books_order() {
        let t = PrivateKeySigner::random();
        for (slow, by_state) in [(false, true), (true, true), (false, false), (true, false)] {
            let (v, world, asks) = ladder(World::default(), 30).await;
            let (relay, store) =
                crate::adapter::tests::fake_external_pull(Default::default()).await;
            let v = Venue { relay, ..v };
            let at_fault = [2, 7, 25].map(|i: usize| asks[i].clone());
            {
                let mut w = world.lock().unwrap();
                w.slow = slow;
                for o in &at_fault {
                    if by_state {
                        w.unfunded.insert(Address::from_word(o.from));
                    } else {
                        w.bad_sig.insert(oh(o));
                    }
                }
            }
            let r = cross(&v, &t, 3000, |_| ()).await.unwrap();
            assert_eq!((r.fills.len(), r.reason), (27, None));
            let commit = store.lock().unwrap().commits[0]["orders"].clone();
            let blamed = commit.as_array().unwrap().iter();
            let blamed = blamed.filter(|o| o["state"] == "invalid");
            let blamed: Vec<_> = blamed.map(|o| o["order_hash"].clone()).collect();
            let want = at_fault.each_ref().map(|o| json!(format!("{:#x}", oh(o))));
            assert_eq!(blamed, want, "slow {slow}, by state {by_state}");
        }
    }

    /// One intake simulates at most 8 times: two rounds that evidence ends, then a whole and its five prefixes.
    #[tokio::test]
    async fn an_intake_simulates_at_most_eight_times() {
        let (v, world, asks) = ladder(fits(&[]), 20).await;
        world.lock().unwrap().named.extend(asks[..2].iter().map(oh));
        let t = PrivateKeySigner::random();
        let e = cross(&v, &t, 2000, |_| ()).await.unwrap_err();
        assert!(matches!(e, VenueError::Unavailable(_)), "{e}");
        assert_eq!(lengths(&world), [20, 19, 18, 17, 8, 4, 2, 1]);
        assert_eq!(v.rows().await.len(), 18);
        // a third such round ends the intake
        let (v, world, asks) = ladder(fits(&[]), 20).await;
        let named = asks[..3].iter().map(oh);
        world.lock().unwrap().named.extend(named);
        let e = cross(&v, &t, 2000, |_| ()).await.unwrap_err();
        assert!(e.to_string().contains("unstable"), "{e}");
        assert_eq!(lengths(&world), [20, 19, 18]);
    }

    /// The first length of a search is where the checks' caps reach 2^24, and a maker's room is what 2^24 leaves, past Amsterdam too, where
    /// a job may have more gas than that (its state gas).
    #[tokio::test]
    async fn a_prefix_starts_at_the_regular_cap() {
        let auth = UASig {
            keyData: Bytes::from_static(&[1, 2]),
            signature: Bytes::from_static(&[3; 64]),
            members: vec![],
        };
        let asks: Vec<_> = (0..8)
            .map(|i| UATradeOrder {
                from: B256::repeat_byte(0xa0 + i),
                ..order(Address::ZERO, QUOTE, 100, 201 + u64::from(i), 1)
            })
            .collect();
        for amsterdam in [false, true] {
            let t = PrivateKeySigner::random();
            let mut kind_of: HashMap<_, _> = asks.iter().map(|o| (o.from, 0x0131)).collect();
            kind_of.insert(t.address().into_word(), 0);
            let w = World {
                registry: Address::repeat_byte(0x5c),
                authorized: asks.iter().map(oh).collect(),
                weighs: true,
                amsterdam,
                kind_of,
                ..Default::default()
            };
            let (v, world) = venue(w, vec![]).await;
            for (i, o) in asks.iter().enumerate() {
                v.book.lock().await.insert(Resting {
                    hash: oh(o),
                    sell: BASE,
                    remaining: o.amount,
                    order: o.clone(),
                    auth: Auth::Ua(auth.clone()),
                    seq: i as u64,
                });
            }
            let r = cross(&v, &t, 800, |_| ()).await.unwrap();
            assert_eq!((r.fills.len(), lengths(&world)), (2, vec![8, 2]));

            let (_, room) = crate::guard::ordinary_taker(crate::guard::MAX_TX_GAS);
            let own = UATradeOrder {
                from: B256::repeat_byte(0xb0),
                ..order(Address::ZERO, BASE, 1, 100, 1)
            };
            {
                let mut w = world.lock().unwrap();
                w.authorized.insert(oh(&own));
                w.check_gas = room + 1;
            }
            let (wire, auth) = (WireOrder::from_ua(&own), ua_sig_json(&auth));
            let e = v.place(QUOTE, &wire, None, Some(&auth)).await;
            let e = e.unwrap_err().to_string();
            assert!(e.contains(&format!("is {room};")), "{e}");
            world.lock().unwrap().check_gas = room;
            let r = v.place(QUOTE, &wire, None, Some(&auth)).await.unwrap();
            assert_eq!(r.status, "resting");
        }
    }

    /// A revert of the whole `mtxSettle` call is the taker's 400 only when it names the taker's order; any other points at nobody, in a
    /// prefix too: 503 with its text, the makers as they were.
    #[tokio::test]
    async fn a_revert_of_the_whole_call_blames_the_order_it_names() {
        let t = PrivateKeySigner::random();
        let until = U256::from(now() + 300);
        let same = |o: &mut UATradeOrder| o.validUntil = until;
        let mut bid = order(t.address(), BASE, 900, 300, 1);
        same(&mut bid);
        let named = |h: B256| IToken::BelowMinFill { orderHash: h }.abi_encode();
        // (`ReentrancyGuardReentrantCall()`, the one guard of the call; an empty revert; a maker's hash)
        let guard = vec![0x3e, 0xe5, 0xae, 0xb5];
        for most in [usize::MAX, 2] {
            let w = || {
                if most == 2 {
                    fits(&[])
                } else {
                    World::default()
                }
            };
            for (e, own, text) in [
                (Some(guard.clone()), false, "0x3ee5aeb5"),
                (Some(vec![]), false, ""),
                (None, false, "BelowMinFill"),
                (Some(named(oh(&bid))), true, "BelowMinFill"),
            ] {
                let (v, world, asks) = ladder(w(), 3).await;
                let e = e.unwrap_or_else(|| named(oh(&asks[0])));
                world.lock().unwrap().whole_reverts = Some((most, e));
                let e = cross(&v, &t, 300, same).await.unwrap_err();
                let got = e.to_string();
                assert!(
                    got.contains("settlement simulation: ") && got.contains(text),
                    "{got}"
                );
                assert_eq!(matches!(e, VenueError::Bad(_)), own, "{most}: {got}");
                assert_eq!(v.rows().await.len(), 3);
            }
        }
    }

    /// Review A-6: orders that rest above the room are counted, with the cap that admits them, and stay. The control: a light book.
    #[tokio::test]
    async fn heavy_orders_at_rest_are_counted_and_stay() {
        let (v, ..) = ladder(World::default(), 3).await;
        assert_eq!(v.heavy_resting(3_000_000).await, None);
        let heavy = |i: u8| B256::repeat_byte(0xa0 + i);
        {
            let mut book = v.book.lock().await;
            for i in 0..2 {
                let o = UATradeOrder {
                    from: heavy(i),
                    ..order(Address::ZERO, QUOTE, 100, 300, 1)
                };
                book.insert(Resting {
                    hash: oh(&o),
                    sell: BASE,
                    remaining: o.amount,
                    order: o,
                    auth: Auth::Ua(ua(Bytes::new())),
                    seq: 10,
                });
            }
        }
        let (world, v) = {
            let w = World {
                registry: Address::repeat_byte(0x5c),
                kind_of: [(heavy(0), 0x0132), (heavy(1), 0x0131)].into(),
                ..Default::default()
            };
            let (url, world) = fake_chain(w).await;
            let chain = chain_on(vec![url]);
            (world, Venue { chain, ..v })
        };
        let line = v.heavy_resting(3_000_000).await.unwrap();
        assert!(
            line.starts_with("2 resting orders") && line.contains("above 1600000 gas"),
            "{line}"
        );
        let cap = crate::guard::cap_with_room(5_950_000, 3_000_000).unwrap();
        assert!(line.contains(&format!("a job of {cap} gas")), "{line}");
        assert_eq!(v.heavy_resting(crate::guard::MAX_TX_GAS).await, None);
        assert_eq!(v.rows().await.len(), 5);
        world.lock().unwrap().kind_of.remove(&heavy(1));
        let (_, room) = crate::guard::ordinary_taker(crate::guard::MAX_TX_GAS);
        world.lock().unwrap().check_gas = room;
        assert_eq!(v.heavy_resting(crate::guard::MAX_TX_GAS).await, None);
        world.lock().unwrap().check_gas = 12_000_000;
        for over in [false, true] {
            world.lock().unwrap().check_over = over;
            let line = v.heavy_resting(3_000_000).await.unwrap();
            assert!(
                line.starts_with("2 ") && line.contains("no job of up to 2^24 gas"),
                "{line}"
            );
        }
    }

    /// Review A-7: a check that an endpoint cannot even estimate is too heavy, by name; it is no endpoint's failure.
    #[tokio::test]
    async fn a_check_over_any_transaction_is_refused_by_name() {
        let auth = ua_sig_json(&UASig {
            keyData: Bytes::from_static(&[1, 2]),
            signature: Bytes::from_static(&[3; 64]),
            members: vec![],
        });
        for (flags, fit, want) in [
            (0, None, "MAKER_CHECK_TOO_HEAVY"),
            (FLAG_IOC, Some(vec![]), "TAKER_CHECK_TOO_HEAVY"),
        ] {
            let bid = UATradeOrder {
                from: B256::repeat_byte(0xa7),
                flags,
                ..order(Address::ZERO, BASE, 300, 100, 1)
            };
            let w = World {
                registry: Address::repeat_byte(0x5c),
                authorized: [oh(&bid)].into(),
                check_over: true,
                fits: fit,
                ..Default::default()
            };
            let (v, ..) = ladder(w, 1).await;
            let wire = WireOrder::from_ua(&bid);
            let e = v.place(QUOTE, &wire, None, Some(&auth)).await.unwrap_err();
            assert!(
                matches!(&e, VenueError::Bad(m) if m.starts_with(want) && m.contains("gas required exceeds allowance")),
                "{e}"
            );
        }
    }

    /// NODE-DEX-0084 point 7: 50 cancels of one market, one by a maker with code of its own: that one is alone in its job, the 49 stay
    /// batched. The controls: an account without code, a 7702 designator and the `SmartKeyAccount` clone are batched.
    #[tokio::test]
    async fn a_foreign_code_cancel_goes_in_a_job_of_its_own() {
        let wallet = Address::repeat_byte(0x71);
        let code = Bytes::from_static(&[0x60, 0x01]);
        let designator = [vec![0xef, 0x01, 0x00], vec![0x55; 20]].concat();
        for (what, code, clone, want) in [
            ("foreign", code.clone(), None, vec![49, 1]),
            ("clone", code.clone(), Some(keccak256(&code)), vec![50]),
            ("7702", designator.into(), None, vec![50]),
            ("no code", Bytes::new(), None, vec![50]),
        ] {
            let signer = PrivateKeySigner::random();
            let own = matches!(what, "foreign" | "clone");
            let who = if own { wallet } else { signer.address() };
            let mut w = World::default();
            w.codes.insert(who, code);
            let magic = [MAGIC_1271.to_vec(), vec![0; 28]].concat();
            w.answers.insert(who, magic.into());
            let (v, _) = venue(w, vec![]).await;
            let kinds = [(BASE, KIND_OUTSIDE), (QUOTE, KIND_SCAAS)];
            let v = Venue {
                kinds: std::sync::RwLock::new(kinds.into_iter().collect()),
                clone_codehash: clone,
                ..v
            };
            let ask = order(who, QUOTE, 10, 20, 1);
            let rest = |o: &UATradeOrder| Resting {
                hash: oh(o),
                sell: BASE,
                order: o.clone(),
                auth: Auth::Sig(Bytes::from_static(&[0xab; 65])),
                remaining: o.amount,
                seq: 1,
            };
            v.book.lock().await.insert(rest(&ask));
            let digest = keccak256(trade_of(&ask).abi_encode());
            let sig = hex_of(&sig_of(&signer, digest));
            v.cancel(oh(&ask), Some(&sig), None).await.unwrap();
            let mut pending = v.cancels.lock().unwrap().pending.clone();
            assert_eq!(pending.len(), 1, "{what}");
            for i in 1..50 {
                let other = order(Address::repeat_byte(i), QUOTE, 10, 20, 1);
                pending.push((pending[0].0, rest(&other), "dex", false));
            }
            let sizes: Vec<_> = cancel_jobs(DEX, &pending)
                .iter()
                .map(|j| j["op"]["args"]["orders"].as_array().unwrap().len())
                .collect();
            assert_eq!(sizes, want, "{what}");
        }
    }

    /// NODE-DEX-0084 point 6: an order whose own check leaves an ordinary taker no room in one job does not rest, by name and with the
    /// figures; the same order takes as immediate-or-cancel, and is refused by its own weight when it does not fit one maker. The
    /// controls: one gas less, and every kind of the table.
    #[tokio::test]
    async fn a_maker_rests_only_with_room_for_an_ordinary_taker() {
        let from = B256::repeat_byte(0xa7);
        let auth = ua_sig_json(&UASig {
            keyData: Bytes::from_static(&[1, 2]),
            signature: Bytes::from_static(&[3; 64]),
            members: vec![],
        });
        let (_, room) = crate::guard::ordinary_taker(crate::guard::MAX_TX_GAS);
        let bid = |flags: u8| UATradeOrder {
            from,
            flags,
            ..order(Address::ZERO, BASE, 300, 100, 1)
        };
        let run = |kind: Option<u16>, gas: u64, flags: u8, w: World| {
            let (auth, bid) = (&auth, bid(flags));
            async move {
                let w = World {
                    registry: Address::repeat_byte(0x5c),
                    authorized: [oh(&bid)].into(),
                    kind_of: kind.into_iter().map(|k| (from, k)).collect(),
                    check_gas: gas,
                    ..w
                };
                let (v, ..) = ladder(w, 1).await;
                v.place(QUOTE, &WireOrder::from_ua(&bid), None, Some(auth))
                    .await
                    .map(|r| r.fills.len())
                    .map_err(|e| e.to_string())
            }
        };
        let none = World::default;
        assert_eq!(run(None, room, 0, none()).await, Ok(1));
        let e = run(None, room + 1, 0, none()).await.unwrap_err();
        assert!(e.contains("MAKER_CHECK_TOO_HEAVY"), "{e}");
        assert!(
            e.contains(&(room + 1).to_string()) && e.contains(&room.to_string()),
            "{e}"
        );
        assert_eq!(run(None, room + 1, FLAG_IOC, none()).await, Ok(1));
        let e = run(None, room + 1, FLAG_IOC, fits(&[])).await.unwrap_err();
        assert!(e.contains("TAKER_CHECK_TOO_HEAVY"), "{e}");
        for (name, kind) in crate::guard::SINGLE_KEY_KINDS {
            assert_eq!(
                run(Some(kind), u64::MAX, 0, none()).await,
                Ok(1),
                "{name} rests"
            );
            let e = run(Some(kind), 0, 0, fits(&[])).await.unwrap_err();
            assert!(e.contains("no evidence"), "{name}: {e}");
        }
    }

    /// ... and at 3,000,000 an `slhdsa128s` order rests, but a taker of its own kind does not fit beside it and is refused by its weight; the
    /// maker stays. The control: a P-256 taker of the same order fills.
    #[tokio::test]
    async fn two_slhdsa_orders_do_not_fit_the_default_cap() {
        let auth = ua_sig_json(&UASig {
            keyData: Bytes::from_static(&[1, 2]),
            signature: Bytes::from_static(&[3; 64]),
            members: vec![],
        });
        let id = B256::repeat_byte;
        let ask = UATradeOrder {
            from: id(0xa7),
            ..order(Address::ZERO, QUOTE, 100, 200, 1)
        };
        for (kind, fills) in [(0x0133, false), (0x0101, true)] {
            let bid = UATradeOrder {
                from: id(0xa8),
                ..order(Address::ZERO, BASE, 200, 100, 1)
            };
            let w = World {
                registry: Address::repeat_byte(0x5c),
                authorized: [oh(&ask), oh(&bid)].into(),
                kind_of: [(id(0xa7), 0x0133), (id(0xa8), kind)].into(),
                weighs: true,
                ..Default::default()
            };
            let (mut v, _) = venue(w, vec![]).await;
            Arc::get_mut(&mut v.chain).unwrap().max_gas_per_tx = 3_000_000;
            let wire = WireOrder::from_ua(&ask);
            let r = v.place(BASE, &wire, None, Some(&auth));
            assert_eq!(r.await.unwrap().status, "resting");
            let wire = WireOrder::from_ua(&bid);
            let r = v.place(QUOTE, &wire, None, Some(&auth));
            match r.await {
                Ok(r) => assert!(fills && r.status == "filled" && r.reason.is_none()),
                Err(e) => {
                    let e = e.to_string();
                    assert!(!fills && e.contains("TAKER_CHECK_TOO_HEAVY"), "{e}");
                    assert!(
                        e.contains("1400000") && in_book(&v.rows().await, &ask),
                        "{e}"
                    );
                }
            }
        }
    }

    /// ... and under a cap that holds not even two of the cheapest checks, every order that would rest is refused by that name at intake;
    /// the venue itself runs. The control: one gas more.
    #[tokio::test]
    async fn a_cap_no_kind_fits_lets_nothing_rest() {
        let least = crate::guard::SETTLEMENT_BASE_GAS + 100_000;
        for (cap, want) in [
            (least, None),
            (least - 1, Some("is 49999;")),
            (0, Some("is 0;")),
        ] {
            let (mut v, _) = venue(World::default(), vec![]).await;
            Arc::get_mut(&mut v.chain).unwrap().max_gas_per_tx = cap;
            let r = cross(&v, &PrivateKeySigner::random(), 10, |_| ()).await;
            match want {
                None => assert_eq!(r.unwrap().status, "resting"),
                Some(room) => {
                    let e = r.unwrap_err().to_string();
                    assert!(
                        e.contains("MAKER_CHECK_TOO_HEAVY") && e.contains(room),
                        "{e}"
                    );
                }
            }
        }
    }

    /// PFS-0024 (D-1): a token of a regulated kind that does not answer this build's `IRegulatedToken` is no plain leg: its markets
    /// halt and intake refuses it by name, its records unread; a plain token beside it is none of that.
    #[tokio::test]
    async fn an_unknown_regulated_interface_is_refused_by_name() {
        let t = PrivateKeySigner::random();
        let of = |regulated_kind| World {
            regulated_kind,
            ..Default::default()
        };
        let (v, _) = venue(of(HashSet::new()), vec![]).await;
        v.load_regulated(v.scaas_tokens()).await.unwrap();
        assert_eq!(v.halted(BASE, now()), None);
        take(&v, &t, 30, 10, 1).await.unwrap();
        let (v, _) = venue(of([BASE].into()), vec![]).await;
        v.load_regulated(v.scaas_tokens()).await.unwrap();
        assert!(v.halted(BASE, now()).is_some() && v.halted(QUOTE, now()).is_none());
        let err = take(&v, &t, 30, 10, 1).await.unwrap_err();
        assert!(
            matches!(&err, VenueError::Bad(e) if e.starts_with("REGULATED_INTERFACE_UNKNOWN")),
            "{err}"
        );
        v.read_odd().await;
        assert!(v.halted(BASE, now()).is_some(), "read again, still unknown");
    }

    /// Fable P2-2: a list event whose leg cannot be read fails the watcher round BEFORE the client ingests the range (the cursor
    /// does not move; the same range is read again), never skipped; read, the round goes through.
    #[tokio::test]
    async fn an_unreadable_list_fails_the_round_before_the_cursor() {
        let m = PrivateKeySigner::random();
        let ask = order(m.address(), QUOTE, 10, 30, 1);
        let (v, world) = regulated_venue(
            World {
                lists_down: true,
                ..Default::default()
            },
            C_DENY,
            0,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        let ev = IRegulatedToken::DeniedSet {
            account: m.address().into_word(),
            by: B256::ZERO,
            on: true,
        }
        .encode_log_data();
        world
            .lock()
            .unwrap()
            .logs
            .push(serde_json::to_value(log_at(BASE, ev)).unwrap());
        let (idx, o) = crate::adapter::tests::fake_external_pull(crate::adapter::tests::Fake {
            tokens: json!([]),
            ..Default::default()
        })
        .await;
        let v = Venue {
            indexer: Some(idx),
            ..v
        };
        let e = v.watch_once().await.unwrap_err();
        assert!(format!("{e:#}").contains("LIST_UNREAD"), "{e:#}");
        assert_eq!(
            o.lock().unwrap().ingests,
            1,
            "dex_cursor only: dex_fill_ingest never ran"
        );
        assert!(in_book(&v.rows().await, &ask));
        world.lock().unwrap().lists_down = false;
        world
            .lock()
            .unwrap()
            .lists
            .insert(m.address().into_word(), 2);
        assert!(v.watch_once().await.unwrap());
        assert_eq!(
            o.lock().unwrap().ingests,
            3,
            "the same range, ingested once read"
        );
        assert!(!in_book(&v.rows().await, &ask), "the denied maker left");
    }

    /// Fable recheck 5 R5-4: an order refused at intake on a failover endpoint's answer (the taker read unfunded) is 503,
    /// `FAILOVER_ANSWER`; the control: the same read on the first endpoint is the client's 400.
    #[tokio::test]
    async fn an_intake_refusal_on_a_failover_answer_is_503() {
        let taker = PrivateKeySigner::random();
        let unfunded = || World {
            unfunded: [taker.address()].into_iter().collect(),
            ..Default::default()
        };
        let (v, _) = venue(unfunded(), vec![]).await;
        assert!(
            matches!(take(&v, &taker, 20, 10, 1).await, Err(VenueError::Bad(_))),
            "control: 400 on the first endpoint"
        );
        let (v, _) = on_failover(v, unfunded()).await;
        let e = take(&v, &taker, 20, 10, 2).await;
        assert!(
            matches!(&e, Err(VenueError::Unavailable(m)) if m.starts_with("FAILOVER_ANSWER")),
            "{:?}",
            e.err()
        );
    }

    /// Fable recheck 5 R5-3: a maker read as refused by its leg's list on a failover endpoint (the first down) is no verdict:
    /// `LIST_UNREAD`, nothing dropped; the control: the same read on the first endpoint drops it.
    #[tokio::test]
    async fn a_list_drop_on_a_failover_answer_is_read_again() {
        let m = PrivateKeySigner::random();
        let ask = order(m.address(), QUOTE, 10, 30, 1);
        let denied = || World {
            lists: [(m.address().into_word(), 3)].into_iter().collect(),
            reg: [(BASE, (C_DENY, 0, 0, 0))].into_iter().collect(),
            ..Default::default()
        };
        let events = |v: &Venue| {
            v.accepted(&[log_at(
                BASE,
                IRegulatedToken::DeniedSet {
                    account: m.address().into_word(),
                    by: B256::ZERO,
                    on: true,
                }
                .encode_log_data(),
            )])
        };
        let (v, _) = regulated_venue(
            denied(),
            C_DENY,
            0,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        assert_eq!(
            v.read_lists(&events(&v)).await.unwrap().drops.len(),
            1,
            "control: the first endpoint's answer drops it"
        );
        let dex_denied = |v: &Venue| {
            v.accepted(&[log_at(
                BASE,
                IRegulatedToken::DeniedSet {
                    account: DEX.into_word(),
                    by: B256::ZERO,
                    on: true,
                }
                .encode_log_data(),
            )])
        };
        let plan = v.read_lists(&dex_denied(&v)).await.unwrap();
        assert!(
            plan.drops.is_empty() && plan.halts.len() == 1,
            "control: a halt on the first endpoint's answer"
        );
        let (v, _) = on_failover(v, denied()).await;
        let e = v.read_lists(&events(&v)).await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("LIST_UNREAD: a failover endpoint"),
            "{e:#}"
        );
        let e = v.read_lists(&dex_denied(&v)).await.unwrap_err();
        assert!(
            format!("{e:#}").starts_with("LIST_UNREAD: a failover endpoint"),
            "a halt: {e:#}"
        );
    }

    /// Spec §7: an `AccountFrozen` of a regulated leg drops that account's orders selling it (a frozen account cannot send);
    /// its orders buying it stay (credits are never refused for a freeze), and another token's event drops nothing.
    #[tokio::test]
    async fn account_frozen_drops_the_makers_orders() {
        let m = PrivateKeySigner::random();
        let ask = order(m.address(), QUOTE, 10, 30, 1);
        let (v, _) = regulated_venue(
            World::default(),
            0,
            0,
            0,
            vec![(ask.clone(), sig_of(&m, oh(&ask)))],
        )
        .await;
        let bid = order(m.address(), BASE, 30, 10, 2);
        v.book.lock().await.insert(Resting {
            hash: oh(&bid),
            sell: QUOTE,
            remaining: bid.amount,
            order: bid.clone(),
            auth: Auth::Ua(ua(sig_of(&m, oh(&bid)))),
            seq: 9,
        });
        let frozen = |token: Address| {
            log_at(
                token,
                IRegulatedToken::AccountFrozen {
                    account: m.address().into_word(),
                    r#ref: B256::repeat_byte(1),
                    recordId: B256::ZERO,
                    until: now() + 60,
                }
                .encode_log_data(),
            )
        };
        v.apply_events(&mut *v.book.lock().await, &v.accepted(&[frozen(QUOTE)]));
        assert!(
            in_book(&v.rows().await, &ask),
            "QUOTE is no regulated leg: not its event"
        );
        v.apply_events(&mut *v.book.lock().await, &v.accepted(&[frozen(BASE)]));
        let rows = v.rows().await;
        assert!(
            !in_book(&rows, &ask) && in_book(&rows, &bid),
            "the order selling BASE leaves, the one buying it stays"
        );
    }

    #[tokio::test]
    async fn ticker_ignores_the_min_fill_bucket() {
        let (m1, m2) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let normal = order(m1.address(), QUOTE, 10, 30, 1);
        let big = UATradeOrder {
            minFill: U256::from(5),
            ..order(m2.address(), QUOTE, 10, 20, 1)
        }; // better price, in the bucket
        let (v, _) = venue(
            World::default(),
            vec![
                (normal.clone(), sig_of(&m1, oh(&normal))),
                (big.clone(), sig_of(&m2, oh(&big))),
            ],
        )
        .await;
        assert_eq!(v.ticker(1).await.unwrap()["best_ask"], "3");
        let d = v.depth(1, 5).await.unwrap();
        assert_eq!(d["asks"].as_array().unwrap().len(), 1);
        assert_eq!(d["min_fill"]["asks"][0]["price"], "2");
        assert!(d["min_fill"]["bids"].as_array().unwrap().is_empty());
    }

    /// C6-3: the watcher takes leg events and an outside order's cancel and invalidation only from the DEX, a SCaaS order's
    /// (`UAOrderCancelled`, `UANoncesInvalidated`, R18) only from a SCaaS token, and that token only for the orders it sells; a
    /// hostile listed outside token's forged logs change nothing.
    #[tokio::test]
    async fn the_watcher_checks_who_emitted_the_log() {
        let evil = Address::repeat_byte(0xee);
        let maker = PrivateKeySigner::random();
        let ask = order(maker.address(), QUOTE, 10, 20, 1);
        let h = oh(&ask);
        let (v, _) = venue(World::default(), vec![(ask.clone(), sig_of(&maker, h))]).await;
        let v = Venue {
            kinds: std::sync::RwLock::new(
                [
                    (BASE, KIND_SCAAS),
                    (QUOTE, KIND_SCAAS),
                    (evil, KIND_OUTSIDE),
                ]
                .into_iter()
                .collect(),
            ),
            ..v
        };
        let leg = |sold: u64| {
            ISCaaSDex::UALegSettled {
                r#ref: B256::ZERO,
                orderHash: h,
                from: ask.from,
                destination: ask.from,
                sold: U256::from(sold),
                received: U256::ZERO,
                dexFee: U256::ZERO,
                refund: U256::ZERO,
                relayerShare: U256::ZERO,
                treasuryShare: U256::ZERO,
            }
            .encode_log_data()
        };
        let cancel = ISCaaSDex::OrderCancelled {
            orderHash: h,
            from: maker.address(),
        }
        .encode_log_data();
        let inv = ISCaaSDex::NoncesInvalidated {
            from: maker.address(),
            batch: U256::from(1),
            minNonce: U256::from(9),
        }
        .encode_log_data();
        let ua_cancel = IToken::UAOrderCancelled {
            orderHash: h,
            from: ask.from,
        }
        .encode_log_data();
        let ua_inv = IToken::UANoncesInvalidated {
            from: ask.from,
            batch: U256::from(1),
            minNonce: U256::from(9),
        }
        .encode_log_data();
        // forged: an outside token (listed, in `kinds`) and a stranger
        for who in [evil, Address::repeat_byte(0xdd)] {
            for d in [
                leg(1),
                cancel.clone(),
                inv.clone(),
                ua_cancel.clone(),
                ua_inv.clone(),
            ] {
                assert!(v.accepted(&[log_at(who, d)]).is_empty(), "{who}");
            }
        }
        // a SCaaS token is no source of a leg event nor of the DEX's address events (no token emits them since T6, R18); the
        // DEX is no source of a token's order events
        for d in [leg(1), cancel.clone(), inv.clone()] {
            assert!(v.accepted(&[log_at(BASE, d)]).is_empty());
        }
        for d in [ua_cancel.clone(), ua_inv.clone()] {
            assert!(v.accepted(&[log_at(DEX, d)]).is_empty());
        }
        for (who, d) in [
            (DEX, leg(1)),
            (DEX, cancel.clone()),
            (DEX, inv.clone()),
            (BASE, ua_cancel.clone()),
            (BASE, ua_inv.clone()),
        ] {
            assert_eq!(v.accepted(&[log_at(who, d)]).len(), 1);
        }
        // the order sells BASE: only BASE (its token) cancels it; QUOTE (another SCaaS token) cannot, nor can the DEX (it
        // holds outside tokens' orders only)
        let mut book = v.book.lock().await;
        v.apply_events(
            &mut book,
            &v.accepted(&[
                log_at(QUOTE, ua_cancel.clone()),
                log_at(DEX, cancel.clone()),
                log_at(QUOTE, ua_inv.clone()),
                log_at(DEX, inv.clone()),
            ]),
        );
        assert!(book.get(h).is_some(), "neither QUOTE nor the DEX holds it");
        let mut other = book.clone();
        v.apply_events(&mut book, &v.accepted(&[log_at(BASE, ua_cancel)]));
        assert!(book.get(h).is_none(), "BASE sells it: UAOrderCancelled");
        v.apply_events(&mut other, &v.accepted(&[log_at(BASE, ua_inv)]));
        assert!(
            other.get(h).is_none(),
            "BASE sells it: UANoncesInvalidated, its id's lane"
        );
    }

    /// Review T3 C1: an ERC-1271 maker at the best price whose wallet answers anything but exactly the 32-byte magic
    /// word fails its leg; the venue's check is `SigCheck`'s, so it is found unhealthy and dropped, and the taker fills
    /// at the next maker. The taker is an EIP-7702 delegated EOA: its key signs, it is never asked ERC-1271.
    #[tokio::test]
    async fn a_hostile_1271_maker_at_the_best_price_never_blocks_a_taker() {
        let taker = PrivateKeySigner::random();
        let honest = PrivateKeySigner::random();
        let hostile = Address::repeat_byte(0x71);
        let mut designator = vec![0xef, 0x01, 0x00];
        designator.extend_from_slice(Address::repeat_byte(0x55).as_slice());
        let magic_then_one = [
            MAGIC_1271.to_vec(),
            vec![0; 28],
            U256::from(1).to_be_bytes::<32>().to_vec(),
        ]
        .concat();
        for answer in [MAGIC_1271.to_vec(), magic_then_one] {
            let bad_ask = order(hostile, QUOTE, 10, 20, 1);
            let good_ask = order(honest.address(), QUOTE, 10, 22, 1);
            let mut w = World::default();
            w.codes.insert(hostile, Bytes::from_static(&[0x60, 0x01]));
            w.codes
                .insert(taker.address(), Bytes::from(designator.clone()));
            w.answers.insert(hostile, Bytes::from(answer.clone()));
            w.bad_sig.insert(oh(&bad_ask));
            let makers = vec![
                (bad_ask.clone(), Bytes::from_static(&[0xab; 65])),
                (good_ask.clone(), sig_of(&honest, oh(&good_ask))),
            ];
            let (v, world) = venue(w, makers).await;
            let r = take(&v, &taker, 22, 10, 1)
                .await
                .unwrap_or_else(|e| panic!("{} bytes: {e}", answer.len()));
            assert_eq!(
                (r.status, r.fills[0]["maker_hash"].as_str().unwrap()),
                ("filled", &*format!("{:#x}", oh(&good_ask)))
            );
            assert!(
                !in_book(&v.rows().await, &bad_ask),
                "the hostile maker left the book"
            );
            let calls = world.lock().unwrap().sig_calls.clone();
            let data = {
                alloy::sol! { function isValidSignature(bytes32 hash, bytes signature) external view returns (bytes4); }
                isValidSignatureCall {
                    hash: oh(&bad_ask),
                    signature: Bytes::from_static(&[0xab; 65]),
                }
                .abi_encode()
            };
            assert_eq!(
                calls,
                vec![(BASE, hostile, ERC1271_GAS + intrinsic(&data))],
                "from the token, with the 50 k cap"
            );
        }
    }

    /// N8: a leg whose revert names no order and whose state and signature read healthy is found by its own pull
    /// (`mtxTrade` as the DEX calls it); with no evidence at all the taker gets 503, never a 400.
    #[tokio::test]
    async fn a_failing_leg_is_found_by_its_own_pull_and_no_evidence_is_never_the_takers_fault() {
        let taker = PrivateKeySigner::random();
        let (sly, honest) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let sly_ask = order(sly.address(), QUOTE, 10, 20, 1);
        let good_ask = order(honest.address(), QUOTE, 10, 22, 1);
        let makers = vec![
            (sly_ask.clone(), sig_of(&sly, oh(&sly_ask))),
            (good_ask.clone(), sig_of(&honest, oh(&good_ask))),
        ];
        let mut w = World::default();
        w.bad_sig.insert(oh(&sly_ask));
        let (v, _) = venue(w, makers.clone()).await;
        assert_eq!(take(&v, &taker, 22, 10, 1).await.unwrap().status, "filled");
        assert!(!in_book(&v.rows().await, &sly_ask));
        let mut w = World::default();
        w.silent.insert(oh(&sly_ask));
        let (v, _) = venue(w, makers).await;
        assert!(matches!(
            take(&v, &taker, 22, 10, 1).await,
            Err(VenueError::Unavailable(_))
        ));
        assert!(
            in_book(&v.rows().await, &sly_ask),
            "nobody is dropped without evidence"
        );
    }

    /// Review T3 I2: every maker named or unhealthy in a round leaves at once, and the round limit keeps what it found.
    #[tokio::test]
    async fn three_bad_makers_at_the_top_never_cause_an_endless_503() {
        let taker = PrivateKeySigner::random();
        let keys: Vec<PrivateKeySigner> = (0..4).map(|_| PrivateKeySigner::random()).collect();
        let asks: Vec<UATradeOrder> = [(10, 20), (10, 21), (10, 22), (40, 92)]
            .iter()
            .zip(&keys)
            .map(|((b, q), k)| order(k.address(), QUOTE, *b, *q, 1))
            .collect();
        let makers: Vec<(UATradeOrder, Bytes)> = asks
            .iter()
            .zip(&keys)
            .map(|(o, k)| (o.clone(), sig_of(k, oh(o))))
            .collect();
        // (a) each named by its own revert, one per settlement, state healthy: the third round gives up with 503,
        //     yet all three are gone for the next taker
        let mut w = World::default();
        w.named.extend(asks[..3].iter().map(oh));
        let (v, _) = venue(w, makers.clone()).await;
        assert!(matches!(
            take(&v, &taker, 23, 10, 1).await,
            Err(VenueError::Unavailable(_))
        ));
        let rows = v.rows().await;
        assert!(
            asks[..3].iter().all(|o| !in_book(&rows, o)) && in_book(&rows, &asks[3]),
            "the drops are committed"
        );
        assert_eq!(take(&v, &taker, 69, 30, 2).await.unwrap().status, "filled");
        // (b) one settlement over all three: the revert names the first, the other two read unfunded — all leave in
        //     the same round and the taker fills at once
        let mut w = World::default();
        w.named.extend(asks[..3].iter().map(oh));
        w.unfunded.extend(keys[..3].iter().map(|k| k.address()));
        let (v, _) = venue(w, makers).await;
        let r = take(&v, &taker, 69, 30, 1).await.unwrap();
        assert_eq!(
            (r.status, r.fills[0]["maker_hash"].as_str().unwrap()),
            ("filled", &*format!("{:#x}", oh(&asks[3])))
        );
    }

    /// Fable recheck 4 R4-1: a maker read unfunded on a failover endpoint (it may be a block behind its funding) is no verdict:
    /// `Err` (503), never `invalid`; funded there, it is healthy. Control: unfunded on the first endpoint is `false`.
    #[tokio::test]
    async fn a_maker_unhealthy_on_a_failover_answer_is_no_verdict() {
        let maker = PrivateKeySigner::random();
        let o = order(maker.address(), QUOTE, 100, 200, 1);
        let r = Resting {
            hash: oh(&o),
            sell: BASE,
            remaining: o.amount,
            order: o.clone(),
            auth: Auth::Ua(ua(sig_of(&maker, oh(&o)))),
            seq: 1,
        };
        let unfunded = || World {
            unfunded: [maker.address()].into_iter().collect(),
            ..Default::default()
        };
        let (v, _) = venue(unfunded(), vec![]).await;
        assert!(
            v.unhealthy(&[&r]).await.unwrap() == [r.hash],
            "control: the first endpoint's answer is a verdict"
        );
        let (v, world) = on_failover(v, unfunded()).await;
        assert!(v
            .unhealthy(&[&r])
            .await
            .unwrap_err()
            .to_string()
            .contains("failover endpoint only"));
        world.lock().unwrap().unfunded.clear();
        assert!(
            v.unhealthy(&[&r]).await.unwrap().is_empty(),
            "funded on the failover endpoint: healthy"
        );
    }

    #[test]
    fn the_signature_rules_are_sigcheck_s() {
        let k = PrivateKeySigner::random();
        let d = B256::repeat_byte(7);
        let sig = sig_of(&k, d);
        assert!(ecdsa_ok(k.address(), d, &sig));
        let mut v01 = sig.to_vec();
        v01[64] -= 27;
        assert!(
            !ecdsa_ok(k.address(), d, &v01),
            "v must be 27 or 28 (ecrecover)"
        );
        assert!(!ecdsa_ok(k.address(), d, &sig[..64]), "65 bytes only");
        assert!(!ecdsa_ok(Address::repeat_byte(1), d, &sig));
        // the high-s twin recovers the same signer; `ECDSA.tryRecover` refuses it
        let n = U256::from_str_radix(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            16,
        )
        .unwrap();
        let mut high = sig.to_vec();
        high[32..64].copy_from_slice(&(n - U256::from_be_slice(&sig[32..64])).to_be_bytes::<32>());
        high[64] = if high[64] == 27 { 28 } else { 27 };
        assert_eq!(
            Signature::try_from(&high[..])
                .unwrap()
                .recover_address_from_prehash(&d)
                .unwrap(),
            k.address()
        );
        assert!(!ecdsa_ok(k.address(), d, &high), "high-s");
        let mut designator = vec![0xef, 0x01, 0x00];
        designator.extend_from_slice(&[0x55; 20]);
        assert!(
            !is_contract(&designator),
            "an EIP-7702 EOA signs with its key"
        );
        assert!(
            is_contract(&designator[..22])
                && is_contract(&[0xef, 0x01, 0x01, 0, 0])
                && !is_contract(&[])
        );
        let mut ok = MAGIC_1271.to_vec();
        ok.extend_from_slice(&[0; 28]);
        assert!(magic_ok(&ok));
        assert!(!magic_ok(&MAGIC_1271), "4 bytes");
        assert!(!magic_ok(&[ok.clone(), vec![0; 32]].concat()), "64 bytes");
        let mut dirty = ok.clone();
        dirty[31] = 1;
        assert!(!magic_ok(&dirty), "the whole word");
        let implementation = Address::repeat_byte(0x5a);
        let clone = clone_code(implementation);
        assert_eq!(clone.len(), 45);
        assert_eq!(
            sig_cap(&clone, clone_codehash(implementation)),
            SMART_KEY_1271_GAS
        );
        assert_eq!(
            sig_cap(
                &clone_code(Address::repeat_byte(0x5b)),
                clone_codehash(implementation)
            ),
            ERC1271_GAS
        );
        assert_eq!(sig_cap(&clone, None), ERC1271_GAS);
        assert_eq!(clone_codehash(Address::ZERO), None);
        assert_eq!(intrinsic(&[0, 1, 0]), 21_000 + 4 + 16 + 4);
    }

    /// Review T3 I1 at the I/O edges: a reload counts the unmined part of a partly filled order as pending (from the
    /// chain's `amount − pulled`), and a failed trade releases its pending fill before the order is handed back.
    #[tokio::test]
    async fn pending_fills_are_loaded_from_chain_and_released_by_a_failed_trade() {
        let (maker, taker) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let ask = order(maker.address(), QUOTE, 100, 200, 1); // min 50 base
        let (v, _) = venue(
            World::default(),
            vec![(ask.clone(), sig_of(&maker, oh(&ask)))],
        )
        .await;
        let r = take(&v, &taker, 120, 60, 1).await.unwrap();
        assert_eq!(r.status, "filled");
        assert_eq!(v.book.lock().await.pending_of(oh(&ask)), U256::from(60));
        // a reload (or restart) reads the chain: pulled is still 0, so 60 of the 40-left order is unmined
        let mut reloaded = Book::load(vec![market()], &v.rows().await).unwrap();
        v.load_pending(&mut reloaded).await.unwrap();
        assert_eq!(reloaded.pending_of(oh(&ask)), U256::from(60));
        // the order handed in again (out of the book, e.g. cancelled here only) is credited only what is not pending
        let rest = v.book.lock().await.remove(oh(&ask)).unwrap();
        let Auth::Ua(auth) = &rest.auth else {
            panic!("a SCaaS order")
        };
        let again = v
            .place(
                BASE,
                &WireOrder::from_ua(&ask),
                None,
                Some(&ua_sig_json(auth)),
            )
            .await
            .unwrap();
        assert_eq!((again.status, again.remaining.as_str()), ("resting", "40"));
        // the settlement dies: the client reports it failed; the maker gets its 60 back (nothing pending any more)
        let row = Row::of(&Resting {
            hash: oh(&ask),
            sell: BASE,
            order: ask.clone(),
            auth: Auth::Ua(ua(sig_of(&maker, oh(&ask)))),
            remaining: U256::from(100),
            seq: 1,
        });
        let tag = r.fills[0]["tag"].clone();
        let (relay, _) = crate::adapter::tests::fake_external_pull(crate::adapter::tests::Fake {
            dex_sync: json!({"failed": [{"tag": tag, "taker": {"row": null, "fill": "120"},
                                          "makers": [{"row": row, "fill": "60"}]}]}),
            ..Default::default()
        })
        .await;
        let v = Venue { relay, ..v };
        v.sync_once().await.unwrap();
        let book = v.book.lock().await;
        assert_eq!(
            (
                book.get(oh(&ask)).unwrap().remaining,
                book.pending_of(oh(&ask))
            ),
            (U256::from(100), U256::ZERO)
        );
    }

    /// Review T3 I1 at the watcher, a SCaaS leg (CTR-DEX-0026, R18): its mined `UALegSettled` (never `LegSettled`, an outside
    /// leg's) releases the order's pending fill, so its remainder (below the minimum fill) closes at once, with no restart or
    /// reload; the watcher asks the chain for it.
    #[tokio::test]
    async fn watcher_settles_on_ua_leg_settled() {
        let (maker, taker) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let ask = order(maker.address(), QUOTE, 100, 200, 1); // min 50 base
        let (v, world) = venue(
            World::default(),
            vec![(ask.clone(), sig_of(&maker, oh(&ask)))],
        )
        .await;
        assert_eq!(take(&v, &taker, 120, 60, 1).await.unwrap().status, "filled");
        assert_eq!(v.book.lock().await.pending_of(oh(&ask)), U256::from(60));
        let ev = ISCaaSDex::UALegSettled {
            r#ref: B256::repeat_byte(1),
            orderHash: oh(&ask),
            from: ask.from,
            destination: ask.from,
            sold: U256::from(60),
            received: U256::from(120),
            dexFee: U256::ZERO,
            refund: U256::ZERO,
            relayerShare: U256::ZERO,
            treasuryShare: U256::ZERO,
        };
        world
            .lock()
            .unwrap()
            .logs
            .push(serde_json::to_value(log_at(DEX, ev.encode_log_data())).unwrap());
        let (idx, _) = crate::adapter::tests::fake_external_pull(crate::adapter::tests::Fake {
            tokens: json!([]),
            ..Default::default()
        })
        .await;
        let v = Venue {
            indexer: Some(idx),
            ..v
        };
        assert!(v.watch_once().await.unwrap());
        assert_eq!(
            v.chain.seen_head(),
            0xa,
            "Fable recheck 3 R3-1: the watcher's first-endpoint head feeds the shared head"
        );
        assert_eq!(v.book.lock().await.pending_of(oh(&ask)), U256::ZERO);
        let r = take(&v, &PrivateKeySigner::random(), 80, 40, 1)
            .await
            .unwrap();
        assert_eq!(
            (r.status, r.fills[0]["maker_hash"].as_str().unwrap()),
            ("filled", &*format!("{:#x}", oh(&ask)))
        );
    }

    /// Review T3 C1 at the RPC edge: a reverting (or starved) ERC-1271 wallet is `false`, as a failed `staticcall` is;
    /// an RPC failure is no verdict (503 at intake, a resting maker is never dropped for it).
    #[tokio::test]
    async fn a_reverting_wallet_is_invalid_and_an_rpc_failure_is_no_verdict() {
        let wallet = Address::repeat_byte(0x71);
        let mut w = World::default();
        w.codes.insert(wallet, Bytes::from_static(&[0x60, 0x01]));
        let (v, world) = venue(w, vec![]).await;
        let (d, sig) = (B256::repeat_byte(1), Bytes::from_static(&[0xab; 65]));
        for e in [
            json!({"code": 3, "message": "execution reverted", "data": "0x"}),
            json!({"code": -32000, "message": "out of gas"}),
        ] {
            world.lock().unwrap().sig_errors.insert(wallet, e.clone());
            assert!(!v.valid_sig(BASE, wallet, d, &sig).await.unwrap(), "{e}");
        }
        world.lock().unwrap().sig_errors.insert(
            wallet,
            json!({"code": -32603, "message": "upstream unavailable"}),
        );
        assert!(v.valid_sig(BASE, wallet, d, &sig).await.is_err());
        // Fable recheck 3 R3-6: the shared classifier: a node's own limit is no verdict
        world.lock().unwrap().sig_errors.insert(
            wallet,
            json!({"code": -32000, "message": "execution aborted (timeout = 5s)"}),
        );
        assert!(v.valid_sig(BASE, wallet, d, &sig).await.is_err());
        // Fable recheck 3 R3-1: answered by a failover endpoint (the first down), a revert, a non-magic answer and an EOA's bad
        // signature are no verdict (the first endpoint's are `false`, above); a good one is still accepted
        let mut w = World::default();
        w.codes.insert(wallet, Bytes::from_static(&[0x60, 0x01]));
        w.sig_errors.insert(
            wallet,
            json!({"code": 3, "message": "execution reverted", "data": "0x"}),
        );
        let (v, world) = on_failover(v, w).await;
        assert!(v
            .valid_sig(BASE, wallet, d, &sig)
            .await
            .unwrap_err()
            .to_string()
            .contains("refused on failover endpoint 1 only"));
        world.lock().unwrap().sig_errors.clear();
        assert!(v
            .valid_sig(BASE, wallet, d, &sig)
            .await
            .unwrap_err()
            .to_string()
            .contains("failover endpoint 1 only"));
        let eoa = PrivateKeySigner::random();
        assert!(v
            .valid_sig(BASE, eoa.address(), d, &sig)
            .await
            .unwrap_err()
            .to_string()
            .contains("failover endpoint 1 only"));
        assert!(
            v.valid_sig(BASE, eoa.address(), d, &sig_of(&eoa, d))
                .await
                .unwrap(),
            "control: a good signature"
        );
    }

    /// CTR-UA-0024 on the venue too (owner ruling 2026-10-30, D1, superseding 2026-10-28): an EIP-7702 maker signs with
    /// its base key only; its delegate's ERC-1271 is never called, so a yes from it is invalid.
    #[tokio::test]
    async fn a_7702_maker_signs_with_its_key_only() {
        let maker = PrivateKeySigner::random();
        let mut designator = vec![0xef, 0x01, 0x00];
        designator.extend_from_slice(Address::repeat_byte(0x55).as_slice());
        let mut w = World::default();
        w.codes.insert(maker.address(), Bytes::from(designator));
        let (v, world) = venue(w, vec![]).await;
        let d = B256::repeat_byte(1);
        let own = Bytes::from(maker.sign_hash_sync(&d).unwrap().as_bytes().to_vec());
        assert!(
            v.valid_sig(BASE, maker.address(), d, &own).await.unwrap(),
            "the base key"
        );
        assert!(
            world.lock().unwrap().sig_calls.is_empty(),
            "the base key needs no ERC-1271 call"
        );
        let other = Bytes::from_static(&[0xab; 65]);
        assert!(
            !v.valid_sig(BASE, maker.address(), d, &other).await.unwrap(),
            "no answer from the delegate"
        );
        // a sweeper delegate that says yes to anything is never asked (owner ruling 2026-10-30, D1)
        world.lock().unwrap().answers.insert(
            maker.address(),
            Bytes::from([MAGIC_1271.to_vec(), vec![0; 28]].concat()),
        );
        assert!(
            !v.valid_sig(BASE, maker.address(), d, &other).await.unwrap(),
            "the delegate's ERC-1271 refused"
        );
        assert!(
            world.lock().unwrap().sig_calls.is_empty(),
            "the delegate is never called"
        );
    }

    /// Outside legs are never probed through `mtxTrade` (an outside token has none: an honest maker would revert there
    /// and be blamed); they are blamed only on their own evidence, the hash their revert names (N8).
    #[tokio::test]
    async fn outside_legs_are_blamed_only_on_their_own_evidence() {
        let (maker, taker) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let (ask, bid) = (
            order(maker.address(), QUOTE, 10, 20, 1),
            order(taker.address(), BASE, 20, 10, 1),
        );
        let leg = |o: &UATradeOrder, sell: Address, k: &PrivateKeySigner| Resting {
            hash: oh(o),
            sell,
            order: o.clone(),
            auth: if sell == BASE {
                Auth::Sig(sig_of(k, oh(o)))
            } else {
                Auth::Ua(ua(sig_of(k, oh(o))))
            },
            remaining: o.amount,
            seq: 1,
        };
        let s = PlannedSettlement {
            tag: B256::repeat_byte(1),
            market_id: 1,
            taker: leg(&bid, QUOTE, &taker),
            taker_fill: U256::from(20),
            makers: vec![(leg(&ask, BASE, &maker), U256::from(10), U256::from(20))],
        };
        let mut w = World::default();
        w.no_trade.insert(BASE);
        let (v, world) = venue(w, vec![]).await;
        let v = Venue {
            kinds: std::sync::RwLock::new(
                [(BASE, KIND_OUTSIDE), (QUOTE, KIND_SCAAS)]
                    .into_iter()
                    .collect(),
            ),
            ..v
        };
        assert_eq!(
            v.leg_faults(&s).await.unwrap(),
            Vec::<B256>::new(),
            "the outside maker is never probed"
        );
        world.lock().unwrap().named.insert(oh(&ask));
        assert_eq!(v.fault(&s).await, vec![oh(&ask)], "its own revert names it");
        world.lock().unwrap().bad_sig.insert(oh(&bid));
        assert_eq!(
            v.leg_faults(&s).await.unwrap(),
            vec![oh(&bid)],
            "the SCaaS leg's own pull reverts: blamed"
        );
        // Fable recheck 3 R3-1: the same reverts answered by a failover endpoint blame nobody (the controls are the two above)
        let mut w = World::default();
        w.no_trade.insert(BASE);
        w.named.insert(oh(&ask));
        let (v, world) = on_failover(v, w).await;
        assert_eq!(
            v.fault(&s).await,
            Vec::<B256>::new(),
            "a failover endpoint's revert names nobody"
        );
        world.lock().unwrap().bad_sig.insert(oh(&bid));
        assert!(
            matches!(v.leg_faults(&s).await, Err(VenueError::Unavailable(e)) if e.contains("failover endpoint 1 only"))
        );
    }

    /// An open breaker stops the order door with the other doors' 503, before the order is checked or stored; cancel, cancel-all and the
    /// reads stay open under it. The control: the same order once the breaker is closed.
    #[tokio::test]
    async fn an_open_breaker_stops_orders_not_cancels() {
        use tower::ServiceExt;
        let maker = PrivateKeySigner::random();
        let asks: Vec<_> = [1, 2]
            .map(|n| order(maker.address(), QUOTE, 10, 20 + n, n))
            .into();
        let signed = |o: &UATradeOrder| (o.clone(), sig_of(&maker, oh(o)));
        let w = World {
            domain: Some("SCaaS MetaToken"),
            ..Default::default()
        };
        let (v, world) = venue(w, asks.iter().map(signed).collect()).await;
        let v = Arc::new(v);
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 31338,
            rpc_urls: vec!["http://127.0.0.1:9".into()],
            ..Default::default()
        };
        let mut k = crate::breaker::Breaker::new(crate::config::BreakerCfg {
            min_relayer_balance: Some(10),
            ..Default::default()
        });
        k.balance(1);
        let k = Arc::new(std::sync::Mutex::new(k));
        let rows = crate::external_pull::tests::Rows::new("evm:31338").await;
        let gw = crate::gateway::GwChain {
            chain: v.chain.clone(),
            queue: rows.queue.clone(),
            tokens: Default::default(),
            dex: Some(v.clone()),
            breaker: Some(k.clone()),
            fee_recipient: None,
            guard: Arc::new(crate::guard::Guard::new(&cfg, Default::default()).unwrap()),
        };
        let app = crate::gateway::router(crate::gateway::AppState {
            chains: Arc::new([(31338, gw)].into_iter().collect()),
            ..Default::default()
        });
        let send = |method: &'static str, uri: &'static str, mut body: Value| {
            body["chain"] = json!(31338);
            let req = axum::http::Request::builder().method(method).uri(uri);
            let req = req.header("content-type", "application/json");
            let req = req.body(axum::body::Body::from(body.to_string())).unwrap();
            let app = app.clone();
            async move {
                let r = app.oneshot(req).await.unwrap();
                let st = r.status().as_u16();
                let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
                (st, serde_json::from_slice::<Value>(&b).unwrap())
            }
        };
        let taker = PrivateKeySigner::random();
        let bid = order(taker.address(), BASE, 30, 10, 1);
        let bid_body = json!({"sellToken": QUOTE, "order": WireOrder::from_ua(&bid),
            "auth": ua_sig_json(&ua(sig_of(&taker, oh(&bid))))});
        let refused = send("POST", "/v1/dex/orders", bid_body.clone()).await;
        assert_eq!(refused.0, 503, "{}", refused.1);
        assert_eq!(
            refused,
            send("POST", "/v1/op", json!({"op": {}})).await,
            "as the other doors"
        );
        let book = v.rows().await;
        assert!(book.len() == 2 && !in_book(&book, &bid));
        assert!(
            world.lock().unwrap().sims.is_empty(),
            "nothing is simulated"
        );

        let (st, got) = send("GET", "/v1/dex/markets?chain=31338", json!({})).await;
        assert_eq!(st, 200, "{got}");
        let auth = ua_sig_json(&ua(sig_of(&maker, oh(&asks[0]))));
        let one = json!({"orderHash": oh(&asks[0]), "auth": auth});
        let (st, got) = send("POST", "/v1/dex/cancel", one).await;
        assert_eq!(st, 202, "{got}");
        let digest = keccak256((asks[1].from, U256::from(1), U256::from(5)).abi_encode());
        let all = json!({"sellToken": BASE, "from": asks[1].from, "batch": "1", "minNonce": "5",
            "auth": ua_sig_json(&ua(sig_of(&maker, digest)))});
        let (st, got) = send("POST", "/v1/dex/cancel-all", all).await;
        assert_eq!((st, &got["orders"]), (202, &json!(1)), "{got}");
        assert!(v.rows().await.is_empty());

        k.lock().unwrap().balance(100);
        let (st, got) = send("POST", "/v1/dex/orders", bid_body).await;
        assert_eq!((st, &got["status"]), (202, &json!("resting")), "{got}");
    }

    /// `contract_of` is read before the book moves: an unreadable kind leaves the order where it is, and each kind reaches the job.
    #[tokio::test]
    async fn a_cancel_needs_the_token_kind_and_keeps_the_book_without_it() {
        let maker = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x61)).unwrap();
        let ask = order(maker.address(), QUOTE, 100, 200, 1);
        let sig = sig_of(&maker, oh(&ask));
        let made = || vec![(ask.clone(), sig.clone())];
        // the fake's cancelOrderDigest is the order hash, so `sig` is a valid cancel signature
        let (v, _) = venue(World::default(), made()).await;
        let auth = ua_sig_json(&ua(sig.clone()));
        assert!(
            v.cancel(oh(&ask), Some(&hex_of(&sig)), None)
                .await
                .unwrap_err()
                .to_string()
                .starts_with("LEG_SHAPE"),
            "a SCaaS order's cancel is CancelUAOrder in auth"
        );
        let e = v.cancel(oh(&ask), None, Some(&auth)).await.unwrap_err();
        assert!(
            matches!(e, VenueError::Unavailable(_)),
            "an unreadable kind is unavailable, never a guess"
        );
        assert!(
            in_book(&v.rows().await, &ask),
            "the order stays: nothing would close it on chain"
        );
        assert!(v.cancels.lock().unwrap().pending.is_empty());
        for (name, want) in [
            ("SCaaS MetaToken", "token"),
            ("SCaaS ZetherToken", "zether"),
            ("SCaaS PqzToken", "pqz"),
        ] {
            let (v, _) = venue(
                World {
                    domain: Some(name),
                    ..Default::default()
                },
                made(),
            )
            .await;
            v.cancel(oh(&ask), None, Some(&auth)).await.unwrap();
            assert!(!in_book(&v.rows().await, &ask));
            let q = v.cancels.lock().unwrap().pending.clone();
            let jobs = cancel_jobs(DEX, &q);
            assert_eq!(jobs[0]["op"]["contract"], want, "{name}");
        }
    }

    /// A revert whose words name no leg (an amount, a zero) names nobody: the makers' health and each SCaaS leg's own
    /// pull decide, and the taker fills at the next maker instead of a 503 loop.
    #[tokio::test]
    async fn revert_words_that_name_no_leg_are_no_names() {
        let taker = PrivateKeySigner::random();
        let (sly, honest) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let sly_ask = order(sly.address(), QUOTE, 10, 20, 1);
        let good_ask = order(honest.address(), QUOTE, 10, 22, 1);
        let makers = vec![
            (sly_ask.clone(), sig_of(&sly, oh(&sly_ask))),
            (good_ask.clone(), sig_of(&honest, oh(&good_ask))),
        ];
        let mut w = World::default();
        w.wordy.insert(oh(&sly_ask));
        let (v, _) = venue(w, makers).await;
        let r = take(&v, &taker, 22, 10, 1).await.unwrap();
        assert_eq!(
            (r.status, r.fills[0]["maker_hash"].as_str().unwrap()),
            ("filled", &*format!("{:#x}", oh(&good_ask)))
        );
        assert!(!in_book(&v.rows().await, &sly_ask));
    }

    /// ua-mtx-merge T17 (spec §3.4, R12): an EOA's `UATradeOrder` (its address zero-padded, its key's signature alone in
    /// `auth`) rests and takes; the settle job carries both SCaaS legs in shape 1 with their `UASig`s. The shape-0 form, a
    /// native `auth` with `keyData` (R17) and another key's signature are refused, nothing written.
    #[tokio::test]
    async fn book_takes_a_ua_trade_order_from_an_eoa() {
        let (maker, taker) = (PrivateKeySigner::random(), PrivateKeySigner::random());
        let ask = order(maker.address(), QUOTE, 10, 20, 1);
        let (v, _) = venue(
            World::default(),
            vec![(ask.clone(), sig_of(&maker, oh(&ask)))],
        )
        .await;
        let (relay, store) = crate::adapter::tests::fake_external_pull(Default::default()).await;
        let v = Venue { relay, ..v };
        let bid = order(taker.address(), BASE, 20, 10, 1);
        let sig = sig_of(&taker, oh(&bid));
        let w = WireOrder::from_ua(&bid);
        let refused = |e: VenueError| e.to_string();
        assert!(
            refused(
                v.place(QUOTE, &w, Some(&hex_of(&sig)), None)
                    .await
                    .unwrap_err()
            )
            .starts_with("LEG_SHAPE"),
            "shape 0"
        );
        let addr_form = WireOrder::from_sol(&super::super::trade_of(&bid));
        assert!(refused(
            v.place(
                QUOTE,
                &addr_form,
                None,
                Some(&ua_sig_json(&ua(sig.clone())))
            )
            .await
            .unwrap_err()
        )
        .contains("not a bytes32"));
        let r17 = UASig {
            keyData: Bytes::from_static(&[1]),
            ..ua(sig.clone())
        };
        assert_eq!(
            refused(
                v.place(QUOTE, &w, None, Some(&ua_sig_json(&r17)))
                    .await
                    .unwrap_err()
            ),
            "bad order signature",
            "R17"
        );
        let other = ua(sig_of(&maker, oh(&bid)));
        assert_eq!(
            refused(
                v.place(QUOTE, &w, None, Some(&ua_sig_json(&other)))
                    .await
                    .unwrap_err()
            ),
            "bad order signature"
        );
        assert!(
            store.lock().unwrap().commits.is_empty(),
            "nothing written on a refusal"
        );
        let r = v
            .place(QUOTE, &w, None, Some(&ua_sig_json(&ua(sig.clone()))))
            .await
            .unwrap();
        assert_eq!(
            (r.status, r.fills[0]["maker_hash"].as_str().unwrap()),
            ("filled", &*format!("{:#x}", oh(&ask)))
        );
        let commit = store.lock().unwrap().commits[0].clone();
        let job = commit["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["kind"] == "settle")
            .unwrap()
            .clone();
        let (w8, _) = crate::submit::work_of_op(None, &job["op"], None).unwrap();
        let c = ISCaaSDex::mtxSettleCall::abi_decode(&w8.data).unwrap();
        assert_eq!((c.s[0].taker.shape, c.s[0].makers[0].shape), (1, 1));
        assert_eq!(
            (&c.s[0].taker.uaOrder, &c.s[0].taker.auth),
            (&bid, &ua(sig))
        );
        assert_eq!(c.s[0].makers[0].uaOrder, ask);
        // the rows the client stores carry the order as it came in: ids, and `auth` instead of `signature`
        let taker_row = commit["orders"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["order_hash"] == json!(format!("{:#x}", oh(&bid))))
            .unwrap()
            .clone();
        assert_eq!(
            (
                taker_row["order"]["from"].clone(),
                taker_row["signature"].clone()
            ),
            (json!(format!("{:#x}", bid.from)), json!(""))
        );
        assert_eq!(
            super::super::ua_sig(&taker_row["auth"]).unwrap(),
            c.s[0].taker.auth
        );
        assert_eq!(v.orders_of(ask.from).await.len(), 0, "the maker filled");
    }

    /// Cancel-all of a SCaaS lane (R12, R38): `UAInvalidateNonces` on the id, its `auth` checked as the token does, the lane's
    /// orders out of the book, and one `ua_metatx` job of the token's `mtxInvalidateNonces(bytes32, …, UASig)`; the shape-0
    /// form (an address `from`, or a `signature`) refused by name.
    #[tokio::test]
    async fn cancel_all_signs_the_ua_invalidate() {
        let maker = PrivateKeySigner::random();
        let (a1, a2) = (
            order(maker.address(), QUOTE, 10, 30, 1),
            order(maker.address(), QUOTE, 10, 40, 7),
        );
        let made = vec![
            (a1.clone(), sig_of(&maker, oh(&a1))),
            (a2.clone(), sig_of(&maker, oh(&a2))),
        ];
        let (v, _) = venue(
            World {
                domain: Some("SCaaS MetaToken"),
                ..Default::default()
            },
            made,
        )
        .await;
        let (relay, store) = crate::adapter::tests::fake_external_pull(Default::default()).await;
        let v = Venue { relay, ..v };
        let id = format!("{:#x}", a1.from);
        let digest = keccak256((a1.from, U256::from(1), U256::from(5)).abi_encode());
        let auth = ua_sig_json(&ua(sig_of(&maker, digest)));
        let err = |e: VenueError| e.to_string();
        let sig = hex_of(&sig_of(&maker, digest));
        assert!(err(v
            .cancel_all(BASE, &id, U256::from(1), U256::from(5), Some(&sig), None)
            .await
            .unwrap_err())
        .starts_with("LEG_SHAPE"));
        let addr = format!("{:#x}", maker.address());
        assert!(err(v
            .cancel_all(BASE, &addr, U256::from(1), U256::from(5), None, Some(&auth))
            .await
            .unwrap_err())
        .contains("not a bytes32"));
        let wrong = ua_sig_json(&ua(sig_of(&maker, B256::repeat_byte(9))));
        assert_eq!(
            err(v
                .cancel_all(BASE, &id, U256::from(1), U256::from(5), None, Some(&wrong))
                .await
                .unwrap_err()),
            "bad invalidate signature"
        );
        assert_eq!(
            v.cancel_all(BASE, &id, U256::from(1), U256::from(5), None, Some(&auth))
                .await
                .unwrap(),
            1,
            "nonce 1 < 5; nonce 7 stays"
        );
        let rows = v.rows().await;
        assert!(!in_book(&rows, &a1) && in_book(&rows, &a2));
        let jobs = store.lock().unwrap().commits[0]["jobs"].clone();
        assert_eq!(jobs.as_array().unwrap().len(), 1);
        assert_eq!(
            (
                jobs[0]["kind"].as_str(),
                jobs[0]["op"]["args"]["from"].as_str()
            ),
            (Some("ua_metatx"), Some(&*id))
        );
        assert!(jobs[0]["op"].get("signature").is_none());
        let (w8, is_ua) = crate::submit::work_of_op(None, &jobs[0]["op"], None).unwrap();
        assert!(is_ua);
        assert_eq!(w8.data[..4], crate::guard::SEL_TOKEN_INVALIDATE_NONCES);
        let c = IMtxIds::mtxInvalidateNoncesCall::abi_decode(&w8.data).unwrap();
        assert_eq!(
            (c.from, c.batch, c.newMin, c.auth),
            (
                a1.from,
                U256::from(1),
                U256::from(5),
                ua(sig_of(&maker, digest))
            )
        );
    }

    /// A derived seller (an id outside the native space) is authorized by the sell token's registry under `trade`, as the
    /// token's `authorize` does: a registry that refuses, or none (`registry() == 0`, `UALedgerOff` on chain), is a bad
    /// signature; its balance is its `balanceOfUA`.
    #[tokio::test]
    async fn a_derived_seller_is_authorized_by_its_registry() {
        let from = B256::repeat_byte(0xa7);
        let ask = UATradeOrder {
            from,
            ..order(Address::ZERO, QUOTE, 10, 20, 1)
        };
        let auth = ua_sig_json(&UASig {
            keyData: Bytes::from_static(&[1, 2]),
            signature: Bytes::from_static(&[3; 64]),
            members: vec![],
        });
        for (registry, ok, want) in [
            (Address::ZERO, true, false),
            (Address::repeat_byte(0x5c), false, false),
            (Address::repeat_byte(0x5c), true, true),
        ] {
            let mut w = World {
                registry,
                ..Default::default()
            };
            if ok {
                w.authorized.insert(oh(&ask));
            }
            let (v, _) = venue(w, vec![]).await;
            let r = v
                .place(BASE, &WireOrder::from_ua(&ask), None, Some(&auth))
                .await;
            assert_eq!(
                r.is_ok(),
                want,
                "{registry} {ok}: {:?}",
                r.err().map(|e| e.to_string())
            );
        }
    }

    /// Fable recheck 6 R6-3: a cancel and a cancel-all refused on a failover endpoint's answer (a derived seller's registry read
    /// as 0) are 503 `FAILOVER_ANSWER`, the order stays; the controls: the same answer on the first endpoint is the client's 400.
    /// An unread `mtxInvalidateNonces` simulation is 503, never 400.
    #[tokio::test]
    async fn a_cancel_refused_on_a_failover_answer_is_503() {
        let from = B256::repeat_byte(0xa7);
        let ask = UATradeOrder {
            from,
            ..order(Address::ZERO, QUOTE, 10, 20, 1)
        };
        let auth = ua_sig_json(&UASig {
            keyData: Bytes::from_static(&[1, 2]),
            signature: Bytes::from_static(&[3; 64]),
            members: vec![],
        });
        let booked = |v: &Venue| {
            let v = v.book.try_lock().map(|mut b| {
                b.insert(Resting {
                    hash: oh(&ask),
                    sell: BASE,
                    remaining: ask.amount,
                    order: ask.clone(),
                    auth: Auth::Ua(ua(Bytes::from_static(&[3; 64]))),
                    seq: 1,
                })
            });
            assert!(v.is_ok());
        };
        let id = format!("{from:#x}");
        let (v, _) = venue(World::default(), vec![]).await;
        booked(&v);
        assert!(
            matches!(v.cancel(oh(&ask), None, Some(&auth)).await, Err(VenueError::Bad(m)) if m == "bad cancel signature"),
            "control"
        );
        assert!(
            matches!(v.cancel_all(BASE, &id, U256::from(1), U256::from(5), None, Some(&auth)).await,
            Err(VenueError::Bad(m)) if m == "bad invalidate signature"),
            "control"
        );
        let (v, _) = on_failover(v, World::default()).await;
        let e = v.cancel(oh(&ask), None, Some(&auth)).await;
        assert!(
            matches!(&e, Err(VenueError::Unavailable(m)) if m.starts_with("FAILOVER_ANSWER")),
            "{:?}",
            e.err()
        );
        let e = v
            .cancel_all(BASE, &id, U256::from(1), U256::from(5), None, Some(&auth))
            .await;
        assert!(
            matches!(&e, Err(VenueError::Unavailable(m)) if m.starts_with("FAILOVER_ANSWER")),
            "{:?}",
            e.err()
        );
        assert!(in_book(&v.rows().await, &ask), "the order stays");
        // a native maker, a valid signature, the invalidate simulation unread: 503
        let maker = PrivateKeySigner::random();
        let a1 = order(maker.address(), QUOTE, 10, 30, 1);
        let (v, _) = venue(
            World {
                invalidate_down: true,
                domain: Some("SCaaS MetaToken"),
                ..Default::default()
            },
            vec![(a1.clone(), sig_of(&maker, oh(&a1)))],
        )
        .await;
        let digest = keccak256((a1.from, U256::from(1), U256::from(5)).abi_encode());
        let e = v
            .cancel_all(
                BASE,
                &format!("{:#x}", a1.from),
                U256::from(1),
                U256::from(5),
                None,
                Some(&ua_sig_json(&ua(sig_of(&maker, digest)))),
            )
            .await;
        assert!(
            matches!(&e, Err(VenueError::Unavailable(m)) if m.contains("mtxInvalidateNonces unread")),
            "{:?}",
            e.err()
        );
    }

    /// A failed fill hands back no more than the chain still has open after the book and the other planned fills.
    #[test]
    fn restores_never_over_credit() {
        let u = U256::from;
        assert_eq!(restorable(u(60), u(100), u(0), u(0)), u(60));
        assert_eq!(restorable(u(60), u(100), u(40), u(0)), u(60));
        assert_eq!(
            restorable(u(60), u(100), u(40), u(20)),
            u(40),
            "another fill of 20 still pulls"
        );
        assert_eq!(restorable(u(60), u(50), u(40), u(20)), u(0));
    }

    /// CTR-DEX-0032: the market rule follows bit 29 and the shape the factory. Open (bit 29 off): a pair the DEX never listed is
    /// served, each token's shape by `versionOf` (a made token SCaaS, another outside: never the DEX's `tokenKind`, 0 for an
    /// unlisted pair); closed: the unlisted pair is refused (not served) and a listed one served; an unread bit fails closed.
    #[tokio::test]
    async fn market_rule_follows_bit_29_and_the_factory() {
        let other = Address::repeat_byte(0x0c);
        let m = MarketCfg {
            base: BASE,
            quote: other,
            ..market()
        };
        let mut w = World {
            features: Some(U256::ZERO),
            ..Default::default()
        };
        w.made.insert(BASE);
        let (v, world) = venue(w, vec![]).await;
        assert!(
            !dex_closed(&v.chain, DEX).await.unwrap(),
            "bit 29 off: open"
        );
        assert_eq!(
            onchain_market(&v.chain, DEX, FACTORY, false, &m)
                .await
                .unwrap(),
            Some((KIND_SCAAS, KIND_OUTSIDE)),
            "an unlisted pair on an open DEX, shapes by the factory"
        );
        world.lock().unwrap().features = Some(U256::from(1) << 29);
        assert!(
            dex_closed(&v.chain, DEX).await.unwrap(),
            "bit 29 on: closed"
        );
        assert_eq!(
            onchain_market(&v.chain, DEX, FACTORY, true, &m)
                .await
                .unwrap(),
            None,
            "unlisted: refused on a closed DEX"
        );
        world.lock().unwrap().listed.insert(pair(BASE, other));
        assert_eq!(
            onchain_market(&v.chain, DEX, FACTORY, true, &m)
                .await
                .unwrap(),
            Some((KIND_SCAAS, KIND_OUTSIDE)),
            "listed: served on a closed DEX (the control)"
        );
        world.lock().unwrap().made.insert(other);
        assert_eq!(
            onchain_market(&v.chain, DEX, FACTORY, true, &m)
                .await
                .unwrap(),
            Some((KIND_SCAAS, KIND_SCAAS)),
            "the factory's answer decides the shape"
        );
        world.lock().unwrap().features = None;
        assert!(
            dex_closed(&v.chain, DEX).await.is_err(),
            "an unread bit is an error, never open (fail closed)"
        );
    }

    /// The `FeatureDisabled(bit)` log of contract `c`, as the chain answers it.
    fn feature_disabled(c: Address, bit: u8) -> Value {
        let ev = crate::abi::IGovernance::FeatureDisabled {
            bit,
            by: B256::ZERO,
        };
        serde_json::to_value(log_at(c, ev.encode_log_data())).unwrap()
    }

    /// One watcher round over `logs`; whether the market `(base, quote)` is served after it.
    async fn round(v: &Venue, world: &W, logs: Vec<Value>, base: Address, quote: Address) -> bool {
        world.lock().unwrap().logs = logs;
        assert!(v.watch_once().await.unwrap());
        let book = v.book.lock().await;
        assert_eq!(
            v.markets(),
            markets_of(&book),
            "what is announced is the book's"
        );
        book.market_of(base, quote).is_some()
    }

    /// NODE-DEX-0020 (CTR-DEX-0032; Fable N-1, N-2): a closed DEX's unlisted market waits; the DEX's own `FeatureDisabled(29)` log,
    /// through the watcher (its filter, `accepted`, `encode_event`), re-reads the bit live and, open, serves the market as at
    /// start: the factory's shapes, its regulated leg loaded, the client's resting row back in the book with its unmined fill.
    /// The same log from a token, another bit, or the bit read still set opens nothing.
    #[tokio::test]
    async fn feature_disabled_29_opens_the_waiting_markets() {
        let (fresh, other) = (Address::repeat_byte(0x0e), Address::repeat_byte(0x0c));
        let m = MarketCfg {
            id: 7,
            base: fresh,
            quote: other,
            ..market()
        };
        let mut w = World {
            features: Some(U256::from(1) << 29),
            ..Default::default()
        };
        w.made.insert(fresh);
        w.reg.insert(fresh, (0, 0, 0, now() + 3600));
        let (v, world) = venue(w, vec![]).await;
        v.waiting.lock().unwrap().push(m.clone());
        // the client's resting ask on the waiting market: 400 of 1000 planned before, not yet mined (pulled 0 on chain)
        let maker = PrivateKeySigner::random();
        let o = order(maker.address(), other, 1000, 1000, 1);
        let r = Resting {
            hash: oh(&o),
            sell: fresh,
            order: o.clone(),
            auth: Auth::Ua(ua(sig_of(&maker, oh(&o)))),
            remaining: U256::from(600),
            seq: 3,
        };
        use crate::adapter::tests::{fake_external_pull, Fake};
        let (relay, _) = fake_external_pull(Fake {
            dex_book: json!([Row::of(&r)]),
            ..Default::default()
        })
        .await;
        let (idx, _) = fake_external_pull(Fake {
            tokens: json!([]),
            ..Default::default()
        })
        .await;
        let v = Venue {
            relay,
            indexer: Some(idx),
            ..v
        };
        assert!(
            !round(&v, &world, vec![feature_disabled(DEX, 29)], fresh, other).await,
            "the bit read still set: nothing opens"
        );
        world.lock().unwrap().features = Some(U256::ZERO);
        assert!(
            !round(&v, &world, vec![feature_disabled(BASE, 29)], fresh, other).await,
            "a token's FeatureDisabled(29)"
        );
        assert!(
            !round(&v, &world, vec![feature_disabled(DEX, 5)], fresh, other).await,
            "another bit"
        );
        assert!(
            round(&v, &world, vec![feature_disabled(DEX, 29)], fresh, other).await,
            "the DEX's FeatureDisabled(29): served"
        );
        assert_eq!(
            (v.kind(fresh), v.kind(other)),
            (KIND_SCAAS, KIND_OUTSIDE),
            "the factory's shapes"
        );
        assert!(
            v.is_regulated(fresh) && v.halted(fresh, now()).is_some(),
            "N-2: the regulated leg loaded, its pause read"
        );
        let book = v.book.lock().await;
        assert_eq!(
            book.get(oh(&o)).map(|x| x.remaining),
            Some(U256::from(600)),
            "N-2: the client's row is back"
        );
        assert_eq!(
            book.pending_of(oh(&o)),
            U256::from(400),
            "N-2: its unmined fill pending"
        );
        assert!(v.waiting.lock().unwrap().is_empty());
    }

    /// NODE-DEX-0020 (Fable N-3): a market whose check is unread at start (`versionOf` down) is not served, kept and read again
    /// each watcher round with no event: served once read on an open DEX; on a closed DEX that no longer lists it, waiting.
    #[tokio::test]
    async fn a_market_unread_at_start_is_read_again_each_round() {
        let other = Address::repeat_byte(0x0c);
        let m = MarketCfg {
            id: 7,
            base: BASE,
            quote: other,
            ..market()
        };
        for closed in [false, true] {
            let mut w = World {
                features: Some(U256::from(u8::from(closed)) << 29),
                ..Default::default()
            };
            w.made.insert(BASE);
            w.listed.extend([pair(BASE, QUOTE), pair(BASE, other)]);
            w.version_down.insert(other);
            let (url, world) = fake_chain(w).await;
            let cfg = crate::config::ChainCfg {
                family: "evm".into(),
                evm_chain_number: 31337,
                rpc_urls: vec![url],
                chain_uid: Some(B256::from(scaas_ua::chain_uid(&[0x24; 32], 31337))),
                ..Default::default()
            };
            let chain = Arc::new(Chain::with_signer(&cfg, relayer_key()).unwrap());
            use crate::adapter::tests::{fake_external_pull, Fake};
            let (external_pull, _) = fake_external_pull(Fake {
                tokens: json!([]),
                dex_book: json!([]),
                dex_markets: json!({"dex": format!("{DEX:#x}"), "markets": [market(), m.clone()]}),
                ..Default::default()
            })
            .await;
            let v = Venue::start(chain, external_pull.clone(), Some(external_pull), DEX)
                .await
                .unwrap();
            assert!(
                v.book.lock().await.market_of(BASE, QUOTE).is_some(),
                "control: the read market is served"
            );
            assert_eq!(
                v.unread.lock().unwrap().len(),
                1,
                "kept, never dropped until a restart"
            );
            assert!(
                !round(&v, &world, vec![], BASE, other).await,
                "still unread: not served (fail closed)"
            );
            assert_eq!(v.unread.lock().unwrap().len(), 1);
            world.lock().unwrap().version_down.clear();
            world.lock().unwrap().listed.remove(&pair(BASE, other)); // a closed DEX delisted it meanwhile
            assert_eq!(
                round(&v, &world, vec![], BASE, other).await,
                !closed,
                "read again with no event (closed {closed})"
            );
            assert!(v.unread.lock().unwrap().is_empty());
            assert_eq!(
                v.waiting.lock().unwrap().len(),
                usize::from(closed),
                "a closed DEX's unlisted market waits"
            );
        }
    }

    /// ARCH-POS-0015: what the venue keeps from its start is the first endpoint's word: with it down the start fails by name, as every
    /// failed start does. Control: the same chain as the first endpoint starts.
    #[tokio::test]
    async fn a_start_on_a_failover_answer_fails_by_name() {
        use crate::adapter::tests::{fake_external_pull, Fake};
        let w = World {
            features: Some(U256::ZERO),
            made: [BASE].into(),
            ..Default::default()
        };
        let (url, _) = fake_chain(w).await;
        for (urls, want) in [
            (vec![url.clone()], None),
            (
                vec!["http://127.0.0.1:9".into(), url],
                Some("FAILOVER_ANSWER"),
            ),
        ] {
            let (pull, _) = fake_external_pull(Fake {
                tokens: json!([]),
                dex_book: json!([]),
                dex_markets: json!({"dex": format!("{DEX:#x}"), "markets": [market()]}),
                ..Default::default()
            })
            .await;
            let v = Venue::start(chain_on(urls), pull, None, DEX).await;
            match want {
                None => assert_eq!(v.unwrap().kind(BASE), KIND_SCAAS),
                Some(e) => assert!(format!("{:#}", v.err().unwrap()).starts_with(e)),
            }
        }
    }

    /// ARCH-POS-0015, NODE-DEX-0020: a market opened later on a failover endpoint's word is put off, whether it was unread or waited for
    /// `FeatureDisabled(29)`: the round goes on for the open markets, nothing of the answer is kept, and with the first endpoint back a
    /// round with no event serves it, by that endpoint's shape.
    #[tokio::test]
    async fn a_market_opening_on_a_failover_answer_is_put_off() {
        use crate::adapter::tests::{fake_external_pull, Fake};
        let other = Address::repeat_byte(0x0c);
        let m = MarketCfg {
            id: 7,
            base: BASE,
            quote: other,
            ..market()
        };
        for (waits, features_down) in [(false, false), (true, false), (false, true), (true, true)] {
            let truth = World {
                features: Some(U256::ZERO),
                made: [BASE].into(),
                version_down: if features_down {
                    [].into()
                } else {
                    [other].into()
                },
                features_down,
                ..Default::default()
            };
            // closed, the pair not listed; the other token a SCaaS one
            let lie = World {
                features: Some(U256::from(u8::from(features_down)) << 29),
                made: [BASE, other].into(),
                ..Default::default()
            };
            let ((zero, world), (one, _)) = (fake_chain(truth).await, fake_chain(lie).await);
            let (v, _) = venue(World::default(), vec![]).await;
            let (relay, _) = fake_external_pull(Fake {
                dex_book: json!([]),
                ..Default::default()
            })
            .await;
            let (idx, o) = fake_external_pull(Fake {
                tokens: json!([]),
                ..Default::default()
            })
            .await;
            let v = Venue {
                chain: chain_on(vec![zero, one]),
                relay,
                indexer: Some(idx),
                ..v
            };
            let list = if waits { &v.waiting } else { &v.unread };
            list.lock().unwrap().push(m.clone());
            let what = format!("waits {waits}, features down {features_down}");
            let logs = if waits {
                vec![feature_disabled(DEX, 29)]
            } else {
                vec![]
            };
            assert!(!round(&v, &world, logs, BASE, other).await, "{what}");
            assert_eq!(
                o.lock().unwrap().ingests,
                2,
                "{what}: the round was ingested"
            );
            assert!(v.chain.failover_answers() > 0, "{what}");
            assert!(
                v.book.lock().await.market_of(BASE, QUOTE).is_some(),
                "{what}"
            );
            assert!(!v.kinds.read().unwrap().contains_key(&other), "{what}");
            assert_eq!(v.unread.lock().unwrap().len(), 1, "{what}: read again");
            {
                let mut w = world.lock().unwrap();
                (w.features_down, w.version_down) = (false, [].into());
            }
            assert!(
                round(&v, &world, vec![], BASE, other).await,
                "{what}: served"
            );
            assert_eq!(v.kind(other), KIND_OUTSIDE, "{what}");
        }
    }

    /// ARCH-POS-0015: a leg's pause and list halt are the first endpoint's, at the load and at intake: a later one's halt nothing and are
    /// not kept. Control: the first endpoint's own are.
    #[tokio::test]
    async fn a_halt_on_a_failover_answer_is_not_kept() {
        let t = PrivateKeySigner::random();
        let halts = |lists_down| World {
            reg: [(BASE, (C_DENY, 0, 0, now() + 3_600))].into(),
            lists: [(DEX.into_word(), 3)].into(),
            lists_down,
            ..Default::default()
        };
        let open = World {
            reg: [(BASE, (C_DENY, 0, 0, 0))].into(),
            lists_down: true,
            ..Default::default()
        };
        let ((zero, world), (one, _)) = (fake_chain(open).await, fake_chain(halts(false)).await);
        let (v, _) = regulated_venue(World::default(), 0, 0, 0, vec![]).await;
        let v = Venue {
            chain: chain_on(vec![zero, one.clone()]),
            ..v
        };
        let e = v.load_regulated(vec![BASE]).await.unwrap_err();
        assert!(format!("{e:#}").starts_with("FAILOVER_ANSWER"), "{e:#}");
        assert_eq!(v.halted(BASE, now()), None, "the load");
        let e = take(&v, &t, 30, 10, 1).await;
        assert!(
            matches!(e, Err(VenueError::Unavailable(_))),
            "{:?}",
            e.err()
        );
        assert_eq!(v.halted(BASE, now()), None, "the intake");
        world.lock().unwrap().lists_down = false;
        v.load_regulated(vec![BASE]).await.unwrap();
        assert_eq!(v.halted(BASE, now()), None, "the first endpoint admits it");
        // control
        let v = Venue {
            chain: chain_on(vec![one]),
            ..v
        };
        let e = take(&v, &t, 30, 10, 2).await;
        assert!(
            matches!(&e, Err(VenueError::Bad(m)) if m.starts_with("PAUSED")),
            "{:?}",
            e.err()
        );
        assert!(
            v.halted(BASE, now()).is_some_and(|u| u != u64::MAX),
            "its pause"
        );
        v.load_regulated(vec![BASE]).await.unwrap();
        assert_eq!(v.halted(BASE, now()), Some(u64::MAX), "its list halt");
    }

    /// NODE-GW-0005: a chain with a venue announces the `dex` route, the DEX, its markets, the relayer an order binds and the limits
    /// the intake applies, its two fee rates included, as the sample's second chain; while an admission or a round holds the book too, and
    /// with a market opened after the start.
    #[tokio::test]
    async fn a_venue_is_announced() {
        use tower::ServiceExt;
        let sample: Value =
            serde_json::from_str(include_str!("../../tests/vectors/gateway_announce.json"))
                .unwrap();
        let (v, _) = venue(World::default(), vec![]).await;
        let (chain, relayer) = (v.chain.clone(), v.relayer());
        let cfg = crate::config::ChainCfg {
            evm_chain_number: 31338,
            rpc_urls: vec!["http://127.0.0.1:9".into()],
            ..Default::default()
        };
        let rows = crate::external_pull::tests::Rows::new("evm:31338").await;
        let v = Arc::new(v);
        let gw = crate::gateway::GwChain {
            chain,
            queue: rows.queue.clone(),
            tokens: Default::default(),
            dex: Some(v.clone()),
            breaker: None,
            fee_recipient: None,
            guard: Arc::new(crate::guard::Guard::new(&cfg, Default::default()).unwrap()),
        };
        let app = crate::gateway::router(crate::gateway::AppState {
            chains: Arc::new([(31338, gw)].into_iter().collect()),
            ..Default::default()
        });
        let ask = || async {
            let req = axum::http::Request::builder().uri("/v1/gateway");
            let req = req.body(axum::body::Body::empty()).unwrap();
            let r = app.clone().oneshot(req).await.unwrap();
            let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
            serde_json::from_slice::<Value>(&b).unwrap()["chains"].clone()
        };
        let mut want = sample["chains"][1].clone();
        assert_eq!(want["dex"]["relayer"], json!(relayer));
        let mut book = v.book.lock().await;
        let fees = MarketCfg {
            id: 2,
            quote: Address::repeat_byte(0x77),
            maker_fee_ppm: 1_000,
            taker_fee_ppm: 2_000,
            ..market()
        };
        let all = want["dex"]["markets"].take();
        want["dex"]["markets"] = json!([all[0]]);
        assert_eq!(ask().await, json!([want]), "the book is held");
        v.open_markets(&mut book, Book::new(vec![fees]));
        want["dex"]["markets"] = all;
        assert_eq!(ask().await, json!([want]), "a market opened later");
    }
}
