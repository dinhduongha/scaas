// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The DEX (plan T9; spec §5.7; CLI-TUI-0002, CLI-TUI-0005, CLI-TUI-0008 (8)): a view of an account row (opened from its
//! operations list) holding the venue's reads through the SDK (`dex.markets`, `depth`, `trades`, `ticker`, `orders`: the
//! gateway list, failed over by the SDK), each answer the gateway's JSON drawn as `path: value` lines through the inert
//! filters, never trusted; the markets' pairs with each token's address whole and its mark (`listed` only on the chain profile's
//! list as `wallet tokens` gives it, else `unlisted`: fail closed). Its operations: the trade order (the SDK's
//! `prepare_trade_order`, reviewed under the gate with `minFill` as signed and no quote: the venue places it), the cancel of
//! one order and the wrap order and its cancel (operations of spec §13: quote, submit, an activity row). The SDK's
//! `cancel_all` signs with no review, and a liquidity order is not placed by the SDK: neither is offered (decisions §42,
//! controller call of plan T9). A DEX off the chain profile's list is the SDK's `DexNotListed`, drawn by code. UNAUDITED.

use super::ops::Op;
use super::review::Shown;
use super::seeds::Form;
use super::send;
use crate::ui::text::{inert_name, inert_value, Inert};
use scaas_sdk::op::CANCELS_ORDER;
use serde_json::Value;

/// The review's entry of a trade order (no `mtx*` entry: the venue places it, `POST /v1/dex/orders`).
pub const ORDER_ENTRY: &str = "dex order (placed at the venue)";

/// The view's note under its title.
pub const NOTE: &str = "The venue's answers as a gateway gave them (filtered, not trusted); an order's life is the venue's.";

/// The words of a pair token's mark.
pub const LISTED: &str = "listed";
pub const UNLISTED: &str = "unlisted";

/// At most this many lines of one answer are drawn (the rest counted).
pub const LINES_MAX: usize = 200;

/// At most this many markets, and this many open orders, are listed (the rest counted): the view is built again each frame.
pub const ROWS_MAX: usize = 1024;

/// A read of the venue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Read {
    Markets,
    Ticker,
    Depth,
    Trades,
    Orders,
}

impl Read {
    /// The CLI-style name of its command.
    pub fn cli(self) -> &'static str {
        match self {
            Read::Markets => "dex markets",
            Read::Ticker => "dex ticker",
            Read::Depth => "dex depth",
            Read::Trades => "dex trades",
            Read::Orders => "dex orders",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Read::Markets => "Markets",
            Read::Ticker => "Ticker",
            Read::Depth => "Depth",
            Read::Trades => "Recent trades",
            Read::Orders => "Your open orders",
        }
    }
}

/// An answer the view cannot read: a failed read, never an empty one.
const NOT_JSON: &str = "the venue's answer is not JSON";

/// A market's pair as the markets answer named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub id: i64,
    pub base: String,
    pub quote: String,
}

type R<T> = Result<T, &'static str>;

/// One answer: its lines (path, value), filtered once, or the SDK's code; `None` while it is read.
pub type Lines = Option<R<Vec<(Inert, Inert)>>>;

/// The DEX view of the account row `id` (seed `seed`, id text `maker`) on `chain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dex {
    pub id: String,
    pub seed: String,
    pub maker: String,
    pub chain: String,
    pub markets: Lines,
    /// the DEX the markets answer named, and its pairs
    pub dex: Option<String>,
    pub pairs: Vec<Pair>,
    /// the selected market's reads (ticker, depth, trades) and the market they are of
    pub market: Option<i64>,
    pub ticker: Lines,
    pub depth: Lines,
    pub trades: Lines,
    pub orders: Lines,
    /// the open orders as objects (a cancel form takes its terms from the selected one)
    pub open: Vec<Value>,
    /// the markets and the orders the answers named past [`ROWS_MAX`]
    pub more: (usize, usize),
    /// the chain profile's listed tokens (`wallet tokens`), lower case; `None` until read: every token unlisted
    pub listed: Option<Vec<String>>,
    /// the selected row: a market (below `pairs.len()`) or an open order
    pub sel: usize,
    /// what the last placement said (the order hash, or a code)
    pub note: Option<Inert>,
    pub top: usize,
    /// the view follows the selection (a move); a page key moves the view alone
    pub follow: bool,
}

impl Dex {
    pub fn new(id: &str, seed: &str, maker: &str, chain: &str) -> Dex {
        Dex {
            id: id.into(),
            seed: seed.into(),
            maker: maker.into(),
            chain: chain.into(),
            markets: None,
            dex: None,
            pairs: vec![],
            market: None,
            ticker: None,
            depth: None,
            trades: None,
            orders: None,
            open: vec![],
            more: (0, 0),
            listed: None,
            sel: 0,
            note: None,
            top: 0,
            follow: true,
        }
    }

    /// A pair token's mark: `listed` only when the chain profile's list holds it.
    pub fn mark(&self, token: &str) -> &'static str {
        let listed = self
            .listed
            .as_ref()
            .is_some_and(|l| l.iter().any(|a| a.eq_ignore_ascii_case(token)));
        if listed {
            LISTED
        } else {
            UNLISTED
        }
    }

    /// The selectable rows: the markets, then the open orders.
    pub fn rows(&self) -> usize {
        self.pairs.len() + self.open.len()
    }

    /// The market selected, if a market row is.
    pub fn pair(&self) -> Option<&Pair> {
        self.pairs.get(self.sel)
    }

    /// The open order selected, if an order row is.
    pub fn order(&self) -> Option<&Value> {
        self.open.get(self.sel.checked_sub(self.pairs.len())?)
    }

    /// The selected row by its key: a market's id, an order's hash. An order the venue gives no hash of its own has none, so no
    /// cancel is opened on it.
    pub fn key(&self) -> Option<String> {
        if let Some(p) = self.pair() {
            return Some(format!("market {}", p.id));
        }
        let i = self.sel.checked_sub(self.pairs.len())?;
        order_keys(&self.open).into_iter().nth(i).flatten()
    }

    pub fn step(&mut self, by: isize) {
        self.follow = true;
        let last = self.rows().saturating_sub(1);
        self.sel = self.sel.saturating_add_signed(by).min(last);
    }

    /// An answer of `read` (for `market`, the selected market's reads).
    pub fn set(&mut self, read: Read, market: Option<i64>, r: R<String>) {
        if matches!(read, Read::Ticker | Read::Depth | Read::Trades) && market != self.market {
            return;
        }
        let was = self.key();
        let parsed = r.and_then(|t| serde_json::from_str::<Value>(&t).map_err(|_| NOT_JSON));
        if read == Read::Markets {
            if let Ok(v) = &parsed {
                self.dex = v.get("dex").and_then(Value::as_str).map(str::to_string);
                self.pairs = pairs(v);
                self.more.0 = cap(&mut self.pairs);
            }
        }
        if read == Read::Orders {
            self.open = parsed
                .as_ref()
                .ok()
                .and_then(|v| v.get("orders"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            self.more.1 = cap(&mut self.open);
        }
        // the selection stays on the same market or order
        let keys = self.pairs.iter().map(|p| Some(format!("market {}", p.id)));
        self.sel = keys
            .chain(order_keys(&self.open))
            .position(|k| k.is_some() && k == was)
            .unwrap_or(self.sel)
            .min(self.rows().saturating_sub(1));
        let lines = Some(parsed.map(|v| lines(&v)));
        match read {
            Read::Markets => self.markets = lines,
            Read::Ticker => self.ticker = lines,
            Read::Depth => self.depth = lines,
            Read::Trades => self.trades = lines,
            Read::Orders => self.orders = lines,
        }
    }

    /// The form of a DEX operation, its fields taken from the view where it has them: a trade order's tokens and DEX from
    /// the selected market, a cancel's terms from the selected open order (by the venue's names), `from` the row's id. Every
    /// value stays editable and is shown on the review as the SDK prepared it; a listed order's cancel has its review only with
    /// terms of that order's hash ([`closes`]).
    pub fn fill(&self, op: Op, f: &mut Form) {
        if let Some(p) = self.pair().filter(|_| op == Op::DexTrade) {
            send::set(f, SELL, &p.base);
            send::set(f, RECEIVE, &p.quote);
            if let Some(d) = &self.dex {
                send::set(f, DEX, d);
            }
        }
        if matches!(op, Op::DexCancel | Op::DexCancelWrap) {
            send::set(f, FROM, &self.maker);
            // the venue lists trade orders only: a wrap order's cancel takes no term of one
            if let Some(o) = self.order().filter(|_| op == Op::DexCancel) {
                for (field, key) in TERMS {
                    if let Some(v) = find(o, key) {
                        send::set(f, field, &v);
                    }
                }
            }
        }
    }
}

/// `v` cut to [`ROWS_MAX`]; how many were cut.
fn cap<T>(v: &mut Vec<T>) -> usize {
    let more = v.len().saturating_sub(ROWS_MAX);
    v.truncate(ROWS_MAX);
    more
}

/// The 32 bytes of a hash, written in either case.
fn word(s: &str) -> Option<[u8; 32]> {
    let s = s.strip_prefix("0x")?;
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut w = [0; 32];
    for (i, b) in w.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(w)
}

fn hash_of(o: &Value) -> Option<[u8; 32]> {
    word(o.get("order_hash")?.as_str()?)
}

/// Each order's key: its hash; none when that is missing, no 32 bytes, or another order's too.
fn order_keys(all: &[Value]) -> Vec<Option<String>> {
    let hashes: Vec<_> = all.iter().map(hash_of).collect();
    let mut times = std::collections::HashMap::new();
    for h in hashes.iter().flatten() {
        *times.entry(*h).or_insert(0) += 1;
    }
    let key = |h: [u8; 32]| {
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        (times.get(&h) == Some(&1)).then(|| format!("order 0x{hex}"))
    };
    hashes.iter().map(|h| h.and_then(key)).collect()
}

/// Whether the cancel prepared as `shown` closes the order listed under `key` ([`Dex::key`]): the SDK's hash of its terms is the
/// listed one. A market's row names no order.
pub fn closes(key: &str, shown: &Shown) -> bool {
    let Some(listed) = key.strip_prefix("order ") else {
        return true;
    };
    let closed = shown.fields.iter().find(|f| f.name == CANCELS_ORDER);
    closed.is_some_and(|f| word(listed).is_some_and(|h| word(&f.value) == Some(h)))
}

/// The pairs of a markets answer (`{dex, markets: [{id, base, quote, ...}]}`); a market without them is drawn, not listed.
fn pairs(v: &Value) -> Vec<Pair> {
    v.get("markets")
        .and_then(Value::as_array)
        .map(|ms| {
            ms.iter()
                .filter_map(|m| {
                    Some(Pair {
                        id: m.get("id")?.as_i64()?,
                        base: m.get("base")?.as_str()?.to_string(),
                        quote: m.get("quote")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A JSON value's leaves as `(path, value)` lines, each through the filters (the path a name's, the value a value's).
pub fn lines(v: &Value) -> Vec<(Inert, Inert)> {
    let mut out = vec![];
    leaves("", v, &mut out);
    out.into_iter()
        .map(|(k, v)| (inert_name(&k), inert_value(&v)))
        .collect()
}

fn leaves(path: &str, v: &Value, out: &mut Vec<(String, String)>) {
    let at = |k: &str| {
        if path.is_empty() {
            k.to_string()
        } else {
            format!("{path}.{k}")
        }
    };
    match v {
        Value::Object(m) => m.iter().for_each(|(k, x)| leaves(&at(k), x, out)),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, x)| leaves(&format!("{path}[{i}]"), x, out)),
        Value::String(s) => out.push((path.into(), s.clone())),
        x => out.push((path.into(), x.to_string())),
    }
}

/// The first value named `key` in `v` or its nested objects (an order's terms may sit under `order`).
fn find(v: &Value, key: &str) -> Option<String> {
    let m = v.as_object()?;
    if let Some(x) = m.get(key) {
        return Some(match x {
            Value::String(s) => s.clone(),
            x => x.to_string(),
        });
    }
    m.values().find_map(|x| find(x, key))
}

// the forms' fields
pub const SELL: &str = "sell token";
pub const DEX: &str = "dex";
pub const RECEIVE: &str = "receive token";
pub const AMOUNT: &str = "amount";
pub const RECEIVE_AMOUNT: &str = "receive amount";
pub const MIN_FILL: &str = "min fill";
pub const FEE: &str = "fee";
pub const RELAYER: &str = "relayer";
pub const DESTINATION: &str = "destination";
pub const FLAGS: &str = "flags";
pub const BATCH: &str = "order lane";
pub const NONCE: &str = "nonce";
pub const VALID: &str = "valid until";
pub const FROM: &str = "from";
pub const TOKEN: &str = "token";
pub const WRAPPED: &str = "wrapped token";
pub const MIN_MINTED: &str = "min minted";

/// A cancel's fields and the venue's names of them (the sell token beside the signed order, in the node's own spelling).
const TERMS: [(&str, &str); 14] = [
    (SELL, "sell_token"),
    (FROM, "from"),
    (RECEIVE, "receiveToken"),
    (AMOUNT, "amount"),
    (RECEIVE_AMOUNT, "receiveAmount"),
    (MIN_FILL, "minFill"),
    (FEE, "fee"),
    (RELAYER, "relayer"),
    (DEX, "dex"),
    (DESTINATION, "destination"),
    (FLAGS, "flags"),
    (BATCH, "batch"),
    (NONCE, "nonce"),
    (VALID, "validUntil"),
];

/// The DEX's operations, in the order its list shows them.
pub const OPS: [Op; 4] = [
    Op::DexTrade,
    Op::DexCancel,
    Op::DexWrapOrder,
    Op::DexCancelWrap,
];

/// The entry rows the DEX's operations prepare (review_complete_both_ways holds them to the SDK's entry list); the trade
/// order is no entry row (the venue places it). The cancel of one order is `CancelUAOrder` for a 32-byte `from`,
/// `CancelDexOrder` for an address one (the SDK's choice).
pub fn offered_rows() -> Vec<(&'static str, &'static str)> {
    vec![
        ("CancelUAOrder", "mtxCancelOrder"),
        ("CancelDexOrder", "mtxCancelOrders"),
        ("UAWrapOrder", "mtxWrapOrder"),
        ("CancelUAWrapOrder", "mtxCancelOrder"),
    ]
}

/// The trade order's fields (`TradeOrder`'s; `destination` and `nonce` may stay empty: the signer, the lane's floor).
pub const TRADE: [&str; 13] = [
    SELL,
    DEX,
    RECEIVE,
    AMOUNT,
    RECEIVE_AMOUNT,
    MIN_FILL,
    FEE,
    RELAYER,
    DESTINATION,
    FLAGS,
    BATCH,
    NONCE,
    VALID,
];
/// The cancel of one order: its sell token and its terms as signed.
pub const CANCEL: [&str; 14] = [
    SELL,
    FROM,
    RECEIVE,
    AMOUNT,
    RECEIVE_AMOUNT,
    MIN_FILL,
    FEE,
    RELAYER,
    DEX,
    DESTINATION,
    FLAGS,
    BATCH,
    NONCE,
    VALID,
];
/// The wrap order's fields (`WrapOrder`'s).
pub const WRAP: [&str; 13] = [
    TOKEN,
    WRAPPED,
    AMOUNT,
    send::FEE_ON_TOP,
    MIN_MINTED,
    MIN_FILL,
    FEE,
    RELAYER,
    DESTINATION,
    FLAGS,
    BATCH,
    NONCE,
    VALID,
];
/// The cancel of one wrap order: its underlying and its terms as signed.
pub const CANCEL_WRAP: [&str; 13] = [
    TOKEN,
    FROM,
    WRAPPED,
    AMOUNT,
    MIN_MINTED,
    MIN_FILL,
    FEE,
    RELAYER,
    DESTINATION,
    FLAGS,
    BATCH,
    NONCE,
    VALID,
];

/// A whole number field (`flags`, `valid until`).
pub const WHOLE: &str = "flags (0 to 255) and valid until (unix seconds) are whole numbers";

/// The request of a DEX operation's form, as typed; `None`: not one of this module's.
pub fn request(
    op: Op,
    f: &Form,
    ctx: &send::Ctx,
) -> Option<Result<(send::Req, scaas_sdk::op::SubmitPath), &'static str>> {
    use scaas_sdk::dex as d;
    use send::{needed as s, optional as o, Req};
    let (signer, chain) = (ctx.signer.clone(), ctx.chain.clone());
    let n = |name: &str| -> Result<u64, &'static str> { s(f, name)?.parse().map_err(|_| WHOLE) };
    let flags = || -> Result<u8, &'static str> { s(f, FLAGS)?.parse().map_err(|_| WHOLE) };
    if !OPS.contains(&op) {
        return None;
    }
    let r = (|| -> Result<Req, &'static str> {
        Ok(match op {
            Op::DexTrade => Req::Trade(d::TradeOrder {
                signer,
                chain,
                sell_token: s(f, SELL)?,
                dex: s(f, DEX)?,
                receive_token: s(f, RECEIVE)?,
                amount: s(f, AMOUNT)?,
                receive_amount: s(f, RECEIVE_AMOUNT)?,
                min_fill: s(f, MIN_FILL)?,
                fee: s(f, FEE)?,
                relayer: s(f, RELAYER)?,
                destination: o(f, DESTINATION),
                flags: flags()?,
                batch: s(f, BATCH)?,
                nonce: o(f, NONCE),
                valid_until: n(VALID)?,
            }),
            Op::DexCancel => Req::CancelOrder(d::CancelOrder {
                signer,
                chain,
                sell_token: s(f, SELL)?,
                order: d::OrderTerms {
                    from: s(f, FROM)?,
                    receive_token: s(f, RECEIVE)?,
                    amount: s(f, AMOUNT)?,
                    receive_amount: s(f, RECEIVE_AMOUNT)?,
                    min_fill: s(f, MIN_FILL)?,
                    fee: s(f, FEE)?,
                    relayer: s(f, RELAYER)?,
                    dex: s(f, DEX)?,
                    destination: s(f, DESTINATION)?,
                    flags: flags()?,
                    batch: s(f, BATCH)?,
                    nonce: s(f, NONCE)?,
                    valid_until: s(f, VALID)?,
                },
            }),
            Op::DexWrapOrder => Req::WrapOrder(d::WrapOrder {
                signer,
                chain,
                token: s(f, TOKEN)?,
                wrapped_token: s(f, WRAPPED)?,
                amount: s(f, AMOUNT)?,
                min_minted: s(f, MIN_MINTED)?,
                min_fill: s(f, MIN_FILL)?,
                fee: s(f, FEE)?,
                relayer: s(f, RELAYER)?,
                destination: o(f, DESTINATION),
                flags: flags()?,
                batch: s(f, BATCH)?,
                nonce: o(f, NONCE),
                valid_until: n(VALID)?,
                underlying_fee_on_top: send::yes_no(f, send::FEE_ON_TOP)?,
            }),
            Op::DexCancelWrap => Req::CancelWrap(d::CancelWrapOrder {
                signer,
                chain,
                token: s(f, TOKEN)?,
                order: d::WrapOrderTerms {
                    from: s(f, FROM)?,
                    wrapped_token: s(f, WRAPPED)?,
                    amount: s(f, AMOUNT)?,
                    min_minted: s(f, MIN_MINTED)?,
                    min_fill: s(f, MIN_FILL)?,
                    fee: s(f, FEE)?,
                    relayer: s(f, RELAYER)?,
                    destination: s(f, DESTINATION)?,
                    flags: flags()?,
                    batch: s(f, BATCH)?,
                    nonce: s(f, NONCE)?,
                    valid_until: s(f, VALID)?,
                },
            }),
            _ => return Err(send::EMPTY),
        })
    })();
    Some(r.map(|req| (req, scaas_sdk::op::SubmitPath::Auto { payer: None })))
}
