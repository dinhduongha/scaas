// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Balances and tokens (spec §5.4; CLI-SDK-0015, CLI-TUI-0005, CLI-TUI-0008 (8)): one account's balances on one chain at one block
//! (`wallet balances`) beside the chain's tokens (`wallet tokens`, the factory's index too where the chain profile has one). Amounts
//! are the SDK's decimal strings of the smallest unit; the decimal point is placed on the string ([`decimal`]), never by
//! arithmetic, so no amount is parsed or bounded. A token is `unlisted` unless `wallet tokens` says it is on the chain profile's
//! reviewed list (fail closed); its symbol and name are drawn through the name filter. Each row keeps its token's address as
//! its id. UNAUDITED.

use crate::ui::text::{inert_name, inert_value, Inert};
use scaas_sdk::wallet::{Balances, TokenInfo};

type R<T> = Result<T, &'static str>;

/// `amount` (decimal digits of the smallest unit) with the point `decimals` digits from the right, by moving characters: no
/// number is parsed. Anything other than ASCII digits is left as it is (and drawn through the value filter).
pub fn decimal(amount: &str, decimals: u8) -> String {
    let d = usize::from(decimals);
    if d == 0 || amount.is_empty() || !amount.bytes().all(|b| b.is_ascii_digit()) {
        return amount.to_string();
    }
    let padded = format!("{amount:0>w$}", w = d + 1);
    let (int, frac) = padded.split_at(padded.len() - d);
    format!("{int}.{frac}")
}

/// One token as the balances view draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRow {
    /// the token's address as the SDK gives it: the row's id
    pub address: String,
    pub unlisted: bool,
    pub symbol: Inert,
    pub name: Inert,
    /// the amount with its decimals and the smallest unit's digits; `None`: not read (an index token the balances leave
    /// out) or unknown
    pub amount: Option<Inert>,
    /// the SDK's reason when the amount is unknown (never a false 0)
    pub unknown: Option<Inert>,
    /// the address, whole
    pub address_text: Inert,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    Reading,
    /// a read failed: the SDK's code
    Failed(&'static str),
    Ready {
        block: u64,
        /// the native balance in the smallest unit (`None` for a derived UA)
        native: Option<Inert>,
        rows: Vec<TokenRow>,
    },
}

/// The balances view of one account row on one chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bal {
    /// the account row's id and seed
    pub account: String,
    pub seed: String,
    /// the id the SDK reads (`AccountInfo::id_text`)
    pub id_text: String,
    pub chain: String,
    pub tokens: Option<R<Vec<TokenInfo>>>,
    pub balances: Option<R<Balances>>,
    pub state: State,
    /// the first document line the last completed frame drew
    pub top: usize,
}

impl Bal {
    pub fn new(account: &str, seed: &str, id_text: &str, chain: &str) -> Bal {
        Bal {
            account: account.into(),
            seed: seed.into(),
            id_text: id_text.into(),
            chain: chain.into(),
            tokens: None,
            balances: None,
            state: State::Reading,
            top: 0,
        }
    }

    /// Whether an event about `account` (an id as the SDK names it) on `chain` touches this view.
    pub fn about(&self, account: &str, chain: &str) -> bool {
        self.id_text.eq_ignore_ascii_case(account) && self.chain == chain
    }

    pub fn set_tokens(&mut self, r: R<Vec<TokenInfo>>) {
        self.tokens = Some(r);
        self.build();
    }

    pub fn set_balances(&mut self, r: R<Balances>) {
        self.balances = Some(r);
        self.build();
    }

    fn build(&mut self) {
        self.state = match (&self.tokens, &self.balances) {
            (Some(Err(c)), _) | (_, Some(Err(c))) => State::Failed(c),
            (Some(Ok(t)), Some(Ok(b))) => rows(t, b),
            _ => State::Reading,
        };
    }
}

/// The rows: every balance the SDK read, then the index's tokens it left out; marks and names from `wallet tokens`.
fn rows(tokens: &[TokenInfo], b: &Balances) -> State {
    let info = |a: &str| tokens.iter().find(|t| t.address.eq_ignore_ascii_case(a));
    let label = |t: &TokenInfo| {
        let shown = if t.symbol.is_empty() {
            &t.display
        } else {
            &t.symbol
        };
        (inert_name(shown), inert_name(&t.name))
    };
    let mut out = vec![];
    for tb in &b.tokens {
        let (symbol, name, unlisted) = match info(&tb.address) {
            Some(t) => {
                let (s, n) = label(t);
                (s, n, !t.listed)
            }
            None => (inert_name(&tb.display), inert_name(""), true),
        };
        let amount = tb.unknown.is_none().then(|| {
            inert_value(&format!(
                "{}  ({} smallest units)",
                decimal(&tb.amount, tb.decimals),
                tb.amount
            ))
        });
        out.push(TokenRow {
            address: tb.address.clone(),
            unlisted,
            symbol,
            name,
            amount,
            unknown: tb.unknown.as_deref().map(inert_name),
            address_text: inert_value(&tb.address),
        });
    }
    for t in tokens {
        if out
            .iter()
            .any(|r| r.address.eq_ignore_ascii_case(&t.address))
        {
            continue;
        }
        let (symbol, name) = label(t);
        out.push(TokenRow {
            address: t.address.clone(),
            unlisted: !t.listed,
            symbol,
            name,
            amount: None,
            unknown: None,
            address_text: inert_value(&t.address),
        });
    }
    State::Ready {
        block: b.block,
        native: b.native.as_deref().map(inert_value),
        rows: out,
    }
}
