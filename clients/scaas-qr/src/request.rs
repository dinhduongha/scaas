// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A `pay-request` by its named fields (§3.2, §4.4), to and from its info map. The same checks run on export and on import, and
//! nothing here knows a token: whether a path, a tax field or a pool family is the token's own is the SDK's to say.
use crate::cbor::{Fields, Value};
use crate::QrError;
use sha3::{Digest, Keccak256};

const ADDRESS: usize = 128;
const TEXT: usize = 64;
const BODY: usize = 1_024;
const TOKENS: usize = 16;
/// A payment KEM key: scheme 1, `ek`, X25519.
const KEM_PK: usize = 1_601;
const PPM: u64 = 1_000_000;
const U256_MAX: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";
/// The payee-fee settlement's names, which no form carries.
const PAYEE_FEE: [&str; 3] = ["fee_paid_by_payee", "payee_fee_amount", "payee_fee"];

type Word = [u8; 32];

/// The chain pair (NET-ALL-0025): `chain_id` exactly where the chain's family has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainPair {
    pub chain_uid: Word,
    pub chain_id: Option<u64>,
}

/// How the payer pays. Never inferred from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payment {
    Public,
    AmountHidden,
    Anonymous,
}

impl Payment {
    pub fn name(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::AmountHidden => "amount-hidden",
            Self::Anonymous => "anonymous",
        }
    }
}

/// Which token and amount a public payment may use.
#[derive(Clone, PartialEq, Eq)]
pub enum TokenPolicy {
    /// the request's own `token` and `amount`; every other path is this one
    Exact,
    /// one of these rows, 1 to 16 with distinct tokens; the request then has no `token` or `amount` of its own
    Listed(Vec<TokenAmount>),
    /// any token and amount, the request's own a suggestion
    Free,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TokenAmount {
    pub token: String,
    pub amount: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Meta {
    pub salt: Word,
    pub pay_no: Word,
    pub save: bool,
    /// 0 none, 1 a note, 2 a structured reference
    pub schema: u8,
    pub body: Vec<u8>,
}

/// The one-time address data of an anonymous request.
#[derive(Clone, PartialEq, Eq)]
pub struct Pool {
    /// 1 Zether, 2 PQZ
    pub family: u8,
    pub kem_version: u64,
    pub kem_pk_hash: Word,
    pub kem_pk: Vec<u8>,
    pub k: u32,
    pub a_k: Vec<u8>,
    /// PQZ alone: a hidden payout to an account is offered
    pub bundle: Option<Bundle>,
}

/// The payout keys' record; the keys themselves are [`crate::PayoutKeys`].
#[derive(Clone, PartialEq, Eq)]
pub struct Bundle {
    /// 1 `registry`, 2 `offchain-shared`, 3 `offchain-token`
    pub scope: u8,
    pub version: u64,
    pub pqz_key_hash: Word,
    /// on the two off-chain scopes alone, zero where the record has no opening key
    pub open_kem_hash: Option<Word>,
}

impl Bundle {
    pub(crate) fn opens(&self) -> bool {
        self.open_kem_hash.is_some_and(|h| h != [0; 32])
    }
}

/// A payment request. An absent field is `None`, never a zero; amounts are decimal digits in the token's public base units.
#[derive(Clone, PartialEq, Eq)]
pub struct PayRequest {
    pub chain: ChainPair,
    pub payment: Payment,
    /// the payee
    pub to: Word,
    pub token: Option<String>,
    pub amount: Option<String>,
    /// the only id that may pay it
    pub payer: Option<Word>,
    pub token_policy: TokenPolicy,
    /// the tax of a taxed confidential payment's invoice, as a rate or as an amount
    pub tax_rate_ppm: Option<u32>,
    pub tax_amount: Option<String>,
    pub meta: Option<Meta>,
    /// unix seconds
    pub valid_until: Option<u64>,
    /// the relayer the payee suggests; it binds nothing
    pub relayer: Option<String>,
    pub pool: Option<Pool>,
}

crate::name_only!(TokenPolicy, TokenAmount, Meta, Pool, Bundle, PayRequest);

pub(crate) fn keccak(parts: &[&[u8]]) -> Word {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// A `u256` as digits: no sign, no leading zero.
fn amount(s: &str) -> Result<(), QrError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QrError::Malformed);
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(QrError::NotCanonical);
    }
    if s.len() > U256_MAX.len() {
        return Err(QrError::TooLarge);
    }
    if (s.len(), s) > (U256_MAX.len(), U256_MAX) {
        return Err(QrError::Malformed);
    }
    Ok(())
}

/// An address in its family's canonical text: `0x` and lower-case hex, 40 digits where the chain has a chain id, else 40, 64 or a
/// Move type's `0x..::..`; any other text as it stands.
fn address(s: &str, chain: &ChainPair) -> Result<(), QrError> {
    if s.is_empty() || s.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return Err(QrError::Malformed);
    }
    if s.len() > ADDRESS {
        return Err(QrError::TooLarge);
    }
    let Some(hex) = s.strip_prefix("0x") else {
        return match (chain.chain_id, s.starts_with("0X")) {
            (None, false) => Ok(()),
            (_, true) => Err(QrError::NotCanonical),
            (Some(_), false) => Err(QrError::Malformed),
        };
    };
    let (digits, typed) = match hex.split_once("::") {
        Some((d, _)) if chain.chain_id.is_none() => (d, true),
        _ => (hex, false),
    };
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(QrError::Malformed);
    }
    if digits.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(QrError::NotCanonical);
    }
    let long = match (chain.chain_id, typed) {
        (Some(_), _) => digits.len() == 40,
        (None, false) => digits.len() == 40 || digits.len() == 64,
        (None, true) => (1..=64).contains(&digits.len()),
    };
    long.then_some(()).ok_or(QrError::Malformed)
}

/// Whether an address is the zero one of a hex family. ponytail: the zero text of a family without hex addresses is not known here,
/// add it with that family's rows.
fn zero(s: &str) -> bool {
    s.strip_prefix("0x")
        .is_some_and(|h| h.bytes().all(|b| b == b'0'))
}

impl Meta {
    fn check(&self, payment: Payment) -> Result<(), QrError> {
        if self.schema > 2 {
            return Err(QrError::SchemaRefused);
        }
        if self.body.len() > BODY {
            return Err(QrError::TooLarge);
        }
        if (self.schema == 0) != self.body.is_empty() {
            return Err(QrError::Malformed);
        }
        // a taxed invoice's reference: the digest fills an absent one with zeros
        let bare = !self.save && self.schema == 0 && self.salt != [0; 32];
        match payment == Payment::Public || bare {
            true => Ok(()),
            false => Err(QrError::Malformed),
        }
    }
}

impl Pool {
    fn check(&self) -> Result<(), QrError> {
        let words = match self.family {
            1 => 32,
            2 => 64,
            _ => return Err(QrError::Malformed),
        };
        let keyed = self.kem_pk.len() == KEM_PK
            && self.kem_pk.first() == Some(&1)
            && keccak(&[&self.kem_pk]) == self.kem_pk_hash;
        if !keyed || self.a_k.len() != words || self.k == 0 {
            return Err(QrError::Malformed);
        }
        match &self.bundle {
            None => Ok(()),
            Some(_) if self.family != 2 => Err(QrError::FieldUnknown),
            Some(b) => match (b.scope, b.open_kem_hash) {
                (1, None) | (2 | 3, Some(_)) => Ok(()),
                (1, Some(_)) => Err(QrError::FieldUnknown),
                _ => Err(QrError::Malformed),
            },
        }
    }
}

impl PayRequest {
    /// Whether the fields are a request's own (§3.2, §4.4).
    pub fn check(&self) -> Result<(), QrError> {
        let public = self.payment == Payment::Public;
        let hidden = self.payment == Payment::AmountHidden;
        // a field of another path, by presence
        let foreign = (!public
            && (self.relayer.is_some() || self.token_policy != TokenPolicy::Exact))
            || (!hidden && (self.tax_rate_ppm.is_some() || self.tax_amount.is_some()))
            || (self.payment == Payment::Anonymous
                && (self.meta.is_some() || self.valid_until.is_some()))
            || (self.payment != Payment::Anonymous && self.pool.is_some());
        if foreign {
            return Err(QrError::FieldUnknown);
        }
        let amounts = [&self.amount, &self.tax_amount];
        for a in amounts.into_iter().flatten() {
            amount(a)?;
        }
        match &self.token_policy {
            TokenPolicy::Listed(rows) => {
                if self.token.is_some() || self.amount.is_some() {
                    return Err(QrError::FieldUnknown);
                }
                if rows.is_empty() || rows.len() > TOKENS {
                    return Err(QrError::Malformed);
                }
                for (i, r) in rows.iter().enumerate() {
                    address(&r.token, &self.chain)?;
                    amount(&r.amount)?;
                    if rows.iter().take(i).any(|x| x.token == r.token) {
                        return Err(QrError::Malformed);
                    }
                }
            }
            policy => {
                address(self.token.as_deref().unwrap_or(""), &self.chain)?;
                if public && *policy == TokenPolicy::Exact && self.amount.is_none() {
                    return Err(QrError::Malformed);
                }
            }
        }
        if self.payer == Some([0; 32]) {
            return Err(QrError::NotCanonical);
        }
        if let Some(r) = &self.relayer {
            address(r, &self.chain)?;
            if zero(r) {
                return Err(QrError::NotCanonical);
            }
        }
        let taxed = match (self.tax_rate_ppm, &self.tax_amount) {
            (Some(_), Some(_)) => false,
            (Some(r), None) => u64::from(r) <= PPM,
            (None, Some(_)) => self.amount.is_some(),
            (None, None) => true,
        };
        if !taxed || (public && (self.meta.is_none() || self.valid_until.is_none())) {
            return Err(QrError::Malformed);
        }
        if hidden && self.valid_until == Some(0) {
            return Err(QrError::Malformed);
        }
        if let Some(m) = &self.meta {
            m.check(self.payment)?;
        }
        match (&self.pool, self.payment) {
            (Some(p), _) => p.check(),
            (None, Payment::Anonymous) => Err(QrError::Malformed),
            (None, _) => Ok(()),
        }
    }

    /// The info map's fields, `sigs` and `bulk` apart, of a request that passes [`Self::check`].
    pub(crate) fn fields(&self) -> Vec<(String, Value)> {
        let word = |w: Word| Value::Bytes(w.to_vec());
        let text = |t: &str| Value::Text(t.into());
        let mut m: Vec<(&str, Option<Value>)> = vec![
            ("kind", Some(text("pay-request"))),
            ("payment", Some(text(self.payment.name()))),
            ("chain_uid", Some(word(self.chain.chain_uid))),
            ("chain_id", self.chain.chain_id.map(Value::Uint)),
            ("to", Some(word(self.to))),
            ("token", self.token.as_deref().map(text)),
            ("amount", self.amount.as_deref().map(text)),
            ("payer", self.payer.map(word)),
            (
                "tax_rate_ppm",
                self.tax_rate_ppm.map(|r| Value::Uint(r.into())),
            ),
            ("tax_amount", self.tax_amount.as_deref().map(text)),
            ("valid_until", self.valid_until.map(Value::Uint)),
            ("relayer", self.relayer.as_deref().map(text)),
        ];
        match &self.token_policy {
            TokenPolicy::Exact => {}
            TokenPolicy::Free => m.push(("token_policy", Some(text("free")))),
            TokenPolicy::Listed(rows) => {
                m.push(("token_policy", Some(text("listed"))));
                let row = |r: &TokenAmount| {
                    named(vec![
                        ("token", Some(text(&r.token))),
                        ("amount", Some(text(&r.amount))),
                    ])
                };
                m.push(("tokens", Some(Value::Array(rows.iter().map(row).collect()))));
            }
        }
        if let Some(x) = &self.meta {
            let meta = named(vec![
                ("salt", Some(word(x.salt))),
                ("pay_no", Some(word(x.pay_no))),
                ("save", Some(Value::Bool(x.save))),
                ("schema", Some(Value::Uint(x.schema.into()))),
                ("body", Some(Value::Bytes(x.body.clone()))),
            ]);
            m.push(("meta", Some(meta)));
        }
        if let Some(p) = &self.pool {
            let bundle = p.bundle.as_ref().map(|b| {
                named(vec![
                    ("scope", Some(Value::Uint(b.scope.into()))),
                    ("version", Some(Value::Uint(b.version))),
                    ("pqzKeyHash", Some(word(b.pqz_key_hash))),
                    ("openKemHash", b.open_kem_hash.map(word)),
                ])
            });
            let pool = named(vec![
                ("family", Some(Value::Uint(p.family.into()))),
                ("kemVersion", Some(Value::Uint(p.kem_version))),
                ("kemPkHash", Some(word(p.kem_pk_hash))),
                ("kemPk", Some(Value::Bytes(p.kem_pk.clone()))),
                ("k", Some(Value::Uint(p.k.into()))),
                ("a_k", Some(Value::Bytes(p.a_k.clone()))),
                ("bundle", bundle),
            ]);
            m.push(("pool", Some(pool)));
        }
        pairs(m)
    }

    /// The request of an info map; what is no field of a request stays in `f`.
    pub(crate) fn read(f: &mut Fields) -> Result<Self, QrError> {
        let need = QrError::Malformed;
        match f.text("kind", TEXT)?.ok_or(need)?.as_str() {
            "pay-request" => {}
            "receive" | "signed-op" | "link" => return Err(QrError::NotBuilt),
            _ => return Err(QrError::KindUnknown),
        }
        if PAYEE_FEE.iter().any(|n| f.holds(n)) {
            return Err(QrError::PayeeFeeRefused);
        }
        let payment = match f.text("payment", TEXT)?.ok_or(need)?.as_str() {
            "public" => Payment::Public,
            "amount-hidden" => Payment::AmountHidden,
            "anonymous" => Payment::Anonymous,
            _ => return Err(need),
        };
        let token_policy = match f.text("token_policy", TEXT)?.as_deref() {
            None => TokenPolicy::Exact,
            Some("exact") => return Err(QrError::NotCanonical),
            Some("free") => TokenPolicy::Free,
            Some("listed") => TokenPolicy::Listed(rows(f)?),
            Some(_) => return Err(need),
        };
        let r = PayRequest {
            chain: ChainPair {
                chain_uid: f.word("chain_uid")?.ok_or(need)?,
                chain_id: f.uint("chain_id")?,
            },
            payment,
            to: f.word("to")?.ok_or(need)?,
            token: f.text("token", ADDRESS)?,
            amount: f.text("amount", U256_MAX.len())?,
            payer: f.word("payer")?,
            token_policy,
            tax_rate_ppm: small(f.uint("tax_rate_ppm")?)?,
            tax_amount: f.text("tax_amount", U256_MAX.len())?,
            meta: match f.map("meta")? {
                Some(m) => Some(meta(m)?),
                None => None,
            },
            valid_until: f.uint("valid_until")?,
            relayer: f.text("relayer", ADDRESS)?,
            pool: match f.map("pool")? {
                Some(m) => Some(pool(m)?),
                None => None,
            },
        };
        r.check()?;
        Ok(r)
    }
}

/// The fields present, by their names.
pub(crate) fn pairs(m: Vec<(&str, Option<Value>)>) -> Vec<(String, Value)> {
    m.into_iter()
        .filter_map(|(k, v)| Some((k.to_string(), v?)))
        .collect()
}

pub(crate) fn named(m: Vec<(&str, Option<Value>)>) -> Value {
    Value::Map(pairs(m))
}

/// `n` in a narrower type; one that does not fit is no value of the field.
pub(crate) fn small<T: TryFrom<u64>>(n: Option<u64>) -> Result<Option<T>, QrError> {
    n.map(|n| T::try_from(n).map_err(|_| QrError::Malformed))
        .transpose()
}

fn rows(f: &mut Fields) -> Result<Vec<TokenAmount>, QrError> {
    let need = QrError::Malformed;
    let rows = f.array("tokens")?.ok_or(need)?;
    rows.into_iter()
        .map(|mut r| {
            let row = TokenAmount {
                token: r.text("token", ADDRESS)?.ok_or(need)?,
                amount: r.text("amount", U256_MAX.len())?.ok_or(need)?,
            };
            r.end()?;
            Ok(row)
        })
        .collect()
}

fn meta(mut f: Fields) -> Result<Meta, QrError> {
    let need = QrError::Malformed;
    let m = Meta {
        salt: f.word("salt")?.ok_or(need)?,
        pay_no: f.word("pay_no")?.ok_or(need)?,
        save: f.bool("save")?.ok_or(need)?,
        schema: u8::try_from(f.uint("schema")?.ok_or(need)?)
            .map_err(|_| QrError::SchemaRefused)?,
        body: f.bytes("body")?.ok_or(need)?,
    };
    f.end()?;
    Ok(m)
}

fn pool(mut f: Fields) -> Result<Pool, QrError> {
    let need = QrError::Malformed;
    let bundle = match f.map("bundle")? {
        None => None,
        Some(mut b) => {
            let x = Bundle {
                scope: small(b.uint("scope")?)?.ok_or(need)?,
                version: b.uint("version")?.ok_or(need)?,
                pqz_key_hash: b.word("pqzKeyHash")?.ok_or(need)?,
                open_kem_hash: b.word("openKemHash")?,
            };
            b.end()?;
            Some(x)
        }
    };
    let p = Pool {
        family: small(f.uint("family")?)?.ok_or(need)?,
        kem_version: f.uint("kemVersion")?.ok_or(need)?,
        kem_pk_hash: f.word("kemPkHash")?.ok_or(need)?,
        kem_pk: f.bytes("kemPk")?.ok_or(need)?,
        k: small(f.uint("k")?)?.ok_or(need)?,
        a_k: f.bytes("a_k")?.ok_or(need)?,
        bundle,
    };
    f.end()?;
    Ok(p)
}
