// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The text forms (§4.1, §8.1): the base64url URI of one part, the `.scaasqr` text of a payload, and the readable URI of an
//! unsigned request over the caller's table of chain keys. The parser is this file's own, over the raw text.
use crate::request::{ChainPair, Meta, PayRequest, Payment, Pool, TokenPolicy};
use crate::{Payload, QrError, FILE, LINE, LINES};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

const SCHEME: &str = "scaas:";
const PARAMS: usize = 10;
const NATIVE: &str = "native";

/// One chain of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainKey {
    pub key: String,
    pub pair: ChainPair,
}

/// The release's chain keys: a key names one pair and a pair one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainKeys(Vec<ChainKey>);

impl ChainKeys {
    /// `QrMalformed`: a key or a pair twice, or a key outside `[a-z0-9-]+`.
    pub fn new(rows: Vec<ChainKey>) -> Result<Self, QrError> {
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        let formed = |r: &ChainKey| !r.key.is_empty() && r.key.bytes().all(ok);
        let twice = rows.iter().enumerate().any(|(i, r)| {
            rows.iter()
                .take(i)
                .any(|x| x.key == r.key || x.pair == r.pair)
        });
        match !twice && rows.iter().all(formed) {
            true => Ok(ChainKeys(rows)),
            false => Err(QrError::Malformed),
        }
    }

    fn key(&self, pair: &ChainPair) -> Result<&str, QrError> {
        let r = self.0.iter().find(|r| r.pair == *pair);
        r.map(|r| r.key.as_str()).ok_or(QrError::ChainUnknown)
    }

    fn pair(&self, key: &str) -> Result<ChainPair, QrError> {
        let r = self.0.iter().find(|r| r.key == key);
        r.map(|r| r.pair).ok_or(QrError::ChainUnknown)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::from("0x"), |s, x| s + &format!("{x:02x}"))
}

fn unhex32(s: &str) -> Result<[u8; 32], QrError> {
    let h = s.strip_prefix("0x").ok_or(QrError::NotCanonical)?;
    if h.bytes()
        .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
    {
        return Err(QrError::NotCanonical);
    }
    let digit = |b: &u8| match b {
        b'0'..=b'9' => b - b'0',
        _ => b - b'a' + 10,
    };
    let v: Vec<u8> = match h.len() {
        64 => h.as_bytes().chunks(2).map(|c| c.iter().fold(0, |a, b| a << 4 | digit(b))),
        _ => return Err(QrError::Malformed),
    }
    .collect();
    v.try_into().map_err(|_| QrError::Malformed)
}

/// The text after `scaas:`. A foreign scheme is `QrNotScaas`, a text with none `QrMalformed`.
fn scaas(line: &str) -> Result<&str, QrError> {
    if line.len() > LINE {
        return Err(QrError::TooLarge);
    }
    if let Some(rest) = line.strip_prefix(SCHEME) {
        return Ok(rest);
    }
    let named = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    };
    Err(match line.split_once(':') {
        Some((s, _)) if s.eq_ignore_ascii_case("scaas") => QrError::NotCanonical,
        Some((s, _)) if named(s) => QrError::NotScaas,
        _ => QrError::Malformed,
    })
}

/// The base64url form of one part's canonical bytes.
pub fn part_to_uri(part: &[u8]) -> String {
    format!("{SCHEME}{}", URL_SAFE_NO_PAD.encode(part))
}

/// The bytes of a part's base64url form; not yet read as a part.
pub fn part_from_uri(line: &str) -> Result<Vec<u8>, QrError> {
    // strict: no padding, zero trailing bits, no other alphabet
    URL_SAFE_NO_PAD
        .decode(scaas(line)?)
        .map_err(|_| QrError::NotCanonical)
}

/// A text the readable form can hold.
fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

impl Payload {
    /// The `.scaasqr` text: a line a part, in file order.
    pub fn to_text(&self, data_max: usize) -> Result<String, QrError> {
        let lines = self.parts(data_max)?;
        Ok(lines.iter().map(|p| part_to_uri(p) + "\n").collect())
    }

    /// A `.scaasqr` text, its lines in any order. A readable line is `QrMalformed` here.
    pub fn from_text(text: &str) -> Result<Self, QrError> {
        if text.len() > FILE {
            return Err(QrError::TooLarge);
        }
        let mut parts = vec![];
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            if parts.len() == LINES {
                return Err(QrError::TooLarge);
            }
            if scaas(line)?.contains('/') {
                return Err(QrError::Malformed);
            }
            parts.push(part_from_uri(line)?);
        }
        Self::from_parts(&parts)
    }

    /// What a person pastes or a link holds: one readable URI, or the lines of [`Self::from_text`].
    pub fn from_paste(text: &str, keys: &ChainKeys) -> Result<Self, QrError> {
        let line = text.trim_end_matches(['\r', '\n']);
        match line.strip_prefix(SCHEME) {
            Some(rest) if rest.contains('/') && !line.contains('\n') => {
                Self::from_readable(line, keys)
            }
            _ => Self::from_text(text),
        }
    }

    /// The readable URI, of an unsigned request alone.
    pub fn readable(&self, keys: &ChainKeys) -> Result<String, QrError> {
        self.check()?;
        let r = &self.request;
        let none = QrError::NoReadableForm;
        let invoice = r.payment != Payment::Public
            && (r.meta.is_some()
                || r.valid_until.is_some()
                || r.tax_rate_ppm.is_some()
                || r.tax_amount.is_some());
        let whole = self.signature.is_none() && self.payout.is_none();
        if !whole || invoice || r.token_policy != TokenPolicy::Exact {
            return Err(none);
        }
        let token = r.token.as_deref().ok_or(none)?;
        let key = keys.key(&r.chain)?;
        let mut q: Vec<(&str, Option<String>)> =
            vec![("to", Some(hex(&r.to))), ("amount", r.amount.clone())];
        if let Some(m) = &r.meta {
            let body = (m.schema != 0).then(|| URL_SAFE_NO_PAD.encode(&m.body));
            q.extend([
                ("salt", Some(hex(&m.salt))),
                ("pay_no", Some(hex(&m.pay_no))),
                ("save", Some(u8::from(m.save).to_string())),
                ("schema", Some(m.schema.to_string())),
                ("body", body),
            ]);
        }
        q.extend([
            ("valid_until", r.valid_until.map(|v| v.to_string())),
            ("payer", r.payer.map(|p| hex(&p))),
            ("relayer", r.relayer.clone()),
        ]);
        if let Some(p) = &r.pool {
            q.extend([
                ("family", Some(p.family.to_string())),
                ("kemVersion", Some(p.kem_version.to_string())),
                ("kemPkHash", Some(hex(&p.kem_pk_hash))),
                ("kemPk", Some(URL_SAFE_NO_PAD.encode(&p.kem_pk))),
                ("k", Some(p.k.to_string())),
                ("a_k", Some(URL_SAFE_NO_PAD.encode(&p.a_k))),
            ]);
        }
        let q: Vec<(&str, String)> = q.into_iter().filter_map(|(k, v)| Some((k, v?))).collect();
        if token == NATIVE || !plain(token) || q.iter().any(|(_, v)| !plain(v) || v == NATIVE) {
            return Err(none);
        }
        let kind = match r.payment {
            Payment::Public => "pay",
            Payment::AmountHidden => "pay-hidden",
            Payment::Anonymous => "pay-anonymous",
        };
        let q: Vec<String> = q.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        let line = format!("{SCHEME}{key}/{token}/{kind}?{}", q.join("&"));
        match line.len() <= LINE {
            true => Ok(line),
            false => Err(none),
        }
    }

    /// A readable URI: accepted only where the payload it means gives the same text again.
    pub fn from_readable(line: &str, keys: &ChainKeys) -> Result<Self, QrError> {
        let rest = scaas(line)?;
        let need = QrError::Malformed;
        let mut path = rest.splitn(3, '/');
        let (Some(key), Some(token), Some(tail)) = (path.next(), path.next(), path.next()) else {
            return Err(need);
        };
        let (kind, query) = tail.split_once('?').ok_or(need)?;
        let payment = match kind {
            "pay" => Payment::Public,
            "pay-hidden" => Payment::AmountHidden,
            "pay-anonymous" => Payment::Anonymous,
            "receive" | "receive-hidden" | "receive-anonymous" => return Err(QrError::NotBuilt),
            _ => return Err(QrError::KindUnknown),
        };
        if query.split('&').take(PARAMS + 1).count() > PARAMS {
            return Err(QrError::TooLarge);
        }
        if token == NATIVE {
            return Err(need);
        }
        if !plain(token) {
            return Err(QrError::NotCanonical);
        }
        let mut q: Vec<(&str, &str)> = vec![];
        for p in query.split('&') {
            // an empty value, an escape, a name twice
            let (k, v) = p.split_once('=').ok_or(QrError::NotCanonical)?;
            if !plain(v) || q.iter().any(|(x, _)| *x == k) {
                return Err(QrError::NotCanonical);
            }
            q.push((k, v));
        }
        let get = |name: &str| q.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
        let word = |name: &str| get(name).map(unhex32).transpose();
        let uint = |name: &str| get(name).map(digits).transpose();
        let raw = |name: &str| {
            let b = |v: &str| {
                URL_SAFE_NO_PAD
                    .decode(v)
                    .map_err(|_| QrError::NotCanonical)
            };
            get(name).map(b).transpose()
        };
        let small = |name: &str| crate::request::small::<u8>(uint(name)?);
        let meta = match payment {
            Payment::Public => Some(Meta {
                salt: word("salt")?.ok_or(need)?,
                pay_no: word("pay_no")?.ok_or(need)?,
                save: match get("save").ok_or(need)? {
                    "0" => false,
                    "1" => true,
                    _ => return Err(need),
                },
                schema: small("schema")?.ok_or(need)?,
                body: raw("body")?.unwrap_or_default(),
            }),
            _ => None,
        };
        let pool = match payment {
            Payment::Anonymous => Some(Pool {
                family: small("family")?.ok_or(need)?,
                kem_version: uint("kemVersion")?.ok_or(need)?,
                kem_pk_hash: word("kemPkHash")?.ok_or(need)?,
                kem_pk: raw("kemPk")?.ok_or(need)?,
                k: crate::request::small(uint("k")?)?.ok_or(need)?,
                a_k: raw("a_k")?.ok_or(need)?,
                bundle: None,
            }),
            _ => None,
        };
        let p = Payload {
            request: PayRequest {
                chain: keys.pair(key)?,
                payment,
                to: word("to")?.ok_or(need)?,
                token: Some(token.into()),
                amount: get("amount").map(String::from),
                payer: word("payer")?,
                token_policy: TokenPolicy::Exact,
                tax_rate_ppm: None,
                tax_amount: None,
                meta,
                valid_until: match payment {
                    Payment::Public => uint("valid_until")?,
                    _ => None,
                },
                relayer: get("relayer").map(String::from),
                pool,
            },
            signature: None,
            payout: None,
        };
        p.check()?;
        // every parameter used, in its place and its one form
        match p.readable(keys)? == line {
            true => Ok(p),
            false => Err(QrError::NotCanonical),
        }
    }
}

fn digits(s: &str) -> Result<u64, QrError> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QrError::Malformed);
    }
    s.parse().map_err(|_| QrError::Malformed)
}
