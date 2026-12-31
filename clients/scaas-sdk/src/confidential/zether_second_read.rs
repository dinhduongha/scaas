// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a second auditor of Zether payments reads itself (SAU-0040, SAU-0042, SAU-0050, SAU-0077): its list on a token, one entry of
//! it opened with its key, the check of an entry a member of an `msig` makes, and its opening of one copy for a third party.
//!
//! The caller names a chain, a token and a reference, and hands over nothing of the entry: every word is read at one final block of
//! one node set, from the token named and the code its own words point at, after the node's chain id and the token's own chain word
//! answered as the chain profile says. Which words are read follows from public words alone. The key is used after the last request,
//! whatever then opens or does not, and what it reads goes to the caller alone (ARCH-POS-0013). Nothing of it is kept. UNAUDITED.
use super::read::{ns, ZETHER_KINDS};
use super::words::{
    add, bytes_at, class_kind, code_within, map_slot, pointed, rec_slot, word, Words, CLASS_TOKEN,
    CODE_MAX, PURPOSE, W,
};
use super::zether_audit::ZetherAuditLeg;
use super::zether_tax::w32;
use super::zether_tax_sent::{
    apart_at, code_of, layout_of, parsed, second_at, set_second, slots, tax_record_at, Apart,
    SecondWords, Words2,
};
use super::{handle, json_bytes, set, ZetherAuditPaid};
use crate::line::{each, malformed, At};
use crate::op::{addr20, evm, final_block, hex};
use crate::text::unhex;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_second::{
    check_second_auditor, SecondAmount, SecondAuditorDisclosure, SecondAuditorOf,
    SecondAuditorRead, SecondChecked, SECOND_AUDITOR_OPENING,
};
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use std::sync::Arc;
use zether_prover::aud2_state::{Form, Second};
use zether_prover::state::device_bits;

/// The most entries one call lists.
const LIST_MAX: usize = 64;

/// A part of a second auditor's list on one token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorListRequest {
    pub chain: String,
    pub token: String,
    /// the second auditor's UA; the list is public
    pub ua: String,
    /// the first position to read: 0, then the last answer's `next`
    pub from: u64,
}

/// What a payment with a second auditor is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherSecondAuditorForm {
    /// from a balance, to one recipient or several
    Transfer,
    /// from a balance, with tax
    Taxed,
    /// a hidden payout of the token's pool
    PoolWithdraw,
    /// a taxed payment from the token's pool
    PoolTaxed,
}

/// One entry of the list, by its public words.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorEntry {
    /// its position in the list
    pub index: u64,
    pub entry_ref: String,
    pub form: ZetherSecondAuditorForm,
    /// the payment's legs, of which the auditor may have a copy of the first alone
    pub legs: u32,
    /// the token's own auditor has its copy too
    pub state_copy: bool,
    /// the block the payment landed in
    pub landed_block: u64,
}

/// The entries from `from` to `next`, each payment once: two entries are two payments, whatever reference they carry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorList {
    pub chain_uid: String,
    pub token: String,
    pub entries: Vec<ZetherSecondAuditorEntry>,
    /// positions whose reference names no entry of this list at this position: told, never counted
    pub refused: Vec<u64>,
    /// what the next call takes as `from`
    pub next: u64,
    pub complete: bool,
    /// the final block all of it was read at, and the nodes that served it
    pub block: u64,
    pub block_hash: String,
    pub sources: Vec<String>,
}

/// One entry for its second auditor to read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorReadRequest {
    /// the seed and its Zether account whose key is the second auditor's
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    /// the payment's reference, as the list gives it
    pub entry_ref: String,
    /// the BSGS table and bound bits (`None`: the facade's defaults for this target)
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
}

/// Where an entry was read (SAU-0077).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorPlace {
    pub chain: String,
    pub chain_uid: String,
    pub token: String,
    /// `true`, a payout of the pool: the chain and the token are where this SDK read it, and nothing in the entry names them.
    /// `false`: the entry's reference holds them. No statement to anyone else either way: that is the disclosure
    pub of_the_read: bool,
    pub entry_ref: String,
    /// the block the payment landed in
    pub landed_block: u64,
    /// the final block all of it was read at, and the nodes that served it
    pub block: u64,
    pub block_hash: String,
    pub sources: Vec<String>,
}

/// The payer of a payment from a balance, and its send counter then.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorPayer {
    pub ua: String,
    pub send_counter: u64,
}

/// One payment as its second auditor reads it (SAU-0042).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorRead {
    pub place: ZetherSecondAuditorPlace,
    /// `None`: a payout of the pool, which names no payer
    pub payer: Option<ZetherSecondAuditorPayer>,
    /// the payment's reference, 32 bytes; 0: the payer gave none, and this payment is not told from an equal one
    pub pay_id: String,
    /// the legs the second auditor has a copy of, each with its amount
    pub legs: Vec<ZetherAuditLeg>,
}

/// One entry for a member of an `msig` second auditor to check.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorCheckRequest {
    /// the group's Zether public key, 128 bytes
    pub y: String,
    pub chain: String,
    pub token: String,
    pub entry_ref: String,
}

/// An entry that passed every check of the reader, with no amount: nothing was decrypted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorChecked {
    pub place: ZetherSecondAuditorPlace,
    pub payer: Option<ZetherSecondAuditorPayer>,
    pub pay_id: String,
    /// the payees whose leg the second auditor has a copy of
    pub payees: Vec<String>,
}

/// One copy for its second auditor to open to someone else.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorDisclosureRequest {
    pub entry: ZetherSecondAuditorReadRequest,
    /// the leg
    pub index: u64,
}

/// The second auditor's opening of one copy (SAU-0050): a proof of the amount, which binds the chain and the token. Of a payment from a
/// balance the token's disclosure contract checks it; of a payout of the pool, whoever receives it, against the credit's record.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorDisclosure {
    pub place: ZetherSecondAuditorPlace,
    pub index: u64,
    /// decimal, in shielded units
    pub amount: String,
    /// the opening's kind at the disclosure contract
    pub kind: u8,
    pub opening: String,
}

// CLI-SDK-0002: a log line never holds a hidden amount
crate::text::name_only!(ZetherSecondAuditorDisclosure);

/// The second auditor a payment names, as its receiver reads it out of the record. A receiver compares it with the one it agreed on, before
/// it delivers: another one, or none, is told apart here alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditorOf {
    pub ua: String,
    /// the token's own auditor has its copy too
    pub state_copy: bool,
    /// the payment's reference, 32 bytes; 0: the payer gave none
    pub pay_id: String,
}

impl From<SecondAuditorOf> for ZetherSecondAuditorOf {
    fn from(s: SecondAuditorOf) -> Self {
        Self {
            ua: hex(&s.ua),
            state_copy: s.state_copy,
            pay_id: hex(&s.pay_id),
        }
    }
}

/// The token as its own words say it, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Token {
    rec: W,
    code: Vec<u8>,
    psid: W,
}

async fn token_at(
    pool: &EvmPool,
    at: &At,
    (factory, token): (Address, Address),
) -> Result<Token, ReadError> {
    let psid = ns("psid").map_err(|_| malformed(at, "the token's layout"))?;
    Ok(Token {
        rec: word(pool, at, factory, &rec_slot(&token.into_array())).await?,
        code: code_within(pool, at, token, CODE_MAX).await?,
        psid: word(pool, at, token, &psid).await?,
    })
}

/// Which chain and token a call names, and what of them the reads need.
struct Named {
    chain_id: u64,
    uid: W,
    factory: Address,
    token: [u8; 20],
}

fn named(
    sdk: &Sdk,
    chain: &str,
    token: &str,
) -> Result<(Named, Arc<EvmPool>, BlockChoice), SdkError> {
    let (chain_profile, chain_id, pool) = evm(sdk, chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let of = Named {
        chain_id,
        uid: w32(&chain_profile.chain_uid)?,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        token: addr20(&token.to_ascii_lowercase())?,
    };
    Ok((of, pool, final_block(&chain_profile)))
}

impl Named {
    /// `TokenUncatalogued`: no Zether token of the chain profile's factory; `ChainProfileMismatch`: the token's code names another chain.
    fn holds(&self, t: &Token) -> Result<(), SdkError> {
        let (class, kind) = class_kind(&t.rec);
        if class != CLASS_TOKEN || !ZETHER_KINDS.contains(&kind) {
            return Err(SdkError::TokenUncatalogued);
        }
        let env = scaas_ua::factory::clone_env(&t.code).ok_or(SdkError::TokenUncatalogued)?;
        match env.1.chain_uid == self.uid {
            true => Ok(()),
            false => Err(SdkError::ChainProfileMismatch),
        }
    }
}

/// The slot of the position `index` in the list of `ua`.
fn list_slot(ua: &W, index: u64) -> Result<W, SdkError> {
    let first = alloy::primitives::keccak256(map_slot(ua, &ns("secondAuditorEntries[U].length")?));
    Ok(add(&first, index))
}

// --- the list ---

#[derive(Clone, Debug, PartialEq)]
struct RawListed {
    token: Token,
    length: W,
    /// the reference at each position read, with its two words
    refs: Vec<(u64, W, SecondWords)>,
    number: u64,
    hash: W,
}

async fn list_at(
    pool: &EvmPool,
    at: At,
    n: &Named,
    ua: &W,
    from: u64,
) -> Result<RawListed, ReadError> {
    let at = &at;
    let t = Address::from(n.token);
    let token = token_at(pool, at, (n.factory, t)).await?;
    let layout = |_| malformed(at, "the token's layout");
    let length = map_slot(ua, &ns("secondAuditorEntries[U].length").map_err(layout)?);
    let length = word(pool, at, t, &length).await?;
    let last = u64::try_from(U256::from_be_bytes(length)).unwrap_or(0);
    let read = each((from..last).take(LIST_MAX), |index| async move {
        let slot = list_slot(ua, index).map_err(|_| malformed(at, "the token's layout"))?;
        let of = word(pool, at, t, &slot).await?;
        Ok((index, of, second_at(pool, at, t, &of).await?))
    });
    Ok(RawListed {
        token,
        length,
        refs: read.await?,
        number: at.number,
        hash: at.hash.0,
    })
}

async fn list(
    sdk: &Sdk,
    r: &ZetherSecondAuditorListRequest,
) -> Result<ZetherSecondAuditorList, SdkError> {
    let ua = w32(&r.ua)?;
    let (n, pool, choice) = named(sdk, &r.chain, &r.token)?;
    let (p, of, who) = (&pool, &n, &ua);
    let a = pool
        .read_at_block(choice, PURPOSE, |at| list_at(p, at, of, who, r.from))
        .await?;
    let sources = pool.read_by(&a.members).sources.into_iter().collect();
    let raw = a.value;
    n.holds(&raw.token)?;
    let last = u64::try_from(U256::from_be_bytes(raw.length)).map_err(|_| SdkError::Argument)?;
    if r.from > last {
        return Err(SdkError::Argument);
    }
    let (mut entries, mut refused) = (vec![], vec![]);
    for (index, of, words) in &raw.refs {
        // an entry stands at one position, so a payment is counted once
        match parsed(words).filter(|s| s.ua == ua && s.index == *index) {
            Some(s) => entries.push(ZetherSecondAuditorEntry {
                index: *index,
                entry_ref: hex(of),
                form: form(s.form),
                legs: s.legs as u32,
                state_copy: s.state_copy,
                landed_block: s.landed_block,
            }),
            None => refused.push(*index),
        }
    }
    let next = r.from + raw.refs.len() as u64;
    Ok(ZetherSecondAuditorList {
        chain_uid: hex(&n.uid),
        token: hex(&n.token),
        entries,
        refused,
        next,
        complete: next == last,
        block: raw.number,
        block_hash: hex(&raw.hash),
        sources,
    })
}

fn form(f: Form) -> ZetherSecondAuditorForm {
    match f {
        Form::Transfer => ZetherSecondAuditorForm::Transfer,
        Form::Taxed => ZetherSecondAuditorForm::Taxed,
        Form::PoolWithdraw => ZetherSecondAuditorForm::PoolWithdraw,
        Form::PoolTaxed => ZetherSecondAuditorForm::PoolTaxed,
    }
}

// --- one entry ---

/// The record behind an entry's two words, by the form they name.
// one a read
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
enum Behind {
    /// the two words are no entry's
    Nothing,
    Balance {
        origin: [Words2; 3],
        entry: Words,
        ptr: W,
        blob: Option<Vec<u8>>,
        memo: Words,
        apart: Apart,
    },
    #[cfg(feature = "zether-anon")]
    Hidden(super::pool_read::CreditWords),
    #[cfg(feature = "zether-anon")]
    Taxed(Box<super::pool_read::TaxedWords>),
}

/// The words of one entry, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Raw {
    token: Token,
    words: SecondWords,
    /// the word of the list the entry says it stands in, at its position
    listed: Words2,
    behind: Behind,
    number: u64,
    hash: W,
}

/// The words of a payment from a balance (forms 1 and 3).
async fn balance_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    of: &W,
    s: &Second,
) -> Result<Behind, ReadError> {
    let slot = |l: &str| {
        let s = ns(l).map_err(|_| malformed(at, "the token's layout"))?;
        Ok::<_, ReadError>(map_slot(of, &s))
    };
    let [ptrs, records, memos] = layout_of(Some(s));
    let ptr = word(pool, at, token, &slot(ptrs)?).await?;
    Ok(Behind::Balance {
        origin: tax_record_at(pool, at, token, of).await?,
        entry: bytes_at(pool, at, token, slot(records)?).await?,
        blob: pointed(pool, at, &ptr).await?,
        memo: bytes_at(pool, at, token, slot(memos)?).await?,
        ptr,
        apart: apart_at(pool, at, token, of, Some(s)).await?,
    })
}

/// Every word of the entry `of` at the read's block, all of the one token.
async fn entry_at(pool: &EvmPool, at: At, n: &Named, of: &W) -> Result<Raw, ReadError> {
    let at = &at;
    let t = Address::from(n.token);
    let token = token_at(pool, at, (n.factory, t)).await?;
    let words = second_at(pool, at, t, of).await?;
    let s = parsed(&words);
    let (ua, index) = s.map_or(([0; 32], 0), |s| (s.ua, s.index));
    let slot = list_slot(&ua, index).map_err(|_| malformed(at, "the token's layout"))?;
    let listed = (slot, word(pool, at, t, &slot).await?);
    let behind = match s.as_ref().map(|s| (s.form, s)) {
        Some((Form::Transfer | Form::Taxed, s)) => balance_at(pool, at, t, of, s).await?,
        #[cfg(feature = "zether-anon")]
        Some((Form::PoolWithdraw, _)) => {
            Behind::Hidden(super::pool_read::credit_at(pool, at, t, of, true).await?)
        }
        #[cfg(feature = "zether-anon")]
        Some((Form::PoolTaxed, _)) => Behind::Taxed(Box::new(
            super::pool_read::taxed_at(pool, at, t, of, true).await?,
        )),
        // of the pool without the feature `zether-anon`: refused with the entry's words short
        _ => Behind::Nothing,
    };
    Ok(Raw {
        token,
        words,
        listed,
        behind,
        number: at.number,
        hash: at.hash.0,
    })
}

impl Behind {
    /// Its words in the request `v` (`secondAuditorRead`).
    fn set(&self, v: &mut Value) -> Result<(), SdkError> {
        match self {
            Behind::Nothing => Err(SdkError::Argument),
            Behind::Balance {
                origin,
                entry,
                ptr,
                blob,
                memo,
                apart,
            } => {
                set(v, "taxWords", slots(origin))?;
                set(v, "entryWords", slots(entry))?;
                set(v, "entryPtr", json!(hex(ptr)))?;
                // an inline entry has neither
                if let Some(c) = blob {
                    set(v, "blob", code_of(ptr, c))?;
                    set(v, "memoWords", slots(memo))?;
                }
                apart.set(v)
            }
            #[cfg(feature = "zether-anon")]
            Behind::Hidden(c) => {
                super::pool_notes::credit_words(v, c)?;
                let id = c.pay_id.ok_or(SdkError::Internal)?;
                set(v, "payIdWords", slots(&[id]))
            }
            #[cfg(feature = "zether-anon")]
            Behind::Taxed(t) => {
                set(v, "creditWords", slots(&[t.credit]))?;
                set(v, "blob", code_of(&t.credit.1, &t.record))?;
                set(v, "taxWords", slots(&t.tax))
            }
        }
    }
}

/// One entry's words as the key's commands take them, and where they were read.
struct Entry {
    words: zeroize::Zeroizing<Vec<u8>>,
    place: ZetherSecondAuditorPlace,
}

/// The entry `of` for the reader `ua`: every input of it in one read of the token named, at one final block (SAU-0077). `more`: the
/// command's own members.
async fn entry(
    sdk: &Sdk,
    (chain, token, of): (&str, &str, &str),
    ua: &W,
    more: Value,
) -> Result<Entry, SdkError> {
    let of = w32(of)?;
    let (n, pool, choice) = named(sdk, chain, token)?;
    let (p, at) = (&pool, &n);
    let a = pool
        .read_at_block(choice, PURPOSE, |b| entry_at(p, b, at, &of))
        .await?;
    let sources = pool.read_by(&a.members).sources.into_iter().collect();
    let raw = a.value;
    // --- nothing is asked of a node past this line ---
    n.holds(&raw.token)?;
    let mut v = more;
    for (k, x) in [
        ("family", json!("evm")),
        ("chainId", json!(n.chain_id)),
        ("chainUid", json!(hex(&n.uid))),
        ("token", json!(hex(&n.token))),
        ("block", json!(raw.number)),
        ("psid", json!(hex(&raw.token.psid))),
        ("ua", json!(hex(ua))),
        ("entryRef", json!(hex(&of))),
        ("listWords", slots(&[raw.listed])),
    ] {
        set(&mut v, k, x)?;
    }
    set_second(&mut v, &raw.words)?;
    raw.behind.set(&mut v)?;
    let s = parsed(&raw.words).ok_or(SdkError::Argument)?;
    Ok(Entry {
        words: json_bytes(&v)?,
        place: ZetherSecondAuditorPlace {
            chain: chain.into(),
            chain_uid: hex(&n.uid),
            token: hex(&n.token),
            of_the_read: s.pool(),
            entry_ref: hex(&of),
            landed_block: s.landed_block,
            block: raw.number,
            block_hash: hex(&raw.hash),
            sources,
        },
    })
}

/// What a key's answer says of the entry it read.
struct Of<'a>(&'a W, &'a [u8; 20], bool, &'a W);

impl ZetherSecondAuditorPlace {
    /// Of the entry this SDK read, else a fault of the device.
    fn of(self, Of(uid, token, given, entry_ref): Of<'_>) -> Result<Self, SdkError> {
        let same = (hex(uid), hex(token), given, hex(entry_ref))
            == (
                self.chain_uid.clone(),
                self.token.clone(),
                self.of_the_read,
                self.entry_ref.clone(),
            );
        if same {
            Ok(self)
        } else {
            Err(SdkError::Internal)
        }
    }
}

fn payer(p: Option<(W, u64)>) -> Option<ZetherSecondAuditorPayer> {
    p.map(|(ua, send_counter)| ZetherSecondAuditorPayer {
        ua: hex(&ua),
        send_counter,
    })
}

fn shown(
    a: SecondAuditorRead,
    place: ZetherSecondAuditorPlace,
) -> Result<ZetherSecondAuditorRead, SdkError> {
    let legs = a.legs.iter().map(|(ua, amount)| ZetherAuditLeg {
        to: ZetherAuditPaid::Account { ua: hex(ua) },
        amount: match amount {
            SecondAmount::Value(n) => Some(n.to_string()),
            SecondAmount::AboveBound => None,
        },
    });
    Ok(ZetherSecondAuditorRead {
        legs: legs.collect(),
        payer: payer(a.payer),
        pay_id: hex(&a.pay_id),
        place: place.of(Of(
            &a.chain_uid,
            &a.token,
            a.location_as_given,
            &a.entry_ref,
        ))?,
    })
}

/// The entry `r` names in the words of its key's commands with `more`, handed to the key's one use `open` after the last request.
async fn with_key<T: Send + 'static>(
    sdk: &Sdk,
    r: &ZetherSecondAuditorReadRequest,
    mut more: Value,
    open: impl FnOnce(&ZetherKey, &[u8]) -> Result<T, Error> + Send + 'static,
) -> Result<(T, ZetherSecondAuditorPlace), SdkError> {
    for (k, b) in [("tableBits", r.table_bits), ("boundBits", r.bound_bits)] {
        if let Some(b) = b {
            set(&mut more, k, json!(b))?;
        }
    }
    device_bits(&more).map_err(|_| SdkError::Argument)?;
    let (seed, key) = handle(sdk, &r.seed, r.account)?;
    let e = entry(sdk, (&r.chain, &r.token, &r.entry_ref), &key.ua(), more).await?;
    sdk.heavy(move || {
        let _seed = seed;
        Ok((open(&key, &e.words)?, e.place))
    })
    .await
}

/// `open`: the key's read of the entry's words.
pub(super) async fn open_second(
    sdk: &Sdk,
    r: &ZetherSecondAuditorReadRequest,
    open: impl FnOnce(&ZetherKey, &[u8]) -> Result<SecondAuditorRead, Error> + Send + 'static,
) -> Result<ZetherSecondAuditorRead, SdkError> {
    let (a, place) = with_key(sdk, r, json!({}), open).await?;
    shown(a, place)
}

/// As [`open_second`], of the copy on one leg.
pub(super) async fn disclose_second(
    sdk: &Sdk,
    r: &ZetherSecondAuditorDisclosureRequest,
    open: impl FnOnce(&ZetherKey, &[u8]) -> Result<SecondAuditorDisclosure, Error> + Send + 'static,
) -> Result<ZetherSecondAuditorDisclosure, SdkError> {
    let (a, place) = with_key(sdk, &r.entry, json!({"index": r.index}), open).await?;
    if a.index != r.index {
        return Err(SdkError::Internal);
    }
    let of = Of(&a.chain_uid, &a.token, a.location_as_given, &a.entry_ref);
    Ok(ZetherSecondAuditorDisclosure {
        place: place.of(of)?,
        index: a.index,
        amount: a.amount.to_string(),
        kind: SECOND_AUDITOR_OPENING,
        opening: hex(&a.opening),
    })
}

async fn check(
    sdk: &Sdk,
    r: &ZetherSecondAuditorCheckRequest,
) -> Result<ZetherSecondAuditorChecked, SdkError> {
    let y = unhex(&r.y.to_ascii_lowercase())?;
    let ua = scaas_ua::derive_ua(super::ZETHER_KIND, &y, false).map_err(|_| SdkError::Argument)?;
    let e = entry(sdk, (&r.chain, &r.token, &r.entry_ref), &ua, json!({})).await?;
    let Entry { words, place } = e;
    // up to 16 legs of points to decode
    let checked = move || Ok(check_second_auditor(&y, &words)?);
    let a: SecondChecked = sdk.heavy(checked).await?;
    let of = Of(&a.chain_uid, &a.token, a.location_as_given, &a.entry_ref);
    Ok(ZetherSecondAuditorChecked {
        place: place.of(of)?,
        payer: payer(a.payer),
        pay_id: hex(&a.pay_id),
        payees: a.copies.iter().map(|c| hex(&c.payee)).collect(),
    })
}

impl super::Confidential {
    /// The payments on a token that name `ua` as their second auditor, from the position `from` on, at most 64 a call, by their public
    /// words at the chain profile's final block: no key is used. A payment of a block that is not final is not here. One that is missing
    /// names another second auditor, or none. `Argument`: `from` past the list's end; `TokenUncatalogued`: no Zether token of the chain
    /// profile's factory; `ChainProfileMismatch`; the pool's codes.
    pub async fn zether_second_auditor_list(
        &self,
        r: ZetherSecondAuditorListRequest,
    ) -> Result<ZetherSecondAuditorList, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { list(&sdk, &r).await }).await
    }

    /// One payment as its second auditor reads it, at the chain profile's final block: the payee and the amount of each leg it has a copy
    /// of, the payer of a payment from a balance, the reference, and where it was read. The caller names the chain, the token and the
    /// reference, and no word of the entry. Act on it alone, and count each reference once: it is no consent, no statement to anyone
    /// else, and it says nothing of what happened to the credit afterwards. Nothing is asked of a node after the key is used.
    /// `Argument`: no entry at that block that names this key's UA in its list, or words that do not hold together, all before the key;
    /// `TokenUncatalogued`, `ChainProfileMismatch`, the pool's codes.
    pub async fn zether_second_auditor_read(
        &self,
        r: ZetherSecondAuditorReadRequest,
    ) -> Result<ZetherSecondAuditorRead, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { open_second(&sdk, &r, ZetherKey::read_second_auditor).await })
            .await
    }

    /// The check a member of an `msig` second auditor makes on its own read: that the entry names the group, stands in its list and holds
    /// together. It learns the payees and no amount, for no client decrypts by shares. The refusals of
    /// [`Self::zether_second_auditor_read`].
    pub async fn zether_second_auditor_check(
        &self,
        r: ZetherSecondAuditorCheckRequest,
    ) -> Result<ZetherSecondAuditorChecked, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { check(&sdk, &r).await }).await
    }

    /// The second auditor's opening of its copy on one leg, for a third party the caller chose: whoever holds it learns that amount, for
    /// good. The refusals of [`Self::zether_second_auditor_read`], one `Argument` whatever the cause, an amount above the bound among
    /// them.
    pub async fn zether_second_auditor_disclose(
        &self,
        r: ZetherSecondAuditorDisclosureRequest,
    ) -> Result<ZetherSecondAuditorDisclosure, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(
                async move { disclose_second(&sdk, &r, ZetherKey::disclose_second_auditor).await },
            )
            .await
    }
}
