// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a second auditor of PQZ payments reads itself (SAU-0040, SAU-0042, SAU-0050): its list on a token, one entry of it opened with
//! its key, and its opening of one copy for a third party.
//!
//! The caller names a chain, a token and a reference, and hands over nothing of the entry: every word is read at one final block of one
//! node set, from the token named. Which words are read follows from public words alone. The entry's own words, its place in the list
//! and the version of the key its copies are for are checked before the key is used, which is after the last request; what it reads
//! goes to the caller alone (ARCH-POS-0013). Nothing of it is kept.
//!
//! Built on the tokens whose proofs the chain verifies. On a token of an off-chain verifier the two calls with a key are refused by name
//! ([`super::pqz_second::verdict_form`]); the list is read on every token. UNAUDITED.
use super::pqz::{holder_ua, ns, PQZ_KINDS};
use super::pqz_audit::{class_of, Class, PqzAuditLeg, PqzAuditPaid};
use super::pqz_opening::Registered;
use super::pqz_pool::pages::second_slots;
use super::pqz_received::{abi::secondAuditorTaxedEntryCall, taxed_blob};
use super::pqz_second::verdict_form;
use super::pqz_tax::w32;
use super::pqz_tax_sent::{of_set, Place};
use super::words::{class_kind, code_within, rec_slot, word, CLASS_TOKEN, CODE_MAX, PURPOSE, W};
use crate::line::{each, malformed, view_at, At};
use crate::op::{addr20, evm, final_block, hex, KeyRef};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_ua::facade::pqz::{
    PqzKey, PqzSecondRead, SecondAt, SecondForm, SecondKey, SecondTax, SecondWords, TaxedBlob,
};
use scaas_ua::wallet::Error;
use std::sync::Arc;

/// The most entries one call lists.
const LIST_MAX: u64 = 64;

mod abi {
    alloy::sol! {
        #[derive(Debug, Default, PartialEq, Eq)]
        struct SecondAuditorRecord {
            bytes32 secondAuditorUA; uint64 index; bool stateCopy; bool pool; uint8 legs; uint8 form; uint64 landedBlock;
            bytes32 payId; uint64 keyVersion; address blob; bool split; address other;
        }
        function secondAuditorOf(bytes32 ref) external view returns (SecondAuditorRecord);
        function secondAuditorEntryCount(bytes32 secondAuditorUA) external view returns (uint64);
        function secondAuditorEntryAt(bytes32 secondAuditorUA, uint64 index) external view returns (bytes32);
        function auditorUAOf(bytes32 entryRef) external view returns (bytes32);
    }
}
use abi::*;

/// A part of a second auditor's list on one token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondAuditorListRequest {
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
pub enum PqzSecondAuditorForm {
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
pub struct PqzSecondAuditorEntry {
    /// its position in the list
    pub index: u64,
    pub entry_ref: String,
    pub form: PqzSecondAuditorForm,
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
pub struct PqzSecondAuditorList {
    pub chain_uid: String,
    pub token: String,
    pub entries: Vec<PqzSecondAuditorEntry>,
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
pub struct PqzSecondAuditorReadRequest {
    /// the second auditor's UA key (`KeyRef::Ua`)
    pub second_auditor: KeyRef,
    pub chain: String,
    pub token: String,
    /// the payment's reference, as the list gives it
    pub entry_ref: String,
}

/// Where an entry was read (SAU-0077): its reference holds the chain and the token, which this SDK recomputed it over.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondAuditorPlace {
    pub chain: String,
    pub chain_uid: String,
    pub token: String,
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
pub struct PqzSecondAuditorPayer {
    pub ua: String,
    pub send_counter: u64,
}

/// One payment as its second auditor reads it (SAU-0042).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondAuditorRead {
    pub place: PqzSecondAuditorPlace,
    /// `None`: a payout of the pool, which names no payer
    pub payer: Option<PqzSecondAuditorPayer>,
    /// the payment's reference, 32 bytes; 0: the payer gave none, and this payment is not told from an equal one
    pub pay_id: String,
    /// the legs the second auditor has a copy of, each with its amount; an unreadable copy is no 0
    pub legs: Vec<PqzAuditLeg>,
}

/// One copy for its second auditor to open to someone else.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondAuditorDisclosureRequest {
    pub entry: PqzSecondAuditorReadRequest,
    /// the leg
    pub index: u32,
}

/// The second auditor's opening of one copy (SAU-0050): a proof of the amount for the token's `verifyTransferAmountSecondAuditor`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondAuditorDisclosure {
    pub place: PqzSecondAuditorPlace,
    pub index: u32,
    /// decimal, in shielded units
    pub amount: String,
    /// the opening's kind at that view
    pub kind: u8,
    /// the version the entry records of the key it is opened under
    pub key_version: u64,
    pub opening: String,
}

// CLI-SDK-0002: a log line never holds a hidden amount
crate::text::name_only!(PqzSecondAuditorRead, PqzSecondAuditorDisclosure);

/// The token as its own words say it, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Token {
    rec: W,
    code: Vec<u8>,
    psid: W,
    slot0: W,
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
    async fn token_at(&self, pool: &EvmPool, at: &At) -> Result<Token, ReadError> {
        let t = Address::from(self.token);
        Ok(Token {
            rec: word(pool, at, self.factory, &rec_slot(&self.token)).await?,
            code: code_within(pool, at, t, CODE_MAX).await?,
            psid: word(pool, at, t, &ns("psid")).await?,
            slot0: word(pool, at, t, &ns("disclosureMode")).await?,
        })
    }

    /// The token's registry. `TokenUncatalogued`: no PQZ token of the chain profile's factory; `ChainProfileMismatch`: the token's code
    /// names another chain; `PqzSetMismatch`.
    fn holds(&self, t: &Token) -> Result<[u8; 20], SdkError> {
        let (class, kind) = class_kind(&t.rec);
        if class != CLASS_TOKEN || !PQZ_KINDS.contains(&kind) {
            return Err(SdkError::TokenUncatalogued);
        }
        let env = scaas_ua::factory::clone_env(&t.code).ok_or(SdkError::TokenUncatalogued)?;
        if env.1.chain_uid != self.uid {
            return Err(SdkError::ChainProfileMismatch);
        }
        match of_set(&t.psid) {
            true => Ok(env.1.registry),
            false => Err(Error::PqzSetMismatch.into()),
        }
    }
}

/// The two words of the entry `of`, raw.
async fn words_at(pool: &EvmPool, at: &At, t: Address, of: &W) -> Result<[W; 2], ReadError> {
    let [ua, meta] = second_slots(of);
    Ok([
        word(pool, at, t, &ua).await?,
        word(pool, at, t, &meta).await?,
    ])
}

/// What they say; `None`: no entry with a second auditor.
fn parsed([ua, meta]: &[W; 2]) -> Option<SecondWords> {
    SecondWords::of(ua, meta).ok().flatten()
}

// --- the list ---

#[derive(Clone, Debug, PartialEq)]
struct RawListed {
    token: Token,
    length: u64,
    /// the reference at each position read, with its two words
    refs: Vec<(u64, W, [W; 2])>,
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
    let token = n.token_at(pool, at).await?;
    let who = (*ua).into();
    // no clone of the factory's has no list: refused by the caller
    if scaas_ua::factory::clone_env(&token.code).is_none() {
        return Ok(RawListed {
            token,
            length: 0,
            refs: vec![],
            number: at.number,
            hash: at.hash.0,
        });
    }
    let c = secondAuditorEntryCountCall {
        secondAuditorUA: who,
    };
    let length = view_at(pool, at, t, c).await?;
    let to = length.min(from.saturating_add(LIST_MAX));
    let read = each(from..to, |index| async move {
        let c = secondAuditorEntryAtCall {
            secondAuditorUA: who,
            index,
        };
        let of = view_at(pool, at, t, c).await?.0;
        Ok((index, of, words_at(pool, at, t, &of).await?))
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
    r: &PqzSecondAuditorListRequest,
) -> Result<PqzSecondAuditorList, SdkError> {
    let ua = w32(&r.ua)?;
    let (n, pool, choice) = named(sdk, &r.chain, &r.token)?;
    let (p, of, who) = (&pool, &n, &ua);
    let a = pool
        .read_at_block(choice, PURPOSE, |at| list_at(p, at, of, who, r.from))
        .await?;
    let sources = pool.read_by(&a.members).sources.into_iter().collect();
    let raw = a.value;
    n.holds(&raw.token)?;
    if r.from > raw.length {
        return Err(SdkError::Argument);
    }
    let (mut entries, mut refused) = (vec![], vec![]);
    for (index, of, words) in &raw.refs {
        // an entry stands at one position, so a payment is counted once
        match parsed(words).filter(|s| s.ua == ua && s.index == *index) {
            Some(s) => entries.push(PqzSecondAuditorEntry {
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
    let next = r.from.saturating_add(raw.refs.len() as u64);
    Ok(PqzSecondAuditorList {
        chain_uid: hex(&n.uid),
        token: hex(&n.token),
        entries,
        refused,
        next,
        complete: next == raw.length,
        block: raw.number,
        block_hash: hex(&raw.hash),
        sources,
    })
}

fn form(f: SecondForm) -> PqzSecondAuditorForm {
    match f {
        SecondForm::Transfer | SecondForm::TransferOpening => PqzSecondAuditorForm::Transfer,
        SecondForm::Taxed => PqzSecondAuditorForm::Taxed,
        SecondForm::Pool => PqzSecondAuditorForm::PoolWithdraw,
        SecondForm::PoolTaxed => PqzSecondAuditorForm::PoolTaxed,
    }
}

// --- one entry ---

/// The words of one entry, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Raw {
    token: Token,
    /// `None`: the two words are no entry's, and nothing more of it was asked
    behind: Option<Behind>,
    number: u64,
    hash: W,
}

/// An entry with a second auditor as the token stores it, unchecked: what whoever it pays reads of it too.
#[derive(Clone, PartialEq)]
pub(super) struct Stored {
    entry_ref: W,
    words: [W; 2],
    of: SecondAuditorRecord,
    /// the token's own auditor of the landing, where it has its copy
    auditor: Option<W>,
    code: Vec<u8>,
    other: Option<Vec<u8>>,
    tax: Option<(TaxedBlob, bool)>,
}
crate::text::name_only!(Stored);

/// What an entry's two words lead to.
#[derive(Clone, Debug, PartialEq)]
struct Behind {
    stored: Stored,
    /// the reference its list holds at the position it names
    listed: W,
    /// the second auditor's key at the version the entry names
    key: Registered,
}

/// The entry `of` of `token` at the read's block; `None`: its two words are no entry's, and nothing more was asked.
pub(super) async fn stored_at(
    (pool, at): (&EvmPool, &At),
    token: Address,
    of: &W,
) -> Result<Option<Stored>, ReadError> {
    let words = words_at(pool, at, token, of).await?;
    let Some(s) = parsed(&words) else {
        return Ok(None);
    };
    let r = (*of).into();
    let v = view_at(pool, at, token, secondAuditorOfCall { r#ref: r }).await?;
    let tax = match s.taxed() {
        true => {
            let c = secondAuditorTaxedEntryCall { r#ref: r };
            let t = view_at(pool, at, token, c).await?;
            Some((taxed_blob(&t.record), t.split))
        }
        false => None,
    };
    let other = tax.as_ref().map_or(v.other.into_array(), |(r, _)| r.other);
    let code = |a: [u8; 20]| code_within(pool, at, Address::from(a), CODE_MAX);
    Ok(Some(Stored {
        entry_ref: *of,
        words,
        auditor: match s.state_copy {
            true => Some(
                view_at(pool, at, token, auditorUAOfCall { entryRef: r })
                    .await?
                    .0,
            ),
            false => None,
        },
        code: code(v.blob.into_array()).await?,
        other: match other == [0; 20] {
            true => None,
            false => Some(code(other).await?),
        },
        tax,
        of: v,
    }))
}

impl Stored {
    /// Its words for `scaas-ua`'s readers. `token`: the chain's id and uid, and the token's address; `slots`: the token's slots 0 and 2;
    /// `listed`: the word of its second auditor's list, which that one alone asks for.
    pub(super) fn at(
        &self,
        (chain_id, chain_uid, token): (u64, W, [u8; 20]),
        [slot0, slot2]: [W; 2],
        listed: Option<W>,
    ) -> SecondAt<'_> {
        SecondAt {
            chain_id,
            chain_uid,
            token,
            slot0,
            slot2,
            entry_ref: self.entry_ref,
            second_auditor: self.words[0],
            second_auditor_meta: self.words[1],
            pay_id: self.of.payId.0,
            list_word: listed,
            auditor_ua: self.auditor,
            code: &self.code,
            other: self.other.as_deref(),
            tax: self.tax.as_ref().map(|(record, split)| SecondTax {
                record,
                split: *split,
            }),
        }
    }
    /// It is of the blob at `ptr`: the one a reader came from.
    pub(super) fn names(&self, ptr: &[u8; 20]) -> bool {
        let other = self.tax.as_ref().map(|t| t.0.other);
        let other = other.unwrap_or(self.of.other.into_array());
        self.of.blob.into_array() == *ptr || (other != [0; 20] && other == *ptr)
    }
    pub(super) fn tax_class(&self) -> Option<u8> {
        self.tax.as_ref().map(|t| t.0.tax_class)
    }
}

/// The second auditor a payment names, as its receiver reads it out of the record. A receiver compares it with the one it agreed on, before
/// it delivers: another one, or none, is told apart here alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzSecondAuditorOf {
    pub ua: String,
    /// the token's own auditor has its copy too
    pub state_copy: bool,
    /// the payment's reference, 32 bytes; 0: the payer gave none
    pub pay_id: String,
}

/// Every word of the entry `of` at the read's block, all of the one token.
async fn entry_at(pool: &EvmPool, at: At, n: &Named, of: &W) -> Result<Raw, ReadError> {
    let at = &at;
    let token = Address::from(n.token);
    let mut raw = Raw {
        token: n.token_at(pool, at).await?,
        behind: None,
        number: at.number,
        hash: at.hash.0,
    };
    let Some((_, env)) = scaas_ua::factory::clone_env(&raw.token.code) else {
        return Ok(raw);
    };
    let Some(stored) = stored_at((pool, at), token, of).await? else {
        return Ok(raw);
    };
    let s = parsed(&stored.words).ok_or_else(|| malformed(at, "an entry without its words"))?;
    let t = Place {
        pool,
        at,
        token,
        slot0: raw.token.slot0,
        registry: Address::from(env.registry),
    };
    let list = secondAuditorEntryAtCall {
        secondAuditorUA: s.ua.into(),
        index: s.index,
    };
    raw.behind = Some(Behind {
        listed: view_at(pool, at, token, list).await?.0,
        key: t.registered(&s.ua, stored.of.keyVersion).await?,
        stored,
    });
    Ok(raw)
}

impl Behind {
    fn at(&self, n: &Named, t: &Token) -> SecondAt<'_> {
        let on = (n.chain_id, n.uid, n.token);
        self.stored.at(on, [t.slot0, t.psid], Some(self.listed))
    }
}

/// The entry `r` names, handed to the one use `open` of the key it is for, after the last request: `open(key, its words, the key as the
/// registry has it, the registry)`.
async fn with_key<T: Send + 'static>(
    sdk: &Arc<Sdk>,
    r: &PqzSecondAuditorReadRequest,
    open: impl FnOnce(&PqzKey, &SecondAt, &SecondKey, &[u8; 20]) -> Result<T, Error> + Send + 'static,
) -> Result<(T, PqzSecondAuditorPlace), SdkError> {
    let (ua, seed, account, index) = holder_ua(sdk, &r.second_auditor)?;
    let of = w32(&r.entry_ref)?;
    let (n, pool, choice) = named(sdk, &r.chain, &r.token)?;
    let (p, at) = (&pool, &n);
    let a = pool
        .read_at_block(choice, PURPOSE, |b| entry_at(p, b, at, &of))
        .await?;
    let sources = pool.read_by(&a.members).sources.into_iter().collect();
    let raw = a.value;
    // --- nothing is asked of a node past this line ---
    let registry = n.holds(&raw.token)?;
    verdict_form(class_of(&raw.token.slot0)? != Class::Registry)?;
    let s = raw.behind.as_ref().and_then(|b| parsed(&b.stored.words));
    let s = s.filter(|s| s.ua == ua);
    let s = s.ok_or(SdkError::Argument)?;
    let place = PqzSecondAuditorPlace {
        chain: r.chain.clone(),
        chain_uid: hex(&n.uid),
        token: hex(&n.token),
        entry_ref: hex(&of),
        landed_block: s.landed_block,
        block: raw.number,
        block_hash: hex(&raw.hash),
        sources,
    };
    #[cfg(feature = "test-hooks")]
    let hooks = sdk.clone();
    sdk.heavy(move || {
        let b = raw.behind.as_ref().ok_or(SdkError::Argument)?;
        let version = b.stored.of.keyVersion;
        let key = seed.wallet.pqz_key_version(account, index, version)?;
        if b.key.pk() != key.pk() {
            return Err(SdkError::LegKeyMismatch);
        }
        let own = SecondKey {
            ua,
            version,
            registered: b.key.pk(),
        };
        #[cfg(feature = "test-hooks")]
        hooks.hook("pqz_second_read.open");
        Ok((open(&key, &b.at(&n, &raw.token), &own, &registry)?, place))
    })
    .await
}

async fn read(
    sdk: &Arc<Sdk>,
    r: &PqzSecondAuditorReadRequest,
) -> Result<PqzSecondAuditorRead, SdkError> {
    let open =
        |k: &PqzKey, at: &SecondAt, own: &SecondKey, _: &[u8; 20]| k.read_second_auditor(at, own);
    let (a, place): (PqzSecondRead, _) = with_key(sdk, r, open).await?;
    let legs = a.legs.iter().map(|(ua, n)| PqzAuditLeg {
        to: PqzAuditPaid::Account { ua: hex(ua) },
        amount: n.map(|n| n.to_string()),
        recipient_reads: None,
    });
    Ok(PqzSecondAuditorRead {
        legs: legs.collect(),
        payer: a.payer.map(|(ua, send_counter)| PqzSecondAuditorPayer {
            ua: hex(&ua),
            send_counter,
        }),
        pay_id: hex(&a.pay_id),
        place,
    })
}

async fn disclose(
    sdk: &Arc<Sdk>,
    r: &PqzSecondAuditorDisclosureRequest,
) -> Result<PqzSecondAuditorDisclosure, SdkError> {
    let leg = r.index as usize;
    let open = move |k: &PqzKey, at: &SecondAt, own: &SecondKey, registry: &[u8; 20]| {
        k.disclose_second_auditor(at, own, registry, leg)
    };
    let (a, place) = with_key(sdk, &r.entry, open).await?;
    Ok(PqzSecondAuditorDisclosure {
        place,
        index: r.index,
        amount: a.amount.to_string(),
        kind: a.kind,
        key_version: a.key_version,
        opening: hex(&a.proof),
    })
}

impl super::Confidential {
    /// The payments on a token that name `ua` as their second auditor, from the position `from` on, at most 64 a call, by their public
    /// words at the chain profile's final block: no key is used. A payment of a block that is not final is not here. One that is missing
    /// names another second auditor, or none. `Argument`: `from` past the list's end; `TokenUncatalogued`: no PQZ token of the chain
    /// profile's factory; `ChainProfileMismatch`, `PqzSetMismatch`; the pool's codes.
    pub async fn pqz_second_auditor_list(
        &self,
        r: PqzSecondAuditorListRequest,
    ) -> Result<PqzSecondAuditorList, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { list(&sdk, &r).await }).await
    }

    /// One payment as its second auditor reads it, at the chain profile's final block: the payee and the amount of each leg it has a copy
    /// of, the payer of a payment from a balance, the reference, and where it was read. The caller names the chain, the token and the
    /// reference, and no word of the entry. Act on it alone, and count each reference once: it is no consent, no statement to anyone
    /// else, and it says nothing of what happened to the credit afterwards. Nothing is asked of a node after the key is used.
    /// `Argument`: no entry at that block that names this key's UA in its list, or words that do not hold together, all before the key;
    /// `LegKeyMismatch`: the key registered at the entry's version is not this seed's; `PoolReleaseUnsupported`: a token of an off-chain
    /// verifier; `TokenUncatalogued`, `ChainProfileMismatch`, `PqzSetMismatch`, the pool's codes.
    pub async fn pqz_second_auditor_read(
        &self,
        r: PqzSecondAuditorReadRequest,
    ) -> Result<PqzSecondAuditorRead, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { read(&sdk, &r).await }).await
    }

    /// The second auditor's opening of its copy on one leg, for a third party the caller chose: whoever holds it learns that amount, for
    /// good. The refusals of [`Self::pqz_second_auditor_read`]; `Argument` also for a leg without its copy and for a copy that opens to
    /// no amount.
    pub async fn pqz_second_auditor_disclose(
        &self,
        r: PqzSecondAuditorDisclosureRequest,
    ) -> Result<PqzSecondAuditorDisclosure, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { disclose(&sdk, &r).await })
            .await
    }
}
