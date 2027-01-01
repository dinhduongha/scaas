// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payments a UA received on a PQZ token, from contract state alone (PFS-0003, PFS-0005, PFS-0009): the pending slots of each of
//! its key versions, oldest first. A slot's word gives the block and, of a shield, the amount; its blob gives the payment it is
//! of. No event and no transaction is read. Which words are read follows from public words alone; the key is used after the last
//! request, one slot at a time, by the opener of [`super::pqz`]'s balance (ARCH-POS-0013). UNAUDITED.
use super::pqz::{
    acct_base, field, holder_ua, key_maps, latest_of, low_addr, ns, set_ids, PQZ_KINDS,
    VERSIONS_MAX,
};
use super::pqz_key::{AcceptPqzTokenKeyExposure, Opens};
use super::pqz_opening::Entry;
use super::pqz_pool::pages::spend_slot;
use super::pqz_second_read::{stored_at, PqzSecondAuditorOf, Stored};
use super::pqz_tax_sent::Place;
use super::words::{
    add, be, class_kind, code_within, held_at, map_slot, rec_slot, word, CLASS_TOKEN, CODE_MAX,
    PURPOSE, W,
};
use crate::line::{malformed, view_at, At, Short};
use crate::op::{addr20, evm, final_block, hex, unhex, KeyRef};
use crate::tax::terms::landing;
use crate::tax::{TaxClassView, TaxLanding};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::pqz::{FeeBlob, MainBlob, SecondAt, TaxedBlob, PQZL_SPLIT_ID, STATE_LAYOUT};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_path::{bundle_shape, tail};
use scaas_ua::pqz3k::Origin;
use scaas_ua::tax::TaxClass;
use serde_json::{json, Value};

pub(super) mod abi {
    alloy::sol! {
        #[derive(Debug, Default, PartialEq, Eq)]
        struct TaxedBlobView {
            uint8 part; bool opening; bool auditorOn; bool feeLeg; bool envelope0; bool envelope1; bool sealedRef;
            uint8 taxClass; uint32 auditorEpoch; bytes32 auditorUA; address other; bool pool; bool feeShared;
            bool shared; uint8 auditorCheck;
        }
        struct TaxedLanding { uint16 termsVersion; uint16 minAmtVersion; uint16 feeFloorsVersion; uint64 fee; uint64 verifierFee; }
        struct ShieldPayer { bytes32 payer; uint64 amount; }
        function taxedBlob(address blob) external view returns (TaxedBlobView memory);
        function taxedEntry(bytes32 entryRef) external view returns (address blob, TaxedBlobView memory record, TaxedLanding memory landing);
        function secondAuditorTaxedEntry(bytes32 ref) external view returns (address blob, bool split, TaxedBlobView memory record, TaxedLanding memory landing);
        function pqzShieldPayers(bytes32 ua, uint64 keyVersion, uint64 index, uint256 from, uint256 max) external view returns (ShieldPayer[] memory);
    }
}

/// The factory kinds with taxed payments.
pub(super) const TAX_KINDS: [u16; 2] = [12, 13];
/// The slots of one call.
const SLOTS_MAX: usize = 64;
/// The most payers of one shield slot a call reads.
const PAYERS_MAX: u32 = 256;

/// The received payments of `signer`'s UA on `token` to list, from a place on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzReceivedRequest {
    /// the UA's key (`KeyRef::Ua`)
    pub signer: KeyRef,
    pub chain: String,
    /// `0x` + 40 hex
    pub token: String,
    /// the place to go on from: the key version, and how many of its credits are handled; 0 and 0: the first
    pub key_version: u64,
    pub handled: u64,
    /// how many payers of a shield slot to read, at most 256
    pub payers: u32,
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
    /// is decrypted under that key. Shown to the holder before; none: not given
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
}

/// Who shielded, and how much, in shielded units.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzShieldPayer {
    pub payer: String,
    /// decimal
    pub amount: String,
}

/// Which account of a taxed payment a credit is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzTaxRole {
    /// the net
    Payee,
    /// the tax
    TaxAccount,
    /// the hidden fee
    FeePayee,
}

/// What state says of the taxed payment a credit is of.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzReceivedTax {
    pub role: PqzTaxRole,
    pub tax_class: u8,
    pub pay_id: String,
}

/// Where a received PQZ credit came from.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzReceivedFrom {
    /// the shields and wrap-shields of one block: `total` records, `payers` the first of them; more payers where it is above
    /// their number
    Shield {
        payers: Vec<PqzShieldPayer>,
        total: u32,
    },
    /// a transfer: the sender and its counter, and the leg of it that is this UA's
    Transfer {
        entry_ref: String,
        from_ua: String,
        send_counter: u64,
        leg: u32,
        tax: Option<PqzReceivedTax>,
    },
    /// a payout of the pool, by its spend's nullifier, `0x` + 128 hex
    Pool {
        entry_ref: String,
        nullifier: String,
        tax: Option<PqzReceivedTax>,
    },
    /// the blob of the slot names no payment to this UA: told, never guessed
    Unresolved { blob: String },
}

/// Why a credit has no amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzUnread {
    /// it does not open with this UA's key of the version
    NotOpened,
    /// this SDK opens no credit of such a token: one with the sealed opening or the shared key
    /// ([`super::Confidential::pqz_balance`] refuses it too)
    NoReader,
}

/// One credit of the UA.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzReceived {
    pub key_version: u64,
    pub index: u64,
    /// the block it was credited in
    pub block: u64,
    /// decimal, in shielded units, of the UA's own leg; `None`: not read, never 0
    pub amount: Option<String>,
    pub unread: Option<PqzUnread>,
    pub from: PqzReceivedFrom,
    /// the second auditor the payment names; `None`: none
    #[serde(default)]
    pub second_auditor: Option<PqzSecondAuditorOf>,
}

/// The credits after the request's place, oldest first within each key version.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzReceivedPage {
    pub credits: Vec<PqzReceived>,
    /// the place the next call goes on from
    pub key_version: u64,
    pub handled: u64,
    /// the last credit of the last key version is among them
    pub complete: bool,
    /// the final block they were read at
    pub block: u64,
    /// the nodes that served the read, each by its digest
    pub sources: Vec<String>,
}

// CLI-SDK-0002: a log line never holds an amount, nor what tells which records are the wallet's
crate::text::name_only!(
    PqzReceived,
    PqzReceivedTax,
    PqzShieldPayer,
    Taxed,
    Of,
    Slot,
    Key,
    Rest,
    Raw
);
crate::text::variant_only!(PqzReceivedFrom {
    Shield { .. },
    Transfer { .. },
    Pool { .. },
    Unresolved { .. },
});

/// The blob of a taxed payment with its record.
#[derive(Clone, PartialEq)]
pub(super) struct Taxed {
    pub code: Vec<u8>,
    pub record: TaxedBlob,
}

/// What a slot leads to, unchecked.
#[derive(Clone, PartialEq)]
enum Of {
    Shield(Vec<(W, u64)>),
    Blob {
        ptr: [u8; 20],
        code: Vec<u8>,
        /// of a taxed payment: the main blob; its landing where the seller's call asked for it
        taxed: Option<Box<(Taxed, Option<TaxLanding>)>>,
        /// the slot's own blob is that payment's fee blob, whose record this is
        fee: Option<TaxedBlob>,
        /// what the holder's check of it takes, on a token with the opening
        check: Option<Box<Entry>>,
        /// the payment with a second auditor its bytes say it is of
        second: Option<Box<Stored>>,
    },
}

#[derive(Clone, PartialEq)]
struct Slot {
    version: u64,
    index: u64,
    word: W,
    of: Of,
}

/// The key record of a version with credits, and its code.
#[derive(Clone, PartialEq)]
struct Key {
    version: u64,
    record: W,
    code: Vec<u8>,
}

#[derive(Clone, PartialEq)]
struct Rest {
    slot0: W,
    versions: W,
    keys: Vec<Key>,
    slots: Vec<Slot>,
    /// `None`: the versions are above [`VERSIONS_MAX`]
    next: Option<(u64, u64, bool)>,
    scale: String,
}

#[derive(Clone, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    number: u64,
    rest: Option<Rest>,
}

/// What is asked: chosen by the request alone.
struct Plan {
    factory: Address,
    token: Address,
    chain_id: u64,
    chain_uid: W,
    ua: W,
    version: u64,
    handled: u64,
    payers: u32,
    /// the words of each landing whose payee is the UA
    landings: bool,
}

pub(super) fn taxed_blob(v: &abi::TaxedBlobView) -> TaxedBlob {
    TaxedBlob {
        part: v.part,
        pool: v.pool,
        fee_shared: v.feeShared,
        opening: v.opening,
        auditor_on: v.auditorOn,
        fee_leg: v.feeLeg,
        envelope0: v.envelope0,
        envelope1: v.envelope1,
        sealed_ref: v.sealedRef,
        tax_class: v.taxClass,
        auditor_epoch: v.auditorEpoch,
        auditor_ua: v.auditorUA.0,
        other: v.other.into_array(),
    }
}

/// The words the taxed payment `t` landed under: a payment's from a balance by the versions its record keeps, a pool payout's from
/// its own blob, the public fee from its spend's record.
async fn landing_of(
    pool: &EvmPool,
    at: &At,
    p: &Plan,
    t: &Taxed,
) -> Result<Option<TaxLanding>, ReadError> {
    // a payment that is not its record's is a bad answer, never one passed over
    let bad = || malformed(at, "not the blob its record says");
    let b = MainBlob::parse(&t.code, &t.record).map_err(|_| bad())?;
    let origin = b.tail.origin.ok_or_else(bad)?;
    if b.payee != p.ua {
        return Ok(None);
    }
    if let Origin::Pool { nullifier } = &origin {
        // the numbers of its record are 0: `taxedEntry` and the rows are a payment's from a balance
        let w = b.terms.as_ref().ok_or_else(bad)?;
        let nf: Vec<u8> = nullifier.iter().flat_map(|x| x.to_be_bytes()).collect();
        let key = scaas_ua::keccak256(&nf);
        // `salt(16) ‖ fee(8) ‖ …` from the low end
        let second = word(pool, at, p.token, &add(&spend_slot(&key), 1)).await?;
        let fee = second[8..16]
            .iter()
            .fold(0, |a, x| (a << 8) | u64::from(*x));
        return Ok(Some(TaxLanding {
            terms: TaxClassView::from(&TaxClass {
                id: t.record.tax_class,
                retired: false,
                words: w.words,
            }),
            min_amt: w.min_amt,
            fee_rate_min_ppm: w.fee_rate_lo,
            fee_floor: w.fee_floor,
            fee: fee.to_string(),
        }));
    }
    let c = abi::taxedEntryCall {
        entryRef: origin
            .entry_ref(p.chain_id, &p.chain_uid, &p.token.into_array())
            .into(),
    };
    let e = view_at(pool, at, p.token, c).await?;
    if taxed_blob(&e.record) != t.record {
        return Err(malformed(at, "an entry of another payment than its blob"));
    }
    let l = &e.landing;
    let versions = [l.termsVersion, l.minAmtVersion, l.feeFloorsVersion];
    let class = t.record.tax_class;
    let l = landing(pool, at, p.token, class, versions, l.fee.to_string()).await?;
    Ok(Some(l))
}

/// What the slot word `e` at `index` of `version` leads to; `tax`: the token has taxed payments.
async fn of_slot(
    pool: &EvmPool,
    at: &At,
    p: &Plan,
    (version, index): (u64, u64),
    e: &W,
    (tax, place): (bool, Option<&Place<'_>>),
) -> Result<Of, ReadError> {
    // `blob(160) ‖ uOff(16) ‖ vOff(16) ‖ block(64)`; `vOff` 0: a shield, its amount in the blob's low 64 bits, the number of its
    // records less one in `uOff`
    if e[22..24] == [0, 0] {
        if p.payers == 0 {
            return Ok(Of::Shield(vec![]));
        }
        let c = abi::pqzShieldPayersCall {
            ua: p.ua.into(),
            keyVersion: version,
            index,
            from: alloy::primitives::U256::ZERO,
            max: alloy::primitives::U256::from(p.payers),
        };
        let rows = view_at(pool, at, p.token, c).await?;
        if rows.len() as u64 != u64::from(records(e).min(p.payers)) {
            return Err(malformed(at, "another number of payers than the slot's"));
        }
        let rows = rows.iter().map(|x| (x.payer.0, x.amount)).collect();
        return Ok(Of::Shield(rows));
    }
    let ptr = low_addr(e, 12);
    let blob = Address::from(ptr);
    let code = code_within(pool, at, blob, CODE_MAX).await?;
    // a payment with a second auditor is stored by a layout of its own, which the twin's views do not answer for (SAU-0038); what its
    // bytes say is a place to look and no proof
    let marked = SecondAt::reference_of(&code, p.chain_id, &p.chain_uid, &p.token.into_array());
    if let Ok(Some(of)) = marked {
        let second = stored_at((pool, at), p.token, &of).await?;
        return Ok(Of::Blob {
            ptr,
            code,
            taxed: None,
            fee: None,
            check: None,
            second: second.map(Box::new),
        });
    }
    let check = match place {
        Some(t) => {
            let on = (p.chain_id, &p.chain_uid);
            Some(Box::new(
                t.credit(on, &p.ua, (index, *e), code.clone()).await?,
            ))
        }
        None => None,
    };
    let mut out = (None, None);
    if tax {
        let c = |blob| abi::taxedBlobCall { blob };
        let r = taxed_blob(&view_at(pool, at, p.token, c(blob)).await?);
        let main = match r.part {
            1 => Some(Taxed {
                code: code.clone(),
                record: r,
            }),
            2 => {
                let other = Address::from(r.other);
                let record = taxed_blob(&view_at(pool, at, p.token, c(other)).await?);
                let code = code_within(pool, at, other, CODE_MAX).await?;
                Some(Taxed { code, record })
            }
            _ => None,
        };
        if let Some(t) = main {
            let l = match p.landings && r.part == 1 {
                true => landing_of(pool, at, p, &t).await?,
                false => None,
            };
            out = (Some(Box::new((t, l))), (r.part == 2).then_some(r));
        }
    }
    Ok(Of::Blob {
        ptr,
        code,
        taxed: out.0,
        fee: out.1,
        check,
        second: None,
    })
}

/// How many shields the slot `e` holds the records of.
fn records(e: &W) -> u32 {
    u32::from(u16::from_be_bytes([e[20], e[21]])) + 1
}

async fn fetch(pool: &EvmPool, at: At, p: &Plan, short: &Short) -> Result<Raw, ReadError> {
    let at = &at;
    let tok = |slot: W| async move { word(pool, at, p.token, &slot).await };
    let rec = word(pool, at, p.factory, &rec_slot(&p.token.into_array())).await?;
    let code = code_within(pool, at, p.token, CODE_MAX).await?;
    let psid = tok(ns("psid")).await?;
    let raw = |rest| Raw {
        rec,
        code: code.clone(),
        psid,
        number: at.number,
        rest,
    };
    let (class, kind) = class_kind(&rec);
    let env = scaas_ua::factory::clone_env(&code);
    let (true, Some((_, env))) = (class == CLASS_TOKEN && PQZ_KINDS.contains(&kind), env) else {
        return Ok(raw(None));
    };
    let slot0 = tok(ns("disclosureMode")).await?;
    let (keys_of, versions_of) = key_maps(&slot0, &p.token, &p.ua);
    let (_, home) = held_at(pool, at, Address::from(env.registry), &p.ua).await?;
    let versions = word(pool, at, home, &versions_of).await?;
    let latest = latest_of(&versions);
    // a credit of a token with the opening is read with what the holder's check of it needs; a seller's walk opens none
    let place = Place {
        pool,
        at,
        token: p.token,
        slot0,
        registry: Address::from(env.registry),
    };
    let place = (field(&slot0, "pqzOpening") == 1 && !p.landings).then_some(&place);
    let mut out = Rest {
        slot0,
        versions,
        keys: vec![],
        slots: vec![],
        next: None,
        scale: String::new(),
    };
    if latest >= VERSIONS_MAX {
        return Ok(raw(Some(out)));
    }
    if p.version > latest {
        return Err(short.at(at));
    }
    let tax = TAX_KINDS.contains(&kind);
    if p.landings && tax {
        let c = crate::tax::terms::shieldScaleCall {};
        out.scale = view_at(pool, at, p.token, c).await?.to_string();
    }
    let pending = STATE_LAYOUT.iter().find(|r| r.0 == "acct[U][7].pending[3]");
    let pending = pending
        .map(|r| r.2)
        .ok_or_else(|| malformed(at, "layout"))?;
    let (mut version, mut index) = (p.version, p.handled);
    loop {
        let base = acct_base(&p.ua, version);
        let count = field(&tok(base).await?, "acct[U][7].pendingCount");
        if index > count {
            return Err(short.at(at));
        }
        if index < count && out.slots.len() < SLOTS_MAX {
            let record = word(pool, at, home, &map_slot(&be(version), &keys_of)).await?;
            let ptr = Address::from(low_addr(&record, 0));
            let code = code_within(pool, at, ptr, super::pqz_pool::keys::KEY_CODE).await?;
            out.keys.push(Key {
                version,
                record,
                code,
            });
        }
        let map = add(&base, pending);
        while index < count && out.slots.len() < SLOTS_MAX {
            let e = tok(map_slot(&be(index), &map)).await?;
            let of = of_slot(pool, at, p, (version, index), &e, (tax, place)).await?;
            out.slots.push(Slot {
                version,
                index,
                word: e,
                of,
            });
            index += 1;
        }
        let complete = index == count && version == latest;
        if index < count || complete {
            out.next = Some((version, index, complete));
            return Ok(raw(Some(out)));
        }
        (version, index) = (version + 1, 0);
    }
}

/// What a blob slot says, checked against the UA: its origin, its leg, its tax. `None`: no payment to this UA.
fn from_blob(p: &Plan, s: &Slot, x: &Rest, psid: W) -> Option<PqzReceivedFrom> {
    let Of::Blob {
        ptr,
        code,
        taxed,
        fee,
        second,
        ..
    } = &s.of
    else {
        return None;
    };
    let opening = field(&x.slot0, "pqzOpening") == 1;
    let (origin, leg, tax) = match (taxed.as_deref(), fee) {
        _ if second.is_some() => of_second(p, (ptr, code), second.as_deref()?, [x.slot0, psid])?,
        (Some((t, _)), f) => {
            let b = MainBlob::parse(&t.code, &t.record).ok()?;
            let of_fee = match f {
                Some(f) => {
                    let f = FeeBlob::parse(code, f).ok()?;
                    (Some(f.origin) == b.tail.origin).then_some(f.fee_payee)
                }
                None => b.fee.map(|f| f.fee_payee),
            };
            let role = match (f.is_some(), of_fee) {
                (_, Some(x)) if x == p.ua => PqzTaxRole::FeePayee,
                (false, _) if b.payee == p.ua => PqzTaxRole::Payee,
                (false, _) if b.tax_account == p.ua => PqzTaxRole::TaxAccount,
                _ => return None,
            };
            let tax = PqzReceivedTax {
                role,
                tax_class: t.record.tax_class,
                pay_id: hex(&b.pay_id),
            };
            (b.tail.origin?, role as u32, Some(tax))
        }
        (None, _) => {
            let t = tail(code.get(1..)?).ok()?;
            let origin = t.origin?;
            let v_off = usize::from(u16::from_be_bytes([s.word[22], s.word[23]]));
            let shape = match opening || matches!(origin, Origin::Pool { .. }) {
                // one leg, and the auditor's copy where its key version stands beside the receiver's
                true => (1, 1, t.kv.len() == 2),
                false => bundle_shape(t.r_len, PKP, VP).ok()?,
            };
            let (g, m, audited) = shape;
            let (first, each) = (16 + PKP * g, 32 + VP * (1 + usize::from(audited)));
            let at = v_off.checked_sub(first)?;
            let j = at / each;
            let end = first + each * (j + 1);
            let to = code.get(1..)?.get(end - 32..end)?;
            if at % each != 0 || j >= m || to != p.ua {
                return None;
            }
            (origin, j as u32, None)
        }
    };
    let entry_ref = origin.entry_ref(p.chain_id, &p.chain_uid, &p.token.into_array());
    let entry_ref = hex(&entry_ref);
    Some(match origin {
        Origin::Balance {
            from_ua,
            send_counter,
        } => PqzReceivedFrom::Transfer {
            entry_ref,
            from_ua: hex(&from_ua),
            send_counter,
            leg,
            tax,
        },
        Origin::Pool { nullifier } => {
            let nf: Vec<u8> = nullifier.iter().flat_map(|x| x.to_be_bytes()).collect();
            PqzReceivedFrom::Pool {
                entry_ref,
                nullifier: hex(&nf),
                tax,
            }
        }
    })
}

/// [`from_blob`] of the payment `b` with a second auditor, whose blob at `ptr` the slot names: its words hold together, it is that blob's, and
/// one of its legs is this UA's. No key of it is used.
fn of_second(
    p: &Plan,
    (ptr, code): (&[u8; 20], &[u8]),
    b: &Stored,
    slots: [W; 2],
) -> Option<(Origin, u32, Option<PqzReceivedTax>)> {
    let at = b.at((p.chain_id, p.chain_uid, p.token.into_array()), slots, None);
    let named = at.named().ok().filter(|_| b.names(ptr))?;
    let legs = at.stored().ok()?.legs;
    // no two legs of one payment are one UA's (`DuplicateRecipient`)
    let leg = legs.iter().position(|l| l.0 == p.ua)?;
    // the blob ends by its origin, that origin's kind and the count of its readers
    let origin = match code.split_last_chunk::<2>()? {
        (d, [1, _]) => {
            let (from_ua, n) = d.last_chunk::<40>()?.split_first_chunk::<32>()?;
            Origin::Balance {
                from_ua: *from_ua,
                send_counter: n.iter().fold(0, |a, x| (a << 8) | u64::from(*x)),
            }
        }
        (d, [2, _]) => {
            let mut nullifier = [0; 8];
            let words = d.last_chunk::<64>()?.as_chunks::<8>().0;
            for (x, w) in nullifier.iter_mut().zip(words) {
                *x = u64::from_be_bytes(*w);
            }
            Origin::Pool { nullifier }
        }
        _ => return None,
    };
    let tax = b.tax_class().map(|tax_class| PqzReceivedTax {
        role: match leg {
            0 => PqzTaxRole::Payee,
            1 => PqzTaxRole::TaxAccount,
            _ => PqzTaxRole::FeePayee,
        },
        tax_class,
        pay_id: hex(&named.pay_id),
    });
    Some((origin, leg as u32, tax))
}

/// The `balance` request of the credit `s` alone: an account whose only unit is that slot, read by key `k`.
fn alone(p: &Plan, r: &Raw, x: &Rest, k: &Key, s: &Slot) -> Value {
    let Of::Blob { ptr, code, .. } = &s.of else {
        return Value::Null;
    };
    // `pendingCount(8) ‖ rolled(8) ‖ floor(8) ‖ cleared(8)` from the low end
    let mut counters = [0u8; 32];
    counters[24..].copy_from_slice(&(s.index + 1).to_be_bytes());
    counters[16..24].copy_from_slice(&s.index.to_be_bytes());
    let none = hex(&[0; 32]);
    let blob = |a: &[u8; 20], c: &[u8]| json!({"address": hex(a), "code": hex(c)});
    json!({"chainUid": hex(&p.chain_uid), "token": hex(p.token.as_slice()), "block": r.number, "psid": hex(&r.psid),
        "keyRecord": hex(&k.record), "pqzVerifyMode": field(&x.slot0, "pqzVerifyMode"), "ua": hex(&p.ua),
        "account": [hex(&counters), none, none, none],
        "pending": [{"index": s.index, "word": hex(&s.word)}], "accWords": [],
        "sendCounterWord": none, "keyVersion": s.version, "keyVersions": hex(&x.versions), "forOp7": false,
        "blobs": [blob(&low_addr(&k.record, 0), &k.code), blob(ptr, code)]})
}

/// A checked walk.
pub(super) struct Walked {
    plan: Plan,
    raw: Raw,
    rest: Rest,
    pub next: (u64, u64, bool),
    pub sources: Vec<String>,
}

/// The slots after `r`'s place of a token of one of `kinds`; the last request is made here.
pub(super) async fn walk(
    sdk: &Sdk,
    r: &PqzReceivedRequest,
    kinds: &[u16],
    landings: bool,
) -> Result<Walked, SdkError> {
    if r.payers > PAYERS_MAX {
        return Err(SdkError::Argument);
    }
    let (ua, ..) = holder_ua(sdk, &r.signer)?;
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let uid = unhex(&chain_profile.chain_uid)?;
    let plan = Plan {
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        token: Address::from(addr20(&r.token.to_ascii_lowercase())?),
        chain_id,
        chain_uid: uid.try_into().map_err(|_| SdkError::Argument)?,
        ua,
        version: r.key_version,
        handled: r.handled,
        payers: r.payers,
        landings,
    };
    let (p, q, short) = (&pool, &plan, Short::default());
    let a = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |at| {
            fetch(p, at, q, &short)
        })
        .await;
    let a = a.map_err(|e| short.refusal(p, PURPOSE, e))?;
    let sources = pool.read_by(&a.members).sources.into_iter().collect();
    let mut raw = a.value;
    let (class, kind) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !kinds.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != plan.chain_uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    let rest = raw.rest.take().ok_or(SdkError::Internal)?;
    let next = rest.next.ok_or(SdkError::Argument)?;
    Ok(Walked {
        plan,
        raw,
        rest,
        next,
        sources,
    })
}

/// A taxed payment to the UA as the walk found it.
pub(super) struct TaxedCredit<'a> {
    pub block: u64,
    pub from: PqzReceivedFrom,
    pub main: &'a Taxed,
    pub landing: &'a TaxLanding,
}

impl Walked {
    pub(super) fn ua(&self) -> &W {
        &self.plan.ua
    }
    pub(super) fn block(&self) -> u64 {
        self.raw.number
    }
    pub(super) fn scale(&self) -> &str {
        &self.rest.scale
    }
    fn opening(&self) -> bool {
        field(&self.rest.slot0, "pqzOpening") == 1
    }

    /// The second auditor the payment of the slot `s` names, out of the public words alone.
    fn second(&self, s: &Slot) -> Option<PqzSecondAuditorOf> {
        let Of::Blob {
            second: Some(b), ..
        } = &s.of
        else {
            return None;
        };
        let p = &self.plan;
        let on = (p.chain_id, p.chain_uid, p.token.into_array());
        let n = b
            .at(on, [self.rest.slot0, self.raw.psid], None)
            .named()
            .ok()?;
        Some(PqzSecondAuditorOf {
            ua: hex(&n.second_auditor),
            state_copy: n.state_copy,
            pay_id: hex(&n.pay_id),
        })
    }

    /// The taxed payments whose payee is the UA.
    pub(super) fn taxed(&self) -> Vec<TaxedCredit<'_>> {
        let slots = self.rest.slots.iter().filter_map(|s| {
            // a shield, no taxed payment, or one whose payee is another
            let Of::Blob {
                taxed: Some(t),
                fee: None,
                ..
            } = &s.of
            else {
                return None;
            };
            let (main, Some(landing)) = &**t else {
                return None;
            };
            Some(TaxedCredit {
                block: block(&s.word),
                from: from_blob(&self.plan, s, &self.rest, self.raw.psid)?,
                main,
                landing,
            })
        });
        slots.collect()
    }

    /// Whether `pqz_balance` opens a token's credits: of this build's set, by the relation its key class has.
    fn opens(&self) -> bool {
        let (pqzl, pqzh) = set_ids();
        match self.opening() {
            true => self.raw.psid == PQZL_SPLIT_ID,
            false => self.raw.psid == pqzl || Some(self.raw.psid) == pqzh,
        }
    }

    /// The amount of the credit `s`, opened by the UA's key of its version.
    async fn amount(
        &self,
        sdk: &Sdk,
        (opens, signer): (&Opens, &KeyRef),
        s: &Slot,
    ) -> Result<Option<String>, SdkError> {
        let k = self.rest.keys.iter().find(|k| k.version == s.version);
        let k = k.ok_or(SdkError::Internal)?;
        let (_, key) = opens.key(sdk, (signer, s.version))?;
        let offchain = field(&self.rest.slot0, "pqzVerifyMode") == 1;
        let own = k.code.split_first() == Some((&0, &key.pk()[..]));
        if !own || !(offchain || k.record[11] == 1) {
            return Ok(None);
        }
        let of = (self.rest.slot0, self.raw.psid);
        let words = match &s.of {
            Of::Blob { check: Some(e), .. } => {
                // a marked credit counts for nothing
                if s.word[24] & 0x80 != 0 {
                    return Ok(None);
                }
                let (p, on) = (&self.plan, |k| field(&self.rest.slot0, k));
                let mut v = json!({"chainUid": hex(&p.chain_uid), "token": hex(p.token.as_slice()), "block": self.raw.number,
                    "psid": hex(&self.raw.psid), "pqzVerifyMode": 1, "pqzOwnKey": on("pqzOwnKey"), "pqzOpening": 1,
                    "ua": hex(&p.ua), "keyVersion": s.version, "keyVersions": hex(&self.rest.versions), "sendCounter": 0});
                for (k, x) in e.alone() {
                    super::set(&mut v, k, x)?;
                }
                v
            }
            _ => alone(&self.plan, &self.raw, &self.rest, k, s),
        };
        match key.balance(sdk, of, &words).await {
            // on a token with the opening, one that failed the holder's check is left out of the window
            Ok(v) if v.get("p").and_then(Value::as_u64) == Some(s.index) => Ok(None),
            Ok(v) => {
                let n = v.get("value").ok_or(SdkError::Internal)?;
                Ok(Some(n.to_string().trim_matches('"').to_string()))
            }
            // it did not open: the holder's to know, and nothing is asked again
            Err(e) if e.code() == "Argument" => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// The creation block of a slot's word, its skip mark (bit 63) left out.
fn block(e: &W) -> u64 {
    let b = e[24..].iter().fold(0, |a, x| (a << 8) | u64::from(*x));
    b & !(1 << 63)
}

async fn received(sdk: &Sdk, r: &PqzReceivedRequest) -> Result<PqzReceivedPage, SdkError> {
    use PqzUnread::{NoReader, NotOpened};
    let on = (r.chain.as_str(), r.token.as_str());
    let accept = r.accept_token_key_exposure.as_ref();
    let opens = Opens::of(sdk, &r.signer, on, accept).await?;
    let w = walk(sdk, r, &PQZ_KINDS, false).await?;
    // --- nothing is asked of a node past this line ---
    let mut credits = Vec::with_capacity(w.rest.slots.len());
    for s in &w.rest.slots {
        let (amount, unread, from) = match &s.of {
            Of::Shield(payers) => {
                let n = s.word[12..20].iter();
                let n = n.fold(0u64, |a, x| (a << 8) | u64::from(*x));
                let one = |(payer, amount): &(W, u64)| PqzShieldPayer {
                    payer: hex(payer),
                    amount: amount.to_string(),
                };
                let from = PqzReceivedFrom::Shield {
                    payers: payers.iter().map(one).collect(),
                    total: records(&s.word),
                };
                (Some(n.to_string()), None, from)
            }
            Of::Blob { ptr, .. } => match from_blob(&w.plan, s, &w.rest, w.raw.psid) {
                None => {
                    let blob = hex(ptr);
                    let from = PqzReceivedFrom::Unresolved { blob };
                    (None, Some(NotOpened), from)
                }
                // on a token with the opening the holder's check of a payment with a second auditor is not asked here yet
                Some(from) if !w.opens() || (w.opening() && w.second(s).is_some()) => {
                    (None, Some(NoReader), from)
                }
                Some(from) => {
                    let n = w.amount(sdk, (&opens, &r.signer), s).await?;
                    let unread = n.is_none().then_some(NotOpened);
                    (n, unread, from)
                }
            },
        };
        credits.push(PqzReceived {
            key_version: s.version,
            index: s.index,
            block: block(&s.word),
            amount,
            unread,
            second_auditor: match from {
                PqzReceivedFrom::Unresolved { .. } => None,
                _ => w.second(s),
            },
            from,
        });
    }
    let (key_version, handled, complete) = w.next;
    Ok(PqzReceivedPage {
        credits,
        key_version,
        handled,
        complete,
        block: w.raw.number,
        sources: w.sources,
    })
}

impl super::Confidential {
    /// The payments `r.signer`'s UA received on `r.token` after the request's place, at most 64 a call (PFS-0005): each with its
    /// block, where it came from (a transfer's sender, a shield's payers, a pool payout's nullifier) and the amount of the UA's own
    /// leg. From contract state alone: no event and no transaction is asked for. `TokenUncatalogued`: no PQZ token; `Argument`: a
    /// place past the UA's last credit at every node of one block, more than 64 key versions, `payers` above 256; the pool's codes, of
    /// which `EndpointAllFailed` with a failure of the kind `BehindHead`: the node asked ends below the place, and may be behind;
    /// `TokenKeyExposureNotAccepted`: before a word of the holder is read.
    pub async fn pqz_received(&self, r: PqzReceivedRequest) -> Result<PqzReceivedPage, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { received(&sdk, &r).await })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CLI-SDK-0002: which nullifier, entry or blob is the wallet's shows in no log line, read or answered.
    #[test]
    fn a_received_payment_prints_no_field() {
        let of = Of::Blob {
            ptr: [0xe7; 20],
            code: vec![0xe7],
            taxed: None,
            fee: None,
            check: None,
            second: None,
        };
        let key = Key {
            version: 1,
            record: [0xe7; 32],
            code: vec![0xe7],
        };
        let slot = Slot {
            version: 1,
            index: 1,
            word: [0xe7; 32],
            of: of.clone(),
        };
        let rest = Rest {
            slot0: [0xe7; 32],
            versions: [0xe7; 32],
            keys: vec![key.clone()],
            slots: vec![slot.clone()],
            next: None,
            scale: "1".into(),
        };
        let raw = Raw {
            rec: [0xe7; 32],
            code: vec![0xe7],
            psid: [0xe7; 32],
            number: 1,
            rest: Some(rest.clone()),
        };
        let shown = format!("{of:?} {key:?} {slot:?} {rest:?} {raw:?}");
        assert_eq!(shown, "Of Key Slot Rest Raw");
        let tax = PqzReceivedTax {
            role: PqzTaxRole::Payee,
            tax_class: 1,
            pay_id: "e7".into(),
        };
        let from = PqzReceivedFrom::Pool {
            entry_ref: "e7".into(),
            nullifier: "e7".into(),
            tax: Some(tax.clone()),
        };
        assert_eq!(format!("{tax:?} {from:?}"), "PqzReceivedTax Pool");
    }
}
