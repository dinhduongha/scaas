// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The credits of a Zether account from contract state alone (PFS-0001, PFS-0002, PFS-0007, PFS-0008): one walk over its own
//! `pendingSeq`, every word found from the one before it, no event and no transaction read. The walk is every request there is;
//! the key is used after the last one, and what it decides goes to the caller alone (ARCH-POS-0013). UNAUDITED.
#[cfg(feature = "zether-anon")]
use super::pool_notes::{credit_words, taxed_records};
#[cfg(feature = "zether-anon")]
use super::pool_read::{
    credit_at, deposit_label_slot, field as pool_field, slot_of, taxed_at, CreditWords, TaxedWords,
};
use super::read::{field, ns};
use super::words::{
    add, be, bytes_at, class_kind, code_within, map_slot, pointed, rec_slot, word, Words,
    CLASS_TOKEN, CODE_MAX, PURPOSE, W,
};
use super::zether_second_read::ZetherSecondAuditorOf;
use super::zether_tax::w32;
use super::zether_tax_sent::{
    apart_at, code_of, layout_of, parsed, second_at, set_second, slots, tax_record_at, Apart,
    SecondWords, Words2,
};
use super::{handle, set, ZetherTaxCreditsRequest};
use crate::line::{malformed, view_at, At, Short};
use crate::op::{addr20, evm, final_block, hex};
use crate::tax::terms::landing;
use crate::tax::TaxLanding;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::zether_tax::{Receiver, ZetherCredit, CREDITS_MAX};
use scaas_ua::wallet::{Error, PoolAmount};
use serde_json::{json, Value};
use zether_prover::aud2_state::Second;
use zether_prover::state::pool_map;

mod abi {
    alloy::sol! {
        struct TaxedEntry {
            bytes32 fromUA; uint64 sendCounter; uint8 taxClass; bool feeLeg; bool auditorOn; bool envelopePayee;
            bool envelopeTax; bytes32 payId; address envelopeData; uint16 termsVersion; uint16 minAmtVersion;
            uint16 feeFloorsVersion; uint256 fee;
        }
        function taxedEntry(bytes32 entryRef) external view returns (TaxedEntry memory);
        function secondAuditorTaxedEntry(bytes32 ref) external view returns (TaxedEntry memory);
    }
}

/// One credit's words, unchecked.
#[derive(Clone, PartialEq)]
struct Credit {
    index: Words2,
    of: Of,
}

#[derive(Clone, PartialEq)]
enum Of {
    Shield([Words2; 2]),
    Named {
        /// the word's record on the token, and its record on the pool
        record: [Words2; 3],
        nullifier: Words2,
        second: SecondWords,
        behind: Box<Behind>,
    },
}

/// What the record that exists leads to; nothing where both or neither does, and for a spend without the feature `zether-anon`,
/// whose hidden payouts are then refused in their place.
// `Of` holds it in a box
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq)]
enum Behind {
    Nothing,
    Transfer {
        envelopes: Option<Vec<u8>>,
        entry: Words,
        ptr: W,
        memo: Words,
        blob: Option<Vec<u8>>,
        apart: Apart,
        /// a taxed payment's
        landing: Option<TaxLanding>,
    },
    #[cfg(feature = "zether-anon")]
    Ragequit {
        label: Words2,
        deposit: [Words2; 3],
    },
    #[cfg(feature = "zether-anon")]
    Hidden(CreditWords),
    #[cfg(feature = "zether-anon")]
    Taxed(Box<TaxedWords>, TaxLanding),
}

#[derive(Clone, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    last: u64,
    credits: Vec<Credit>,
    number: u64,
}

/// `n` words from `slot`.
async fn run<const N: usize>(
    pool: &EvmPool,
    at: &At,
    token: Address,
    slot: W,
) -> Result<[Words2; N], ReadError> {
    let mut out = [([0; 32], [0; 32]); N];
    for (i, x) in (0..).zip(&mut out) {
        let s = add(&slot, i);
        *x = (s, word(pool, at, token, &s).await?);
    }
    Ok(out)
}

/// The words of the spend `nf` whose record is `n`, by its kind.
#[cfg(feature = "zether-anon")]
async fn spend_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    nf: &W,
    n: &W,
) -> Result<Behind, ReadError> {
    Ok(match n[31] {
        2 => {
            let index = n[7..11].iter().fold(0, |a, x| (a << 8) | u64::from(*x));
            let slot = deposit_label_slot(index).map_err(|_| malformed(at, "layout"))?;
            let label = word(pool, at, token, &slot).await?;
            let first = slot_of("deposits[V].depositor", &label);
            let first = first.map_err(|_| malformed(at, "layout"))?;
            Behind::Ragequit {
                label: (slot, label),
                deposit: run(pool, at, token, first).await?,
            }
        }
        3 | 5 => Behind::Hidden(credit_at(pool, at, token, nf, n[31] == 5).await?),
        4 | 6 => {
            let t = taxed_at(pool, at, token, nf, n[31] == 6).await?;
            // the same fields with a second auditor
            let w = &t.tax[0].1;
            let of = |l: &str| {
                let v = pool_field(w, &format!("poolTaxRecords[V].{l}"));
                v.map(|v| v as u16).map_err(|_| malformed(at, "layout"))
            };
            let versions = [
                of("termsVersion")?,
                of("minAmtVersion")?,
                of("feeFloorsVersion")?,
            ];
            // the spend's own public fee, in its record
            let fee = n[11..19].iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
            let l = landing(pool, at, token, w[31], versions, fee.to_string()).await?;
            Behind::Taxed(Box::new(t), l)
        }
        _ => Behind::Nothing,
    })
}

/// The words the taxed payment `entry_ref` of `class` landed under, by the versions beside its pointer `ptr`, and its public
/// fee, which the token's view gives (PFS-0012, PFS-0017).
async fn landed_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    entry_ref: &W,
    (class, ptr, second): (u8, &W, bool),
) -> Result<TaxLanding, ReadError> {
    // the pointer's word has the same fields with a second auditor
    let of = |l: &str| {
        let v = field(ptr, &format!("entryPtrs[V].{l}"));
        v.map(|v| v as u16).map_err(|_| malformed(at, "layout"))
    };
    let versions = [
        of("termsVersion")?,
        of("minAmtVersion")?,
        of("feeFloorsVersion")?,
    ];
    let r = entry_ref.into();
    let e = match second {
        false => view_at(pool, at, token, abi::taxedEntryCall { entryRef: r }).await?,
        true => {
            view_at(
                pool,
                at,
                token,
                abi::secondAuditorTaxedEntryCall { r#ref: r },
            )
            .await?
        }
    };
    let said = [e.termsVersion, e.minAmtVersion, e.feeFloorsVersion];
    if (e.taxClass, said) != (class, versions) {
        return Err(malformed(at, "a view of another payment than its record"));
    }
    landing(pool, at, token, class, versions, e.fee.to_string()).await
}

/// The words of the transfer `entry_ref` whose record's first word is `record`, in the mappings its second auditor's words name.
async fn transfer_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    entry_ref: &W,
    record: &W,
    second: Option<&Second>,
) -> Result<Behind, ReadError> {
    let slot = |l: &str| {
        let s = ns(l).map_err(|_| malformed(at, "the token's layout"))?;
        Ok::<_, ReadError>(map_slot(entry_ref, &s))
    };
    let [ptrs, records, memos] = layout_of(second);
    let ptr = word(pool, at, token, &slot(ptrs)?).await?;
    let apart = apart_at(pool, at, token, entry_ref, second).await?;
    let record = apart.terms(record);
    let class = field(record, "entryRecords[V].taxClass");
    let landing = match class.map_err(|_| malformed(at, "layout"))? as u8 {
        0 => None,
        class => {
            let of = (class, &ptr, second.is_some());
            Some(landed_at(pool, at, token, entry_ref, of).await?)
        }
    };
    Ok(Behind::Transfer {
        landing,
        envelopes: pointed(pool, at, record).await?,
        entry: bytes_at(pool, at, token, slot(records)?).await?,
        memo: bytes_at(pool, at, token, slot(memos)?).await?,
        blob: pointed(pool, at, &ptr).await?,
        ptr,
        apart,
    })
}

/// The credits after `handled` at the read's block: which words are read follows from public words alone.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (factory, token): (Address, Address),
    ua: &W,
    handled: u64,
    (kinds, short): (&[u16], &Short),
) -> Result<Raw, ReadError> {
    let at = &at;
    let slot = |l: &str| ns(l).map_err(|_| malformed(at, "the token's layout"));
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = code_within(pool, at, token, CODE_MAX).await?;
    let psid = word(pool, at, token, &slot("psid")?).await?;
    let counters = add(&map_slot(ua, &slot("acct[U].accSeq")?), 4);
    let counters = word(pool, at, token, &counters).await?;
    let last = field(&counters, "acct[U].pendingSeq").map_err(|_| malformed(at, "layout"))?;
    let (class, kind) = class_kind(&rec);
    if handled > last && class == CLASS_TOKEN && kinds.contains(&kind) {
        return Err(short.at(at));
    }
    let refs = map_slot(ua, &slot("creditRefs[U][3]")?);
    let shields = map_slot(ua, &slot("shieldRecords[U][5].payer")?);
    let mut credits = vec![];
    for before in (handled..last).take(CREDITS_MAX) {
        let seq = be(before + 1);
        let s = map_slot(&seq, &refs);
        let named = word(pool, at, token, &s).await?;
        let of = if named == [0; 32] {
            Of::Shield(run(pool, at, token, map_slot(&seq, &shields)).await?)
        } else {
            let record = tax_record_at(pool, at, token, &named).await?;
            let n = pool_map(&named, "nullifiers[V]").map_err(|_| malformed(at, "layout"))?;
            let nullifier = (n, word(pool, at, token, &n).await?);
            let second = second_at(pool, at, token, &named).await?;
            // PFS-0007: by the record that exists, never by the word's look
            let behind = match (record[1].1 != [0; 32], nullifier.1[31] != 0) {
                (true, false) => {
                    let s = parsed(&second);
                    transfer_at(pool, at, token, &named, &record[0].1, s.as_ref()).await?
                }
                #[cfg(feature = "zether-anon")]
                (false, true) => spend_at(pool, at, token, &named, &nullifier.1).await?,
                _ => Behind::Nothing,
            };
            Of::Named {
                record,
                nullifier,
                second,
                behind: Box::new(behind),
            }
        };
        credits.push(Credit {
            index: (s, named),
            of,
        });
    }
    Ok(Raw {
        rec,
        code,
        psid,
        last,
        credits,
        number: at.number,
    })
}

impl Credit {
    /// Its words in the request `v` (`receivedCredit`).
    fn set(&self, v: &mut Value) -> Result<(), SdkError> {
        set(v, "indexWords", slots(&[self.index]))?;
        let (record, nullifier, second, behind) = match &self.of {
            Of::Shield(w) => return set(v, "shieldWords", slots(w)),
            Of::Named {
                record,
                nullifier,
                second,
                behind,
            } => (record, nullifier, second, behind),
        };
        set(v, "taxWords", slots(record))?;
        set(v, "nullifierWords", slots(&[*nullifier]))?;
        set_second(v, second)?;
        match &**behind {
            Behind::Nothing => Ok(()),
            Behind::Transfer {
                envelopes,
                entry,
                ptr,
                memo,
                blob,
                apart,
                ..
            } => {
                apart.set(v)?;
                set(v, "entryWords", slots(entry))?;
                set(v, "entryPtr", json!(hex(ptr)))?;
                if let Some(c) = envelopes {
                    set(v, "envelopeBlob", code_of(apart.terms(&record[0].1), c))?;
                }
                // an inline entry has neither
                if let Some(c) = blob {
                    set(v, "blob", code_of(ptr, c))?;
                    set(v, "memoWords", slots(memo))?;
                }
                Ok(())
            }
            #[cfg(feature = "zether-anon")]
            Behind::Ragequit { label, deposit } => {
                let words = json!({"labelWords": slots(&[*label]), "depositWords": slots(deposit)});
                set(v, "spend", words)
            }
            #[cfg(feature = "zether-anon")]
            Behind::Hidden(c) => {
                if let Some(id) = c.pay_id {
                    Apart::PayId(id).set(v)?;
                }
                let mut words = json!({});
                credit_words(&mut words, c)?;
                set(v, "spend", words)
            }
            #[cfg(feature = "zether-anon")]
            Behind::Taxed(t, _) => {
                let mut words = json!({});
                taxed_records(&mut words, t)?;
                set(v, "spend", words)
            }
        }
    }

    /// The words of a taxed payment's landing.
    fn landing(self) -> Option<TaxLanding> {
        let Of::Named { behind, .. } = self.of else {
            return None;
        };
        match *behind {
            Behind::Transfer { landing, .. } => landing,
            #[cfg(feature = "zether-anon")]
            Behind::Taxed(_, l) => Some(l),
            #[cfg(feature = "zether-anon")]
            Behind::Ragequit { .. } | Behind::Hidden(_) => None,
            Behind::Nothing => None,
        }
    }
}

/// A credit by its `pendingSeq`, and of a taxed payment the words it landed under.
pub(super) type Read = (u64, Result<ZetherCredit, Error>, Option<TaxLanding>);

/// Where a walk stopped.
pub(super) struct Walked<T> {
    pub got: T,
    /// the final block it was read at, and the nodes that served it
    pub block: u64,
    pub sources: Vec<String>,
    /// what the next walk takes as `handled`
    pub handled: u64,
    /// the account's last credit is among them
    pub complete: bool,
}

/// The credits after `r.handled` of the token `r` names, of one of `kinds`, each by its `pendingSeq`, given to `each` after the
/// last request. One that does not open or whose words do not hold together is an `Argument` in its place.
pub(super) async fn walk<T: Send + 'static>(
    sdk: &Sdk,
    r: &ZetherTaxCreditsRequest,
    kinds: &'static [u16],
    each: impl FnOnce(&OpenSeed, &W, Vec<Read>) -> Result<T, SdkError> + Send + 'static,
) -> Result<Walked<T>, SdkError> {
    let (seed, key) = handle(sdk, &r.seed, r.account)?;
    let ua = key.ua();
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = addr20(&r.token.to_ascii_lowercase())?;
    let uid = w32(&chain_profile.chain_uid)?;
    let (p, at, short) = (&pool, (factory, Address::from(token)), Short::default());
    let read = |b: At| fetch(p, b, at, &ua, r.handled, (kinds, &short));
    let a = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, read)
        .await;
    let a = a.map_err(|e| short.refusal(p, PURPOSE, e))?;
    let sources = pool.read_by(&a.members).sources.into_iter().collect();
    let raw = a.value;
    // --- nothing is asked of a node past this line ---
    let (class, kind) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !kinds.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    let after = r.handled;
    let handled = after + raw.credits.len() as u64;
    let mut words = vec![];
    // up to the last one read, which the counter's own end may be
    for (before, c) in (after..handled).zip(&raw.credits) {
        let mut v = json!({"family": "evm", "chainId": chain_id, "chainUid": hex(&uid), "token": hex(&token),
            "block": raw.number, "psid": hex(&raw.psid), "ua": hex(&ua), "pendingSeq": before + 1});
        for (k, b) in [("tableBits", r.table_bits), ("boundBits", r.bound_bits)] {
            if let Some(b) = b {
                set(&mut v, k, json!(b))?;
            }
        }
        c.set(&mut v)?;
        words.push(serde_json::to_vec(&v).map_err(|_| SdkError::Internal)?);
    }
    let complete = handled == raw.last;
    let block = raw.number;
    sdk.heavy(move || {
        let read = key.read_credits(after, &words)?;
        let landed = raw.credits.into_iter().map(Credit::landing);
        let credits = (after..handled).zip(read).zip(landed);
        let credits = credits.map(|((before, c), l)| (before + 1, c, l)).collect();
        Ok(Walked {
            got: each(&seed, &ua, credits)?,
            block,
            sources,
            handled,
            complete,
        })
    })
    .await
}

/// The kinds of the factory record that are Zether tokens.
const KINDS: [u16; 4] = [2, 3, 10, 11];

/// Where a received Zether credit came from.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ZetherReceivedFrom {
    /// a shield or wrap-shield, from the public balance or the underlying of `payer`; no key was used for it
    Shield { payer: String, block: u64 },
    /// a transfer: the sender and its counter, and the leg of it that is this account's; `tax_class` 0: not taxed
    Transfer {
        entry_ref: String,
        from_ua: String,
        send_counter: u64,
        leg: u32,
        tax_class: u8,
    },
    /// a payout of the pool, by its spend's nullifier: `kind` 1 of a public amount, 3 of a hidden one, 4 a taxed payment, whose
    /// class is `tax_class`; 5 and 6 those two with a second auditor
    Pool {
        nullifier: String,
        kind: u8,
        tax_class: u8,
    },
    /// the account's own deposit back to it
    Ragequit {
        nullifier: String,
        deposit_index: u32,
        label: String,
    },
    /// the word names a transfer and a spend (`both`), or neither: told, never guessed
    Unresolved { word: String, both: bool },
    /// its words do not hold together, or its amount does not open with this account's key
    Unopened,
}

/// One credit of the account.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherReceived {
    pub pending_seq: u64,
    /// decimal, in shielded units, of the account's own leg; `None`: not read, never 0
    pub amount: Option<String>,
    pub from: ZetherReceivedFrom,
    /// the second auditor the payment names; `None`: none, or a credit that was not read
    #[serde(default)]
    pub second_auditor: Option<ZetherSecondAuditorOf>,
}

/// The credits after `handled`, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherReceivedPage {
    pub credits: Vec<ZetherReceived>,
    /// what the next call takes as `handled`
    pub handled: u64,
    /// the account's last credit is among them
    pub complete: bool,
    /// the final block they were read at
    pub block: u64,
    /// the nodes that served the read, each by its digest
    pub sources: Vec<String>,
}

// CLI-SDK-0002: a log line never holds an amount, nor what tells which records are the wallet's
crate::text::name_only!(Credit, Of, Behind, Raw, ZetherReceived);
crate::text::variant_only!(ZetherReceivedFrom {
    Shield { .. },
    Transfer { .. },
    Pool { .. },
    Ragequit { .. },
    Unresolved { .. },
    Unopened,
});

/// The place of `r` among a taxed payment's legs.
fn leg(r: Receiver) -> u32 {
    match r {
        Receiver::Payee => 0,
        Receiver::TaxAccount => 1,
        Receiver::FeePayee => 2,
    }
}

/// `c` as the caller sees it: its amount, where it came from, and the second auditor it names.
fn shown(
    c: Result<ZetherCredit, Error>,
) -> (
    Option<String>,
    ZetherReceivedFrom,
    Option<ZetherSecondAuditorOf>,
) {
    use ZetherReceivedFrom as F;
    let Ok(c) = c else {
        return (None, F::Unopened, None);
    };
    let second = match &c {
        ZetherCredit::Transfer { second, .. } | ZetherCredit::PoolHidden { second, .. } => *second,
        ZetherCredit::Taxed(t) => t.second,
        ZetherCredit::PoolTaxed(t) => t.second,
        ZetherCredit::Shield { .. }
        | ZetherCredit::PoolPublic { .. }
        | ZetherCredit::PoolRagequit { .. }
        | ZetherCredit::Unresolved { .. } => None,
    };
    let two = if second.is_some() { 2 } else { 0 };
    let pool = |nullifier: W, kind, tax_class| F::Pool {
        nullifier: hex(&nullifier),
        kind,
        tax_class,
    };
    let (amount, from) = match c {
        ZetherCredit::Shield {
            payer,
            amount,
            block,
        } => {
            let payer = hex(&payer);
            (Some(amount), F::Shield { payer, block })
        }
        ZetherCredit::Transfer {
            entry_ref,
            from_ua,
            send_counter,
            leg,
            amount,
            second: _,
        } => {
            let from = F::Transfer {
                entry_ref: hex(&entry_ref),
                from_ua: hex(&from_ua),
                send_counter,
                leg: leg as u32,
                tax_class: 0,
            };
            (Some(amount), from)
        }
        ZetherCredit::Taxed(t) => {
            let k = &t.credit;
            let from = F::Transfer {
                entry_ref: hex(&k.entry_ref),
                from_ua: hex(&k.from_ua),
                send_counter: k.send_counter,
                leg: leg(k.receiver),
                tax_class: k.tax_class,
            };
            (Some(k.amount), from)
        }
        ZetherCredit::PoolPublic { nullifier, amount } => (Some(amount), pool(nullifier, 1, 0)),
        ZetherCredit::PoolHidden {
            nullifier, amount, ..
        } => (Some(amount), pool(nullifier, 3 + two, 0)),
        ZetherCredit::PoolTaxed(t) => {
            let amount = match t.amount {
                PoolAmount::Value(n) => Some(n),
                _ => None,
            };
            (amount, pool(t.nf, 4 + two, t.tax_class))
        }
        ZetherCredit::PoolRagequit {
            nullifier,
            amount,
            deposit_index,
            label,
        } => {
            let from = F::Ragequit {
                nullifier: hex(&nullifier),
                deposit_index,
                label: hex(&label),
            };
            (Some(amount), from)
        }
        ZetherCredit::Unresolved { word, both } => {
            let word = hex(&word);
            (None, F::Unresolved { word, both })
        }
    };
    let second = second.map(ZetherSecondAuditorOf::from);
    (amount.map(|n| n.to_string()), from, second)
}

impl super::Confidential {
    /// The payments the account received after `handled`, oldest first, at most 64 a call (PFS-0005): each with where it came from,
    /// a transfer's sender, a shield's payer or a pool payout's nullifier, and the amount of the account's own leg. From contract
    /// state alone: no event and no transaction is asked for. `TokenUncatalogued`: no Zether token; `Argument`: `handled` past the
    /// account's last credit at every node of one block; the pool's codes, of which `EndpointAllFailed` with a failure of the kind
    /// `BehindHead`: the node asked ends below `handled`, and may be behind.
    pub async fn zether_received(
        &self,
        r: ZetherTaxCreditsRequest,
    ) -> Result<ZetherReceivedPage, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let walked = walk(&sdk, &r, &KINDS, |_, _, read| {
                    let one = |(pending_seq, c, _): Read| {
                        let (amount, from, second_auditor) = shown(c);
                        ZetherReceived {
                            pending_seq,
                            amount,
                            from,
                            second_auditor,
                        }
                    };
                    Ok(read.into_iter().map(one).collect())
                });
                let w: Walked<Vec<ZetherReceived>> = walked.await?;
                Ok(ZetherReceivedPage {
                    credits: w.got,
                    handled: w.handled,
                    complete: w.complete,
                    block: w.block,
                    sources: w.sources,
                })
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CLI-SDK-0002: which nullifier, label or record is the wallet's shows in no log line, read or answered.
    #[test]
    fn a_received_credit_prints_no_field() {
        let w: Words2 = ([0xe7; 32], [0xe7; 32]);
        let named = || Of::Named {
            record: [w; 3],
            nullifier: w,
            second: [[0xe7; 32]; 2],
            behind: Box::new(Behind::Nothing),
        };
        let raw = Raw {
            rec: [0xe7; 32],
            code: vec![0xe7],
            psid: [0xe7; 32],
            last: 1,
            credits: vec![Credit {
                index: w,
                of: named(),
            }],
            number: 1,
        };
        let from = ZetherReceivedFrom::Ragequit {
            nullifier: "e7".into(),
            deposit_index: 7,
            label: "e7".into(),
        };
        let shown = format!(
            "{:?} {raw:?} {:?} {:?}",
            raw.credits,
            named(),
            Behind::Nothing
        );
        assert_eq!(shown, "[Credit] Raw Of Behind");
        assert_eq!(format!("{from:?}"), "Ragequit");
    }
}
