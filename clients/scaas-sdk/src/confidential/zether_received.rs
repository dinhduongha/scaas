// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The credits of a Zether account from contract state alone (PFS-0001, PFS-0002, PFS-0007, PFS-0008): one walk over its own
//! `pendingSeq`, every word found from the one before it, no event and no transaction read. The walk is every request there is;
//! the key is used after the last one, and what it decides goes to the caller alone (ARCH-POS-0013). UNAUDITED.
#[cfg(feature = "zether-anon")]
use super::pool_notes::{credit_words, taxed_records};
#[cfg(feature = "zether-anon")]
use super::pool_read::{credit_at, deposit_label_slot, slot_of, taxed_at, CreditWords, TaxedWords};
use super::read::{field, ns};
use super::words::{
    add, be, bytes_at, class_kind, code_within, map_slot, pointed, rec_slot, word, Words,
    CLASS_TOKEN, CODE_MAX, PURPOSE, W,
};
use super::zether_tax::w32;
use super::zether_tax_sent::{code_of, slots, tax_record_at, Words2};
use super::{handle, set, ZetherTaxCreditsRequest};
use crate::line::{malformed, At};
use crate::op::{addr20, evm, final_block, hex};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::zether_tax::{ZetherCredit, CREDITS_MAX};
use scaas_ua::wallet::Error;
use serde_json::{json, Value};
use zether_prover::state::pool_map;

/// One credit's words, unchecked.
#[derive(Clone, Debug, PartialEq)]
struct Credit {
    index: Words2,
    of: Of,
}

#[derive(Clone, Debug, PartialEq)]
enum Of {
    Shield([Words2; 2]),
    Named {
        /// the word's record on the token, and its record on the pool
        record: [Words2; 3],
        nullifier: Words2,
        behind: Behind,
    },
}

/// What the record that exists leads to; nothing where both or neither does, and for a spend without the feature `zether-anon`,
/// whose hidden payouts are then refused in their place.
#[derive(Clone, Debug, PartialEq)]
enum Behind {
    Nothing,
    Transfer {
        envelopes: Option<Vec<u8>>,
        entry: Words,
        ptr: W,
        memo: Words,
        blob: Option<Vec<u8>>,
    },
    #[cfg(feature = "zether-anon")]
    Ragequit {
        label: Words2,
        deposit: [Words2; 3],
    },
    #[cfg(feature = "zether-anon")]
    Hidden(CreditWords),
    #[cfg(feature = "zether-anon")]
    Taxed(TaxedWords),
}

#[derive(Clone, Debug, PartialEq)]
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
        3 => Behind::Hidden(credit_at(pool, at, token, nf).await?),
        4 => Behind::Taxed(taxed_at(pool, at, token, nf).await?),
        _ => Behind::Nothing,
    })
}

/// The words of the transfer `entry_ref` whose record's first word is `record`.
async fn transfer_at(
    pool: &EvmPool,
    at: &At,
    token: Address,
    entry_ref: &W,
    record: &W,
) -> Result<Behind, ReadError> {
    let slot = |l: &str| {
        let s = ns(l).map_err(|_| malformed(at, "the token's layout"))?;
        Ok::<_, ReadError>(map_slot(entry_ref, &s))
    };
    let ptr = word(pool, at, token, &slot("entryPtrs[V]")?).await?;
    Ok(Behind::Transfer {
        envelopes: pointed(pool, at, record).await?,
        entry: bytes_at(pool, at, token, slot("entries[V]")?).await?,
        memo: bytes_at(pool, at, token, slot("memos[V]")?).await?,
        blob: pointed(pool, at, &ptr).await?,
        ptr,
    })
}

/// The credits after `handled` at the read's block: which words are read follows from public words alone.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (factory, token): (Address, Address),
    ua: &W,
    handled: u64,
) -> Result<Raw, ReadError> {
    let at = &at;
    let slot = |l: &str| ns(l).map_err(|_| malformed(at, "the token's layout"));
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = code_within(pool, at, token, CODE_MAX).await?;
    let psid = word(pool, at, token, &slot("psid")?).await?;
    let counters = add(&map_slot(ua, &slot("acct[U].accSeq")?), 4);
    let counters = word(pool, at, token, &counters).await?;
    let last = field(&counters, "acct[U].pendingSeq").map_err(|_| malformed(at, "layout"))?;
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
            // PFS-0007: by the record that exists, never by the word's look
            let behind = match (record[1].1 != [0; 32], nullifier.1[31] != 0) {
                (true, false) => transfer_at(pool, at, token, &named, &record[0].1).await?,
                #[cfg(feature = "zether-anon")]
                (false, true) => spend_at(pool, at, token, &named, &nullifier.1).await?,
                _ => Behind::Nothing,
            };
            Of::Named {
                record,
                nullifier,
                behind,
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
        let (record, nullifier, behind) = match &self.of {
            Of::Shield(w) => return set(v, "shieldWords", slots(w)),
            Of::Named {
                record,
                nullifier,
                behind,
            } => (record, nullifier, behind),
        };
        set(v, "taxWords", slots(record))?;
        set(v, "nullifierWords", slots(&[*nullifier]))?;
        match behind {
            Behind::Nothing => Ok(()),
            Behind::Transfer {
                envelopes,
                entry,
                ptr,
                memo,
                blob,
            } => {
                set(v, "entryWords", slots(entry))?;
                set(v, "entryPtr", json!(hex(ptr)))?;
                if let Some(c) = envelopes {
                    set(v, "envelopeBlob", code_of(&record[0].1, c))?;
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
                let mut words = json!({});
                credit_words(&mut words, c)?;
                set(v, "spend", words)
            }
            #[cfg(feature = "zether-anon")]
            Behind::Taxed(t) => {
                let mut words = json!({});
                taxed_records(&mut words, t)?;
                set(v, "spend", words)
            }
        }
    }
}

/// Where a walk stopped.
pub(super) struct Walked<T> {
    pub got: T,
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
    each: impl FnOnce(&OpenSeed, &W, Vec<(u64, Result<ZetherCredit, Error>)>) -> Result<T, SdkError>
        + Send
        + 'static,
) -> Result<Walked<T>, SdkError> {
    let (seed, key) = handle(sdk, &r.seed, r.account)?;
    let ua = key.ua();
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = addr20(&r.token.to_ascii_lowercase())?;
    let uid = w32(&chain_profile.chain_uid)?;
    let (p, at) = (&pool, (factory, Address::from(token)));
    let read = |b: At| fetch(p, b, at, &ua, r.handled);
    let raw = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, read)
        .await?
        .value;
    // --- nothing is asked of a node past this line ---
    let (class, kind) = class_kind(&raw.rec);
    if class != CLASS_TOKEN || !kinds.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&raw.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    if r.handled > raw.last {
        return Err(SdkError::Argument);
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
    sdk.heavy(move || {
        let read = key.read_credits(after, &words)?;
        let credits = (after..handled)
            .map(|before| before + 1)
            .zip(read)
            .collect();
        Ok(Walked {
            got: each(&seed, &ua, credits)?,
            handled,
            complete,
        })
    })
    .await
}
