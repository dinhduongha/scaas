// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The ragequit and the cooperative exit's owner proof (zether-pool L3 Task 18; ZAP-0022, ZAP-0074's ragequit row,
//! ZAP-0075's ragequit row and cooperative paragraph; plan review U-6, U-9).
//!
//! [`ZetherPoolSpend::ragequit`] proves on the spend handle (circuits 16, 17) through the pool crate's byte entry
//! (`zether_pool::sigma::prove_ragequit_bytes`, every draw inside it): the note named by its position and the pages that
//! hold its leaf, opened as a withdraw opens it (the deposit's public fields, a delivery record, a kept entry), the
//! label's record (its depositor, source and nonce) rebuilding the note's label. The proof is approved, not signed:
//! the call takes the two terms the owner was shown, the label's depositor (the payee of the whole note) and the note's
//! value, and refuses (`Argument`, no proof) when either differs from the record's depositor and the value it rebuilds.
//! [`sign_ragequit`] is the depositor's signature of `ZetherPoolRagequit` (ZAP-0074: the label's recorded depositor) once
//! the same terms equal the struct's and the record's: a UA key or the Zether key of the depositor, a native id by `UAAuth` under the
//! registry domain the caller names (its chain word the pool's, Task 16's route), a `bls12381-multi` participant's
//! partial. Under feature `vectors`: a row of the L2 ragequit fixtures proved from its raw witness at the generator's
//! seed, through the same statement and proving path. UNAUDITED.
use super::custody::word_of;
use super::delivery::{memo_open, Note};
use super::deposit::{registry_of, sign, DepositSigner, BLS_MULTI, MSIG};
use super::kept::POOL_MARK_HEAD;
use super::withdraw::{page_leaf, position, NoteOpening};
use super::{h2, Word, ZetherPoolSpend};
use crate::facade::zether_pool::keys::PoolKeys;
use crate::facade::zether_pool::tree::TreeState;
use crate::facade::zether_pool::typed::{self, PoolDomain};
use crate::wallet::eip712::to_hex;
use crate::wallet::uasig::native_id;
use crate::wallet::{DepositSignature, Error, KeyRef, Result};
use ::zether_pool::plonk::ProvingKey;
use ::zether_pool::poseidon::tag;
use ::zether_pool::sigma::{prove_ragequit_bytes, RagequitWitBytes, SigmaError};
use serde_json::{json, Value};
use zether_prover::pool::{label, pool_id, DepositSource};

/// The ragequit prover the build runs: the product's or, under `vectors`, a seeded one.
type RagequitProver<'a> = &'a dyn Fn(
    &ProvingKey,
    u8,
    &[u8],
    &RagequitWitBytes,
) -> std::result::Result<Vec<u8>, SigmaError>;

/// A label's record as the chain holds it (ZAP-0024): the depositor, the source (1 hidden, 2 public) and its nonce.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LabelRecord {
    pub depositor: Word,
    pub source: u8,
    pub nonce: u64,
}

name_alone!(LabelRecord);

name_alone!(RagequitShown);

/// The terms shown (ZAP-0075): to the owner before its proof, the label's depositor as the payee of the whole note and
/// the note's value; to the depositor before its signature, the same two.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RagequitShown {
    pub depositor: Word,
    pub value: u64,
}

/// A ragequit's named fields.
#[derive(Clone, Copy)]
pub struct RagequitArgs<'a> {
    pub domain: &'a PoolDomain,
    /// The token's ragequit mode is `CREATOR`.
    pub creator: bool,
    /// The note's position, the tree state before the pages and the `poolLeaves` pages from there that hold the note.
    pub index: u32,
    pub from: &'a TreeState,
    pub pages: &'a [&'a [u8]],
    pub opening: NoteOpening<'a>,
    pub record: LabelRecord,
    pub valid_until_block: u64,
}

/// A proved ragequit: its `circuitId`, the entry's named fields (`label`, `leafIndex`, `amount`, `nullifier`,
/// `validUntilBlock`, `proof`; `typed::ragequit` builds both structs from them) and the public words it was proved over.
#[derive(Clone)]
pub struct Ragequit {
    pub circuit_id: u8,
    pub fields: Value,
    pub public: Vec<u8>,
}

name_alone!(Ragequit);

/// The label `record` rebuilds on `(chainUid, token)` (ZAP-0024); `Argument` for another source.
fn label_of(chain_uid: &Word, token: &[u8; 20], record: &LabelRecord) -> Result<Word> {
    let source = match record.source {
        1 => DepositSource::Hidden,
        2 => DepositSource::Public,
        _ => return Err(Error::Argument),
    };
    Ok(label(
        chain_uid,
        token,
        &record.depositor,
        source,
        record.nonce,
    ))
}

fn small(x: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The statement of the note `(leaf, index, label, v)` with nullifier `nf`, `ctx` from `typed::ragequit`, proved under
/// key 16 or 17 (`creator`); the proof's bytes go into the fields.
#[allow(clippy::too_many_arguments)]
fn prove(
    keys: &PoolKeys,
    d: &PoolDomain,
    creator: bool,
    (leaf, index, label, v): (&Word, u32, &Word, u64),
    nf: &Word,
    valid_until_block: u64,
    wit: &RagequitWitBytes,
    prover: RagequitProver<'_>,
) -> Result<Ragequit> {
    let fields = |proof: &[u8]| {
        json!({"label": to_hex(label), "leafIndex": index, "amount": v,
            "nullifier": to_hex(nf), "validUntilBlock": valid_until_block, "proof": to_hex(proof)})
    };
    let ctx = typed::ragequit(d, &fields(&[]))?
        .ctx
        .ok_or(Error::Argument)?;
    let public = [
        *leaf,
        small(u64::from(index)),
        *label,
        small(v),
        *nf,
        pool_id(&d.chain_uid, &d.contract),
        ctx,
    ]
    .concat();
    let id = 16 + u8::from(creator);
    let proof = prover(keys.key(id)?, id, &public, wit).map_err(super::withdraw::pool_error)?;
    Ok(Ragequit {
        circuit_id: id,
        fields: fields(&proof),
        public,
    })
}

impl ZetherPoolSpend {
    /// The ragequit of `args` proved on this handle once `shown` equals the label's record and the note (module doc).
    /// `Argument`, no proof: a domain not this pool's, a note the opening does not rebuild at its position (a passed note
    /// under `LINEAGE`: circuit 16's leaf, the prover's refusal), a record whose label is not the note's, a shown depositor other than the record's or a shown
    /// value other than the note's, a refusal of the pool crate. The call takes no randomness: every draw is inside.
    ///
    /// A view handle proves no ragequit (ZAP-0076: no proving call, the cooperative owner proof included):
    /// ```compile_fail,E0599
    /// use scaas_ua::wallet::{RagequitArgs, RagequitShown, ViewFull, ZetherPoolView};
    /// fn f(v: &ZetherPoolView<ViewFull>, k: &scaas_ua::facade::zether_pool::keys::PoolKeys, a: &RagequitArgs<'_>,
    ///     s: &RagequitShown) {
    ///     let _ = v.ragequit(k, a, s);
    /// }
    /// ```
    /// ```compile_fail,E0599
    /// use scaas_ua::wallet::{RagequitArgs, RagequitShown, ViewIncoming, ZetherPoolView};
    /// fn f(v: &ZetherPoolView<ViewIncoming>, k: &scaas_ua::facade::zether_pool::keys::PoolKeys, a: &RagequitArgs<'_>,
    ///     s: &RagequitShown) {
    ///     let _ = v.ragequit(k, a, s);
    /// }
    /// ```
    /// The spend handle has it (the positive control):
    /// ```no_run
    /// use scaas_ua::wallet::{RagequitArgs, RagequitShown, ZetherPoolSpend};
    /// fn f(h: &ZetherPoolSpend, k: &scaas_ua::facade::zether_pool::keys::PoolKeys, a: &RagequitArgs<'_>,
    ///     s: &RagequitShown) {
    ///     let _ = h.ragequit(k, a, s);
    /// }
    /// ```
    pub fn ragequit(
        &self,
        keys: &PoolKeys,
        args: &RagequitArgs<'_>,
        shown: &RagequitShown,
    ) -> Result<Ragequit> {
        // review cx-F-6 (T21 L82): the witness's copies of `ask`, `nk`, `ρ` are proved after the guard: leased throughout
        let _lease = self.secret.lease();
        let dm = args.domain;
        if dm.chain_uid != self.chain_uid || dm.contract != self.token {
            return Err(Error::Argument);
        }
        let (_, leaf) = page_leaf(args.from, args.pages, args.index)?;
        let (note, a, d) = if args.creator {
            let (note, a) = self.creator_opening(&args.opening, args.index, &leaf)?;
            (note, a, zeroize::Zeroizing::new([0; 32]))
        } else {
            self.opening(&args.opening, args.index, &leaf)?
        };
        if label_of(&self.chain_uid, &self.token, &args.record)? != note.label {
            return Err(Error::Argument);
        }
        if shown.depositor != args.record.depositor {
            return Err(Error::Argument);
        }
        if shown.value != note.v {
            return Err(Error::Argument);
        }
        let pos = position(&pool_id(&self.chain_uid, &self.token), args.index)?;
        let (wit, nf) = self.with_seed(|ps| {
            if args.creator {
                let wit = RagequitWitBytes {
                    rho: *note.rho,
                    a,
                    passed: note.passed,
                    ..RagequitWitBytes::default()
                };
                return Ok((wit, h2(tag::NF, &note.rho, &pos)?));
            }
            let nk = self.nk(ps)?;
            let wit = RagequitWitBytes {
                ask: *self.ask(ps)?,
                nk: *nk,
                d: *d,
                rho: *note.rho,
                ..RagequitWitBytes::default()
            };
            Ok((wit, h2(tag::NF, &nk, &pos)?))
        })?;
        crate::wallet::store::copied();
        prove(
            keys,
            dm,
            args.creator,
            (&leaf, args.index, &note.label, note.v),
            &nf,
            args.valid_until_block,
            &wit,
            &|pk, id, p, w| prove_ragequit_bytes(pk, id, p, w),
        )
    }
}

impl ZetherPoolSpend {
    /// Under `CREATOR`, the note at `index` as the ragequit opens it, rebuilt against the pages' `leaf` (ZAP-0033,
    /// ARCH-POS-0031 ruling 11: the label's depositor ragequits every note of its line whose live opening it holds): a
    /// deposit this seed made for another owner, its owner and flag from the delivery record's creator memo (opened under
    /// this seed's creator memo key of `leaf`), `ρ` rebuilt from the seed; a kept head of a line at `index`, of any owner
    /// (a head is this seed's own sealed entry); any other form as a withdraw opens it. No key enters the `CREATOR`
    /// witness, so no ownership is asked; the depositor's signature authorizes (ZAP-0022). `Argument` otherwise.
    fn creator_opening(
        &self,
        o: &NoteOpening<'_>,
        index: u32,
        leaf: &Word,
    ) -> Result<(Note, Word)> {
        let (note, owner) = match *o {
            NoteOpening::Created {
                v,
                label,
                source,
                nonce,
                salt,
                creator_memo,
            } => {
                let key = self.with_seed(|ps| self.creator_memo_key(ps, leaf))?;
                let (a, passed) = memo_open(&key, &self.chain_uid, &self.token, leaf, creator_memo)
                    .map_err(|_| Error::Argument)?;
                let rho = self.with_seed(|ps| self.rho(ps, source, nonce, &salt, &a))?;
                let note = Note {
                    v,
                    label,
                    rho,
                    passed,
                    k: 0,
                };
                (note, a)
            }
            NoteOpening::Kept { entry, .. } => {
                let e = self.open_entry(entry)?;
                if e.mark != POOL_MARK_HEAD || e.position != u64::from(index) {
                    let (note, a, _) = self.opening(o, index, leaf)?;
                    return Ok((note, a));
                }
                (e.note, e.owner)
            }
            _ => {
                let (note, a, _) = self.opening(o, index, leaf)?;
                return Ok((note, a));
            }
        };
        if note.leaf(&owner)? != *leaf {
            return Err(Error::Argument);
        }
        Ok((note, owner))
    }
}

/// The depositor's signature of the `ZetherPoolRagequit` over `ragequit` (a proved ragequit's named fields) on `domain`,
/// once `shown` equals the struct and `record`: `record` rebuilds the struct's label, the shown depositor is the record's
/// and the shown value the struct's amount; `by` must be that depositor (a UA key's id, a Zether key's UA, a native id under a registry
/// domain of the pool's chain word, a `bls12381-multi` group's key data, an `msig`'s first structure). An `msig` slot
/// returns its `MemberSig` over the struct, as for a deposit; the `msig` authorizes the ragequit by its threshold
/// (ZAP-0053; review E-6, owner ruling 2026-12-16), the slots combined by `msig_combine`; a ragequit has no custody
/// record, so the slot's `attestation` and `members` are not read. `Argument`, nothing signed, otherwise.
pub fn sign_ragequit(
    domain: &PoolDomain,
    ragequit: &Value,
    record: &LabelRecord,
    shown: &RagequitShown,
    by: &DepositSigner<'_>,
) -> Result<DepositSignature> {
    let td = typed::ragequit(domain, ragequit)?
        .signed
        .ok_or(Error::Argument)?;
    let get = |k: &str| ragequit.get(k).ok_or(Error::Argument);
    if label_of(&domain.chain_uid, &domain.contract, record)? != word_of("bytes32", get("label")?)?
    {
        return Err(Error::Argument);
    }
    if shown.depositor != record.depositor {
        return Err(Error::Argument);
    }
    if small(shown.value) != word_of("uint64", get("amount")?)? {
        return Err(Error::Argument);
    }
    let signer = match by {
        DepositSigner::Ua(key) => match key.key_ref() {
            KeyRef::Ua { kind, key_data } => crate::derive_ua(kind, &key_data, false).ok(),
            _ => None,
        },
        DepositSigner::Zether(key) => Some(key.ua()),
        DepositSigner::Native { key, registry } => {
            registry_of(registry, &domain.chain_uid)?;
            native_id(&key.key_ref())
        }
        DepositSigner::Group { key_data, .. } => crate::derive_ua(BLS_MULTI, key_data, false).ok(),
        DepositSigner::Msig {
            first, registry, ..
        } => {
            if let Some(r) = registry {
                registry_of(r, &domain.chain_uid)?;
            }
            crate::derive_ua(MSIG, first, false).ok()
        }
    };
    if signer != Some(record.depositor) {
        return Err(Error::Argument);
    }
    sign(by, &td.digest()?)
}

/// Test-only entry points (feature `vectors`, never in a release build).
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;
    use crate::wallet::from_hex;
    use ::zether_pool::sigma::prove_ragequit_bytes_seeded;

    fn field<'a>(r: &'a Value, k: &str) -> Result<&'a Value> {
        r.get(k).ok_or(Error::Argument)
    }
    fn hexf(r: &Value, k: &str) -> Result<Vec<u8>> {
        from_hex(field(r, k)?.as_str().ok_or(Error::Argument)?).ok_or(Error::Argument)
    }
    fn num(r: &Value, k: &str) -> Result<u64> {
        field(r, k)?.as_u64().ok_or(Error::Argument)
    }

    /// The ragequit of a row of the L2 ragequit fixtures (`ragequit-`, `exclude-ragequit-fixture.json`) as the generator
    /// proves it: the owner of the fixed test keys (`ask` 0xa5c, `nk` 0x5eed, `d` 0xd1) under `LINEAGE`, that owner's
    /// address `a` under `CREATOR`, the row's `ρ`, the note not passed on, the leaf the note's, at the row's seed.
    pub fn vectors_ragequit_row(keys: &PoolKeys, row: &Value) -> Result<Ragequit> {
        let creator = match num(row, "circuitId")? {
            16 => false,
            17 => true,
            _ => return Err(Error::Argument),
        };
        let d = PoolDomain {
            contract: hexf(row, "token")?
                .try_into()
                .map_err(|_| Error::Argument)?,
            chain_id: num(row, "chainId")?,
            chain_uid: hexf(row, "chainUid")?
                .try_into()
                .map_err(|_| Error::Argument)?,
        };
        let label: Word = hexf(row, "label")?
            .try_into()
            .map_err(|_| Error::Argument)?;
        let index = u32::try_from(num(row, "leafIndex")?).map_err(|_| Error::Argument)?;
        let v = num(row, "amount")?;
        let (ask, nk, dv, rho) = (
            small(0xa5c),
            small(0x5eed),
            small(0xd1),
            small(num(row, "rho")?),
        );
        let a = h2(
            tag::OWNER,
            &h2(tag::IVK, &h2(tag::AK, &ask, &[0; 32])?, &nk)?,
            &dv,
        )?;
        let leaf = h2(
            tag::LEAF,
            &h2(tag::PAIR, &small(v), &label)?,
            &h2(tag::PAIR, &a, &rho)?,
        )?;
        let pos = position(&pool_id(&d.chain_uid, &d.contract), index)?;
        let nf = h2(tag::NF, if creator { &rho } else { &nk }, &pos)?;
        let wit = RagequitWitBytes {
            ask,
            nk,
            d: dv,
            rho,
            a,
            passed: false,
        };
        let seed = [u8::try_from(num(row, "seed")?).map_err(|_| Error::Argument)?; 32];
        prove(
            keys,
            &d,
            creator,
            (&leaf, index, &label, v),
            &nf,
            num(row, "validUntilBlock")?,
            &wit,
            &|pk, id, p, w| prove_ragequit_bytes_seeded(pk, id, p, w, seed),
        )
    }

    impl ZetherPoolSpend {
        /// The `ρ` and owner of the note `o` opens at `index` (leaf `leaf`) as a `CREATOR` ragequit opens it: the start
        /// of a test harness's passed line (`hash2(RHO, ρ, 0)` per hop, ZAP-0033).
        pub fn vectors_opening_rho(
            &self,
            o: &NoteOpening<'_>,
            index: u32,
            leaf: &Word,
        ) -> Result<(Word, Word)> {
            let (n, a) = self.creator_opening(o, index, leaf)?;
            Ok((*n.rho, a))
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::vectors_ragequit_row;
