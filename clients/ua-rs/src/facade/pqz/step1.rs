// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ key's half of a hidden pool deposit (pqz-pool L3 Task 13; PQP-0020, PQP-0021, PQP-0091). The pool's half, the
//! checks of what was shown and the signature are `facade::pqz_pool`'s deposit calls, the only callers.
//!
//! - **Step 1 is op 1** (`proveTransfer`, its words, its checks, its one prover) with the sink as receiver under its key
//!   `pk_pool`, the deposit's salt, and op 1's `memoHash` word folded over the commitment and the delivery ([`Fold`]).
//! - **Step 2's credit** ([`PqzKey::sink_credit`], [`PqzKey::sink_leg`]) is the handle's own step-1 entry, located and
//!   parsed as `proveDiscloseSender`'s: its randomness is re-derived from CTR-PQZ-0019's `seed_enc`, the digits are read from
//!   `v_t` less that encryption of zero, and `u`, `v_t` must be the re-encryption byte for byte. Nothing is decrypted: the
//!   sink has no secret.
//! - **A cosigner's amount** ([`PqzKey::step1_amount`]) is read the same way from step 1's statement, before it lands: the
//!   general check of a debit's leg (`leg.rs`).
//!
//! **What op 1 does not serve yet, no step here does either, and each is refused by name** before any key use (scaas-sdk plan
//! P-T16-7): an opening token's split relation (`R_TXS`, `PQZL_SPLIT_ID`): `PqzOpeningUnsupported`, in both steps and at a
//! cosigner's; and the scoped key of an `OFFCHAIN` token's holder (`pqz3k`'s handle, which proves no debit): on an `OFFCHAIN`
//! token an account or an entry whose key is not this registry-class handle's is `PqzScopedKeyUnsupported`, in both steps.
//! UNAUDITED.
use super::leg::{LegCheck, OwnLeg};
use super::*;
use crate::facade::pqz_pool::{Held, Leased};

/// The value relation of a deposit's token: an opening token's by its own name, another build's `PqzSetMismatch`.
pub(crate) fn step1_system(id: &Word) -> Result<Word> {
    if *id == PQZL_SPLIT_ID {
        return Err(Error::PqzOpeningUnsupported);
    }
    system(id)
}

/// A key that is not this handle's: on an `OFFCHAIN` token a scoped key, or another version's: this call cannot tell (review F4).
fn not_this_key(offchain: bool) -> Error {
    if offchain {
        Error::PqzScopedKeyUnsupported
    } else {
        Error::Argument
    }
}

/// Op 1's own `memoHash` word to the one step 1's statement carries.
pub(crate) type Fold = Box<dyn Fn(&Word) -> Result<Word>>;

/// Step 1 proved: what the entry takes beside the statement's own words, and `m1`, the word op 1 would have carried.
pub(crate) struct Proved {
    pub(crate) stmt: Vec<u8>,
    pub(crate) proof: Vec<u8>,
    pub(crate) own_tag: Word,
    /// `salt ‖ sealedMemo` on `HASH`, empty on `BUNDLE`
    pub(crate) memo: Vec<u8>,
    pub(crate) m1: Word,
    pub(crate) p: u64,
}

/// A step-1 credit as its entry's words give it (public).
pub(crate) struct SinkCredit {
    id: Word,
    /// `u ‖ v_t`, 64-bit lanes
    pub(crate) ct: Vec<u8>,
    pub(crate) salt: [u8; 16],
    aud: bool,
    pub(crate) chain_id: u64,
    pub(crate) chain_uid: Word,
    pub(crate) token: [u8; 20],
    pub(crate) from_ua: Word,
    send_counter: u64,
}

impl SinkCredit {
    /// The step-1 credit of the entry `words` names, a location and its raw words (`proveDiscloseSender`'s without the leg's), public
    /// data: `Argument` unless it is a one-leg entry to the sink, and [`not_this_key`] when the registered key `keyRecord` names is
    /// not `key`.
    pub(crate) fn of(words: &Value, key: Option<&[u8]>) -> Result<SinkCredit> {
        let f = Fields::new(
            words.as_object().ok_or(Error::Argument)?,
            &[LOC, ENTRY].concat(),
        )?;
        let id = step1_system(&f.word("psid")?)?;
        let off = offchain(&f)?;
        let mut blobs = Blobs::new(&f)?;
        let registered = registered_key(&f.word("keyRecord")?, &mut blobs, off)?;
        let e = entry(&f, &mut blobs)?;
        blobs.done()?;
        if key.is_some_and(|k| registered != k) {
            return Err(not_this_key(off));
        }
        if e.m != 1 || e.owner(0)? != crate::pqz_pool_sink() {
            return Err(Error::Argument);
        }
        let salt = e.r.get(..16).and_then(|x| x.try_into().ok());
        Ok(SinkCredit {
            id,
            ct: e.ct(0, false)?,
            salt: salt.ok_or(Error::Argument)?,
            aud: e.aud,
            chain_id: f.u64("chainId")?,
            chain_uid: f.word("chainUid")?,
            token: f.arr("token")?,
            from_ua: f.word("fromUA")?,
            send_counter: f.u64("sendCounter")?,
        })
    }
}

/// A recovered sink leg: the amount and the leg's short vectors (wiped on drop).
pub(crate) struct SinkLeg {
    pub(crate) amount: u64,
    enc: Wiped,
}

impl SinkLeg {
    /// `(r, e1, e2)` as the pool's witness holds them, for a type that wipes them.
    pub(crate) fn short(&self) -> Result<(Vec<i64>, Vec<i64>, Vec<i64>)> {
        let e2 = self.enc.0.e2.first().ok_or(Error::Argument)?;
        Ok((
            self.enc.0.r.iter().map(|x| i64::from(*x)).collect(),
            self.enc.0.e1.iter().map(|x| i64::from(*x)).collect(),
            e2.iter().map(|x| i64::from(*x)).collect(),
        ))
    }
}

impl PqzKey {
    /// Step 1's debit, parsed and checked as `proveTransfer`'s, no key used: `debit` its fields but the receiver's two, which
    /// are set here (given: `Argument`). `Argument` too unless this handle holds the depositor's registered key; the two forms with
    /// no prover by name (module doc).
    pub(crate) fn step1_cmd(
        &self,
        mut debit: Map<String, Value>,
        pk_pool: &[u8],
    ) -> Result<PqzCmd> {
        for (k, v) in [
            ("toUA", to_hex(&crate::pqz_pool_sink())),
            ("pkT", to_hex(pk_pool)),
        ] {
            if debit.insert(k.into(), v.into()).is_some() {
                return Err(Error::Argument);
            }
        }
        let off = {
            let f = Fields(&debit);
            step1_system(&f.word("psid")?)?;
            offchain(&f)?
        };
        let debit = crate::facade::json_bytes(|w| serde_json::to_writer(w, &debit))?;
        let c = PqzCmd::from_json("proveTransfer", &debit)?;
        if c.key.as_ref() != Some(&self.pk) {
            return Err(not_this_key(off));
        }
        Ok(c)
    }

    /// Step 1's proof: [`PqzKey::step1_cmd`]'s op 1 with the deposit's `salt` and its `memoHash` folded.
    pub(crate) fn step1(&self, c: &PqzCmd, salt: [u8; 16], fold: Fold) -> Result<Proved> {
        // op 1 runs whole under the store's guard (`with_sk`); the lease is the pool's rule for every use of a secret
        let _lease = Held::new(self.lease());
        let d = Draw {
            salt: Some(salt),
            fold: Some(fold),
            ..Draw::os()?
        };
        self.step1_drawn(c, &d)
    }

    fn step1_drawn(&self, c: &PqzCmd, d: &Draw) -> Result<Proved> {
        let v: Value = serde_json::from_str(&self.run(c, d)?).map_err(|_| Error::Argument)?;
        let Value::Object(o) = v else {
            return Err(Error::Argument);
        };
        let f = Fields(&o);
        let memo = if f.has("memo") {
            f.bytes("memo")?
        } else {
            vec![]
        };
        let own_tag = f.word("ownTag")?;
        Ok(Proved {
            stmt: f.bytes("stmt")?,
            proof: f.bytes("proof")?,
            m1: crate::keccak256(&[&memo[..], &own_tag].concat()),
            own_tag,
            memo,
            p: f.u64("p")?,
        })
    }

    /// The step-1 credit of the entry `words` names ([`SinkCredit::of`]), no key used: `Argument` unless this handle holds the
    /// registered key `keyRecord` names.
    pub(crate) fn sink_credit(&self, words: &Value) -> Result<SinkCredit> {
        SinkCredit::of(words, Some(&self.pk))
    }

    /// The amount and the randomness of the credit `s` (module doc); `Argument` when it is not this key's encryption to
    /// `pk_pool` byte for byte (another version's of the sender, another credit a node served).
    ///
    /// The leg outlives the store's guard: `l` is the lease of this key's store ([`Leased::covers`]), else `Argument`.
    pub(crate) fn sink_leg(
        &self,
        s: &SinkCredit,
        pk_pool: &[u8],
        l: &Leased<'_>,
    ) -> Result<SinkLeg> {
        if !l.covers(self.store_id()) {
            return Err(Error::Argument);
        }
        let (u, v) = s.ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        let counter = u64_word(s.send_counter);
        let leg = OwnLeg {
            id: &s.id,
            chain_uid: &s.chain_uid,
            token: &s.token,
            from_ua: &s.from_ua,
            send_counter: &counter,
            salt: &s.salt,
            pk_f: &self.pk,
            pk_t: pk_pool,
            aud: s.aud,
            multi: None,
            u,
            v,
        };
        let (amount, enc) = self.leg_opened(&leg)?.ok_or(Error::Argument)?;
        Ok(SinkLeg { amount, enc })
    }

    /// The amount step 1's statement `stmt` moves to the sink under `pk_pool`, checked ([`PqzKey::leg_amount`]). `PolicyRefused`: the
    /// leg is not this key's own. Any other error is no verdict on it: `Argument`, before the key's use, for a statement that is not
    /// op 1's to `pk_pool` by this key (another key of the group, another version); `KeyRevoked`; a fault.
    pub(crate) fn step1_amount(&self, stmt: &[u8], pk_pool: &[u8]) -> Result<CheckedAmount> {
        use pqz_ffi::stmt as st;
        let Ok(st::Stmt::Debit(d)) = st::parse(1, stmt) else {
            return Err(Error::Argument);
        };
        let (Some(pk_t), Some(v_t)) = (d.pk_t, d.v_t) else {
            return Err(Error::Argument);
        };
        let w = |i: usize| d.header.get(i).ok_or(Error::Argument);
        // to the sink under its key; the token word's high bytes clear (Codex part A A-3, review OA-3)
        if pk_t != pk_pool || *w(st::H_TO)? != crate::pqz_pool_sink() {
            return Err(Error::Argument);
        }
        only_low(w(st::H_TOKEN)?, 20)?;
        let low = |i: usize, n: usize| w(i)?.get(32 - n..).ok_or(Error::Argument);
        let leg = OwnLeg {
            id: &step1_system(w(st::H_ID)?)?,
            chain_uid: w(st::H_CHAIN_UID)?,
            token: low(st::H_TOKEN, 20)?
                .try_into()
                .map_err(|_| Error::Argument)?,
            from_ua: w(st::H_FROM)?,
            send_counter: w(st::H_SEND_COUNTER)?,
            salt: low(st::H_SALT, 16)?
                .try_into()
                .map_err(|_| Error::Argument)?,
            pk_f: d.pk_f,
            pk_t,
            aud: d.form.audited(),
            multi: None,
            u: d.u,
            v: v_t,
        };
        match self.leg_amount(&leg)? {
            LegCheck::Checked(amount) => Ok(amount),
            LegCheck::Refused => Err(Error::PolicyRefused),
        }
    }
}

/// Test-only (feature `vectors`): step 1 over a raw debit at given randomness, and the credit's digits from a given seed.
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    /// A step 1 proved at given randomness: its statement, its proof, and op 1's own `memoHash` word.
    pub struct Step1Drawn {
        pub stmt: Vec<u8>,
        pub proof: Vec<u8>,
    }

    impl PqzKey {
        /// [`PqzKey::step1`]'s run over `rawProveTransfer`'s fields (the rows give `T`, `p` and op 1's word) at `d`.
        pub fn vectors_step1(
            &self,
            raw: &Value,
            mut d: Draw,
            fold: impl Fn(&Word) -> Result<Word> + 'static,
        ) -> Result<Step1Drawn> {
            d.fold = Some(Box::new(fold));
            let c = PqzCmd::from_json("rawProveTransfer", raw.to_string().as_bytes())?;
            let r = self.step1_drawn(&c, &d)?;
            Ok(Step1Drawn {
                stmt: r.stmt,
                proof: r.proof,
            })
        }

        /// [`PqzKey::step1_amount`].
        pub fn vectors_step1_amount(&self, stmt: &[u8], pk_pool: &[u8]) -> Result<u64> {
            Ok(self.step1_amount(stmt, pk_pool)?.get())
        }

        /// The amount of the sink leg `ct` (`u ‖ v_t`) from its encryption's seed, by [`PqzKey::sink_leg`]'s re-encryption:
        /// `aud` its recipients' count (op 1: with the auditor copy; an opening token's own leg: without).
        pub fn vectors_sink_amount(
            &self,
            seed: &[u8; 32],
            pk_pool: &[u8],
            aud: bool,
            ct: &[u8],
        ) -> Result<u64> {
            let (u, v) = ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
            let leg = OwnLeg {
                id: &PQZL_ID,
                chain_uid: &[0; 32],
                token: &[0; 20],
                from_ua: &[0; 32],
                send_counter: &[0; 32],
                salt: &[0; 16],
                pk_f: &self.pk,
                pk_t: pk_pool,
                aud,
                multi: None,
                u,
                v,
            };
            Ok(self.leg_opened_with(seed, &leg)?.ok_or(Error::Argument)?.0)
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::Step1Drawn;
