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
//! **The three key classes** (PQP-0142): each step takes the [`PqzHolderKey`] the token reads and asks [`PqzHolderKey::serves`]
//! before any secret is used. The registry key and a token's own key run one path (`PQZL_ID`); a key with the opening the split
//! relation (`PQZL_SPLIT_ID`): its balance through the holder check alone, the sink's opening its zero bytes, the leg encrypted
//! apart under its own leg seed. Step 1 under a token's own key without the opening decrypts its balance, so it takes the holder's
//! [`AcceptTokenKeyExposure`]; step 2 and a cosigner's check decrypt nothing and take none.
//! UNAUDITED.
use super::holder::{class_of, relation, OpeningAccount, KEY_MODES};
use super::leg::{split_leg_opened, LegCheck, OwnLeg};
use super::*;
use crate::facade::pqz_pool::{Held, Leased};
use crate::pqz3k::{
    lanes, opening_blob, opening_memo_hash, DebitTerms, PqzKeyHandle, ReaderKeys, LAYOUT,
};

/// The value relation of a deposit's token: the split one of an opening token, else this build's; another's `PqzSetMismatch`.
pub(crate) fn step1_system(id: &Word) -> Result<Word> {
    if *id == PQZL_SPLIT_ID {
        return Ok(*id);
    }
    system(id)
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
    /// `O_a` on an opening token with the copy.
    pub(crate) opening_auditor: Option<Vec<u8>>,
}

/// Step 1's debit, every public word checked and no key used.
pub(crate) enum Step1<'a> {
    /// Op 1 of `PQZL_ID`, under the registry key or a token's own (its acceptance given).
    Plain(&'a PqzKey, Box<PqzCmd>),
    Opening(&'a PqzKeyHandle, Box<OpeningStep1>),
}

/// What an opening token's step 1 debits and to whom.
pub(crate) struct OpeningStep1 {
    account: OpeningAccount,
    terms: DebitTerms,
    sink: ReaderKeys,
    auditor: Option<ReaderKeys>,
    amount: u64,
    shield_in: u64,
    mode: Mode,
}

/// The terms of an opening token's step 1 beside its account's words.
pub(crate) struct OpeningTerms<'a> {
    /// `send_counter` and `p_last` are the account's, whatever is given here.
    pub(crate) debit: DebitTerms,
    pub(crate) amount: u64,
    pub(crate) shield_in: u64,
    pub(crate) mode: Mode,
    /// `(ua, key version, PQZ key, opening KEM key)` of the token's auditor, held to its record.
    pub(crate) auditor: Option<(Word, u64, &'a [u8], &'a [u8])>,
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
    /// The step-1 credit of the entry `words` names, a location and its raw words (`proveDiscloseSender`'s without the leg's, with the
    /// token's `pqzOwnKey` and `pqzOpening`), public data: `Argument` unless it is a one-leg entry to the sink; `PqzKeyMismatch` when
    /// `key` is not the one the token reads ([`PqzHolderKey::serves`]) or, on an `OFFCHAIN` token, not the registered one `keyRecord`
    /// names (another version's of the depositor), which on a `PRECOMPILE` one is `Argument`.
    pub(crate) fn of(words: &Value, key: Option<&PqzHolderKey>) -> Result<SinkCredit> {
        let f = Fields::new(
            words.as_object().ok_or(Error::Argument)?,
            &[LOC, ENTRY, &KEY_MODES].concat(),
        )?;
        let class = class_of(&f)?;
        let id = f.word("psid")?;
        relation(class, &id)?;
        let (chain_uid, token) = (f.word("chainUid")?, f.arr("token")?);
        if let Some(k) = key {
            k.serves(class, &chain_uid, &token)?;
        }
        let off = offchain(&f)?;
        let mut blobs = Blobs::new(&f)?;
        let registered = registered_key(&f.word("keyRecord")?, &mut blobs, off)?;
        let (salt, ct, aud) = if class.opening() {
            opening_credit(&f, &mut blobs)?
        } else {
            let e = entry(&f, &mut blobs)?;
            if e.m != 1 || e.owner(0)? != crate::pqz_pool_sink() {
                return Err(Error::Argument);
            }
            let salt = e.r.get(..16).and_then(|x| x.try_into().ok());
            (salt.ok_or(Error::Argument)?, e.ct(0, false)?, e.aud)
        };
        blobs.done()?;
        if key.is_some_and(|k| registered != k.pk()) {
            return Err(if off {
                Error::PqzKeyMismatch
            } else {
                Error::Argument
            });
        }
        Ok(SinkCredit {
            id,
            ct,
            salt,
            aud,
            chain_id: f.u64("chainId")?,
            chain_uid,
            token,
            from_ua: f.word("fromUA")?,
            send_counter: f.u64("sendCounter")?,
        })
    }

    /// The leg the wallet's own step 1 encrypted, from `leg_seed` of the debited key's (CTR-PQZ-0019).
    fn split_leg(&self, seed32: &[u8], pk_pool: &[u8]) -> Result<Option<(u64, Wiped)>> {
        let counter = u64_word(self.send_counter);
        let at = (&self.chain_uid, &self.token, &self.from_ua, &counter);
        let seed = sink_seed(seed32, at, &self.salt, pk_pool)?;
        let (u, v) = self.ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        split_leg_opened(&seed, pk_pool, self.aud, u, v)
    }
}

/// `salt`, `u ‖ v_t` and whether the auditor's copy is there, of the entry `f` names on an opening token: a payment from the balance of
/// `fromUA` at `sendCounter` to the sink. Every other blob is `Argument`.
fn opening_credit(f: &Fields<'_>, blobs: &mut Blobs) -> Result<([u8; 16], Vec<u8>, bool)> {
    let ptr = f.word("entryPtr")?;
    only_low(&ptr, 29)?;
    if lo_u64(&ptr, 28, 1)? > 1 {
        return Err(Error::Argument);
    }
    let b = opening_blob(blobs.data(&lo_addr(&ptr, 0)?)?, LAYOUT).ok_or(Error::Argument)?;
    let of = Origin::Balance {
        from_ua: f.word("fromUA")?,
        send_counter: f.u64("sendCounter")?,
    };
    let at = of.entry_ref(f.u64("chainId")?, &f.word("chainUid")?, &f.arr("token")?);
    if b.origin != of || at != f.word("entryRef")? || b.to_ua != crate::pqz_pool_sink() {
        return Err(Error::Argument);
    }
    let no = |_| Error::Argument;
    let ct = [
        &lanes::<PK_BYTES>(b.pu, "P(u)").map_err(no)?[..],
        &lanes::<V_BYTES>(b.pvt, "P(v_t)").map_err(no)?[..],
    ]
    .concat();
    if !coeffs_ok(&ct) {
        return Err(Error::Argument);
    }
    Ok((
        b.salt.try_into().map_err(|_| Error::Argument)?,
        ct,
        b.pva.is_some(),
    ))
}

/// The leg seed of the step 1 at `(chainUid, token, fromUA, sendCounter)` under `salt` on an opening token (K3-0004), to the sink under
/// `pk_pool`.
fn sink_seed(
    seed32: &[u8],
    at: (&Word, &[u8; 20], &Word, &Word),
    salt: &[u8; 16],
    pk_pool: &[u8],
) -> Result<Zeroizing<Word>> {
    let (chain_uid, token, from_ua, counter) = at;
    let seed = Zeroizing::new(seed_enc(seed32, chain_uid, token, from_ua, counter, salt)?);
    Ok(Zeroizing::new(pqz_ffi::opening::leg_seed(
        &seed,
        &crate::pqz_pool_sink(),
        pk_ref(pk_pool)?,
    )))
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

impl<'a> PqzHolderKey<'a> {
    /// The class of the token whose account `account` is, once this is the key it reads.
    pub(crate) fn of_account(&self, account: &Value) -> Result<TokenKeyClass> {
        self.of_words(&Fields(account.as_object().ok_or(Error::Argument)?))
    }

    /// Step 1 of a token without the opening, parsed and checked as `proveTransfer`'s, no key used: `debit` its fields but the
    /// receiver's two, which are set here (given: `Argument`). `accept`: the holder's, for a token's own key. `PqzKeyMismatch`, on a
    /// `PRECOMPILE` token `Argument`, unless this handle holds the depositor's registered key.
    pub(crate) fn step1_plain(
        self,
        mut debit: Map<String, Value>,
        pk_pool: &[u8],
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<Step1<'a>> {
        let class = self.of_words(&Fields(&debit))?;
        let key = match self {
            Self::Registry(k) => k,
            Self::OwnKey(k) => k.accepted(accept)?,
            Self::Opening(_) => return Err(Error::PqzKeyMismatch),
        };
        for k in KEY_MODES {
            debit.remove(k);
        }
        let c = key.step1_cmd(debit, pk_pool)?;
        if c.key.as_ref() != Some(&key.pk) {
            return Err(match class {
                TokenKeyClass::Registry => Error::Argument,
                _ => Error::PqzKeyMismatch,
            });
        }
        Ok(Step1::Plain(key, Box::new(c)))
    }

    /// Step 1 of an opening token from its `account`'s words ([`OpeningAccount`]), no key used.
    pub(crate) fn step1_opening(
        self,
        account: &Value,
        t: OpeningTerms<'_>,
        pk_pool: &[u8],
    ) -> Result<Step1<'a>> {
        self.of_account(account)?;
        let Self::Opening(k) = self else {
            return Err(Error::PqzKeyMismatch);
        };
        let account = OpeningAccount::of(account)?;
        let (uid, scope) = (k.chain_uid(), k.scope());
        let auditor = t.auditor.map(|(ua, version, pk, kem)| {
            crate::wallet::kem_pk_check(kem)?;
            ReaderKeys::unsigned(ua, &uid, &scope, version, pk, kem.to_vec())
        });
        Ok(Step1::Opening(
            k,
            Box::new(OpeningStep1 {
                terms: DebitTerms {
                    send_counter: account.send_counter,
                    p_last: account.p_last,
                    ..t.debit
                },
                sink: ReaderKeys::sink(&uid, &scope, pk_pool)?,
                auditor: auditor.transpose()?,
                account,
                amount: t.amount,
                shield_in: t.shield_in,
                mode: t.mode,
            }),
        ))
    }

    /// [`SinkCredit::of`] under this key; no key used.
    pub(crate) fn sink_credit(&self, words: &Value) -> Result<SinkCredit> {
        SinkCredit::of(words, Some(self))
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
        let opened = match self {
            Self::Registry(k) => k.own_sink_leg(s, pk_pool),
            Self::OwnKey(k) => k.undecrypting().own_sink_leg(s, pk_pool),
            Self::Opening(k) => k.reencrypting(|seed32| s.split_leg(seed32, pk_pool)),
        };
        let (amount, enc) = opened?.ok_or(Error::Argument)?;
        Ok(SinkLeg { amount, enc })
    }

    /// The amount step 1's statement `stmt` moves to the sink under `pk_pool`, checked ([`PqzKey::leg_amount`]). `PolicyRefused`: the
    /// leg is not this key's own. Any other error is no verdict on it: `PqzKeyMismatch` for a key of another class or scope than the
    /// statement's, `Argument` for a statement that is not op 1's to `pk_pool` by this key (another key of the group, another version),
    /// each before the key's use; `KeyRevoked`; a fault.
    pub(crate) fn step1_amount(&self, stmt: &[u8], pk_pool: &[u8]) -> Result<CheckedAmount> {
        match self {
            Self::Registry(k) => k.step1_amount(stmt, pk_pool),
            Self::OwnKey(k) => {
                let (uid, token) = stmt_at(stmt)?;
                self.serves(
                    TokenKeyClass::OffchainToken { opening: false },
                    &uid,
                    &token,
                )?;
                k.undecrypting().step1_amount(stmt, pk_pool)
            }
            Self::Opening(k) => k.step1_amount(stmt, pk_pool),
        }
    }
}

/// `(chainUid, token)` of a debit statement.
fn stmt_at(stmt: &[u8]) -> Result<(Word, [u8; 20])> {
    use pqz_ffi::stmt as st;
    let w = |i: usize| -> Result<Word> {
        let w = stmt.get(32 * i..32 * i + 32).ok_or(Error::Argument)?;
        w.try_into().map_err(|_| Error::Argument)
    };
    let token = w(st::H_TOKEN)?;
    only_low(&token, 20)?;
    let low = token.last_chunk().ok_or(Error::Argument)?;
    Ok((w(st::H_CHAIN_UID)?, *low))
}

impl Step1<'_> {
    /// The leg seed of this deposit under `salt`, which a delivery to another owner carries on an opening token (PQP-0081); zero on one
    /// without. `l`: the lease of the key's store.
    pub(crate) fn seed_leg(
        &self,
        salt: &[u8; 16],
        pk_pool: &[u8],
        l: &Leased<'_>,
    ) -> Result<Zeroizing<Word>> {
        let Self::Opening(k, s) = self else {
            return Ok(Zeroizing::new([0; 32]));
        };
        if !l.covers(k.store_id()) {
            return Err(Error::Argument);
        }
        let counter = u64_word(s.terms.send_counter);
        let (uid, ua, token) = (k.chain_uid(), k.ua(), s.account.token);
        k.reencrypting(|seed32| sink_seed(seed32, (&uid, &token, &ua, &counter), salt, pk_pool))
    }

    /// Step 1's proof with the deposit's `salt` and its `memoHash` folded.
    pub(crate) fn prove(&self, salt: [u8; 16], fold: Fold) -> Result<Proved> {
        let (k, s) = match self {
            Self::Plain(k, c) => return k.step1(c, salt, fold),
            Self::Opening(k, s) => (k, s),
        };
        // as [`PqzKey::step1`]'s
        let _lease = Held::new(k.lease());
        let draw = Draw {
            salt: Some(salt),
            fold: Some(fold),
            ..Draw::os()?
        };
        let op1 = |d: &crate::pqz3k::Debit| {
            let auditor = s.auditor.as_ref();
            k.op1(d, &s.terms, &s.sink, auditor, s.amount, s.mode, &draw, None)
        };
        let (p, r) = s
            .account
            .debit(k, s.shield_in, op1)
            .map_err(|e| e.error())?;
        let openings: Vec<&[u8]> = r.openings.iter().map(|o| &o[..]).collect();
        Ok(Proved {
            m1: opening_memo_hash(&r.memo, &r.own_tag, &openings),
            opening_auditor: r.openings.get(1).cloned(),
            stmt: r.stmt,
            proof: r.proof,
            own_tag: r.own_tag,
            memo: r.memo,
            p,
        })
    }
}

impl PqzKeyHandle {
    /// [`PqzHolderKey::step1_amount`] of the split relation.
    fn step1_amount(&self, stmt: &[u8], pk_pool: &[u8]) -> Result<CheckedAmount> {
        let (d, at) = sink_debit(stmt, pk_pool)?;
        let class_ok = at.id == PQZL_SPLIT_ID
            && (self.is_in(&at.chain_uid, None) || self.is_in(&at.chain_uid, Some(&at.token)));
        if !class_ok {
            return Err(Error::PqzKeyMismatch);
        }
        if d.pk_f != self.pk() {
            return Err(Error::Argument);
        }
        let v_t = d.v_t.ok_or(Error::Argument)?;
        let _lease = Held::new(self.lease());
        let leg = self.reencrypting(|seed32| {
            let place = (&at.chain_uid, &at.token, &at.from_ua, &at.send_counter);
            let seed = sink_seed(seed32, place, &at.salt, pk_pool)?;
            split_leg_opened(&seed, pk_pool, d.form.audited(), d.u, v_t)
        })?;
        leg.map(|(a, _)| CheckedAmount::read(a))
            .ok_or(Error::PolicyRefused)
    }
}

/// Where a step 1's debit stands, from its statement's header.
struct SinkAt {
    id: Word,
    chain_uid: Word,
    token: [u8; 20],
    from_ua: Word,
    send_counter: Word,
    salt: [u8; 16],
}

/// The op 1 `stmt` to the sink under `pk_pool`, else `Argument`.
fn sink_debit<'a>(stmt: &'a [u8], pk_pool: &[u8]) -> Result<(pqz_ffi::stmt::Debit<'a>, SinkAt)> {
    use pqz_ffi::stmt as st;
    let Ok(st::Stmt::Debit(d)) = st::parse(1, stmt) else {
        return Err(Error::Argument);
    };
    let w = |i: usize| d.header.get(i).copied().ok_or(Error::Argument);
    // to the sink under its key; the token word's high bytes clear (Codex part A A-3, review OA-3)
    if d.pk_t != Some(pk_pool) || w(st::H_TO)? != crate::pqz_pool_sink() {
        return Err(Error::Argument);
    }
    let (_, token) = stmt_at(stmt)?;
    let at = SinkAt {
        id: step1_system(&w(st::H_ID)?)?,
        chain_uid: w(st::H_CHAIN_UID)?,
        token,
        from_ua: w(st::H_FROM)?,
        send_counter: w(st::H_SEND_COUNTER)?,
        salt: *w(st::H_SALT)?.last_chunk().ok_or(Error::Argument)?,
    };
    Ok((d, at))
}

impl PqzKey {
    /// Op 1's command of a step 1, the receiver's two fields set here.
    fn step1_cmd(&self, mut debit: Map<String, Value>, pk_pool: &[u8]) -> Result<PqzCmd> {
        for (k, v) in [
            ("toUA", to_hex(&crate::pqz_pool_sink())),
            ("pkT", to_hex(pk_pool)),
        ] {
            if debit.insert(k.into(), v.into()).is_some() {
                return Err(Error::Argument);
            }
        }
        let debit = crate::facade::json_bytes(|w| serde_json::to_writer(w, &debit))?;
        PqzCmd::from_json("proveTransfer", &debit)
    }

    /// Step 1's proof: [`PqzKey::step1_cmd`]'s op 1 with the deposit's `salt` and its `memoHash` folded.
    fn step1(&self, c: &PqzCmd, salt: [u8; 16], fold: Fold) -> Result<Proved> {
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
            opening_auditor: None,
        })
    }

    /// The leg of the credit `s` under this key, inside a lease its caller holds; `None`: not this key's encryption.
    fn own_sink_leg(&self, s: &SinkCredit, pk_pool: &[u8]) -> Result<Option<(u64, Wiped)>> {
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
        self.leg_opened(&leg)
    }

    /// [`PqzHolderKey::step1_amount`] of `PQZL_ID`.
    fn step1_amount(&self, stmt: &[u8], pk_pool: &[u8]) -> Result<CheckedAmount> {
        let (d, at) = sink_debit(stmt, pk_pool)?;
        if at.id == PQZL_SPLIT_ID {
            return Err(Error::PqzKeyMismatch);
        }
        let leg = OwnLeg {
            id: &at.id,
            chain_uid: &at.chain_uid,
            token: &at.token,
            from_ua: &at.from_ua,
            send_counter: &at.send_counter,
            salt: &at.salt,
            pk_f: d.pk_f,
            pk_t: pk_pool,
            aud: d.form.audited(),
            multi: None,
            u: d.u,
            v: d.v_t.ok_or(Error::Argument)?,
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
