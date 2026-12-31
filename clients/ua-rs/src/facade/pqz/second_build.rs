// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A payment with a second auditor C from a balance (SAU-0022 to SAU-0024, SAU-0030, SAU-0031): the transfer's builder, op 18. As the
//! taxed payment's ([`super::tax_build`]) it checks how the read was served, the parties and their keys before the sender's key is
//! used, C as a reader like any other and as no party of the payment, encrypts, proves, and signs what it built and nothing else.
//! C's copy of every payee's amount stands under that payee's own randomness, so nobody but the payees, the auditors and the payer
//! reads it, and the proof shows that all three read one amount. UNAUDITED.
use super::opening::Sender;
use super::tax_read::{Checked, Party};
use super::*;
use crate::facade::pqz_sealer::seal_leg_second;
use crate::pqz3k::{opening_memo_hash, single_key_of, Refused};
use crate::tax::TaxRefusal;
use crate::ua_portable::UASig;
use crate::wallet::{one_store, scaas_typed_data, ua_sig_checked, Signer, StoreId, TypedData};
use pqz_ffi::opening::{enc_split_aud2, Credit, Role, Split};
use pqz_ffi::pqzl::{enc_multi_aud2, Enc, EncMulti};
use pqz_ffi::stmt::aud2::{aud2_form, parse_aud2, Aud2, OP_TRANSFER_AUD2};
use pqz_ffi::stmt::HEADER_BYTES;

/// A transfer with a second auditor, by named fields.
#[derive(Clone, Copy)]
pub struct SecondTransfer<'a> {
    /// The payees with their amounts, 1, 2, 4 or 8; one on a token with the opening.
    pub legs: &'a [(Word, u64)],
    pub second_auditor: Word,
    /// With the copies of the token's auditor where the payer chooses.
    pub audited: bool,
    /// The commitment of the payment's reference, 0 for none.
    pub pay_id: Word,
    /// The fee per payee above one, 0 for one payee: a part of the header's fee.
    pub decoy_fee: u64,
}

/// What a wallet shows its user of a built transfer before [`ProvenSecond::sign`], all of it: C's UA is public on the payment, and C
/// reads every leg.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondShown {
    pub token: [u8; 20],
    pub chain_id: u64,
    pub chain_uid: Word,
    pub from: Word,
    pub legs: Vec<(Word, u64)>,
    /// The public fee and who is paid it.
    pub fee: u64,
    pub beneficiary: Word,
    pub second_auditor: Word,
    pub second_auditor_key_version: u64,
    pub pay_id: Word,
    /// The token's auditor and the version of its key, 0 without its copies.
    pub auditor: Word,
    pub auditor_key_version: u64,
    pub shield_in: u64,
    pub valid_until_block: u64,
    /// An own-key token without the opening: C reads only with this payment's proof, and where no log holds it the payer hands it over
    /// (SAU-0040).
    pub proof_needed_by_second_auditor: bool,
}
/// Its name alone: a log line must not hold the hidden amounts.
impl core::fmt::Debug for SecondShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecondShown")
    }
}

/// A proven transfer with C: its transaction's public bytes and what a wallet shows of it. Made by the builders only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProvenSecond {
    stmt: Vec<u8>,
    proof: Vec<u8>,
    own_tag: Word,
    memo: Vec<u8>,
    openings: Vec<Vec<u8>>,
    key_version: u64,
    decoy_fee: u64,
    mode: Mode,
    shown: SecondShown,
    store: StoreId,
}
impl core::fmt::Debug for ProvenSecond {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvenSecond").finish_non_exhaustive()
    }
}

/// Everything of a transfer that is decided before the sender's key is used.
pub(crate) struct SecondPlan {
    form: &'static pqz_ffi::stmt::aud2::Aud2Form,
    legs: Vec<(Party, u64)>,
    auditor: Option<Party>,
    second: Party,
    pay_id: Word,
    decoy_fee: u64,
    proof_needed: bool,
}

/// C checked against the payment's other parties (SAU-0004): a UA, no party, its key from the read.
pub(super) fn second_party(
    r: &BuildRead,
    cache: &mut KeyCache,
    ua: Word,
    parties: &[Word],
) -> Checked<Party> {
    if ua == [0; 32] {
        return Err(Refused::Input("no second auditor").into());
    }
    if parties.contains(&ua) {
        return Err(Refused::Input("the second auditor is a party of the payment").into());
    }
    r.party(&ua, cache)
}

impl SecondPlan {
    /// Every check of `pay` against `r` that needs no key of the sender, whose UA is `from` and whose public key is `pk_f`. `fee`: the
    /// header's public fee.
    pub(crate) fn new(
        r: &BuildRead,
        pay: &SecondTransfer,
        cache: &mut KeyCache,
        (from, pk_f): (&Word, &[u8]),
        fee: u64,
    ) -> Checked<Self> {
        r.served()?;
        let split = r.class.opening();
        let auditor = match r.auditor.ok_or(TaxRefusal::ReadUnverified)? {
            AuditorRead::Required { ua, .. } => Some(ua),
            AuditorRead::Optional { ua, .. } if pay.audited => Some(ua),
            _ => None,
        };
        let m = pay.legs.len();
        let form = aud2_form(OP_TRANSFER_AUD2, split, m, false, auditor.is_some())
            .ok_or(Refused::Input("a number of payees the relation has not"))?;
        let decoys = u64::try_from(m)
            .ok()
            .and_then(|m| pay.decoy_fee.checked_mul(m));
        if (m == 1 && pay.decoy_fee != 0) || decoys.is_none_or(|d| d > fee) {
            return Err(Refused::Input("a decoy fee the header's fee does not hold").into());
        }
        let mut parties = vec![*from];
        for (ua, _) in pay.legs {
            if *ua == [0; 32] || *ua == crate::pqz_pool_sink() || ua == from {
                return Err(Refused::Input("a payee that takes no such credit").into());
            }
            if split && r.is_msig(ua)? {
                return Err(Refused::MsigRecipient.into());
            }
            parties.push(*ua);
        }
        parties.extend(auditor);
        let second = second_party(r, cache, pay.second_auditor, &parties)?;
        let legs = pay
            .legs
            .iter()
            .map(|(ua, amount)| Ok((r.party(ua, cache)?, *amount)))
            .collect::<Checked<Vec<_>>>()?;
        let auditor = auditor.map(|ua| r.party(&ua, cache)).transpose()?;
        let keys: Vec<&[u8]> = legs
            .iter()
            .map(|(p, _)| p)
            .chain(&auditor)
            .chain([&second])
            .map(|p| &p.pk[..])
            .chain([pk_f])
            .collect();
        distinct(&keys).map_err(|_| TaxRefusal::EqualKeys)?;
        Ok(Self {
            form,
            legs,
            auditor,
            second,
            pay_id: pay.pay_id,
            decoy_fee: pay.decoy_fee,
            proof_needed: r.class == TokenKeyClass::OffchainToken { opening: false },
        })
    }

    /// The encryption, and on a token with the opening the readers' openings in blob order, sealed by the process's one sealer.
    fn encrypt(
        &self,
        h: &Header,
        pk_f: &[u8; PK_BYTES],
        d_f: [u8; 16],
        d_legs: &[[u8; 16]],
        seed: &[u8; 32],
    ) -> Result<(WipedMulti, Vec<Vec<u8>>)> {
        let pk_a = self.auditor.as_ref().map(|p| &*p.pk);
        let fault = Error::InternalFault;
        if !self.form.split {
            let legs: Vec<_> = self
                .legs
                .iter()
                .zip(d_legs)
                .map(|((p, _), d)| (&*p.pk, *d))
                .collect();
            let c = enc_multi_aud2(pk_f, d_f, &legs, pk_a, &self.second.pk, seed);
            return Ok((WipedMulti(answered(c)?), vec![]));
        }
        let ((to, _), d) = (
            self.legs.first().ok_or(fault)?,
            d_legs.first().ok_or(fault)?,
        );
        let s = enc_split_aud2(pk_f, d_f, &to.ua, &to.pk, *d, pk_a, &self.second.pk, seed);
        let s = s.ok().flatten().ok_or(fault)?;
        let v = |i: usize| s.leg.vs.get(i).ok_or(fault);
        let last = s.leg.vs.len().checked_sub(1).ok_or(fault)?;
        let credit = Credit {
            chain_uid: &h.chain_uid,
            token: &h.token,
            u: &s.leg.u,
            to: sealed_to(to, v(0)?),
            auditor: match &self.auditor {
                Some(a) => Some(sealed_to(a, v(1)?)),
                None => None,
            },
        };
        let second = sealed_to(&self.second, v(last)?);
        let v_f = s.own.vs.first().ok_or(fault)?;
        let openings = [Role::Recipient, Role::Auditor, Role::SecondAuditor]
            .into_iter()
            .filter(|role| *role != Role::Auditor || self.auditor.is_some())
            .map(|role| seal_leg_second(seed, role, &credit, &second, &s.own.u, v_f))
            .collect::<Result<Vec<_>>>()?;
        Ok((WipedMulti(groups_of(&s).ok_or(fault)?), openings))
    }

    /// The payment from the sender's opened side, as the taxed one's `Plan::prove`. `h`'s envelope word is the final one.
    pub(crate) fn prove(
        self,
        s: &Sender,
        d: &Draw,
        h: &Header,
        mode: Mode,
        key_version: u64,
        store: StoreId,
    ) -> Checked<ProvenSecond> {
        let fault = Error::InternalFault;
        let total = self
            .legs
            .iter()
            .try_fold(h.fee, |sum, (_, a)| sum.checked_add(*a));
        let rest = s.rest(total).ok_or(TaxRefusal::BalanceBelowTotal)?;
        let salt = d.salt()?;
        let mut hd = h.fill(Aud2::header(self.form));
        let mut salt_word = [0; 32];
        salt_word[16..].copy_from_slice(&salt);
        let to = match &self.legs[..] {
            [(p, _)] if self.form.split => p.ua,
            legs => crate::keccak256(&legs.iter().flat_map(|(p, _)| p.ua).collect::<Vec<u8>>()),
        };
        for (i, w) in [(H_TO, to), (H_SALT, salt_word)] {
            *hd.get_mut(i).ok_or(fault)? = w;
        }
        let seed = Zeroizing::new(match d.seed_enc {
            Some(x) => x,
            None => seed_enc(
                s.seed32(),
                &h.chain_uid,
                &h.token,
                &h.from_ua,
                &u64_word(h.send_counter),
                &salt,
            )?,
        });
        let d_f = Zeroizing::new(digits(rest));
        let d_legs = Zeroizing::new(
            self.legs
                .iter()
                .map(|(_, a)| digits(*a))
                .collect::<Vec<_>>(),
        );
        let (c, openings) = self.encrypt(h, &s.key().pk, *d_f, &d_legs, &seed)?;
        let c = &c.0;
        let memo = match mode {
            Mode::Hash => pqz_ffi::memo::seal(
                d.memo_key(s.seed32()),
                &hd,
                self.auditor.is_some(),
                &self
                    .legs
                    .iter()
                    .map(|(p, a)| (*a, p.ua))
                    .collect::<Vec<_>>(),
            )
            .ok_or(fault)?,
            Mode::Bundle => vec![],
        };
        let own = c.groups.get(self.form.own).ok_or(fault)?;
        let own_tag = own_tag(s.seed32(), &hd, &own.u[..], &c.v_f)?;
        *hd.get_mut(H_MEMO_HASH).ok_or(fault)? = if self.form.split {
            let o: Vec<&[u8]> = openings.iter().map(|o| &o[..]).collect();
            opening_memo_hash(&memo, &own_tag, &o)
        } else {
            crate::keccak256(&[&memo[..], &own_tag].concat())
        };
        let legs = self.form.groups - usize::from(self.form.split);
        let us: Vec<u8> = c
            .groups
            .iter()
            .take(legs)
            .flat_map(|g| g.u.to_vec())
            .collect();
        let pks: Vec<u8> = self.legs.iter().flat_map(|(p, _)| p.pk.to_vec()).collect();
        let (vs, v_as, v_cs) = (c.v.concat(), c.v_a.concat(), c.v_c.concat());
        let stmt = Aud2 {
            form: self.form,
            header: hd,
            pay_id: self.pay_id,
            block: None,
            pk_f: &s.key().pk[..],
            pks: &pks,
            pk_a: self.auditor.as_ref().map(|p| &p.pk[..]),
            pk_c: &self.second.pk[..],
            t: s.t(),
            us: &us,
            u_f: self.form.split.then_some(&own.u[..]),
            vs: &vs,
            v_f: &c.v_f,
            v_as: self.auditor.is_some().then_some(&v_as[..]),
            v_cs: &v_cs,
        }
        .encode()
        .map_err(|_| fault)?;
        let wit = Zeroizing::new(wit_multi(s.key(), c, &d_legs, *d_f));
        // the witness meets the relation (every bound was checked), so a failed proof is this process's
        let proof = prove(OP_TRANSFER_AUD2, &stmt, &wit, &d.rnd32).map_err(|_| fault)?;
        let shown = SecondShown {
            token: h.token,
            chain_id: h.chain_id,
            chain_uid: h.chain_uid,
            from: h.from_ua,
            legs: self.legs.iter().map(|(p, a)| (p.ua, *a)).collect(),
            fee: h.fee,
            beneficiary: h.beneficiary_ua,
            second_auditor: self.second.ua,
            second_auditor_key_version: self.second.version,
            pay_id: self.pay_id,
            auditor: self.auditor.as_ref().map_or([0; 32], |p| p.ua),
            auditor_key_version: self.auditor.as_ref().map_or(0, |p| p.version),
            shield_in: h.shield_in,
            valid_until_block: h.valid_until_block,
            proof_needed_by_second_auditor: self.proof_needed,
        };
        Ok(ProvenSecond {
            stmt,
            proof,
            own_tag,
            memo,
            openings,
            key_version,
            decoy_fee: self.decoy_fee,
            mode,
            shown,
            store,
        })
    }
}

/// The party of an opening's seal, whose copy of the leg is `v`.
fn sealed_to<'a>(p: &'a Party, v: &'a [u8; 128]) -> pqz_ffi::opening::Party<'a> {
    pqz_ffi::opening::Party {
        ua: &p.ua,
        key_version: p.version,
        pk: &p.pk,
        kem_pk: &p.open_kem,
        v,
        opening: &[],
    }
}

/// A split encryption with C as the witness takes it: the leg's group, then the sender's own. The copies are wiped with their owner.
fn groups_of(s: &Split) -> Option<EncMulti> {
    let copy = |e: &Enc| Enc {
        u: e.u.clone(),
        vs: e.vs.clone(),
        r: e.r.clone(),
        e1: e.e1.clone(),
        e2: e.e2.clone(),
        ctr: e.ctr,
    };
    let (leg, own) = (copy(&s.leg), copy(&s.own));
    let ends = |v: &[[u8; 128]]| Some((*v.first()?, v.get(1..v.len() - 1)?.to_vec(), *v.last()?));
    let (v, v_a, v_c) = ends(&leg.vs)?;
    let (e2, e2_a, e2_c) = (
        *leg.e2.first()?,
        leg.e2.get(1..leg.e2.len() - 1)?.to_vec(),
        *leg.e2.last()?,
    );
    Some(EncMulti {
        v: vec![v],
        e2: vec![e2],
        v_f: *own.vs.first()?,
        e2_f: *own.e2.first()?,
        v_a,
        e2_a,
        v_c: vec![v_c],
        e2_c: vec![e2_c],
        groups: vec![leg, own],
    })
}

/// An opening by the names of `PqzOpening`; `None`: every field empty.
pub(super) fn opening_args(o: Option<&[u8]>) -> Value {
    let (ct, all) = (pqz_ffi::opening::MLKEM_CT, pqz_ffi::opening::OPENING);
    let part = |r: core::ops::Range<usize>| to_hex(o.and_then(|o| o.get(r)).unwrap_or_default());
    json!({"mlkemCt": part(0..ct), "sealedSeed": part(ct + 32..all),
        "x25519Eph": if o.is_some() { part(ct..ct + 32) } else { to_hex(&[0; 32]) }})
}

impl ProvenSecond {
    pub fn stmt(&self) -> &[u8] {
        &self.stmt
    }
    pub fn proof(&self) -> &[u8] {
        &self.proof
    }
    pub fn own_tag(&self) -> Word {
        self.own_tag
    }
    /// `salt ‖ sealedMemo` on a `HASH` token, else empty.
    pub fn memo(&self) -> &[u8] {
        &self.memo
    }
    /// On a token with the opening: the payee's, `[the token's auditor's]`, C's.
    pub fn openings(&self) -> &[Vec<u8>] {
        &self.openings
    }
    pub fn shown(&self) -> &SecondShown {
        &self.shown
    }

    /// The entry's arguments by name, `PqzMultiArgs` and `PqzSecondAuditorArgs` (SAU-0030): `0x` hex, integers in decimal, a field its
    /// form does not use empty or 0.
    pub fn args(&self) -> Result<(Value, Value)> {
        let t = parse_aud2(OP_TRANSFER_AUD2, &self.stmt).map_err(|_| Error::InternalFault)?;
        let s = &self.shown;
        let word = |i: usize| t.header.get(i).copied().unwrap_or_default();
        let n = |i: usize| crate::wallet::u256_to_dec(&word(i));
        let hex = |x: Option<&[u8]>| to_hex(x.unwrap_or_default());
        let legs: Vec<_> = (s.legs.iter().enumerate())
            .map(|(j, (ua, _))| json!({"ua": to_hex(ua), "v": to_hex(t.v(j)), "vAuditor": hex(t.v_a(j))}))
            .collect();
        let v_c: Vec<_> = (0..t.legs()).map(|j| hex(t.v_c(j))).collect();
        let us: Vec<_> = t.us.chunks(PK_BYTES).map(to_hex).collect();
        let mut o = self.openings.iter().map(|o| &o[..]);
        let mut opening = |on: bool| opening_args(if on { o.next() } else { None });
        let open = t.u_f.is_some();
        // the blob's order, which `memoHash` covers
        let [to, auditor, second] = [open, open && t.pk_a.is_some(), open].map(&mut opening);
        let args = json!({
            "p": n(H_P), "validUntilBlock": n(H_VALID_UNTIL), "shieldIn": n(H_SHIELD_IN),
            "fromUA": to_hex(&s.from), "keyVersion": self.key_version.to_string(),
            "beneficiaryUA": to_hex(&s.beneficiary), "decoyFee": self.decoy_fee.to_string(),
            "salt": to_hex(word(H_SALT).get(16..).unwrap_or_default()), "ownTag": to_hex(&self.own_tag),
            "u": us, "legs": legs, "vFrom": to_hex(t.v_f),
            "sealedMemo": to_hex(self.memo.get(16..).unwrap_or_default()),
        });
        let second = json!({
            "auditorUA": to_hex(&s.auditor), "auditorKeyVersion": s.auditor_key_version.to_string(), "auditorCheck": 0,
            "secondAuditorUA": to_hex(&s.second_auditor), "secondAuditorKeyVersion": s.second_auditor_key_version.to_string(),
            "vSecondAuditor": v_c, "uFrom": hex(t.u_f), "openingTo": to, "openingAuditor": auditor,
            "openingSecondAuditor": second, "payId": to_hex(&s.pay_id), "recordMode": record_mode(self.mode),
        });
        Ok((args, second))
    }

    /// The typed `PqzSecondAuditorAuth` of this payment in the token's domain (SAU-0031), `bodyHash` and `proofHash` computed here.
    pub fn typed_data(&self) -> Result<TypedData> {
        let s = &self.shown;
        let auditor = NamedAuditor {
            ua: s.auditor,
            key_version: s.auditor_key_version,
            check: 0,
        };
        let mut m = auth_message(
            OP_TRANSFER_AUD2,
            &self.stmt,
            HEADER_BYTES,
            &self.proof,
            &auditor,
        )?;
        let o = m.as_object_mut().ok_or(Error::InternalFault)?;
        for (k, v) in [
            ("secondAuditorUA", Value::from(to_hex(&s.second_auditor))),
            (
                "secondAuditorKeyVersion",
                s.second_auditor_key_version.to_string().into(),
            ),
            ("payId", to_hex(&s.pay_id).into()),
            ("recordMode", record_mode(self.mode).into()),
        ] {
            o.insert(k.into(), v);
        }
        scaas_typed_data(
            "PqzSecondAuditorAuth",
            None,
            &s.token,
            s.chain_id,
            &s.chain_uid,
            &m,
        )
    }

    /// The signature a payment lands with, the entry's `pqzAuth`, by `key`: `shown` is what the wallet showed its user, equal to [`Self::shown`].
    /// Refused with nothing signed: any difference (`NotShown`), an `msig`'s key (`MsigSigner`), a key of another UA than the
    /// payer's (`NotThisUa`), a key of another wallet's store, or a payment that names the PQZ pool's sink.
    pub fn sign(&self, shown: &SecondShown, key: &dyn Signer) -> Checked<UASig> {
        if *shown != self.shown {
            return Err(Refused::NotShown.into());
        }
        single_key_of(key, &shown.from)?;
        one_store(self.store, key.wallet_store())?;
        let td = self.typed_data()?;
        if td.names_word(&crate::pqz_pool_sink()) {
            return Err(Error::Argument.into());
        }
        let purpose = crate::purpose_tag("zether-auth").map_err(Error::from)?;
        Ok(ua_sig_checked(&purpose, key, None, &td.digest()?)?)
    }
}

/// `ZetherTypes.TransferMode`.
fn record_mode(m: Mode) -> u8 {
    match m {
        Mode::Hash => 0,
        Mode::Bundle => 1,
    }
}

/// A debit's words as `proveRefresh`'s request names them, read as the taxed payment's builder reads them.
fn debit_words(debit: &[u8], r: &BuildRead, key: &PqzKey) -> Result<(Header, Vec<u8>, u64)> {
    let c = PqzCmd::from_json("proveRefresh", debit)?;
    let f = Fields(&c.v);
    let Req::Refresh { h, t, .. } = &c.req else {
        return Err(Error::Argument);
    };
    if (h.chain_uid, h.registry, h.token) != (r.chain_uid, r.registry, r.token)
        || offchain(&f)? != (r.class != TokenKeyClass::Registry)
        || stale(&f)?
        || c.key.as_ref() != Some(&key.pk)
    {
        return Err(Error::Argument);
    }
    Ok((h.clone(), t.clone(), f.u64("keyVersion")?))
}

impl PqzKey {
    /// A transfer with C from this key's balance on a token that verifies on chain: `debit`, `mode` and `r` as
    /// [`Self::prove_tax_payment`] takes them. Every refusal but the balance's comes before the key is used.
    pub fn prove_transfer_second_auditor(
        &self,
        debit: &[u8],
        r: &BuildRead,
        pay: &SecondTransfer,
        mode: Mode,
        cache: &mut KeyCache,
    ) -> Checked<ProvenSecond> {
        if r.class != TokenKeyClass::Registry {
            return Err(Error::Argument.into());
        }
        self.second_drawn(debit, r, pay, mode, cache, &Draw::os()?)
    }

    pub(super) fn second_drawn(
        &self,
        debit: &[u8],
        r: &BuildRead,
        pay: &SecondTransfer,
        mode: Mode,
        cache: &mut KeyCache,
        d: &Draw,
    ) -> Checked<ProvenSecond> {
        let (h, t, version) = debit_words(debit, r, self)?;
        let plan = SecondPlan::new(r, pay, cache, (&h.from_ua, &self.pk), h.fee)?;
        self.with_sender(&t, |s| {
            Ok(plan.prove(s, d, &h, mode, version, self.store_id()))
        })?
    }
}
