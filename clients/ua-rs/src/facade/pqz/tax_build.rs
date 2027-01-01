// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment's builder (op 16; PTX-0010 to PTX-0012, PTX-0016, PTX-0020, PTX-0022, PTX-0031): one call takes
//! the payment by named fields and the build read ([`BuildRead`]), checks the rule, the parties and their keys before the
//! sender's key is used, encrypts inside the process's one sealer and proves. A payment is built once per salt: another build
//! draws another salt, so its ciphertexts share no randomness with the first. The single key's checked signature of what was
//! built is [`ProvenTax::sign`]; an `msig` buyer's slots sign through [`super::TaxTerms`]. UNAUDITED.
use super::opening::Sender;
use super::second_build::{opening_args, second_party};
use super::tax_read::{Checked, Party, KEM_FAMILY};
use super::*;
use crate::facade::pqz_sealer::build_tax;
use crate::facade::tax_read::{PayReference, SealTo, TaxPayment};
use crate::pay::meta_pay_id_v3;
use crate::pqz3k::{opening_memo_hash, single_key_of, Refused};
use crate::tax::{payment_class, FeeLeg, StatedTax, TaxClass, TaxRefusal, TaxedAmounts};
use crate::ua_portable::UASig;
use crate::wallet::{
    confirmed, one_store, scaas_typed_data, ua_sig_checked, Expect, Signer, StoreId, TypedData,
};
use pqz_ffi::stmt::aud2::{aud2_form, Aud2, OP_TRANSFER_TAX_AUD2};
use pqz_ffi::stmt::tax::{parse_tax, Tax, TaxBlock, OP_TRANSFER_TAX, TAX_BLOCK_BYTES};
use pqz_ffi::stmt::HEADER_BYTES;
use pqz_ffi::tax as core_tax;

/// Everything of a payment that is decided before the sender's key is used: a taxed payment's and a taxed pool payout's
/// (`super::super::pqz_pool`).
pub(crate) struct Plan {
    split: bool,
    pub(crate) payee: Party,
    pub(crate) tax_account: Party,
    pub(crate) fee_payee: Option<Party>,
    pub(crate) auditor: Option<Party>,
    /// The payer's second auditor C (SAU-0024), by [`Plan::with_second`] alone.
    pub(crate) second: Option<Party>,
    /// `N`, `T`, `F` (0 without a fee leg)
    pub(crate) amounts: [u64; 3],
    pub(crate) class: TaxClass,
    pub(crate) min_amt: u64,
    /// The hidden fee's floor words, 0 without a fee leg.
    pub(crate) fee_rate_lo: u32,
    pub(crate) fee_floor: u64,
    pub(crate) pay_id: Word,
    seal: Option<core_tax::Reference>,
    /// `(role, version, key)` of each envelope.
    pub(crate) envelopes: Vec<(u8, u64, Vec<u8>)>,
}

/// A payment's ciphertexts with the legs' digits its witness takes.
pub(crate) type Encrypted = (Zeroizing<Vec<[u8; 16]>>, core_tax::Built);

/// What a wallet shows its user of a built payment before [`ProvenTax::sign`], all of it: the hidden amounts from the build
/// itself, everything else as the typed struct states it.
#[derive(Clone, PartialEq, Eq)]
pub struct TaxShown {
    pub token: [u8; 20],
    pub chain_id: u64,
    pub chain_uid: Word,
    pub from: Word,
    pub payee: Word,
    pub tax_account: Word,
    /// 0: no fee leg.
    pub fee_payee: Word,
    pub net: u64,
    pub tax: u64,
    pub hidden_fee: u64,
    /// The public fee and who is paid it.
    pub fee: u64,
    pub beneficiary: Word,
    pub class: TaxClass,
    pub min_amt: u64,
    pub fee_rate_lo: u32,
    pub fee_floor: u64,
    pub pay_id: Word,
    /// Who will read the sealed `payNo`; empty when none is sealed.
    pub pay_no_readers: Vec<Word>,
    /// The auditor that reads the amounts and the version of its key, 0 without a copy.
    pub auditor: Word,
    pub auditor_key_version: u64,
    pub shield_in: u64,
    pub valid_until_block: u64,
}
/// Its name alone: a log line must not hold the hidden amounts (row 16's class).
impl core::fmt::Debug for TaxShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TaxShown")
    }
}

/// An envelope of a built payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayEnvelope {
    /// 0 the payee's, 1 the tax account's.
    pub role: u8,
    pub kem_version: u64,
    pub bytes: Vec<u8>,
}

/// A proven taxed payment: its transaction's public bytes and what a wallet shows of it. Made by the builders only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProvenTax {
    stmt: Vec<u8>,
    proof: Vec<u8>,
    own_tag: Word,
    memo: Vec<u8>,
    openings: Vec<Vec<u8>>,
    sealed_ref: Option<Vec<u8>>,
    envelopes: Vec<PayEnvelope>,
    key_version: u64,
    shown: TaxShown,
    store: StoreId,
}
impl core::fmt::Debug for ProvenTax {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvenTax").finish_non_exhaustive()
    }
}

impl Plan {
    /// Every check of `pay` against `r` that needs no key of the sender, whose public key is `pk_f` (`None`: a payout of the PQZ
    /// pool, which has no sender key and always carries the auditor's copy where the token has an auditor): how the read was
    /// served, the class, the rule, then each party's key and its registration, equal keys, the reference and its recipients' KEM records.
    /// `fee` is the payment's public fee.
    pub(crate) fn new(
        r: &BuildRead,
        pay: &TaxPayment,
        cache: &mut KeyCache,
        pk_f: Option<&[u8]>,
        fee: u64,
    ) -> Checked<Self> {
        r.served()?;
        let missing = TaxRefusal::ReadUnverified;
        let split = r.class.opening();
        let tax_account = r.tax_account.ok_or(missing)?;
        let terms = r.terms.as_ref().ok_or(missing)?;
        let auditor = match r.auditor.ok_or(missing)? {
            AuditorRead::Required { ua, .. } => Some(ua),
            AuditorRead::Optional { ua, .. } if pay.audited || pk_f.is_none() => Some(ua),
            _ => None,
        };
        if tax_account == [0; 32] {
            return Err(Refused::Input("the payee has no tax account").into());
        }
        // PTX-0015: the invoice's own amounts, or nothing
        if matches!(pay.stated, StatedTax::Amount { net, tax } if (u128::from(net), u128::from(tax)) != (pay.net, pay.tax))
        {
            return Err(Refused::Input("an amount the invoice does not state").into());
        }
        let class = payment_class(&terms.classes, pay.stated, pay.class)?;
        let hidden = pay.hidden_fee.filter(|f| f.amount != 0);
        TaxedAmounts {
            net: pay.net,
            tax: pay.tax,
            fee_leg: hidden.map(|f| FeeLeg {
                amount: f.amount,
                rate_lo: terms.fee_rate_lo,
                floor: terms.fee_floor,
            }),
            fee: fee.into(),
        }
        .check(&class.words, terms.min_amt, None)?;
        let small = |x: u128| u64::try_from(x).map_err(|_| TaxRefusal::AmountRange);
        let amounts = [
            small(pay.net)?,
            small(pay.tax)?,
            small(hidden.map_or(0, |f| f.amount))?,
        ];

        // the credited parties; PQP-0005: only a hidden deposit's own step pays the pool's sink
        let paid = [Some(pay.payee), Some(tax_account), hidden.map(|f| f.payee)];
        for ua in paid.iter().flatten() {
            if *ua == [0; 32] || *ua == crate::pqz_pool_sink() {
                return Err(Refused::Input("a party that takes no taxed credit").into());
            }
            if split && r.is_msig(ua)? {
                return Err(Refused::MsigRecipient.into());
            }
        }
        let mut party = |ua: Word| r.party(&ua, cache);
        let payee = party(pay.payee)?;
        let tax_account = party(tax_account)?;
        let fee_payee = hidden.map(|f| party(f.payee)).transpose()?;
        let auditor = auditor.map(party).transpose()?;
        let readers = || {
            [
                Some(&payee),
                Some(&tax_account),
                fee_payee.as_ref(),
                auditor.as_ref(),
            ]
            .into_iter()
            .flatten()
        };
        let keys: Vec<&[u8]> = pk_f
            .into_iter()
            .chain(readers().map(|p| &p.pk[..]))
            .collect();
        distinct(&keys).map_err(|_| TaxRefusal::EqualKeys)?;
        // PTX-0016: whoever holds the fee payee's opening secret must hold no other reader's
        if let Some(f) = fee_payee.as_ref().filter(|_| split) {
            if readers().any(|p| p.ua != f.ua && p.open_kem == f.open_kem) {
                return Err(TaxRefusal::EqualOpeningKeys.into());
            }
        }

        let mut envelopes = Vec::new();
        let (pay_id, seal) = match &pay.reference {
            PayReference::None => ([0; 32], None),
            PayReference::HandedOver { pay_id } if *pay_id == [0; 32] => {
                return Err(Refused::Input("a reference with payId 0").into())
            }
            PayReference::HandedOver { pay_id } => (*pay_id, None),
            PayReference::Sealed { meta, to } => {
                if split && *to != SealTo::PaymentGroup {
                    return Err(TaxRefusal::PayEnvelopeOpeningToken.into());
                }
                if meta.schema != 0 || !meta.body.is_empty() || meta.save || meta.salt == [0; 32] {
                    return Err(TaxRefusal::PayEnvelopeMeta.into());
                }
                let roles: &[(u8, Word)] = match to {
                    SealTo::PaymentGroup if split => &[],
                    SealTo::PaymentGroup => {
                        return Err(Refused::Input("the token seals no reference to a group").into())
                    }
                    SealTo::Payee => &[(0, payee.ua)],
                    SealTo::PayeeAndTaxAccount => &[(0, payee.ua), (1, tax_account.ua)],
                };
                for (role, ua) in roles {
                    let (version, key) = r.payment_kem(ua)?;
                    envelopes.push((*role, version, key));
                }
                (
                    meta_pay_id_v3(meta).map_err(|_| Refused::Input("the reference"))?,
                    Some(core_tax::Reference {
                        salt: meta.salt,
                        pay_no: meta.pay_no,
                    }),
                )
            }
        };
        let leg = fee_payee.is_some();
        Ok(Self {
            split,
            payee,
            tax_account,
            fee_payee,
            auditor,
            second: None,
            amounts,
            class,
            min_amt: terms.min_amt,
            fee_rate_lo: if leg { terms.fee_rate_lo } else { 0 },
            fee_floor: if leg { terms.fee_floor } else { 0 },
            pay_id,
            seal,
            envelopes,
        })
    }

    /// The plan with the second auditor `ua` (SAU-0004, SAU-0024): no party of the payment, whose payer is `from` (`None`: a payout of the PQZ
    /// pool, which names none), its key nobody's, and with a fee leg on an opening token its opening KEM key not the fee payee's.
    /// `pk_f` as [`Self::new`] takes it.
    pub(crate) fn with_second(
        mut self,
        r: &BuildRead,
        cache: &mut KeyCache,
        ua: Word,
        from: Option<&Word>,
        pk_f: Option<&[u8]>,
    ) -> Checked<Self> {
        let of = |p: &Option<Party>| p.as_ref().map(|p| p.ua);
        let named = [from.copied(), of(&self.fee_payee), of(&self.auditor)];
        let mut parties = vec![self.payee.ua, self.tax_account.ua];
        parties.extend(named.into_iter().flatten());
        let c = second_party(r, cache, ua, &parties)?;
        let others = [&self.payee, &self.tax_account].into_iter();
        let others = others.chain(&self.fee_payee).chain(&self.auditor);
        let keys: Vec<&[u8]> = (others.map(|p| &p.pk[..]))
            .chain(pk_f)
            .chain([&c.pk[..]])
            .collect();
        distinct(&keys).map_err(|_| TaxRefusal::EqualKeys)?;
        if self.split && (self.fee_payee.as_ref()).is_some_and(|f| f.open_kem == c.open_kem) {
            return Err(TaxRefusal::EqualOpeningKeys.into());
        }
        self.second = Some(c);
        Ok(self)
    }

    /// The hidden legs' amounts, in leg order.
    pub(crate) fn legs(&self) -> impl Iterator<Item = (&Party, u64)> {
        [
            Some(&self.payee),
            Some(&self.tax_account),
            self.fee_payee.as_ref(),
        ]
        .into_iter()
        .flatten()
        .zip(self.amounts)
    }

    /// Whether the token's class has the opening.
    pub(crate) fn opening(&self) -> bool {
        self.split
    }

    /// Who will read the sealed `payNo`; empty when none is sealed.
    pub(crate) fn pay_no_readers(&self) -> Vec<Word> {
        match (&self.seal, self.split) {
            (None, _) => Vec::new(),
            (Some(_), true) => [
                Some(&self.payee),
                Some(&self.tax_account),
                self.auditor.as_ref(),
                self.second.as_ref(),
            ]
            .into_iter()
            .flatten()
            .map(|p| p.ua)
            .collect(),
            (Some(_), false) => self
                .envelopes
                .iter()
                .map(|e| {
                    if e.0 == 0 {
                        self.payee.ua
                    } else {
                        self.tax_account.ua
                    }
                })
                .collect(),
        }
    }

    /// The statement's rule block; `env_hash` is the build's.
    pub(crate) fn block(&self, env_hash: Word) -> TaxBlock {
        let words = self.class.words;
        TaxBlock {
            payee: self.payee.ua,
            tax_account: self.tax_account.ua,
            fee_payee: self.fee_payee.as_ref().map_or([0; 32], |p| p.ua),
            tax_rate_lo: words.rate_lo.into(),
            tax_floor: words.floor,
            tax_rate_hi: words.rate_hi.into(),
            tax_cap: words.cap,
            min_amt: self.min_amt,
            fee_rate_lo: self.fee_rate_lo.into(),
            fee_floor: self.fee_floor,
            pay_id: self.pay_id,
            env_hash,
        }
    }

    /// A party as L0 takes it.
    pub(crate) fn core(p: &Party) -> core_tax::Party<'_> {
        core_tax::Party {
            ua: &p.ua,
            key_version: p.version,
            pk: &p.pk,
            kem_pk: &p.open_kem,
        }
    }

    /// The payment's encryption with everything sealed in it, from `seed` in one call of the process's sealer.
    pub(crate) fn encrypt(
        &self,
        seed: &[u8; 32],
        chain_uid: &Word,
        token: &[u8; 20],
        source: core_tax::Source,
    ) -> Result<Encrypted> {
        let d_legs = Zeroizing::new(self.legs().map(|(_, a)| digits(a)).collect::<Vec<_>>());
        let mut legs: Vec<_> = self
            .legs()
            .zip(d_legs.iter())
            .map(|((p, _), d)| (Self::core(p), *d))
            .collect();
        let to: Vec<_> = self
            .envelopes
            .iter()
            .map(|(role, version, key)| core_tax::EnvelopeTo {
                role: *role,
                ua: if *role == 0 {
                    &self.payee.ua
                } else {
                    &self.tax_account.ua
                },
                kem_version: *version,
                kem_pk: key,
            })
            .collect();
        let b = build_tax(
            seed,
            &core_tax::Payment {
                chain_uid,
                token,
                split: self.split,
                source,
                legs: &legs,
                auditor: self.auditor.as_ref().map(Self::core),
                pay_id: &self.pay_id,
                reference: self.seal,
                envelopes: &to,
                second: self.second.as_ref().map(Self::core),
            },
        );
        legs.iter_mut().for_each(|l| l.1.zeroize());
        Ok((d_legs, b?))
    }

    fn shown(&self, h: &Header) -> TaxShown {
        let ua = |p: &Option<Party>| p.as_ref().map_or([0; 32], |p| p.ua);
        let [net, tax, hidden_fee] = self.amounts;
        TaxShown {
            token: h.token,
            chain_id: h.chain_id,
            chain_uid: h.chain_uid,
            from: h.from_ua,
            payee: self.payee.ua,
            tax_account: self.tax_account.ua,
            fee_payee: ua(&self.fee_payee),
            net,
            tax,
            hidden_fee,
            fee: h.fee,
            beneficiary: h.beneficiary_ua,
            class: self.class,
            min_amt: self.min_amt,
            fee_rate_lo: self.fee_rate_lo,
            fee_floor: self.fee_floor,
            pay_id: self.pay_id,
            pay_no_readers: self.pay_no_readers(),
            auditor: ua(&self.auditor),
            auditor_key_version: self.auditor.as_ref().map_or(0, |p| p.version),
            shield_in: h.shield_in,
            valid_until_block: h.valid_until_block,
        }
    }

    /// The payment from the sender's opened side: the balance, a fresh salt, the encryption and the seals in one call of the
    /// process's sealer, then the memo, `ownTag`, the statement and its proof. `h`'s envelope word is the final one.
    /// `BalanceBelowTotal` comes before anything is drawn.
    pub(crate) fn prove(
        self,
        s: &Sender,
        d: &Draw,
        h: &Header,
        mode: Mode,
        key_version: u64,
        store: StoreId,
    ) -> Checked<ProvenTax> {
        let fault = Error::InternalFault;
        let total = self
            .amounts
            .iter()
            .try_fold(h.fee, |sum, a| sum.checked_add(*a));
        let rest = s.rest(total).ok_or(TaxRefusal::BalanceBelowTotal)?;
        let salt = d.salt()?;
        let (aud, fee_leg) = (self.auditor.is_some(), self.fee_payee.is_some());
        let form = match &self.second {
            None => None,
            Some(_) => Some(
                aud2_form(
                    OP_TRANSFER_TAX_AUD2,
                    self.split,
                    2 + usize::from(fee_leg),
                    fee_leg,
                    aud,
                )
                .ok_or(fault)?,
            ),
        };
        let mut hd = h.fill(match form {
            Some(f) => Aud2::header(f),
            None => Tax::header(self.split, aud),
        });
        hd.get_mut(H_SALT)
            .ok_or(fault)?
            .iter_mut()
            .skip(16)
            .zip(salt)
            .for_each(|(o, b)| *o = b);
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
        let source = core_tax::Source::Balance {
            pk_f: &s.key().pk,
            d_f: *d_f,
        };
        let (d_legs, b) = self.encrypt(&seed, &h.chain_uid, &h.token, source)?;
        let c = &b.enc;
        let u = |i: usize| c.groups.get(i).map(|g| &g.u[..]).ok_or(fault);
        // the leg groups: the payment's, then the fee's or, with both auditors at some sets, the tax leg's and the fee's
        let legs = form.map_or(1 + usize::from(fee_leg), |f| {
            f.groups - usize::from(self.split)
        });
        let u_pay = u(0)?;
        let u_other = (legs == 2).then(|| u(1)).transpose()?;
        let u_f = self.split.then(|| u(legs)).transpose()?;
        let memo = match mode {
            Mode::Hash => pqz_ffi::memo::seal(
                d.memo_key(s.seed32()),
                &hd,
                self.auditor.is_some(),
                &self.legs().map(|(p, a)| (a, p.ua)).collect::<Vec<_>>(),
            )
            .ok_or(fault)?,
            Mode::Bundle => vec![],
        };
        let own_tag = own_tag(s.seed32(), &hd, u_f.unwrap_or(u_pay), &c.v_f)?;
        let openings: Vec<Vec<u8>> = b.openings.iter().map(|o| o.bytes.clone()).collect();
        *hd.get_mut(H_MEMO_HASH).ok_or(fault)? = if self.split {
            opening_memo_hash(
                &memo,
                &own_tag,
                &openings.iter().map(|o| &o[..]).collect::<Vec<_>>(),
            )
        } else {
            crate::keccak256(&[&memo[..], &own_tag].concat())
        };
        let (vs, v_as) = (c.v.concat(), c.v_a.concat());
        let block = self.block(b.env_hash);
        let op = form.map_or(OP_TRANSFER_TAX, |f| f.op);
        let built = Tax {
            header: hd,
            block,
            pk_f: &s.key().pk[..],
            pk_payee: &self.payee.pk[..],
            pk_tax: &self.tax_account.pk[..],
            pk_fee: self.fee_payee.as_ref().map(|p| &p.pk[..]),
            pk_a: self.auditor.as_ref().map(|p| &p.pk[..]),
            sigma: s.t(),
            u_pay,
            u_fee: u_other,
            u_f,
            vs: &vs,
            v_f: &c.v_f,
            v_as: aud.then_some(&v_as[..]),
        };
        let stmt = match (form, &self.second) {
            (Some(form), Some(second)) => {
                let pks: Vec<u8> = self.legs().flat_map(|(p, _)| p.pk.to_vec()).collect();
                Aud2 {
                    form,
                    header: hd,
                    pay_id: self.pay_id,
                    block: Some(block),
                    pk_f: built.pk_f,
                    pks: &pks,
                    pk_a: built.pk_a,
                    pk_c: &second.pk[..],
                    t: built.sigma,
                    us: &[u_pay, u_other.unwrap_or_default()].concat(),
                    u_f,
                    vs: &vs,
                    v_f: &c.v_f,
                    v_as: built.v_as,
                    v_cs: &c.v_c.concat(),
                }
                .encode()
            }
            _ => built.encode(),
        }
        .map_err(|_| fault)?;
        let wit = Zeroizing::new(wit_multi(s.key(), c, &d_legs, *d_f));
        // the witness meets the relation (every bound was checked), so a failed proof is this process's
        let proof = prove(op, &stmt, &wit, &d.rnd32).map_err(|_| fault)?;
        let shown = self.shown(h);
        Ok(ProvenTax {
            stmt,
            proof,
            own_tag,
            memo,
            openings,
            sealed_ref: b.sealed_ref,
            envelopes: self
                .envelopes
                .iter()
                .zip(b.envelopes)
                .map(|((role, kem_version, _), bytes)| PayEnvelope {
                    role: *role,
                    kem_version: *kem_version,
                    bytes,
                })
                .collect(),
            key_version,
            shown,
            store,
        })
    }
}

impl ProvenTax {
    pub fn stmt(&self) -> &[u8] {
        &self.stmt
    }
    pub fn proof(&self) -> &[u8] {
        &self.proof
    }
    /// The statement after its header and its rule block: what `bodyHash` covers.
    pub fn body(&self) -> &[u8] {
        self.stmt
            .get(HEADER_BYTES + TAX_BLOCK_BYTES..)
            .unwrap_or_default()
    }
    pub fn own_tag(&self) -> Word {
        self.own_tag
    }
    /// `salt ‖ sealedMemo` on a `HASH` token, else empty.
    pub fn memo(&self) -> &[u8] {
        &self.memo
    }
    /// On a token with the opening: the payee's, the tax account's, `[the auditor's]`, `[the fee payee's, [the auditor's]]`.
    pub fn openings(&self) -> &[Vec<u8>] {
        &self.openings
    }
    pub fn sealed_ref(&self) -> Option<&[u8]> {
        self.sealed_ref.as_deref()
    }
    pub fn envelopes(&self) -> &[PayEnvelope] {
        &self.envelopes
    }
    pub fn shown(&self) -> &TaxShown {
        &self.shown
    }
    pub(super) fn store(&self) -> StoreId {
        self.store
    }

    /// The entry's arguments by the names of `PqzPayWithTaxArgs` (PTX-0031): `0x` hex, integers in decimal, a field its form does
    /// not use empty or 0.
    pub fn args(&self) -> Result<Value> {
        let t = parse_tax(&self.stmt).map_err(|_| Error::InternalFault)?;
        Ok(self.args_of(&t, false).0)
    }

    /// [`Self::args`] of the statement `t`, and with C (`second`) its own opening, which stands before the fee group's.
    pub(super) fn args_of(&self, t: &Tax, second: bool) -> (Value, Value) {
        let (s, b) = (&self.shown, &t.block);
        let word = |i: usize| t.header.get(i).copied().unwrap_or_default();
        let v = |j: usize| to_hex(if j < t.legs() { t.v(j) } else { &[] });
        let v_a = |j: usize| {
            to_hex(if j < t.legs() {
                t.v_a(j).unwrap_or_default()
            } else {
                &[]
            })
        };
        let (aud, fee) = (t.pk_a.is_some(), t.pk_fee.is_some());
        let mut left = self.openings.iter().map(|o| &o[..]);
        let mut opening = |on: bool| opening_args(if on { left.next() } else { None });
        let split = t.u_f.is_some();
        // the blob's order, which `memoHash` covers
        let [payee, tax, auditor, opening_c, fee_payee, fee_auditor] = [
            split,
            split,
            split && aud,
            split && second,
            split && fee,
            split && fee && aud,
        ]
        .map(&mut opening);
        let envelope = |role: u8| self.envelopes.iter().find(|e| e.role == role);
        let bytes = |role: u8| to_hex(envelope(role).map_or(&[][..], |e| &e.bytes));
        let version = |role: u8| envelope(role).map_or(0, |e| e.kem_version).to_string();
        let n = |i: usize| crate::wallet::u256_to_dec(&word(i));
        let args = json!({
            "p": n(H_P), "validUntilBlock": n(H_VALID_UNTIL), "shieldIn": n(H_SHIELD_IN),
            "fromUA": to_hex(&s.from), "keyVersion": self.key_version.to_string(),
            "beneficiaryUA": to_hex(&s.beneficiary),
            "salt": to_hex(word(H_SALT).get(16..).unwrap_or_default()), "ownTag": to_hex(&self.own_tag),
            "vFrom": to_hex(t.v_f), "uFrom": to_hex(t.u_f.unwrap_or_default()),
            "sealedMemo": to_hex(self.memo.get(16..).unwrap_or_default()),
            "payee": to_hex(&b.payee), "taxAccount": to_hex(&b.tax_account), "feePayee": to_hex(&b.fee_payee),
            "taxClass": s.class.id.to_string(), "taxRateLo": b.tax_rate_lo.to_string(),
            "taxFloor": b.tax_floor.to_string(), "taxRateHi": b.tax_rate_hi.to_string(),
            "taxCap": b.tax_cap.to_string(), "minAmt": b.min_amt.to_string(),
            "feeRateLo": b.fee_rate_lo.to_string(), "feeFloor": b.fee_floor.to_string(),
            "payId": to_hex(&b.pay_id),
            "envelopePayee": bytes(0), "kemVersionPayee": version(0),
            "envelopeTax": bytes(1), "kemVersionTax": version(1),
            "sealedRef": to_hex(self.sealed_ref().unwrap_or_default()),
            "uPay": to_hex(t.u_pay), "vNet": v(0), "vTax": v(1), "vNetAuditor": v_a(0), "vTaxAuditor": v_a(1),
            "uFee": to_hex(t.u_fee.unwrap_or_default()), "vFee": v(2), "vFeeAuditor": v_a(2),
            "openingPayee": payee, "openingTax": tax, "openingAuditor": auditor,
            "openingFeePayee": fee_payee, "openingFeeAuditor": fee_auditor,
        });
        (args, opening_c)
    }

    /// The typed `PqzTaxAuth` of this payment in the token's domain, `bodyHash` and `proofHash` computed here. The buyer signs it:
    /// a single key through [`Self::sign`], an `msig`'s slots through [`super::TaxTerms::member`].
    pub fn typed_data(&self) -> Result<TypedData> {
        let s = &self.shown;
        scaas_typed_data(
            "PqzTaxAuth",
            None,
            &s.token,
            s.chain_id,
            &s.chain_uid,
            &pqz_tax_auth_message(
                OP_TRANSFER_TAX,
                &self.stmt,
                s.class.id,
                &self.proof,
                &NamedAuditor {
                    ua: s.auditor,
                    key_version: s.auditor_key_version,
                    check: 0,
                },
            )?,
        )
    }

    /// The signature a payment lands with, purpose `pqz-tax-auth`, by `key`: `shown` is what the wallet showed its user, equal to
    /// [`Self::shown`]. Refused with nothing signed: any difference (`NotShown`), an `msig`'s key (`MsigSigner`), a key of
    /// another UA than the payer's (`NotThisUa`), a key of another wallet's store, or a payment that names the PQZ pool's sink.
    pub fn sign(&self, shown: &TaxShown, key: &dyn Signer) -> Checked<UASig> {
        if *shown != self.shown {
            return Err(Refused::NotShown.into());
        }
        single_key_of(key, &shown.from)?;
        one_store(self.store, key.wallet_store())?;
        let td = self.typed_data()?;
        if td.names_word(&crate::pqz_pool_sink()) {
            return Err(Error::Argument.into());
        }
        let digest = confirmed(&td, &shown.expect())?;
        let purpose = crate::pqz_tax_auth_purpose_tag();
        Ok(ua_sig_checked(&purpose, key, None, &digest)?)
    }
}

impl TaxShown {
    /// The public terms as a checked signing call takes them; the hidden amounts are no words of the struct.
    pub fn expect(&self) -> Expect {
        let w = self.class.words;
        Expect::PqzTaxPayment {
            token: self.token,
            chain_id: self.chain_id,
            chain_uid: self.chain_uid,
            from: self.from,
            payee: self.payee,
            tax_account: self.tax_account,
            fee_payee: self.fee_payee,
            fee: self.fee,
            beneficiary: self.beneficiary,
            shield_in: self.shield_in,
            tax_class: self.class.id,
            tax_rate_lo: w.rate_lo,
            tax_floor: w.floor,
            tax_rate_hi: w.rate_hi,
            tax_cap: w.cap,
            min_amt: self.min_amt,
            fee_rate_lo: self.fee_rate_lo,
            fee_floor: self.fee_floor,
            pay_id: self.pay_id,
            auditor_on: self.auditor != [0; 32],
            auditor: self.auditor,
            auditor_key_version: self.auditor_key_version,
            auditor_check: 0,
            valid_until_block: self.valid_until_block,
        }
    }
}

/// A debit's words on a token whose credits carry no opening, as `proveRefresh`'s request names them, read as `cmd` allows; the
/// payment's plan over the account's key. `Argument`: a stale key version (it pays nobody else), words of another chain,
/// registry or token than the read's, or of another key class.
pub(super) fn words_plan(
    debit: &[u8],
    r: &BuildRead,
    pay: &TaxPayment,
    cache: &mut KeyCache,
    key: &PqzKey,
) -> Checked<(Plan, Header, Vec<u8>, u64)> {
    let (h, t, version) = debit_words(debit, r, key)?;
    let plan = Plan::new(r, pay, cache, Some(&key.pk), h.fee)?;
    Ok((plan, h, t, version))
}

/// The header, `T` and key version of [`words_plan`]'s `debit`.
pub(super) fn debit_words(
    debit: &[u8],
    r: &BuildRead,
    key: &PqzKey,
) -> Result<(Header, Vec<u8>, u64)> {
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
    /// A taxed payment from this key's balance on a token that verifies on chain. `debit` holds the account's raw words, by the
    /// names `proveRefresh` takes, with the payment's public `fee` and the header's bound envelope word; `mode` the token's
    /// `disclosureMode`; `r` the build read. Every refusal but the balance's comes before the key is used.
    pub fn prove_tax_payment(
        &self,
        debit: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
    ) -> Checked<ProvenTax> {
        if r.class != TokenKeyClass::Registry {
            return Err(Error::Argument.into());
        }
        self.prove_tax_drawn(debit, r, pay, mode, cache, &Draw::os()?)
    }

    pub(super) fn prove_tax_drawn(
        &self,
        debit: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
        d: &Draw,
    ) -> Checked<ProvenTax> {
        let (plan, h, t, version) = words_plan(debit, r, pay, cache, self)?;
        self.with_sender(&t, |s| {
            Ok(plan.prove(s, d, &h, mode, version, self.store_id()))
        })?
    }
}

/// Test-only (feature `vectors`): a payment over a raw header, `T` and randomness, as the vector rows give them.
#[cfg(feature = "vectors")]
impl PqzKey {
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_prove_tax(
        &self,
        raw: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
        d: &Draw,
    ) -> Checked<ProvenTax> {
        let c = PqzCmd::from_json("rawProveRefresh", raw)?;
        let Req::Refresh { h, t, .. } = &c.req else {
            return Err(Error::Argument.into());
        };
        let plan = Plan::new(r, pay, cache, Some(&self.pk), h.fee)?;
        self.with_sender(t, |s| Ok(plan.prove(s, d, h, mode, 0, self.store_id())))?
    }
}

/// The family of the envelopes built here is the one their KEM keys are published under.
const _: () = assert!(KEM_FAMILY == 2);
