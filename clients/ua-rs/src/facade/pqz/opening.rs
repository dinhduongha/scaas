// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The debits of a token with the opening, under `PQZL_SPLIT_ID` (CTR-PQZ-0038, CTR-PQZ-0040, CTR-PQZ-0034): the encryption, the
//! seals, the statement, the witness and the proof, for the scoped handle ([`crate::pqz3k::PqzKeyHandle`]), which calls this
//! inside one lease of its store. [`Sender`] is the sender's side of any debit and names no relation. UNAUDITED.
use super::*;
use crate::facade::pqz_sealer::seal_leg;
use crate::pqz3k::{opening_memo_hash, DebitTerms, ReaderKeys, OPENING};
use pqz_ffi::fixture::{put_i16, put_i8};
use pqz_ffi::opening::{enc_split, Credit, Role, Split};

/// The sender's side of a debit: the debited key's pair rebuilt from `seed32` (the witness's part of the key), the gated `T`
/// and the balance it decrypts to. The pair is wiped on drop.
pub(crate) struct Sender<'a> {
    seed32: &'a [u8; 32],
    sk: Sk,
    t: &'a [u8],
    balance: u64,
}

impl<'a> Sender<'a> {
    /// `Argument` when `t` is not a ciphertext of an amount, `InternalFault` when the core did not run.
    pub(crate) fn open(seed32: &'a [u8; 32], t: &'a [u8]) -> Result<Self> {
        let sk = keygen(seed32)?;
        let ct: &[u8; CT_BYTES] = t.try_into().map_err(|_| Error::Argument)?;
        let balance = value(pqzl::try_dec_win(&sk.0.s, ct, 0))?;
        Ok(Self {
            seed32,
            sk,
            t,
            balance,
        })
    }
    pub(crate) fn t(&self) -> &[u8] {
        self.t
    }
    pub(super) fn seed32(&self) -> &[u8; 32] {
        self.seed32
    }
    /// The debited key's pair, for the witness.
    pub(super) fn key(&self) -> &Key {
        &self.sk.0
    }
    pub(crate) fn balance(&self) -> u64 {
        self.balance
    }
    /// The new balance after `debit` (its fee in it; `None`: past `u64`), `None` when the balance is below it.
    pub(crate) fn rest(&self, debit: Option<u64>) -> Option<u64> {
        self.balance.checked_sub(debit?)
    }
}

/// What a debit gives its transaction: public bytes only.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Proven {
    pub(crate) stmt: Vec<u8>,
    pub(crate) proof: Vec<u8>,
    pub(crate) own_tag: [u8; 32],
    /// `salt ‖ sealedMemo` on `HASH`, else empty.
    pub(crate) memo: Vec<u8>,
    /// `O_t`, then `O_a` with the auditor on; none on an op 2.
    pub(crate) openings: Vec<Vec<u8>>,
}

/// The header words of a debit of `ua` that sums its account up to `p`.
pub(crate) fn header(
    d: &DebitTerms,
    ua: &[u8; 32],
    chain_uid: &[u8; 32],
    token: &[u8; 20],
    p: u64,
    shield_in: u64,
) -> Option<Header> {
    Some(Header {
        chain_id: d.chain_id,
        token: *token,
        registry: d.registry,
        from_ua: *ua,
        beneficiary_ua: d.beneficiary_ua,
        fee: crate::pqzfee::pqz_fee_word(
            d.confidential_fee,
            d.beneficiary_ua != [0; 32],
            d.verifier_fee,
            0,
            0,
        )?,
        send_counter: d.send_counter,
        p,
        valid_until_block: d.valid_until_block,
        shield_in,
        chain_uid: *chain_uid,
        envelope_binding: d.envelope_binding,
    })
}

impl Header {
    /// The fee word: what the debit takes beside its amount.
    pub(crate) fn fee(&self) -> u64 {
        self.fee
    }
    /// The header with its final envelope word: the binding folded with the token's `mode` and verifier fee ([`bind_mode`]).
    pub(crate) fn bound(self, mode: Mode, verifier_fee: u64) -> Self {
        let envelope_binding = bind_mode(
            &self.envelope_binding,
            mode,
            Verification::Offchain { verifier_fee },
        );
        Self {
            envelope_binding,
            ..self
        }
    }
    /// The header of an unwrap: its envelope word carries the underlying and `min_out` ([`unwrap_envelope`]).
    pub(crate) fn unwrapping(self, underlying: &[u8; 20], min_out: u64) -> Self {
        Self {
            envelope_binding: unwrap_envelope(&self.envelope_binding, underlying, min_out),
            ..self
        }
    }
}

/// `R_TXS` / `R_TXS0`'s witness (CTR-PQZ-0038): `s_f ‖ e_f ‖ r ‖ e1 ‖ r_f ‖ e1_f ‖ e2_t ‖ e2_f ‖ [e2_a] ‖ d ‖ d′`, one buffer
/// of its final length (PQH-3: a growing one would free a copy of the key), wiped.
fn witness(form: Form, sk: &Sk, c: &Split, d: &[u8; 16], rest: &[u8; 16]) -> Zeroizing<Vec<u8>> {
    let mut w = Zeroizing::new(Vec::with_capacity(form.wit_len()));
    put_i8(&mut w, &sk.0.s[..]);
    put_i16(&mut w, &sk.0.e[..]);
    for e in [&c.leg, &c.own] {
        put_i8(&mut w, &e.r[..]);
        put_i16(&mut w, &e.e1[..]);
    }
    let mut e2 = c.leg.e2.iter();
    for e in e2.next().into_iter().chain(&c.own.e2).chain(e2) {
        put_i16(&mut w, e);
    }
    w.extend_from_slice(d);
    w.extend_from_slice(rest);
    debug_assert_eq!((w.len(), w.capacity()), (form.wit_len(), form.wit_len()));
    w
}

fn split_form(audited: bool) -> Form {
    if audited {
        Form::TransferSplit
    } else {
        Form::TransferSplit0
    }
}

/// The header of an op 1 to `to` under `salt`, all but its `memoHash`.
fn transfer_header(
    form: Form,
    h: &Header,
    to: &Word,
    salt: &[u8; 16],
    mode: Mode,
    verifier_fee: u64,
) -> Result<[Word; 20]> {
    let mut hd = h.fill(Debit::header(form, &PQZL_SPLIT_ID));
    let mut salt_word = [0u8; 32];
    salt_word
        .iter_mut()
        .skip(16)
        .zip(salt)
        .for_each(|(o, b)| *o = *b);
    let binding = bind_mode(
        &h.envelope_binding,
        mode,
        Verification::Offchain { verifier_fee },
    );
    for (i, w) in [(H_TO, *to), (H_SALT, salt_word), (H_ENVELOPE, binding)] {
        *hd.get_mut(i).ok_or(Error::Argument)? = w;
    }
    Ok(hd)
}

/// Op 1 on an opening token: `amount` to `to` (its copy for `auditor` with the auditor on), the new balance `rest` to the
/// sender, under split randomness from CTR-PQZ-0019's `seed_enc` of a fresh salt; `O_t`, `[O_a]` through the process's one
/// sealer; `ownTag` over `u_f`, `memoHash` over the memo, `ownTag` and the openings. The caller checked the readers' keys, that
/// the three keys differ, and the balance. To the pool's sink, which has no opening key, `O_t` is its zero bytes (`PqzCore`'s
/// `_sinkOpening`), and `d.fold` folds the word of a hidden deposit's step 1 (PQP-0020). `row`: a vector row's whole header in place of the one built here (feature `vectors`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn transfer(
    s: &Sender,
    d: &Draw,
    h: &Header,
    mode: Mode,
    verifier_fee: u64,
    to: &ReaderKeys,
    auditor: Option<&ReaderKeys>,
    amount: u64,
    rest: u64,
    row: Option<&[Word; 20]>,
) -> Result<Proven> {
    let form = split_form(auditor.is_some());
    let salt = d.salt()?;
    let mut hd = transfer_header(form, h, &to.ua, &salt, mode, verifier_fee)?;
    let memo = match mode {
        Mode::Hash => pqz_ffi::memo::seal(
            d.memo_key(s.seed32),
            &hd,
            auditor.is_some(),
            &[(amount, to.ua)],
        )
        .ok_or(Error::Argument)?,
        Mode::Bundle => vec![],
    };
    let seed = Zeroizing::new(match d.seed_enc {
        Some(x) => x,
        None => seed_enc(
            s.seed32,
            &h.chain_uid,
            &h.token,
            &h.from_ua,
            &u64_word(h.send_counter),
            &salt,
        )?,
    });
    let (dv, dr) = (Zeroizing::new(digits(amount)), Zeroizing::new(digits(rest)));
    let c = enc_split(
        &s.sk.0.pk,
        *dr,
        &to.ua,
        &to.pk,
        *dv,
        auditor.map(|a| &*a.pk),
        &seed,
    )
    .ok()
    .flatten()
    .ok_or(Error::InternalFault)?;
    let v = |i: usize| c.leg.vs.get(i).ok_or(Error::InternalFault);
    let v_f = c.own.vs.first().ok_or(Error::InternalFault)?;
    let credit = Credit {
        chain_uid: &h.chain_uid,
        token: &h.token,
        u: &c.leg.u,
        to: to.party(v(0)?),
        auditor: auditor.map(|a| v(1).map(|v| a.party(v))).transpose()?,
    };
    let openings = [Role::Recipient, Role::Auditor]
        .into_iter()
        .take(1 + usize::from(auditor.is_some()))
        .map(|role| match role {
            Role::Recipient if to.ua == crate::pqz_pool_sink() => Ok(vec![0; OPENING]),
            _ => seal_leg(&seed, role, &credit, &c.own.u, v_f),
        })
        .collect::<Result<Vec<_>>>()?;
    let own_tag = own_tag(s.seed32, &hd, &c.own.u[..], v_f)?;
    let m = opening_memo_hash(
        &memo,
        &own_tag,
        &openings.iter().map(|o| &o[..]).collect::<Vec<_>>(),
    );
    *hd.get_mut(H_MEMO_HASH).ok_or(Error::Argument)? = match &d.fold {
        Some(fold) => fold(&m)?,
        None => m,
    };
    let stmt = Stmt::Debit(Debit {
        form,
        header: *row.unwrap_or(&hd),
        pk_f: &s.sk.0.pk[..],
        pk_t: Some(&to.pk[..]),
        pk_a: auditor.map(|a| &a.pk[..]),
        t: s.t,
        u: &c.leg.u[..],
        v_t: Some(v(0)?),
        v_f,
        v_a: auditor.map(|_| v(1).map(|v| &v[..])).transpose()?,
        u_f: Some(&c.own.u[..]),
    })
    .encode()
    .map_err(|_| Error::InternalFault)?;
    let proof = prove(
        form.op(),
        &stmt,
        &witness(form, &s.sk, &c, &dv, &dr),
        &d.rnd32,
    )
    .map_err(|_| Error::InternalFault)?;
    Ok(Proven {
        stmt,
        proof,
        own_tag,
        memo,
        openings,
    })
}

/// Op 2 on an opening token: `burn` `(amount, recipient)`, else a refresh, its new balance `rest`. Its randomness is fresh from
/// the OS RNG, never the counter's (CTR-PQZ-0019); no opening; `ownTag` over `u'`.
pub(crate) fn op2(
    s: &Sender,
    d: &Draw,
    h: &Header,
    burn: Option<(u64, Word)>,
    rest: u64,
) -> Result<Proven> {
    let form = match burn {
        Some(_) => Form::Burn,
        None => Form::Refresh,
    };
    let mut hd = h.fill(Debit::header(form, &PQZL_SPLIT_ID));
    if let Some((amount, recipient)) = burn {
        *hd.get_mut(H_AMOUNT).ok_or(Error::Argument)? = u64_word(amount);
        *hd.get_mut(H_RECIPIENT).ok_or(Error::Argument)? = recipient;
    }
    let (stmt, proof, own_tag) = own_debit(s.seed32, &s.sk, d, form, hd, s.t, digits(rest), None)
        .map_err(|e| match e {
        Error::Rng => e,
        _ => Error::InternalFault,
    })?;
    Ok(Proven {
        stmt,
        proof,
        own_tag,
        memo: vec![],
        openings: vec![],
    })
}

/// What a cosigner's own reads say of a debit another member built (MOK-0010 step 2).
pub(crate) enum Rebuild<'a> {
    Transfer {
        to: &'a ReaderKeys,
        auditor: Option<&'a ReaderKeys>,
        mode: Mode,
        verifier_fee: u64,
    },
    /// `(amount, recipient)` of a burn; `None`: a refresh.
    Own(Option<(u64, Word)>),
}

/// The statement of that debit as the token rebuilds it from the call: the header from `h` and `k`, `pk_f` and `T` of the cosigner's
/// own reads, and from the proposal only what the sender chooses: the salt and the new ciphertexts (`d`), `ownTag`, the memo and
/// the openings. `None`: these do not make a debit of that kind.
pub(crate) fn rebuilt(
    h: &Header,
    k: &Rebuild,
    pk_f: &[u8],
    t: &[u8],
    d: &Debit,
    (own_tag, memo, openings): (&Word, &[u8], &[Vec<u8>]),
) -> Option<Vec<u8>> {
    let (form, mut hd, memo_hash, pk_t, pk_a) = match k {
        Rebuild::Transfer {
            to,
            auditor,
            mode,
            verifier_fee,
        } => {
            let form = split_form(auditor.is_some());
            let salt: &[u8; 16] = d.header.get(H_SALT)?.last_chunk()?;
            let memo_ok = match mode {
                Mode::Hash => memo.len() == pqz_ffi::memo::memo_len(1) && memo.starts_with(salt),
                Mode::Bundle => memo.is_empty(),
            };
            if !memo_ok || openings.len() != 1 + usize::from(auditor.is_some()) {
                return None;
            }
            let o: Vec<&[u8]> = openings.iter().map(|o| &o[..]).collect();
            (
                form,
                transfer_header(form, h, &to.ua, salt, *mode, *verifier_fee).ok()?,
                opening_memo_hash(memo, own_tag, &o),
                Some(&to.pk[..]),
                auditor.map(|a| &a.pk[..]),
            )
        }
        Rebuild::Own(burn) => {
            if !memo.is_empty() || !openings.is_empty() {
                return None;
            }
            let form = burn.map_or(Form::Refresh, |_| Form::Burn);
            let mut hd = h.fill(Debit::header(form, &PQZL_SPLIT_ID));
            if let Some((amount, recipient)) = burn {
                *hd.get_mut(H_AMOUNT)? = u64_word(*amount);
                *hd.get_mut(H_RECIPIENT)? = *recipient;
            }
            (form, hd, crate::keccak256(own_tag), None, None)
        }
    };
    *hd.get_mut(H_MEMO_HASH)? = memo_hash;
    Stmt::Debit(Debit {
        form,
        header: hd,
        pk_f,
        pk_t,
        pk_a,
        t,
        ..d.clone()
    })
    .encode()
    .ok()
}

/// The leg seed (CTR-PQZ-0019) of the op 1 `d` this key built: what a cosigner checks the leg from ([`leg_amount`]).
pub(crate) fn leg_seed(seed32: &[u8], d: &Debit) -> Result<Zeroizing<Word>> {
    let w = |i: usize| d.header.get(i).ok_or(Error::Argument);
    let token = w(H_TOKEN)?.last_chunk().ok_or(Error::Argument)?;
    let salt = w(H_SALT)?.last_chunk().ok_or(Error::Argument)?;
    let seed = Zeroizing::new(seed_enc(
        seed32,
        w(H_CHAIN_UID)?,
        token,
        w(H_FROM)?,
        w(H_SEND_COUNTER)?,
        salt,
    )?);
    let pk_t = d.pk_t.and_then(|p| p.try_into().ok());
    Ok(Zeroizing::new(pqz_ffi::opening::leg_seed(
        &seed,
        w(H_TO)?,
        pk_t.ok_or(Error::Argument)?,
    )))
}

/// The amount of the op 1 `d` read from its leg seed, public keys only (MOK-0010 step 4): `u`, `v_t` and `v_a` are the leg seed's
/// encryption of that one amount to the readers' keys and `openings` its openings to their KEM keys, each byte for byte. `None`:
/// any of them is not. `InternalFault`: the encryption did not run, no answer.
pub(crate) fn leg_amount(
    seed_leg: &Word,
    chain_uid: &Word,
    token: &[u8; 20],
    d: &Debit,
    to: &ReaderKeys,
    auditor: Option<&ReaderKeys>,
    openings: &[Vec<u8>],
) -> Result<Option<u64>> {
    let pks: Vec<&[u8; PK_BYTES]> = core::iter::once(to)
        .chain(auditor)
        .map(|r| &*r.pk)
        .collect();
    let zero = vec![[0u8; 16]; pks.len()];
    let enc = pqzl::try_enc_win(&pks, None, &zero, seed_leg).map_err(|_| Error::InternalFault)?;
    let Some(mut enc) = enc.map(Wiped) else {
        return Ok(None);
    };
    let leg = || {
        let u: &[u8; PK_BYTES] = d.u.try_into().ok()?;
        if u[..] != enc.0.u[..] {
            return None;
        }
        let part = |v: Option<&[u8]>, i: usize| {
            let (amount, same) = sender_amount(v?, enc.0.vs.get(i)?);
            bool::from(same).then_some(amount)
        };
        let amount = part(d.v_t, 0)?;
        let credit = Credit {
            chain_uid,
            token,
            u,
            to: to.party(d.v_t?.try_into().ok()?),
            auditor: match auditor {
                Some(a) if part(d.v_a, 1)? == amount => Some(a.party(d.v_a?.try_into().ok()?)),
                Some(_) => return None,
                None => None,
            },
        };
        let parties = [
            (Role::Recipient, Some(credit.to)),
            (Role::Auditor, credit.auditor),
        ];
        let own = parties
            .iter()
            .filter_map(|(role, p)| Some((role, p.as_ref()?)))
            .map(|(role, p)| pqz_ffi::opening::seal(*role, &credit, p, seed_leg))
            .collect::<Option<Vec<_>>>()?;
        (own == openings).then_some(amount)
    };
    let amount = leg();
    enc.0.vs.iter_mut().for_each(|v| v.zeroize()); // the leg's masks
    Ok(amount)
}
