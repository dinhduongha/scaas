// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The openings of an entry with a second auditor on a registry-key token (SAU-0050), for its `verifyTransferAmountSecondAuditor`: the
//! payer's, the payee's and the state's auditor's under the built identifier, C's under its own. Each is made after the refusals of its
//! party's reader; the payer's decrypts nothing of the leg. As for an entry without C, no client opens one on a token with its own key: there
//! no contract admitted the ciphertext (ARCH-POS-0013). UNAUDITED.
use super::second_read::{ciphertext, SecondAt, SecondEntry, SecondKey, SECOND_AUDITOR_KIND};
use super::second_sent::SecondSentAt;
use super::*;
use pqz_ffi::stmt::aud2::PQZL_AUD2_ID;
use pqz_ffi::stmt::DW_KIND;

/// An opening of one ciphertext of an entry: what `verifyTransferAmountSecondAuditor` takes, and the statement it is a proof of. Its
/// `Debug` shows nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzSecondDisclosure {
    pub entry_ref: Word,
    pub leg: usize,
    pub amount: u64,
    /// 0 the payer's, 1 the payee's, 2 the state's auditor's, 3 C's.
    pub kind: u8,
    /// The version the entry records of the key it is opened under.
    pub key_version: u64,
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
}
impl core::fmt::Debug for PqzSecondDisclosure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzSecondDisclosure { .. }")
    }
}

/// The statement's words but the amount.
fn words_of(
    at: &SecondAt,
    registry: &[u8; 20],
    form: Form,
    id: &Word,
    kind: u64,
) -> Result<[Word; DISC_WORDS]> {
    let mut words = Disclose::words(form, id);
    let place = [
        u64_word(at.chain_id),
        at.chain_uid,
        addr(&at.token),
        addr(registry),
        at.entry_ref,
    ];
    for (w, x) in words.iter_mut().skip(2).zip(place) {
        *w = x;
    }
    *words.get_mut(DW_KIND).ok_or(Error::Argument)? = u64_word(kind);
    Ok(words)
}

impl SecondAt<'_> {
    /// `(op, statement)` of the opening of the leg `leg` of this entry `e` as `amount` under `kind`, against the key `pk` of whom the
    /// ciphertext is to, as the token builds it: public words and no key's use. Kind 3 under C's own identifier, the others under the
    /// token's (SAU-0050). `Argument` for a copy the entry has not, or one made for another version than `version`.
    pub(crate) fn opening_statement(
        &self,
        e: &SecondEntry,
        registry: &[u8; 20],
        (leg, amount, kind): (usize, u64, u8),
        (version, pk): (u64, &[u8]),
    ) -> Result<(u8, Vec<u8>)> {
        let opening = TokenModes::of(&self.slot0)?.opening;
        if opening != (self.slot2 == PQZL_SPLIT_ID) {
            return Err(Error::PqzSetMismatch);
        }
        if !opening {
            system(&self.slot2)?;
        }
        let l = e.legs.get(leg).ok_or(Error::Argument)?;
        let (form, id, copy, window) = match kind {
            0 => (Form::DiscloseSender, self.slot2, Some(l.own), 0),
            1 => (Form::DiscloseReceiver, self.slot2, Some(l.own), 0),
            2 => (Form::DiscloseAuditor, self.slot2, l.auditor, l.window),
            SECOND_AUDITOR_KIND => (Form::DiscloseAuditor2, PQZL_AUD2_ID, l.second, l.window),
            _ => return Err(Error::Argument),
        };
        let copy = copy.filter(|c| c.key_version == version);
        let ct = ciphertext(l, &copy.ok_or(Error::Argument)?)?;
        let (u, v) = ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        let kind = u64::from(kind) + 256 * window as u64;
        let mut words = words_of(self, registry, form, &id, kind)?;
        *words.get_mut(DW_AMOUNT).ok_or(Error::Argument)? = u64_word(amount);
        let stmt = Stmt::Disclose(Disclose {
            form,
            words,
            pk: pk_ref(pk)?,
            u,
            v,
        });
        Ok((form.op(), stmt.encode().map_err(|_| Error::Argument)?))
    }
}

impl PqzKey {
    /// C's opening of its copy of the leg `leg`: made after every refusal of [`PqzKey::read_second_auditor`]. `Argument` also for a leg
    /// without a copy for C and for a copy that decrypts to no amount. `registry`: the token's.
    pub fn disclose_second_auditor(
        &self,
        at: &SecondAt,
        c: &SecondKey,
        registry: &[u8; 20],
        leg: usize,
    ) -> Result<PqzSecondDisclosure> {
        let e = self.registry_entry(at, c)?;
        self.opened(at, &e, registry, leg, SECOND_AUDITOR_KIND)
    }

    /// The opening of the leg `leg` by its owner `me`. `Argument`, before the key is used: another's leg, another key version, another
    /// key than the registered one, and what every reader of the entry refuses.
    pub fn disclose_received_second_auditor(
        &self,
        at: &SecondAt,
        me: &SecondKey,
        registry: &[u8; 20],
        leg: usize,
    ) -> Result<PqzSecondDisclosure> {
        self.registry_token(at, me)?;
        let e = at.entry()?;
        let l = e.legs.get(leg).ok_or(Error::Argument)?;
        if (l.ua, l.own.key_version) != (me.ua, me.version) {
            return Err(Error::Argument);
        }
        self.opened(at, &e, registry, leg, 1)
    }

    /// The opening by the state's auditor `a` of its copy of the leg `leg`, after every refusal of
    /// [`PqzKey::audit_second_auditor_entry`].
    pub fn disclose_audited_second_auditor(
        &self,
        at: &SecondAt,
        a: &SecondKey,
        registry: &[u8; 20],
        leg: usize,
    ) -> Result<PqzSecondDisclosure> {
        self.registry_token(at, a)?;
        at.audited(a)?;
        self.opened(at, &at.entry()?, registry, leg, 2)
    }

    /// This key's opening of its ciphertext of one leg, of an entry that passed its reader's checks.
    pub(super) fn opened(
        &self,
        at: &SecondAt,
        e: &SecondEntry,
        registry: &[u8; 20],
        leg: usize,
        kind: u8,
    ) -> Result<PqzSecondDisclosure> {
        let l = e.legs.get(leg).ok_or(Error::Argument)?;
        // a leg's owner reads at window 0, each auditor its copy of a group's leg i at window i
        let (form, id, copy, window) = match kind {
            1 => (Form::DiscloseReceiver, PQZL_ID, Some(l.own), 0),
            2 => (Form::DiscloseAuditor, PQZL_ID, l.auditor, l.window),
            SECOND_AUDITOR_KIND => (Form::DiscloseAuditor2, PQZL_AUD2_ID, l.second, l.window),
            _ => return Err(Error::Argument),
        };
        let copy = copy.ok_or(Error::Argument)?;
        let ct = ciphertext(l, &copy)?;
        let (u, v) = ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        let word = u64::from(kind) + 256 * window as u64;
        let mut words = words_of(at, registry, form, &id, word)?;
        let d = Draw::os()?;
        self.with_sk(|_, sk| {
            let amount = audit::copy(sk, &ct, window)?.ok_or(Error::Argument)?;
            *words.get_mut(DW_AMOUNT).ok_or(Error::Argument)? = u64_word(amount);
            let stmt = Stmt::Disclose(Disclose {
                form,
                words,
                pk: &self.pk,
                u,
                v,
            });
            let statement = stmt.encode().map_err(|_| Error::InternalFault)?;
            let wit = Zeroizing::new(wit_key(&sk.0));
            let proof = prove(form.op(), &statement, &wit, &d.rnd32);
            Ok(PqzSecondDisclosure {
                entry_ref: at.entry_ref,
                leg,
                amount,
                kind,
                key_version: copy.key_version,
                statement,
                proof: proof.map_err(|_| Error::InternalFault)?,
            })
        })
    }

    /// The payer's opening of the leg `leg` of its own past payment `sent`: the leg's randomness is derived again, the amount is the leg's less
    /// that encryption, and both must give the stored bytes, so nothing is decrypted but the payer's own `v_f`, once the entry's `ownTag`
    /// verifies. `leg_key`: the leg owner's registered key of the version the entry records. `Argument`: another token class, another
    /// key's payment, a key the leg is not under.
    pub fn disclose_sent_second_auditor(
        &self,
        sent: &SecondSentAt,
        leg_key: &[u8],
        registry: &[u8; 20],
        leg: usize,
    ) -> Result<PqzSecondDisclosure> {
        let at = &sent.at;
        system(&at.slot2)?;
        let m = TokenModes::of(&at.slot0)?;
        if m.offchain || m.own_key || m.opening {
            return Err(Error::Argument);
        }
        let e = at.entry()?;
        let l = e.legs.get(leg).ok_or(Error::Argument)?;
        let (form, d) = (Form::DiscloseSender, Draw::os()?);
        let mut words = words_of(at, registry, form, &PQZL_ID, 0)?;
        let ct = ciphertext(l, &l.own)?;
        let (u, v) = ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
        self.secret.with(|seed32| {
            let seed32 = seed32.try_into().map_err(|_| Error::Argument)?;
            let (_, seed) = sent.opened(seed32, || {
                #[cfg(feature = "vectors")]
                KEY_USES.with(|n| n.set(n.get() + 1));
            })?;
            let mut c = group_again(&e, leg, &seed, pk_ref(leg_key)?)?;
            let zero = c.0.vs.get(l.window).ok_or(Error::Argument)?;
            let (amount, v_eq) = sender_amount(v, zero);
            if !bool::from(c.0.u[..].ct_eq(u) & v_eq) {
                return Err(Error::Argument);
            }
            *words.get_mut(DW_AMOUNT).ok_or(Error::Argument)? = u64_word(amount);
            let stmt = Stmt::Disclose(Disclose {
                form,
                words,
                pk: leg_key,
                u,
                v,
            });
            let statement = stmt.encode().map_err(|_| Error::InternalFault)?;
            c.0.e2.swap(0, l.window);
            let wit = Zeroizing::new(wit_ds(&c.0));
            let proof = prove(form.op(), &statement, &wit, &d.rnd32);
            Ok(PqzSecondDisclosure {
                entry_ref: at.entry_ref,
                leg,
                amount,
                kind: 0,
                key_version: l.own.key_version,
                statement,
                proof: proof.map_err(|_| Error::InternalFault)?,
            })
        })?
    }
}

/// The encryption of zero to the group of the leg `leg`, drawn as the payment drew it (`pqzl::enc_multi_aud2`, `tax_enc::enc_tax_aud2`): the
/// group's legs, the payer's own part in the first, the state's auditor's copies, C's. The randomness depends on how many they are and
/// not on their keys, so every other party's is a [`stand_in`].
fn group_again(e: &SecondEntry, leg: usize, seed: &[u8; 32], pk: &[u8; PK_BYTES]) -> Result<Wiped> {
    let l = e.legs.get(leg).ok_or(Error::Argument)?;
    let start = leg.checked_sub(l.window).ok_or(Error::Argument)?;
    let firsts = e.legs.iter().filter(|x| x.window == 0);
    let g = firsts.take_while(|x| x.pu != l.pu).count();
    let legs = || e.legs.iter().skip(start).take_while(|x| x.pu == l.pu);
    let mut win = vec![0u8; legs().count() + usize::from(g == 0)];
    for copy in [
        legs().filter(|x| x.auditor.is_some()).count(),
        legs().filter(|x| x.second.is_some()).count(),
    ] {
        win.extend((0..copy).map(|w| w as u8));
    }
    let others: Vec<[u8; PK_BYTES]> = (0..win.len()).map(stand_in).collect();
    let keys = others.iter().enumerate();
    let keys: Vec<_> = keys
        .map(|(x, other)| if x == l.window { pk } else { other })
        .collect();
    let seed = Zeroizing::new(pqzl::enc_group_seed(seed, g));
    let zero = vec![[0u8; 16]; win.len()];
    answered(pqzl::try_enc_win(&keys, Some(&win), &zero, &seed)).map(Wiped)
}
