// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An `msig` cosigner's side of an op 1 or an op 7 another member built (CLI-SGN-0089). `PqzAuth` binds the ciphertexts and names
//! no amount: a cosigner whose handle holds the group's PQZ key recovers each leg's amount from the sender's encryption seed
//! ([`super::leg`]), and one that does not is told that the amounts are the building member's word. The secret key is applied to
//! no ciphertext (ARCH-POS-0013). A token with the opening is refused: its own rule comes with the `msig` round of those tokens.
//! UNAUDITED.
use super::leg::{LegCheck, OwnLeg};
use super::*;
use crate::ua_portable::{Inner, MemberSig, MsigAt};
use crate::wallet::{msig_slot_sig_current, pool_struct, scaas_purpose, scaas_typed_data, Slot};
use pqz_ffi::stmt::parse;

/// One leg as shown: the hash of the recipient's PQZ key (an op 7 names no recipient UA) and the amount.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CosignLeg {
    pub pqz_key_hash: [u8; 32],
    pub amount: u64,
}

/// What a cosigner is shown of an op 1 or op 7, and what [`Self::cosign`] signs: made by [`Self::checked`] or [`Self::stated`]
/// only, so an amount that was not checked never says it was, and what is signed is what was shown.
#[derive(Clone, PartialEq, Eq)]
pub struct CosignTerms {
    header: [Word; 20],
    auth: Value,
    legs: Vec<CosignLeg>,
    checked: bool,
}

/// Prints no amount: a log line of a cosigner's review must not tell the group's hidden amount.
impl core::fmt::Debug for CosignTerms {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CosignTerms")
            .field("checked", &self.checked)
            .finish_non_exhaustive()
    }
}

/// The legs of the op `op` statement `stmt`: its public words, `Argument` for another op or bytes that are none, `PqzSetMismatch`
/// for another build's set or a token with the opening.
struct Legs<'a> {
    header: [Word; 20],
    pk_f: &'a [u8],
    aud: bool,
    multi: Option<usize>,
    /// `(pk_t, u, v)`
    legs: Vec<(&'a [u8], &'a [u8], &'a [u8])>,
}

fn legs(op: u8, stmt: &[u8]) -> Result<Legs<'_>> {
    let id = stmt.get(32..64).and_then(|w| w.try_into().ok());
    system(id.ok_or(Error::Argument)?)?;
    Ok(match parse(op, stmt).map_err(|_| Error::Argument)? {
        Stmt::Debit(d) => Legs {
            header: d.header,
            pk_f: d.pk_f,
            aud: d.pk_a.is_some(),
            multi: None,
            legs: vec![(
                d.pk_t.ok_or(Error::Argument)?,
                d.u,
                d.v_t.ok_or(Error::Argument)?,
            )],
        },
        Stmt::Multi(m) => {
            let aud = m.pk_a.is_some();
            Legs {
                header: m.header,
                pk_f: m.pk_f,
                aud,
                multi: Some(m.m),
                legs: (0..m.m)
                    .map(|j| (m.pk(j), m.u(j / legs_per_group(aud)), m.v(j)))
                    .collect(),
            }
        }
        _ => return Err(Error::Argument),
    })
}

impl CosignTerms {
    /// With the group's PQZ key `key`, of the version debited: each amount recovered from the statement, each leg encrypted again
    /// and compared byte for byte. `PolicyRefused`: a leg is not what the group's key makes at the statement's own location and
    /// salt, nothing to approve; the verdict is for this cosigner's review alone, never told to the proposal's source.
    /// `Argument`: a statement this key does not debit. `KeyRevoked` and any other error say nothing of the amounts. Not checked:
    /// that the debit is fresh; its `sendCounter` is in [`Self::auth`], for a wallet to compare with the account's; that `auditor`, the
    /// auditor the payment names (ABS-0001), is the holder of the statement's copy: it is in [`Self::auth`] too.
    pub fn checked(
        op: u8,
        stmt: &[u8],
        proof: &[u8],
        auditor: &NamedAuditor,
        key: &PqzKey,
    ) -> Result<Self> {
        let l = legs(op, stmt)?;
        let auth = pqz_auth_message(op, stmt, proof, auditor)?;
        let w = |i: usize| l.header.get(i).ok_or(Error::Argument);
        let low = |i: usize, n: usize| w(i).map(|w| w.get(32 - n..).unwrap_or_default());
        let token: &[u8; 20] = low(H_TOKEN, 20)?.try_into().map_err(|_| Error::Argument)?;
        let salt: &[u8; 16] = low(H_SALT, 16)?.try_into().map_err(|_| Error::Argument)?;
        let mut out = Vec::with_capacity(l.legs.len());
        for (j, (pk_t, u, v)) in l.legs.iter().enumerate() {
            let leg = OwnLeg {
                id: w(1)?,
                chain_uid: w(H_CHAIN_UID)?,
                token,
                from_ua: w(H_FROM)?,
                send_counter: w(H_SEND_COUNTER)?,
                salt,
                pk_f: l.pk_f,
                pk_t,
                aud: l.aud,
                multi: l.multi.map(|m| (m, j)),
                u,
                v,
            };
            let LegCheck::Checked(amount) = key.leg_amount(&leg)? else {
                return Err(Error::PolicyRefused);
            };
            out.push(CosignLeg {
                pqz_key_hash: key_hash(pk_t)?,
                amount: amount.get(),
            });
        }
        Ok(Self {
            header: l.header,
            auth,
            legs: out,
            checked: true,
        })
    }

    /// For a wallet that does not hold the group's PQZ key (one that does calls [`Self::checked`]): `amounts`, the building member's word for each leg in order, flagged as not checked.
    pub fn stated(
        op: u8,
        stmt: &[u8],
        proof: &[u8],
        auditor: &NamedAuditor,
        amounts: &[u64],
    ) -> Result<Self> {
        let l = legs(op, stmt)?;
        if amounts.len() != l.legs.len() {
            return Err(Error::Argument);
        }
        let legs = l
            .legs
            .iter()
            .zip(amounts)
            .map(|((pk_t, ..), amount)| {
                Ok(CosignLeg {
                    pqz_key_hash: key_hash(pk_t)?,
                    amount: *amount,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            header: l.header,
            auth: pqz_auth_message(op, stmt, proof, auditor)?,
            legs,
            checked: false,
        })
    }

    /// The `PqzAuth` message: every public term of the debit by name.
    pub fn auth(&self) -> &Value {
        &self.auth
    }
    pub fn legs(&self) -> &[CosignLeg] {
        &self.legs
    }
    /// Whether the amounts were recovered with the group's PQZ key; else they are the building member's word.
    pub fn amounts_checked(&self) -> bool {
        self.checked
    }

    /// One slot's `MemberSig`, under `zether-auth`, of the `msig` whose first structure is `first` over these terms' `PqzAuth` (the
    /// structures and `slot` as [`msig_slot_sig_current`] takes them). `Argument`: a debit of another UA than that `msig`, or one
    /// that names the PQZ pool's sink (PQP-0005: the hidden deposit's own checked call signs its step 1).
    pub fn cosign(
        &self,
        first: &[u8],
        current: &MsigAt,
        inner: &Inner,
        domain: Option<&crate::Domain>,
        slot: &Slot,
    ) -> Result<MemberSig> {
        let w = |i: usize| self.header.get(i).ok_or(Error::Argument);
        if *w(H_FROM)? != crate::derive_ua(0x0120, first, false)? {
            return Err(Error::Argument);
        }
        let token = w(H_TOKEN)?.get(12..).and_then(|t| t.try_into().ok());
        let td = scaas_typed_data(
            "PqzAuth",
            None,
            token.ok_or(Error::Argument)?,
            lo_u64(w(H_CHAIN_ID)?, 0, 8)?,
            w(H_CHAIN_UID)?,
            &self.auth,
        )?;
        if pool_struct(&td) {
            return Err(Error::Argument);
        }
        let (purpose, digest) = (scaas_purpose(&td)?, td.digest()?);
        msig_slot_sig_current(first, current, inner, &purpose, &digest, domain, None, slot)
    }
}

fn key_hash(pk: &[u8]) -> Result<[u8; 32]> {
    crate::key_hash_of(crate::PQZ_SCHEME, pk)?.ok_or(Error::Argument)
}
