// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An auditor's copies of a taxed payment on a token without the opening (ABS-0017; PTX-0034's two blobs, and PPX-0043's of a payout of
//! the pool): each decrypted with the auditor's own key of the version the blob names, in the token's key class. An opening token's are
//! [`crate::pqz3k::PqzKeyHandle::audit_tax`]'s. UNAUDITED.
use super::token_key::{AcceptTokenKeyExposure, PqzTokenKey};
use super::*;

/// One blob of a taxed payment, and whose key reads it: the words as the caller read them at one block.
#[derive(Clone, Copy)]
pub struct TaxAuditAt<'a> {
    /// The token's raw slots 0 and 2.
    pub slot0: Word,
    pub slot2: Word,
    /// The reader, the version of its key and the key registered for it there in the token's class.
    pub ua: Word,
    pub version: u64,
    pub registered: &'a [u8],
    /// The blob's code (`STOP ‖ data`) and its record.
    pub code: &'a [u8],
    pub record: &'a TaxedBlob,
}

const REGISTRY: TokenModes = TokenModes {
    offchain: false,
    own_key: false,
    opening: false,
};
const OWN_KEY: TokenModes = TokenModes {
    offchain: true,
    own_key: true,
    opening: false,
};

/// Whom the op blob of an op 1 or op 7 entry pays, and the key versions it names: public words of it alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryParts {
    /// More legs than one: an op 7's, decoys among them.
    pub multi: bool,
    /// Each leg's recipient and the version of the recipient's key.
    pub legs: Vec<(Word, u64)>,
    /// The version of the auditor's key; `None`: no auditor copies.
    pub auditor: Option<u64>,
}

/// [`EntryParts`] of the blob's code (`STOP ‖ data`) on a token with the `opening` or without. `Argument`: no such entry's blob, a
/// burn's or a refresh's among them.
pub fn entry_parts(code: &[u8], opening: bool) -> Result<EntryParts> {
    let Some((&0, d)) = code.split_first() else {
        return Err(Error::Argument);
    };
    let t = super::super::pqz_path::tail(d)?;
    let (owners, aud) = if opening {
        let l = crate::pqz3k::LAYOUT;
        let b = crate::pqz3k::opening_blob(d, l).ok_or(Error::Argument)?;
        (vec![b.to_ua], b.o_a.is_some())
    } else {
        let e = entry_of(d, t.r_len, &t, [0; 32])?;
        let owners = (0..e.m).map(|j| e.owner(j)).collect::<Result<Vec<_>>>()?;
        (owners, e.aud)
    };
    if t.kv.len() != owners.len() + usize::from(aud) {
        return Err(Error::Argument);
    }
    let auditor = t.kv.last().copied().filter(|_| aud);
    Ok(EntryParts {
        multi: owners.len() > 1,
        legs: owners.into_iter().zip(t.kv).collect(),
        auditor,
    })
}

/// The registry's key reads no word of a token with its own key or with the opening, by the token's slot 0 of an `auditRead`.
pub(super) fn of_registry(c: &PqzCmd) -> Result<()> {
    if c.cmd != "auditRead" {
        return Ok(());
    }
    let m = TokenModes::of(&Fields(&c.v).word("auditorMode")?)?;
    if m.own_key || m.opening {
        return Err(Error::Argument);
    }
    Ok(())
}

impl TaxAuditAt<'_> {
    /// The auditor copies' ciphertexts in leg order, one randomness: copy `i` stands at window `i` of the auditor's key. Public
    /// words alone; `Argument` unless the entry is this reader's, and for a coefficient the contract stores none of.
    fn copies(&self, class: TokenModes, pk: &[u8]) -> Result<Vec<Vec<u8>>> {
        let r = self.record;
        system(&self.slot2)?;
        if TokenModes::of(&self.slot0)? != class
            || r.opening
            || !r.auditor_on
            || r.auditor_ua != self.ua
            || self.registered != pk
        {
            return Err(Error::Argument);
        }
        let (u, copies, version) = if r.part == 2 {
            let b = FeeBlob::parse(self.code, r).map_err(|_| Error::Argument)?;
            (b.pu_fee, vec![b.pv_a], b.kv.last().copied())
        } else {
            let b = MainBlob::parse(self.code, r).map_err(|_| Error::Argument)?;
            let [net, tax] = b.pv_a;
            let copies = [net, tax].into_iter().chain(b.fee.map(|f| f.pv_a));
            (b.pu_pay, copies.collect(), b.tail.kv.last().copied())
        };
        if version != Some(self.version) {
            return Err(Error::Argument);
        }
        let part = |p: &[u8]| super::super::pqz_pack::unpack(p).ok_or(Error::Argument);
        let u = part(u)?;
        let ct = |v: Option<&[u8]>| {
            let ct = [&u[..], &part(v.ok_or(Error::Argument)?)?].concat();
            coeffs_ok(&ct).then_some(ct).ok_or(Error::Argument)
        };
        copies.into_iter().map(ct).collect()
    }
}

impl PqzKey {
    /// The amounts of a blob's auditor copies on a registry-key token, in leg order: the net and the tax, then a fee leg that shares
    /// their randomness; of a fee blob the hidden fee. `None`: that copy decrypts to no amount, never a 0. `Argument` before the key is
    /// used: a token of another class, another auditor's entry, another version, bytes that are not the record's.
    pub fn audit_tax(&self, at: &TaxAuditAt) -> Result<Vec<Option<u64>>> {
        self.audited(at.copies(REGISTRY, &self.pk)?)
    }

    /// [`Self::call`]'s `auditRead` for a caller that reports every leg: the amount of the leg the request names, `None` where its
    /// auditor copy decrypts to no amount, never a 0. `Argument`: a refusal of the words, the key not used.
    pub fn audit_leg(&self, request_json: &[u8]) -> Result<Option<u64>> {
        let c = PqzCmd::from_json("auditRead", request_json)?;
        of_registry(&c)?;
        self.leg_of(&c)
    }

    fn leg_of(&self, c: &PqzCmd) -> Result<Option<u64>> {
        let (Req::Leg { ct, window, .. }, true) = (&c.req, c.key.as_ref() == Some(&self.pk)) else {
            return Err(Error::Argument);
        };
        self.with_sk(|_, sk| copy(sk, ct, *window))
    }

    fn audited(&self, copies: Vec<Vec<u8>>) -> Result<Vec<Option<u64>>> {
        self.with_sk(|_, sk| {
            copies
                .iter()
                .enumerate()
                .map(|(i, ct)| copy(sk, ct, i))
                .collect()
        })
    }
}

/// The amount of one auditor copy; `None`: it decrypts to none. A fault of this process says nothing of the copy and is an error.
pub(super) fn copy(sk: &Sk, ct: &[u8], window: usize) -> Result<Option<u64>> {
    let ct: &[u8; CT_BYTES] = ct.try_into().map_err(|_| Error::Argument)?;
    match value(pqzl::try_dec_win(&sk.0.s, ct, window)) {
        Ok(n) => Ok(Some(n)),
        Err(Error::Argument) => Ok(None),
        Err(e) => Err(e),
    }
}

impl PqzTokenKey {
    /// [`PqzKey::audit_leg`] on this handle's token, `slot0` and `slot2` as [`Self::call`] takes them: the request's `auditorMode` is
    /// that slot 0. `TokenKeyExposureNotAccepted` without `accept`.
    pub fn audit_leg(
        &self,
        slot0: &Word,
        slot2: &Word,
        request_json: &[u8],
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<Option<u64>> {
        let (c, key) = self.admitted("auditRead", slot0, slot2, request_json, accept)?;
        if Fields(&c.v).word("auditorMode")? != *slot0 {
            return Err(Error::Argument);
        }
        key.leg_of(&c)
    }

    /// [`PqzKey::audit_tax`] on this handle's token, `token` of the chain `chain_uid`; `TokenKeyExposureNotAccepted` without
    /// `accept`.
    pub fn audit_tax(
        &self,
        chain_uid: &Word,
        token: &[u8; 20],
        at: &TaxAuditAt,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<Vec<Option<u64>>> {
        self.own(chain_uid, token)?;
        let key = self.accepted(accept)?;
        if at.slot2 != PQZL_ID {
            return Err(Error::PqzSetMismatch);
        }
        key.audited(at.copies(OWN_KEY, &key.pk)?)
    }
}
