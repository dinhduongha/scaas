// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An auditor's read of one op 1 entry on an opening token (ABS-0017), and of a hidden payout of the pool, whose blob has the same
//! layout (PQP-0027, PQP-0035). UNAUDITED.
use super::tax::keys_of;
use super::*;

impl PqzKeyHandle {
    /// The amount of the entry whose op blob's code is `code`, or `None`, **unreadable**: one answer for `O_a` that does not open or
    /// is not the leg's, and for a leg whose `v_t`, `v_a` or `O_t` is not what `O_a`'s seed gives. `to`: the recipient's keys at the
    /// version the blob names, public words; none for the pool's sink, which a hidden deposit credits
    /// ([`Self::read_sink_credit`]). `O_a` alone is opened, the ciphertexts compared and never decrypted, the PQZ key unused
    /// (ARCH-POS-0013). No verdict: `NotThisHandle` for another token or key version, `Input` for bytes that are no such blob, one
    /// without an auditor copy or keys that are none, and [`NOT_CHECKED`], for keys of another version than the
    /// blob names too: with them a good credit would be said to be unreadable.
    ///
    /// **The caller holds the auditor's epoch**, as for [`Self::read_sink_credit`]: two auditors can hold equal versions, and no word
    /// given here tells them apart.
    pub fn read_audited_credit(
        &self,
        token: &[u8; 20],
        code: &[u8],
        to: Option<&VersionedKeys>,
    ) -> Result<Option<u64>, Refused> {
        self.live()?;
        let Some((&0, data)) = code.split_first() else {
            return Err(Refused::Input("the blob's code starts with STOP"));
        };
        let blob = opening_blob(data, LAYOUT)
            .ok_or(Refused::Input("not an opening op 1 blob of this set"))?;
        if blob.to_ua == crate::pqz_pool_sink() {
            return self.audited_sink(token, &blob);
        }
        let (Some(pva), Some(o_a), Some(&version)) = (blob.pva, blob.o_a, blob.kv.get(1)) else {
            return Err(Refused::Input("a credit without an auditor copy"));
        };
        if !self.token_ok(token) || version != self.version {
            return Err(Refused::NotThisHandle);
        }
        let to = to.ok_or(Refused::Input("a recipient without its keys"))?;
        if to.version != blob.kv[0] {
            return Err(Refused::Input(NOT_CHECKED));
        }
        let to = to.keys;
        let pk = keys_of(to.pk, to.kem_pk)?;
        let u = lanes::<PK_BYTES>(blob.pu, "P(u)")?;
        let v_t = lanes::<128>(blob.pvt, "P(v_t)")?;
        let v_a = lanes::<128>(pva, "P(v_a)")?;
        self.leased(OPEN_KEM, |ok| {
            let ok: &[u8; 96] = ok.try_into().map_err(|_| Refused::KeyRevoked)?;
            let c = op::Credit {
                chain_uid: &self.chain_uid,
                token,
                u: &u,
                to: Party {
                    ua: &blob.to_ua,
                    key_version: blob.kv[0],
                    pk: &pk,
                    kem_pk: to.kem_pk,
                    v: &v_t,
                    opening: blob.o_t,
                },
                auditor: Some(Party {
                    ua: &self.ua,
                    key_version: version,
                    pk: &self.pk,
                    kem_pk: &self.kem_pk,
                    v: &v_a,
                    opening: o_a,
                }),
            };
            match op::check_auditor(ok, &c) {
                Ok(op::AuditorOutcome::Read(d)) => Ok(Some(amount(&d))),
                Ok(_) => Ok(None),
                // a check that did not run is a refusal, never unreadable
                Err(_) => Err(Refused::Input(NOT_CHECKED)),
            }
        })
    }
}
