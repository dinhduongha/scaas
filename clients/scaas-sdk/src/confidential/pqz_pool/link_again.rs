// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_link_proof` (the L6 plan's Task 28; PFS-0030, PQP-0116's row): on an `OFFCHAIN` token state keeps a landed link's
//! ciphertext and never its proof, so its owner's wallet proves it again for the auditor, from the seed and one scan.
//!
//! ```text
//! 1  scan      the pool's own, to a final block: the same requests whichever own nullifier is named
//! 2  words     the record, the stored ciphertext, the auditor of its epoch and that auditor's key at the recorded version, all as
//!              that scan committed them; the deposit number of the wallet's own note
//! 3  review    what the item tells of whoever hands it over; dropped, nothing was proved
//! 4  proof     `scaas-ua`'s: the commitment and the ciphertext made again are the record's, or nothing is proved
//! ```
//!
//! No ciphertext, key or number is an input, and no key is applied to a ciphertext. The item's last block is 0: the token refuses it at
//! every block, so it is evidence and never a transaction. The SDK sends it nowhere. PQZ ≠ Zether. UNAUDITED.
use super::audit::{export, Evidence};
use super::door::{Handle, Restricted, Tier, W};
use super::kept::Kept;
use super::keys::Current;
use super::lines::Words;
use super::pages::{el, token_json, El, Reader};
use super::public::line;
use super::scan::{scan, spend_handle, spent, On, PqzAnonScanRequest};
use super::spend::reader;
use super::withdraw::nullifier_key;
use crate::confidential::Confidential;
use crate::op::{evm, hex, unhex, ReviewField};
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_ua::facade::pqz_pool::{pqz_key_hash, PqzPoolHandles};
use serde_json::{json, Value};
use std::sync::Arc;

/// What the review says handing the item over shows.
const SHOWS: &str = "that a holder of this withdrawal's seed made a second proof of its link: whoever hands it over is tied, by the way it is handed, to the withdrawal's owner";

/// A landed link to be proved again.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "wasm", derive(serde::Serialize))]
pub enum PqzAnonLinkAgain {
    /// the scan was not given the auditor's key at the recorded version yet: after a later one
    Waits,
    /// shown, nothing proved
    Ready {
        #[cfg_attr(
            feature = "wasm",
            serde(serialize_with = "crate::wasm::handle::serialize")
        )]
        review: Arc<PqzAnonLinkReview>,
    },
}

/// A link found and shown, nothing of it proved (opaque, of this process).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PqzAnonLinkReview {
    pub(crate) sdk: Arc<Sdk>,
    handle: Arc<Handle>,
    fields: Vec<ReviewField>,
    key: W,
    body: Value,
}

impl std::fmt::Debug for PqzAnonLinkReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PqzAnonLinkReview")
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl PqzAnonLinkReview {
    /// What the item is and what handing it over shows, for the confirmation before the proof.
    pub fn fields(&self) -> Vec<ReviewField> {
        self.fields.clone()
    }

    /// The new proof as an export of the auditor's kept evidence with this one item, which
    /// [`Confidential::pqz_anon_audit_import`] reads; sent nowhere. Each call proves afresh over the same ciphertext. `Argument`,
    /// nothing proved: the record's commitment or its stored ciphertext is not the one this wallet makes.
    pub async fn prove(&self) -> Result<Vec<u8>, SdkError> {
        let (h, body, key) = (self.handle.clone(), self.body.clone(), self.key);
        let sdk = self.sdk.clone();
        let job = async move {
            #[cfg(test)]
            sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let made = move || h.call("poolLink", &body, &PqzPoolHandles::default());
            let mut built = sdk.heavy(made).await?;
            let mut of = |k: &str| built.get_mut(k).map(Value::take).ok_or(SdkError::Internal);
            export(&[Evidence {
                nullifier_key: key,
                at: None,
                op: of("op")?,
                proof: of("proof")?.as_str().ok_or(SdkError::Internal)?.into(),
            }])
        };
        self.sdk.spawn(job).await
    }
}

/// The words of a link found in a scan: its spend's key, the proving call's body, the review.
type Found = (W, Value, Vec<ReviewField>);

/// The link of the own spend under `nf` over a scan of `r`'s pool on `on`. `None`: the auditor's key at the recorded version waits.
pub(super) async fn found(
    on: &On<'_>,
    r: &PqzAnonScanRequest,
    nf: &str,
) -> Result<Option<Found>, SdkError> {
    on.who.tier.may(Restricted::LinkProof)?;
    let key = nullifier_key(&unhex(nf)?);
    scan(on, r, None).await?;
    // --- no request from here ---
    let (_, _, pool) = evm(on.who.sdk, on.chain)?;
    let (pages, st) = Kept::load(&on.at, &pool, false).await?;
    let f = &pages.seen.as_ref().ok_or(SdkError::Internal)?.facts;
    if f.space.scope.is_none() {
        return Err(SdkError::Argument);
    }
    let of = Reader {
        pool: &pool,
        factory: Address::ZERO,
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let token = token_json(&of, f);
    let w = Words::new(&on.who, (&pages, &st.held, f), token.clone());
    let s = w.spend(nf)?.filter(|s| s.link.linked);
    let s = s.ok_or(SdkError::Argument)?;
    let (l, no) = (&s.link, spent(&w, nf).await?);
    let Some(ua) = f.auditors.get(l.auditorEpoch as usize) else {
        return Ok(None);
    };
    let Some(at) = pages.key(&st.held, ua, l.keyVersion).await? else {
        return Ok(None);
    };
    let pk = unhex(&at.key)?;
    // none on a token's own key without the opening
    let kem = unhex(at.open_kem.as_deref().unwrap_or("0x"))?;
    let kem_hash = match kem.is_empty() {
        true => [0; 32],
        false => scaas_ua::keccak256(&kem),
    };
    let k = Current {
        scope: f.space.number(),
        version: l.keyVersion,
        key: (pk.clone(), pqz_key_hash(&pk)?),
        open_kem: (kem, kem_hash),
    };
    let code = pages.code(&st.held, &l.blob).await?;
    let commit: El = el(&l.linkCommit);
    let body = json!({
        "token": token,
        "domain": {"contract": hex(&on.token), "chainId": on.who.chain_id, "chainUid": hex(&on.chain_uid)},
        // the form of the withdraw is no word of op 14's
        "rules": {"creator": f.creator, "association": f.association != 0, "auditorLink": true, "withdrawForm": 2,
            "auditor": true, "opening": f.opening, "keyScope": f.space.number(), "readsAgreed": true},
        "record": {"nullifier": nf, "salt": hex(s.nullifier.salt.as_slice()), "linkCommit": hex(commit.as_slice())},
        "depositNo": no,
        "auditor": reader(ua, &k)?,
        // in the place of a sender: `scaas-ua` proves no landed link without it, and gives one with it no sender and no last block
        "stored": hex(code.get(1..).unwrap_or_default()),
    });
    let review = vec![
        line("spend", nf),
        line("auditor", &hex(ua)),
        line("keyVersion", &l.keyVersion.to_string()),
        line("reveals", SHOWS),
    ];
    Ok(Some((key, body, review)))
}

impl Confidential {
    /// Finds the landed link of the own spend under `nullifier` (a scan's) and shows it; [`PqzAnonLinkReview::prove`] then makes another
    /// valid proof of it for the auditor of its epoch, whose evidence of it is lost (PFS-0030). It runs a scan and asks nothing else:
    /// a wallet restored from its seed needs nothing more. `Argument`, nothing proved: no such spend of this wallet in the scan (a note
    /// whose opening came off chain and was not imported again after a restore among them), a link that has not landed
    /// ([`Self::pqz_anon_withdraw_owed`]'s), a `PRECOMPILE` token; else [`Self::pqz_anon_scan`]'s errors.
    pub async fn pqz_anon_link_proof(
        &self,
        req: PqzAnonScanRequest,
        nullifier: String,
    ) -> Result<PqzAnonLinkAgain, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                let on = On::of(&sdk, &req, &h, Tier::Spend)?;
                let nf = nullifier.to_ascii_lowercase();
                let Some((key, body, fields)) = found(&on, &req, &nf).await? else {
                    return Ok(PqzAnonLinkAgain::Waits);
                };
                drop(on);
                let review = Arc::new(PqzAnonLinkReview {
                    sdk: sdk.clone(),
                    handle: Arc::new(h),
                    fields,
                    key,
                    body,
                });
                Ok(PqzAnonLinkAgain::Ready { review })
            })
            .await
    }
}
