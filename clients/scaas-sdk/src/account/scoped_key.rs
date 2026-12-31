// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A holder's PQZ key of a scope registered (PQP-0143 point 7; CTR-UA-0043, K3-0003): the scope a token reads, its own or the chain's
//! shared one, as the token's words say. Two writes, `setPqzScopedKey`, which signs the hash of the key's proof of possession, then
//! `storePqzScopedPop`, which brings that proof.
//!
//! - **Reviewed, then signed.** [`Account::review_pqz_scoped_key`] reads the chain, asks the registry with a placeholder for the
//!   signature whether it would take the record, and makes no proof and no signature. [`Account::sign_pqz_scoped_key`] makes the proof,
//!   keeps its bytes, then signs.
//! - **Nothing is sent here.** No gateway carries a registered UA's own write (NODE-GW-0003), and the gas table has no row of either
//!   entry, so a self-relay is `GasUnquoted`. Each write is given as the named fields of the node's job API ([`RegistryJob`]), for the
//!   application's own server to post.
//! - **One proof a version.** The proof is hedged: only the kept bytes hash to what the record signs, so every later signing of the
//!   same version takes them, and the second write is given only once the first one's record is read at a final block.
//!
//! UNAUDITED.
use super::register::{flatten, head_fields};
use super::review::{refusal_check, standalone, unsigned_call, Blanks};
use super::Account;
use crate::confidential::pqz::{holder_ua, key_space};
use crate::confidential::pqz_key::{accepted, shown, AcceptPqzTokenKeyExposure};
use crate::confidential::pqz_pool::keys::KeySpace;
use crate::op::state::{self, KeptScopedKey};
use crate::op::{
    evm, field, final_block, hex, key, unhex, Key, KeyRef, ReviewField, Source, SubmitPath,
};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::pool::BlockChoice;
use scaas_rpc::Purpose;
use scaas_ua::pqz3k::{purpose_pqz_scoped_key, scoped_key_record_digest, PqzKeyHandle, Scope};
use scaas_ua::{keccak256, UAError};
use serde_json::{json, Value};
use std::sync::Arc;

type W = [u8; 32];

/// The review's line that says who sends the writes.
const POSTED_BY: &str = "postedBy";
const POSTED: &str = "This wallet sends nothing. Once signed, your application's own server has to post the two writes to its node's \
    job API, the second after the first is final. Until it does, nothing is on the chain. Whoever posts them can land them or delay them \
    and can change nothing in them.";

mod abi {
    alloy::sol! {
        function pqzScopedKeyLatest(bytes32 ua, address scope) external view returns (uint64);
        function pqzScopedKeyAt(bytes32 ua, address scope, uint64 version) external view returns (address ptr, bytes32 pqzPopHash, bool proven);
        function pqzScopedPopOf(bytes32 ua, address scope, uint64 version) external view returns (bytes);
    }
}

/// `review_pqz_scoped_key`: the key of `signer` that `token` reads, registered on `chain`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct RegisterPqzScopedKey {
    pub signer: KeyRef,
    pub chain: String,
    /// an `OFFCHAIN` token (`0x` + 40 hex): the scope it reads; `None`: the chain's shared scope
    #[serde(default)]
    pub token: Option<String>,
    /// the last block the registry takes the first write in
    pub valid_until_block: u64,
    /// `None`: the writes are given to the caller. A self-relay is `GasUnquoted`, a gateway `SubmitPathNone`
    #[serde(default)]
    pub path: Option<SubmitPath>,
    /// the holder's word for a token of its own key without the sealed opening ([`AcceptPqzTokenKeyExposure`])
    #[serde(default)]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
}

/// A write for the application's own server to post as a job (`POST /v1/jobs`, kind `call`; NODE-JOB-0028), which names its own
/// deadline and credential there: this SDK holds neither. Every field is public data. Whoever posts it can land it or delay it, and can
/// change nothing: the registry checks the signature over every argument, and the proof against the record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct RegistryJob {
    /// `setPqzScopedKey` or `storePqzScopedPop`
    pub entry: String,
    /// the registry the write goes to
    pub contract: String,
    /// every argument by its name, as JSON
    pub args: String,
    /// the last block the registry takes it in; `None`: it has none
    pub valid_until_block: Option<u64>,
}

/// Where a scoped key's registration is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ScopedKeyStage {
    /// its record is not on the chain at a final block: the first write is to be posted
    Record,
    /// its record is: the second write is to be posted
    Proof,
    /// both are
    Landed,
    /// the first write's last block is final without its record
    Expired,
    /// another record holds this version
    Superseded,
}

/// A scoped key's registration as the chain has it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzScopedKeyRegistration {
    /// what [`Account::pqz_scoped_key_registration`] takes, after a restart too
    pub id: String,
    pub stage: ScopedKeyStage,
    /// the write to post now
    pub job: Option<RegistryJob>,
}

struct Parts {
    signer: KeyRef,
    scope: Address,
    version: u64,
    key: PqzKeyHandle,
    chain_uid: W,
    ua: W,
    to: Address,
    last: u64,
    /// the scope's records carry the opening KEM key
    opening: bool,
}

/// A scoped key's registration as the holder is shown it: what the signature is over, who has to post the writes, and what the key's
/// exposure means where it has one. The signing takes it back as it was shown.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzScopedKeyReview {
    pub fields: Vec<ReviewField>,
}

/// The registry's words of one scoped version at one block.
#[derive(Clone, PartialEq)]
struct At {
    number: u64,
    latest: u64,
    /// the record's proof hash; `None`: no record
    record: Option<W>,
    proof: bool,
}

async fn read(
    sdk: &Sdk,
    chain: &str,
    to: Address,
    (ua, scope, version): (W, Address, u64),
    choice: BlockChoice,
) -> Result<At, SdkError> {
    use abi::*;
    let (_, _, pool) = evm(sdk, chain)?;
    let (pool, ua) = (&pool, B256::from(ua));
    let got = pool
        .read_at_block(choice, Purpose::Plain, |at| async move {
            let view = |d: Vec<u8>| pool.call_at(&at, to, d.into());
            use alloy::sol_types::SolCall;
            let latest = view(pqzScopedKeyLatestCall { ua, scope }.abi_encode()).await?;
            let record = view(pqzScopedKeyAtCall { ua, scope, version }.abi_encode()).await?;
            let proof = view(pqzScopedPopOfCall { ua, scope, version }.abi_encode()).await?;
            let bad = |_| crate::line::malformed(&at, "a scoped key's record");
            let r = pqzScopedKeyAtCall::abi_decode_returns(&record).map_err(bad)?;
            Ok(At {
                number: at.number,
                latest: pqzScopedKeyLatestCall::abi_decode_returns(&latest).map_err(bad)?,
                record: (!r.ptr.is_zero()).then_some(r.pqzPopHash.0),
                proof: !pqzScopedPopOfCall::abi_decode_returns(&proof)
                    .map_err(bad)?
                    .is_empty(),
            })
        })
        .await?;
    Ok(got.value)
}

impl Parts {
    /// `setPqzScopedKey`'s arguments, `sig` its `UASig`.
    fn args(&self, pop_hash: &W, sig: Value) -> Result<Value, SdkError> {
        let kem = match self.opening {
            false => json!({"scheme": 0, "mlkemEk": "0x", "x25519": hex(&[0; 32])}),
            true => {
                let k = self.key.open_kem_pk();
                let (ek, x) = k
                    .get(1..)
                    .and_then(|k| k.split_last_chunk::<32>())
                    .ok_or(SdkError::Internal)?;
                json!({"scheme": k.first(), "mlkemEk": hex(ek), "x25519": hex(x)})
            }
        };
        Ok(
            json!({"ua": hex(&self.ua), "scope": hex(self.scope.as_slice()), "version": self.version.to_string(),
            "pqzKey": hex(&self.key.pk()), "pqzPopHash": hex(pop_hash), "openKem": kem, "validUntilBlock": self.last.to_string(),
            "sig": sig}),
        )
    }

    /// The row's name: of one version there is one, whatever is signed for it.
    fn id(&self) -> String {
        let (c, u, s) = (
            hex(&self.chain_uid),
            hex(&self.ua),
            hex(self.scope.as_slice()),
        );
        format!("{c}:{u}:{s}:{}", self.version)
    }
}

/// `r` read and shown: nothing proved, signed or sent.
async fn reviewed(
    sdk: &Sdk,
    r: &RegisterPqzScopedKey,
) -> Result<(PqzScopedKeyReview, Arc<Parts>), SdkError> {
    match &r.path {
        None => {}
        Some(SubmitPath::SelfRelay { .. } | SubmitPath::Auto { payer: Some(_) }) => {
            return Err(SdkError::GasUnquoted)
        }
        Some(SubmitPath::Gateway | SubmitPath::Auto { payer: None }) => {
            return Err(SdkError::SubmitPathNone)
        }
    }
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    crate::op::kind_enabled(&chain_profile, "pqz")?;
    let (space, chain_uid, token) = match &r.token {
        Some(t) => key_space(sdk, &r.chain, t).await?,
        None => {
            let uid = unhex(&chain_profile.chain_uid)?
                .try_into()
                .map_err(|_| SdkError::Argument)?;
            let shared = KeySpace {
                registry: Address::ZERO,
                scope: Some(Address::ZERO),
                opening: true,
            };
            (shared, uid, [0; 20])
        }
    };
    // a `PRECOMPILE` token reads the registry's own record
    let scope = space.scope.ok_or(SdkError::Argument)?;
    if let (KeyRef::Msig { .. }, true) = (&r.signer, scope.is_zero()) {
        return Err(SdkError::Ua(UAError::PqzHolder(0x0120).into()));
    }
    let accept = accepted(
        &space,
        (&chain_uid, &token),
        r.accept_token_key_exposure.as_ref(),
    )?;
    let (ua, seed, account, index) = holder_ua(sdk, &r.signer)?;
    let KeyRef::Ua { kind, .. } = r.signer else {
        return Err(SdkError::Argument);
    };
    let (bound, pool) = crate::line::bound(sdk, &r.chain)?;
    let to = crate::line::write_target(&pool, bound, "setPqzScopedKey", ua, None).await?;
    let first = read(sdk, &r.chain, to, (ua, scope, 0), BlockChoice::Latest).await?;
    let version = match first.record {
        None => 0,
        Some(_) => first.latest.checked_add(1).ok_or(SdkError::Internal)?,
    };
    let token = (!scope.is_zero()).then_some(scope.into_array());
    let of = Scope {
        account,
        index,
        ua,
        kind,
        chain_uid,
        token,
        version,
    };
    let (key, opening) = (seed.wallet.pqz_scoped_key(&of)?, space.opening);
    let last = r.valid_until_block;
    let p = Parts {
        signer: r.signer.clone(),
        scope,
        version,
        key,
        chain_uid,
        ua,
        to,
        last,
        opening,
    };

    let mut review = head_fields("setPqzScopedKey", &ua, to);
    let mut args = p.args(&[0; 32], json!(null))?;
    if let Some(o) = args.as_object_mut() {
        // made at the signing
        o.remove("pqzPopHash");
        o.remove("sig");
    }
    flatten("args", &args, &mut review);
    let key_hash = hex(&scaas_ua::facade::pqz_pool::pqz_key_hash(&p.key.pk())?);
    review.push(field("pqzKeyHash", &key_hash, &key_hash, Source::Derived));
    review.push(field(
        "then",
        "storePqzScopedPop",
        "storePqzScopedPop",
        Source::Derived,
    ));
    review.push(field(POSTED_BY, POSTED, POSTED, Source::Derived));
    review.extend(accept.as_ref().map(shown));

    // the registry's own refusal of this record (a used key, another version's length, a scope without the class), before a proof
    let mut blank = [0; 32];
    getrandom::getrandom(&mut blank).map_err(|_| SdkError::Internal)?;
    let len = scaas_ua::verify::signature_len(kind).ok_or(SdkError::Argument)?;
    let at: Blanks = vec![("/sig/signature".into(), len)];
    let asked = p.args(&blank, standalone::sig_of("0x"))?;
    let data = unsigned_call("setPqzScopedKey", &asked, &at)?.ok_or(SdkError::Internal)?;
    refusal_check(sdk, &r.chain, "setPqzScopedKey", &ua, to, &data).await?;
    Ok((PqzScopedKeyReview { fields: review }, Arc::new(p)))
}

/// The proof of `p`'s key, kept before anything signs its hash, then the signed record.
async fn signed(
    sdk: &Sdk,
    chain: &str,
    p: &Arc<Parts>,
) -> Result<PqzScopedKeyRegistration, SdkError> {
    let id = p.id();
    let kept = state::kept_scoped_key(sdk, &id).await?;
    let kept = kept.and_then(|k| Some((k.pop?, k.last_signed.max(k.valid_until_block))));
    let before = kept.as_ref().map_or(0, |k| k.1);
    let pop = match kept {
        Some((pop, _)) => unhex(&pop)?,
        None => {
            let of = p.clone();
            #[cfg(test)]
            sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let made = sdk
                .heavy(move || {
                    of.key
                        .prove_reg(&scaas_ua::facade::pqz::pqz_set().pqzl_id)
                        .map_err(|e| SdkError::from(crate::confidential::pqz_audit::fault(e)))
                })
                .await?;
            made.proof
        }
    };
    let (scope, chain_name) = (hex(p.scope.as_slice()), chain.to_owned());
    let mut row = KeptScopedKey {
        chain: chain_name,
        ua: hex(&p.ua),
        scope,
        version: p.version,
        to: hex(p.to.as_slice()),
        valid_until_block: p.last,
        last_signed: before.max(p.last),
        pop: Some(hex(&pop)),
        record: None,
        ended: None,
    };
    state::keep_scoped_key(sdk, &id, row.clone()).await?;
    let pop_hash = keccak256(&pop);
    let kem_hash = match p.opening {
        true => keccak256(&p.key.open_kem_pk()),
        false => [0; 32],
    };
    let class = if p.scope.is_zero() { 2 } else { 3 };
    let key_hash = scaas_ua::facade::pqz_pool::pqz_key_hash(&p.key.pk())?;
    let digest = scoped_key_record_digest(
        &p.ua,
        class,
        &p.chain_uid,
        &p.scope.into_array(),
        p.version,
        &key_hash,
        &pop_hash,
        &kem_hash,
        p.last,
    );
    let Key::Ua(_, k) = key(sdk, &p.signer)? else {
        return Err(SdkError::Argument);
    };
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let sig = k.sign_ua(&purpose_pqz_scoped_key(), &digest)?;
    row.record = Some(p.args(&pop_hash, standalone::sig_of(&hex(&sig)))?);
    state::keep_scoped_key(sdk, &id, row.clone()).await?;
    given(id, &row, ScopedKeyStage::Record)
}

/// `row` at `stage` with the write to post there.
fn given(
    id: String,
    row: &KeptScopedKey,
    stage: ScopedKeyStage,
) -> Result<PqzScopedKeyRegistration, SdkError> {
    let job = |entry: &str, args: &Value, last| RegistryJob {
        entry: entry.into(),
        contract: row.to.clone(),
        args: args.to_string(),
        valid_until_block: last,
    };
    let job = match stage {
        ScopedKeyStage::Record => {
            let args = row.record.as_ref().ok_or(SdkError::Argument)?;
            Some(job("setPqzScopedKey", args, Some(row.valid_until_block)))
        }
        ScopedKeyStage::Proof => {
            let args = json!({"ua": row.ua, "scope": row.scope, "version": row.version.to_string(), "pqzPop": row.pop});
            Some(job("storePqzScopedPop", &args, None))
        }
        _ => None,
    };
    Ok(PqzScopedKeyRegistration { id, stage, job })
}

/// The registration `id` as a final block has it; once over, its row says so and the proof goes.
async fn followed(sdk: &Sdk, id: String) -> Result<PqzScopedKeyRegistration, SdkError> {
    let mut row = state::kept_scoped_key(sdk, &id)
        .await?
        .ok_or(SdkError::Argument)?;
    if let Some(stage) = row.ended.clone() {
        let stage = serde_json::from_value(stage).map_err(|_| SdkError::Internal)?;
        return given(id, &row, stage);
    }
    let word =
        |s: &str| -> Result<W, SdkError> { unhex(s)?.try_into().map_err(|_| SdkError::Internal) };
    let at = |s: &str| s.parse::<Address>().map_err(|_| SdkError::Internal);
    let (chain_profile, _, _) = evm(sdk, &row.chain)?;
    let of = (word(&row.ua)?, at(&row.scope)?, row.version);
    let now = read(
        sdk,
        &row.chain,
        at(&row.to)?,
        of,
        final_block(&chain_profile),
    )
    .await?;
    let pop = unhex(row.pop.as_deref().ok_or(SdkError::Internal)?)?;
    let stage = match now.record {
        Some(h) if h != keccak256(&pop) => ScopedKeyStage::Superseded,
        Some(_) if now.proof => ScopedKeyStage::Landed,
        Some(_) => ScopedKeyStage::Proof,
        // the final block is the last one the registry takes any record over this proof in, or past it
        None if now.number >= row.last_signed.max(row.valid_until_block) => ScopedKeyStage::Expired,
        None => ScopedKeyStage::Record,
    };
    if !matches!(stage, ScopedKeyStage::Record | ScopedKeyStage::Proof) {
        (row.ended, row.pop, row.record) = (Some(json!(stage)), None, None);
        state::keep_scoped_key(sdk, &id, row.clone()).await?;
    }
    given(id, &row, stage)
}

impl Account {
    /// The registration of `signer`'s PQZ key for the scope `token` reads (PQP-0143 point 7), as the holder is to be shown it: nothing
    /// is proved, signed or sent. Version 0 first, then the one after the registry's highest. `GasUnquoted`: a self-relay, which waits
    /// for the gas table's rows; `SubmitPathNone`: a gateway, which carries no such write; `UAPqzHolder`: an `msig` on the shared scope;
    /// `TokenKeyExposureNotAccepted`; `Argument`: a token that reads the registry's record, or an `msig`, whose record its members make
    /// together. A record the registry would refuse is refused here in its words (`UAKeyInUse`, `UAKeyData`, `UAPqzRecordExpired`).
    pub async fn review_pqz_scoped_key(
        &self,
        req: RegisterPqzScopedKey,
    ) -> Result<PqzScopedKeyReview, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { Ok(reviewed(&sdk, &req).await?.0) })
            .await
    }

    /// Reads `req` again and, where it still shows `review`, what [`Self::review_pqz_scoped_key`] answered and the holder confirmed, makes
    /// the proof, keeps its bytes, signs the record and gives the first write to post. A later signing of the same version takes the kept
    /// proof. `PreparedStale`: it shows another thing now, or another request was reviewed; nothing is proved or signed.
    pub async fn sign_pqz_scoped_key(
        &self,
        req: RegisterPqzScopedKey,
        review: PqzScopedKeyReview,
    ) -> Result<PqzScopedKeyRegistration, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (now, p) = reviewed(&sdk, &req).await?;
                if now != review {
                    return Err(SdkError::PreparedStale);
                }
                signed(&sdk, &req.chain, &p).await
            })
            .await
    }

    /// Where the registration `id` is at a final block, after a restart too, and the write to post now: the first until its record is
    /// there, then the second with the kept proof. It is `Expired` once the first write's last block is final without the record, never
    /// before. `Argument`: none of this wallet's.
    pub async fn pqz_scoped_key_registration(
        &self,
        id: String,
    ) -> Result<PqzScopedKeyRegistration, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { followed(&sdk, id).await })
            .await
    }
}
