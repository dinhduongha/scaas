// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A registration built unsigned, reviewed, then signed (owner 2026-12-13; ZAP-0077's two registration rows, ZAP-0054's
//! auto-split, CLI-SDK-0030; both pools' payment KEM families, one path). [`super::Account::review_register`] builds the
//! exact payload of every write in the order they must land, proves the PQZ key once, and gives each write its review rows
//! and its quote from the gas table: it signs nothing and sends nothing. [`super::Account::prepare_register`] takes that
//! value alone and signs exactly its fields, what its writes carry and no more: it reads no chain state, builds no payload,
//! makes no proof and compares nothing. A value is signed once.
//!
//! - **The split.** One `register` with everything, or the payment KEM entries out of it first (one `setPaymentKemKey`
//!   each), then the proof too (`storePqzPop`), the first that fits both caps by the table; the proof is always out while a
//!   part of an ML-DSA key's cache is pending (CLI-SDK-0030 T1).
//! - **What a stop leaves.** The signed entries and the hedged proof stay in `sdk.state`, by `chainUid` and UA, until their
//!   write lands: a new review takes them as they are, so no entry is signed twice and no second proof is ever sent.
//!
//! UNAUDITED.
use super::register::{
    args_of, shape_by, step_figure, Caps, GasShape, Landed, Register, RegistrationGas,
    RegistryWrite, StepGas,
};
use crate::op::gas::{Figure, GasSources};
use crate::op::quote::registry_relay;
use crate::op::state::{kept_registration, KeptProof, KeptRegistration};
use crate::op::{evm, field, hex, key, unhex, Key, KeyRef, ReviewField, Source};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, Bytes};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::RpcError;
use scaas_ua::wallet::entries::registry_call;
use scaas_ua::wallet::{
    KemVersionShown, PaymentKemKey, PaymentKemRecord, RegistrationFields, RegistrationOptions,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, PoisonError};

/// The payment KEM families a registration publishes a key of (ZAP-0077): private receiving is on by default, each family may
/// be switched off (its key is then published at the first receive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields, default)]
pub struct PaymentKemAttrs {
    pub zether_pool: bool,
    pub pqz_pool: bool,
}

impl Default for PaymentKemAttrs {
    fn default() -> Self {
        PaymentKemAttrs {
            zether_pool: true,
            pqz_pool: true,
        }
    }
}

impl PaymentKemAttrs {
    pub const NONE: PaymentKemAttrs = PaymentKemAttrs {
        zether_pool: false,
        pqz_pool: false,
    };

    /// The families on. `FeatureMissing`: one whose pool's signer this build lacks, never left out silently.
    fn families(self) -> Result<Vec<u8>, SdkError> {
        let mut out = vec![];
        for (on, family, built) in [
            (self.zether_pool, 1, cfg!(feature = "zether-anon")),
            (self.pqz_pool, 2, cfg!(feature = "pqz")),
        ] {
            if on && !built {
                return Err(SdkError::FeatureMissing);
            }
            if on {
                out.push(family);
            }
        }
        Ok(out)
    }
}

/// A signature a write still needs, and where it goes in the write's arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Sign {
    /// `pop`
    Pop,
    /// a payment KEM record's: `attrs.paymentKems[i].sig` of a registration, or `setPaymentKemKey`'s own `sig` (`None`)
    Record { family: u8, at: Option<usize> },
}

/// One write of the value: complete but for the signatures `signs` names, empty in `args`.
struct Unsigned {
    entry: String,
    args: Value,
    landed: Landed,
    shape: GasShape,
    to: Address,
    registration: Option<RegistrationGas>,
    review: Vec<ReviewField>,
    gas: StepGas,
    from: GasSources,
    signs: Vec<Sign>,
}

/// What signs the value, from the review to the signing.
enum Signer {
    /// a seed's UA key: `ua-rs`'s fields and their `registration_sign`
    Fields(Box<RegistrationFields>),
    /// a stored key row or a Zether UA: its PoP and its records' signatures one by one
    Parts,
}

struct Parts {
    kind: u16,
    writes: Vec<Unsigned>,
    records: Vec<PaymentKemRecord>,
    signer: Signer,
    /// what its PQZ key's proof proves ([`KeptProof::keys`])
    proves: String,
}

/// One write of an unsigned registration as its reviewer sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct UnsignedWrite {
    pub entry: String,
    /// every named field, a signature still to make among them as empty
    pub review: Vec<ReviewField>,
    /// the gas table's figure at the longest signature the signer makes: the gas limit and its regular part
    pub gas: StepGas,
    /// the most the transaction can cost, in wei, at the fees read for this review
    pub max_cost: String,
    /// how many signatures of the UA it takes
    pub signatures: u32,
}

/// A registration built and not signed (ZAP-0077): opaque, in memory only; dropped by its caller, it is gone.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct UnsignedRegistration {
    id: String,
    chain: String,
    ua: [u8; 32],
    key: KeyRef,
    payer: KeyRef,
    writes: Vec<UnsignedWrite>,
    left_out: Vec<u8>,
    parts: Mutex<Option<Parts>>,
}

impl std::fmt::Debug for UnsignedRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsignedRegistration")
            .field("id", &self.id)
            .field("writes", &self.writes.len())
            .finish()
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl UnsignedRegistration {
    pub fn chain(&self) -> String {
        self.chain.clone()
    }
    /// `0x` + 64 hex
    pub fn ua(&self) -> String {
        hex(&self.ua)
    }
    /// Its writes, in the order they must land; empty for a UA that misses nothing.
    pub fn writes(&self) -> Vec<UnsignedWrite> {
        self.writes.clone()
    }
    /// The payment KEM families asked for that the registry does not list: left out, published at the first receive.
    pub fn families_left_out(&self) -> Vec<u8> {
        self.left_out.clone()
    }
}

/// The key's own material: its kind, key data and UA, what `ua-rs` built for it, and the PQZ key's proof.
struct Built {
    kind: u16,
    key_data: Vec<u8>,
    ua: [u8; 32],
    pqz_key: Vec<u8>,
    pqz_pop: Vec<u8>,
    kem_pk: Vec<u8>,
    records: Vec<PaymentKemRecord>,
    signer: Signer,
}

fn record_of(k: &PaymentKemKey) -> PaymentKemRecord {
    PaymentKemRecord {
        ua: k.ua(),
        family: k.family(),
        version: k.version(),
        kem_pk: k.kem_pk(),
        kem_pk_hash: k.kem_pk_hash(),
    }
}

/// A standalone payment KEM record of a UA of kind `kind` as the receive calls publish it (ZAP-0077, PQP-0116; `confidential::receive`).
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub(crate) mod standalone {
    use super::*;
    use crate::account::register::{keep_signed, shape_by};
    use crate::account::RegistryWrite;

    /// `setPaymentKemKey`'s arguments of `r`, its signature `sig`.
    pub(crate) fn kem_args(r: &PaymentKemRecord, sig: &str) -> Result<Value, SdkError> {
        let (ek, x) = r
            .kem_pk
            .get(1..)
            .and_then(|k| k.split_last_chunk::<32>())
            .ok_or(SdkError::Internal)?;
        Ok(
            json!({"ua": hex(&r.ua), "family": r.family, "version": r.version.to_string(),
            "kem": {"scheme": r.kem_pk.first(), "mlkemEk": hex(ek), "x25519": hex(x)}, "sig": sig_of(sig)}),
        )
    }

    /// A single key's signature as `UASig`.
    pub(crate) fn sig_of(sig: &str) -> Value {
        json!({"keyData": "0x", "signature": sig, "members": []})
    }

    /// The longest signature of a key of `kind`, zeros: what stands in an unsigned write.
    pub(crate) fn blank(kind: u16) -> Result<String, SdkError> {
        let len = scaas_ua::verify::signature_len(kind).ok_or(SdkError::Argument)?;
        Ok(hex(&vec![0; len]))
    }

    /// `signer`'s signature of the UA's own payment KEM record `r`, whose key the open set `seed` derives.
    pub(crate) async fn sign_kem(
        sdk: &Sdk,
        signer: &Key,
        seed: &str,
        r: &PaymentKemRecord,
    ) -> Result<Vec<u8>, SdkError> {
        let own = || -> Result<PaymentKemKey, SdkError> {
            let s = crate::confidential::pool_shelf::open_set(sdk, seed)?;
            Ok(s.wallet.payment_kem_key(r.ua, r.family, r.version)?)
        };
        match signer {
            Key::Ua(_, k) => Ok(k.sign_payment_kem_record(&own()?, &shown(r))?),
            #[cfg(feature = "zether")]
            Key::Zether(_, z) => z.sign_payment_kem_record(&own()?, &shown(r)),
            Key::External(row, _) => {
                let d = scaas_ua::ua_portable::payment_kem_record_digest(
                    &r.ua, r.family, r.version, &r.kem_pk,
                )
                .map_err(|_| SdkError::Argument)?;
                external(sdk, row, d).await
            }
            Key::Native(..) => Err(SdkError::Argument),
        }
    }

    /// The stored key row's signature of a payment record's digest `d`.
    pub(crate) async fn external(
        sdk: &Sdk,
        row: &crate::op::external::ExternalRow,
        d: [u8; 32],
    ) -> Result<Vec<u8>, SdkError> {
        let purpose = scaas_ua::ua_portable::purpose_payment_kem();
        let answer = crate::op::external::answer(sdk, row, &purpose, &d).await?;
        let device = scaas_ua::wallet::ExternalKey::new(row.key_ref(), move |_| Ok(answer.clone()));
        Ok(scaas_ua::wallet::ua_sig(&device, None, &purpose, &d)?.signature)
    }

    /// The write `entry` of the UA `ua` of kind `kind`, held: its signature is in no request before its send.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn held(
        sdk: &Sdk,
        chain: &str,
        entry: &str,
        (ua, kind): ([u8; 32], u16),
        args: &Value,
        payer: &KeyRef,
        landed: Landed,
    ) -> Result<Arc<RegistryWrite>, SdkError> {
        let with = (
            shape_by(entry, args, Some(kind)),
            blanks(entry, args, kind)?,
        );
        keep_signed(sdk, chain, entry, ua, args, payer, landed, with).await
    }
}

fn shown(r: &PaymentKemRecord) -> KemVersionShown {
    KemVersionShown {
        family: r.family,
        version: r.version,
        kem_pk_hash: r.kem_pk_hash,
        custody_terms: false,
    }
}

/// `req`'s key built for the registry's `families`: nothing signed. `Argument`: a key that is no seed's or stored UA key, an
/// attribute its kind does not hold. `with_proof` false: the PQZ key is not proved (a UA registered already).
async fn built(
    sdk: &Sdk,
    req: &Register,
    families: &[u8],
    with_proof: bool,
) -> Result<Built, SdkError> {
    let attrs = req.attrs;
    let own = |seed: &str, ua: [u8; 32]| -> Result<Vec<PaymentKemRecord>, SdkError> {
        let s = sdk.open_seed(seed)?;
        families
            .iter()
            .map(|f| Ok(record_of(&s.wallet.payment_kem_key(ua, *f, 1)?)))
            .collect()
    };
    if let KeyRef::Key { seed, .. } = &req.key {
        // a passkey or a secure element: no PQZ key and no chat KEM key (CLI-SDK-0030 T2), its payment KEM keys its seed's
        if attrs.kem || attrs.pqz_key {
            return Err(SdkError::Argument);
        }
        let Key::External(row, _) = crate::op::key_opened(sdk, &req.key).await? else {
            return Err(SdkError::Internal);
        };
        return Ok(Built {
            kind: row.kind,
            key_data: row.key_data.clone(),
            ua: row.ua,
            pqz_key: vec![],
            pqz_pop: vec![],
            kem_pk: vec![],
            records: own(seed, row.ua)?,
            signer: Signer::Parts,
        });
    }
    match key(sdk, &req.key)? {
        Key::Ua(_, k) => {
            let ua = k.ua().ok_or(SdkError::Argument)?;
            #[cfg(all(test, any(feature = "zether-anon", feature = "pqz")))]
            if attrs.pqz_key && with_proof {
                sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let f = k.registration_build(&RegistrationOptions {
                kem: attrs.kem,
                pqz: attrs.pqz_key && with_proof,
                families: Some(families.to_vec()),
                kem_commit: None,
            })?;
            Ok(Built {
                kind: f.kind,
                key_data: f.key_data.clone(),
                ua,
                pqz_key: f.pqz_key.clone(),
                pqz_pop: f.pqz_pop.clone(),
                kem_pk: f.kem_pk.clone(),
                records: f.payment_kems.clone(),
                signer: Signer::Fields(Box::new(f)),
            })
        }
        #[cfg(feature = "zether")]
        Key::Zether(_, z) => {
            if attrs.kem || attrs.pqz_key {
                return Err(SdkError::Argument); // a Zether UA holds neither
            }
            let KeyRef::Ua { seed, .. } = &req.key else {
                return Err(SdkError::Argument);
            };
            Ok(Built {
                kind: crate::confidential::ZETHER_KIND,
                key_data: z.y(),
                ua: z.ua(),
                pqz_key: vec![],
                pqz_pop: vec![],
                kem_pk: vec![],
                records: own(seed, z.ua())?,
                signer: Signer::Parts,
            })
        }
        Key::Native(..) | Key::External(..) => Err(SdkError::Argument),
    }
}

/// What the PQZ key's proof of `b` is of, beside its UA ([`KeptProof::keys`]).
fn proves(b: &Built) -> String {
    hex(&scaas_ua::keccak256(
        &[b.pqz_key.as_slice(), &b.kem_pk].concat(),
    ))
}

/// `b` with its PQZ key and the proof kept for it, if one is: a registration under that proof may be on its way, and only its
/// own bytes hash to what it commits to (CLI-SDK-0030). `None`: none kept for these keys.
fn with_kept_proof(
    sdk: &Sdk,
    req: &Register,
    b: &Built,
    kept: &KeptRegistration,
) -> Result<Option<Built>, SdkError> {
    if kept.proofs.is_empty() {
        return Ok(None);
    }
    let Signer::Fields(f) = &b.signer else {
        return Ok(None);
    };
    let mut f = f.clone();
    f.pqz_key = super::register::pqz_public(sdk, &req.key)?;
    let mut b = Built {
        kind: b.kind,
        key_data: b.key_data.clone(),
        ua: b.ua,
        pqz_key: f.pqz_key.clone(),
        pqz_pop: vec![],
        kem_pk: b.kem_pk.clone(),
        records: b.records.clone(),
        signer: Signer::Parts,
    };
    let keys = proves(&b);
    let Some(p) = kept.proofs.iter().find(|p| p.keys == keys) else {
        return Ok(None);
    };
    b.pqz_pop = unhex(&p.proof)?;
    f.pqz_pop.clone_from(&b.pqz_pop);
    b.signer = Signer::Fields(f);
    Ok(Some(b))
}

/// What the chain says of the registration: read once, public.
struct Chain {
    pool: Arc<EvmPool>,
    registry: Address,
    caps: Caps,
}

/// The families the registry lists, bit `f` for family `f` (`paymentKemFamilies()`). `RegistryReleaseUnsupported`: a
/// registry without the view, of a release before the payment KEM record.
async fn listed(pool: &EvmPool, registry: Address) -> Result<alloy::primitives::U256, SdkError> {
    let sel = scaas_ua::keccak256(b"paymentKemFamilies()");
    let data = Bytes::copy_from_slice(sel.get(..4).ok_or(SdkError::Internal)?);
    let out = pool
        .read_at_block(
            scaas_rpc::pool::BlockChoice::Latest,
            scaas_rpc::Purpose::Plain,
            |at| {
                let data = data.clone();
                async move {
                    match pool.call_at(&at, registry, data).await {
                        Ok(b) => Ok(Some(b.to_vec())),
                        Err(scaas_rpc::pool::ReadError::Revert { .. }) => Ok(None),
                        Err(e) => Err(e),
                    }
                }
            },
        )
        .await?
        .value;
    let word: Option<[u8; 32]> = out.and_then(|b| b.try_into().ok());
    word.map(alloy::primitives::U256::from_be_bytes)
        .ok_or(SdkError::RegistryReleaseUnsupported)
}

/// The value's writes being built.
struct Builder<'a> {
    sdk: &'a Sdk,
    chain: &'a Chain,
    name: &'a str,
    ua: [u8; 32],
    kind: u16,
}

/// A write not placed yet: its entry, arguments (signature fields at their longest), what lands it and what it needs signed.
struct Draft {
    entry: &'static str,
    args: Value,
    landed: Landed,
    signs: Vec<Sign>,
}

/// A write's figure, where it came from, and the rows it was read by.
type Priced = (StepGas, GasSources, GasShape);

const ZERO_SIG: fn(usize) -> String = |n| hex(&vec![0u8; n]);

impl Builder<'_> {
    /// The gas table's figure of `d`. `GasUnquoted`: a write with no row.
    async fn gas(&self, d: &Draft) -> Result<Priced, SdkError> {
        let shape = shape_by(d.entry, &d.args, Some(self.kind));
        let len = scaas_ua::wallet::entries::registry_call(d.entry, &d.args)?.len();
        let f = step_figure(self.sdk, self.name, &shape, len)
            .await?
            .ok_or(SdkError::GasUnquoted)?;
        Ok((
            StepGas {
                entry: d.entry.into(),
                gas: Some(f.gas),
                regular_gas: Some(f.regular),
            },
            f.from,
            shape,
        ))
    }

    /// `drafts` with their figures, each held to both caps: the first refusal, else the writes' gas.
    async fn fit(&self, drafts: &[Draft]) -> Result<Vec<Priced>, SdkError> {
        let mut out = vec![];
        for d in drafts {
            let g = self.gas(d).await?;
            if let Some(e) = self.chain.caps.refusal(&g.0) {
                return Err(e);
            }
            out.push(g);
        }
        Ok(out)
    }

    /// `d` as the value holds it: its signature fields empty but for a kept entry's, its rows, its target.
    async fn unsigned(
        &self,
        d: Draft,
        (gas, from, shape): Priced,
        plan: Option<RegistrationGas>,
        registered: bool,
        records: &[PaymentKemRecord],
    ) -> Result<Unsigned, SdkError> {
        let mut args = d.args;
        for s in &d.signs {
            place(&mut args, s, "0x")?;
        }
        // a UA this value registers has one target, the registration's; one held already, the generation that holds it
        let entry = if registered { d.entry } else { "register" };
        let to = crate::line::write_target(
            &self.chain.pool,
            self.chain.registry,
            entry,
            self.ua,
            Some(self.kind),
        )
        .await?;
        let mut review = super::register::head_fields(d.entry, &self.ua, to);
        // each key the write publishes, signed in it or before
        let entries = args.pointer("/attrs/paymentKems").and_then(Value::as_array);
        for f in entries
            .into_iter()
            .flatten()
            .chain((d.entry == "setPaymentKemKey").then_some(&args))
            .filter_map(|e| e.get("family").and_then(Value::as_u64))
        {
            if let Some(r) = records.iter().find(|r| u64::from(r.family) == f) {
                let h = hex(&r.kem_pk_hash);
                review.push(field(
                    &format!("kemPkHash.family{f}"),
                    &h,
                    &h,
                    Source::Derived,
                ));
            }
        }
        super::register::flatten("args", &args, &mut review);
        Ok(Unsigned {
            entry: d.entry.into(),
            args,
            landed: d.landed,
            shape,
            to,
            registration: plan,
            review,
            gas,
            from,
            signs: d.signs,
        })
    }
}

/// `sig` (`0x` hex) in the field of `args` that `s` names.
fn place(args: &mut Value, s: &Sign, sig: &str) -> Result<(), SdkError> {
    let at = match s {
        Sign::Pop => "/pop".to_string(),
        Sign::Record { at: Some(i), .. } => format!("/attrs/paymentKems/{i}/sig/signature"),
        Sign::Record { at: None, .. } => "/sig/signature".to_string(),
    };
    *args.pointer_mut(&at).ok_or(SdkError::Internal)? = json!(sig);
    Ok(())
}

/// The signature fields `args` holds filled, by their place.
fn signed_fields(args: &Value) -> Vec<String> {
    let entries = args.pointer("/attrs/paymentKems").and_then(Value::as_array);
    let mut at = vec!["/pop".to_string(), "/sig/signature".to_string()];
    at.extend(
        (0..entries.map_or(0, Vec::len)).map(|i| format!("/attrs/paymentKems/{i}/sig/signature")),
    );
    at.retain(|p| args.pointer(p).is_some_and(Value::is_string));
    at
}

/// Each signature's place in a write's arguments (a JSON pointer) and the longest one made there, in bytes.
pub(super) type Blanks = Vec<(String, usize)>;

/// The signatures the write `entry` with `args` carries of a UA of kind `kind`, a key's own (an `msig`'s members:
/// `msig.rs`). None: a write without one (the version-0 `setKemKey`'s empty one included).
pub(super) fn blanks(entry: &str, args: &Value, kind: u16) -> Result<Blanks, SdkError> {
    let rotates = || args.get("version").and_then(Value::as_u64) != Some(0);
    if !(matches!(
        entry,
        "register" | "registerWebAuthn" | "setPaymentKemKey" | "setPaymentRequest"
    ) || entry == "setKemKey" && rotates())
    {
        return Ok(vec![]);
    }
    let len = scaas_ua::verify::signature_len(kind).ok_or(SdkError::Argument)?;
    Ok(signed_fields(args).into_iter().map(|p| (p, len)).collect())
}

/// The call of `entry` as it leaves the device before the user confirms its send: a fresh placeholder, random bytes of the
/// longest length, in the place of each signature `at` (ZAP-0077, CLI-SDK-0030's Changes of 2026-12-13). `None`: a write that
/// carries none, whose call is its own.
pub(super) fn unsigned_call(
    entry: &str,
    args: &Value,
    at: &Blanks,
) -> Result<Option<Vec<u8>>, SdkError> {
    if at.is_empty() {
        return Ok(None);
    }
    Ok(Some(registry_call(entry, &placeheld(args, at)?)?))
}

/// `args` with a placeholder in each signature's place `at` ([`unsigned_call`]).
fn placeheld(args: &Value, at: &Blanks) -> Result<Value, SdkError> {
    let mut args = args.clone();
    for (p, len) in at {
        let mut b = vec![0u8; *len];
        getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
        *args.pointer_mut(p).ok_or(SdkError::Internal)? = json!(hex(&b));
    }
    Ok(args)
}

/// The unsigned call `data` of `entry` to `to`: refused only by the check of the signature it does not carry, `UAPoP()` of a
/// registration, `UAUnauthorized(ua)` of any other write at the generation that holds `ua` (another generation refuses with the
/// same error); any other revert is the write's refusal. A revert is read as one, so that endpoints asked to agree compare
/// its data alone; one of a later endpoint of the list, which decides nothing against the write, is the expected one or no
/// answer.
pub(super) async fn refusal_check(
    sdk: &Sdk,
    chain: &str,
    entry: &str,
    ua: &[u8; 32],
    to: Address,
    data: &[u8],
) -> Result<(), SdkError> {
    let (bound, pool) = crate::line::bound(sdk, chain)?;
    let data = Bytes::copy_from_slice(data);
    let answer = pool
        .read_at_block(
            scaas_rpc::pool::BlockChoice::Latest,
            scaas_rpc::Purpose::Plain,
            |at| {
                let (data, pool) = (data.clone(), &pool);
                async move { pool.call_at(&at, to, data).await.map(drop) }
            },
        )
        .await;
    let Err(e) = answer else {
        return Ok(());
    };
    let got = match &e {
        RpcError::Revert { data, .. }
        | RpcError::EndpointAllFailed {
            failover_revert: Some(data),
            ..
        } => data,
        _ => return Err(e.into()),
    };
    let selector = |sig: &[u8]| scaas_ua::keccak256(sig).get(..4).map(<[u8]>::to_vec);
    let expected = if !entry.starts_with("register") {
        let line = crate::line::ua_line(&pool, bound, *ua).await?;
        // as `line::write_target` picks it: a PQZ write is judged by the UA's PQZ home
        let home = line.pqz_home.filter(|_| entry.contains("Pqz"));
        let holder = home.unwrap_or(line.holder);
        selector(b"UAUnauthorized(bytes32)")
            .filter(|_| holder.parse() == Ok(to))
            .map(|s| [s, ua.to_vec()].concat())
    } else {
        selector(b"UAPoP()")
    };
    if expected.is_some_and(|x| x == *got) {
        return Ok(());
    }
    Err(e.into())
}

/// A payment KEM entry as `ua-rs` takes it into the registration's arguments.
fn entry_json(r: &PaymentKemRecord, sig: &str) -> Value {
    json!({"family": r.family, "version": r.version.to_string(), "kemPk": hex(&r.kem_pk),
        "sig": {"keyData": "0x", "signature": sig, "members": []}})
}

/// Every write `b` still needs on the chain, in the order they must land (module doc).
async fn writes_of(
    sdk: &Sdk,
    req: &Register,
    chain: &Chain,
    b: &Built,
    registered: bool,
    kept: &KeptRegistration,
) -> Result<Vec<Unsigned>, SdkError> {
    let (pool, registry) = (&chain.pool, chain.registry);
    let of = Builder {
        sdk,
        chain,
        name: &req.chain,
        ua: b.ua,
        kind: b.kind,
    };
    let from = crate::op::quote::payer_address(sdk, &req.payer)?;
    let len = scaas_ua::verify::signature_len(b.kind).ok_or(SdkError::Argument)?;
    let blank = ZERO_SIG(len);
    // a kept entry's own signature, else the longest one's length
    let sig = |r: &PaymentKemRecord| kept.entries.get(&r.family).cloned();
    let split = |r: &PaymentKemRecord, args: &Value| -> Result<Draft, SdkError> {
        let a = args
            .get("paymentKemKeys")
            .and_then(Value::as_array)
            .and_then(|l| {
                l.iter()
                    .find(|x| x.get("family").and_then(Value::as_u64) == Some(r.family.into()))
            })
            .cloned()
            .ok_or(SdkError::Internal)?;
        let mut a = a;
        if let Some(o) = a.as_object_mut() {
            o.remove("calldataLength");
        }
        Ok(Draft {
            entry: "setPaymentKemKey",
            args: a,
            landed: Landed::PaymentKem(r.family, r.version),
            signs: match sig(r) {
                Some(_) => vec![],
                None => vec![Sign::Record {
                    family: r.family,
                    at: None,
                }],
            },
        })
    };
    let entries: Vec<Value> = b
        .records
        .iter()
        .map(|r| entry_json(r, &sig(r).unwrap_or_else(|| blank.clone())))
        .collect();
    let with = |entries: &[Value]| {
        args_of(
            b.kind,
            &b.key_data,
            &b.pqz_key,
            &b.pqz_pop,
            &b.kem_pk,
            &blank,
            entries,
        )
    };
    let full = with(&entries)?;
    let mut drafts: Vec<Draft> = vec![];
    let mut plan = None;
    let mut priced: Vec<Priced> = vec![];
    if !registered {
        let mut cache = vec![];
        for (p, a) in
            super::register::missing_cache(pool, registry, from, b.kind, &b.key_data, &b.ua).await?
        {
            cache.push(Draft {
                entry: "cacheExpandedKey",
                args: a,
                landed: Landed::Cached(p),
                signs: vec![],
            });
        }
        let entry: &'static str = match full.pointer("/args/entry").and_then(Value::as_str) {
            Some("register") => "register",
            Some("registerWebAuthn") => "registerWebAuthn",
            _ => return Err(SdkError::Argument),
        };
        let bare = with(&[])?;
        let has_pop = !b.pqz_pop.is_empty();
        // (the entries in the registration, its proof in it), in the order the split tries them
        let forms = [(true, true), (false, true), (true, false), (false, false)];
        let mut refused = SdkError::GasAboveTxCap;
        for (inside, proof) in forms {
            // the entries go out first, then the proof; the proof is always out with a cache part pending, and only then
            // may the entries stay in without it
            let skip = (!inside && entries.is_empty())
                || (!has_pop && !proof)
                || (has_pop && proof && !cache.is_empty())
                || (inside && !proof && cache.is_empty());
            if skip && !(has_pop && entries.is_empty() && !inside && !proof) {
                continue;
            }
            let mut a = if inside { &full } else { &bare }
                .get("args")
                .cloned()
                .ok_or(SdkError::Internal)?;
            if has_pop && !proof {
                *a.pointer_mut("/pqzPop").ok_or(SdkError::Internal)? = json!("0x");
            }
            let mut signs = vec![Sign::Pop];
            if inside {
                signs.extend(
                    b.records
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| sig(r).is_none())
                        .map(|(i, r)| Sign::Record {
                            family: r.family,
                            at: Some(i),
                        }),
                );
            }
            let mut now = vec![Draft {
                entry,
                args: a,
                landed: Landed::Registered,
                signs,
            }];
            if has_pop && !proof {
                now.push(Draft {
                    entry: "storePqzPop",
                    args: json!({"ua": hex(&b.ua), "version": 0, "pqzPop": hex(&b.pqz_pop)}),
                    landed: Landed::PqzPop(0),
                    signs: vec![],
                });
            }
            let fill = full.get("kemFill").filter(|f| !f.is_null());
            if let Some(f) = fill {
                now.push(Draft {
                    entry: "setKemKey",
                    args: f.clone(),
                    landed: Landed::Kem(0),
                    signs: vec![],
                });
            }
            if !inside {
                for r in &b.records {
                    now.push(split(r, &full)?);
                }
            }
            match of.fit(&now).await {
                Ok(g) => {
                    let steps: Vec<StepGas> = g.iter().map(|(s, _, _)| s.clone()).collect();
                    plan = Some(RegistrationGas {
                        transactions: u32::try_from(steps.len()).map_err(|_| SdkError::Internal)?,
                        total_gas: steps
                            .iter()
                            .map(|s| s.gas)
                            .try_fold(0u64, |t, g| Some(t.saturating_add(g?))),
                        steps,
                    });
                    drafts = now;
                    priced = g;
                    break;
                }
                Err(e @ (SdkError::GasAboveTxCap | SdkError::GasAboveBlockShare)) => refused = e,
                Err(e) => return Err(e),
            }
        }
        if drafts.is_empty() {
            return Err(refused);
        }
        // the cache parts come before the registration, each held to the caps on its own
        let g = of.fit(&cache).await?;
        priced.splice(0..0, g);
        drafts.splice(0..0, cache);
    } else {
        let has = |l: Landed| super::register::read_record(pool, registry, l, &b.ua);
        if req.attrs.pqz_key && !has(Landed::PqzPop(0)).await? {
            // only the proof the registration committed to: the kept one, never a second
            let want = super::register::pqz_pop_hash(pool, registry, &b.ua).await?;
            let pop = kept
                .proofs
                .iter()
                .map(|p| &p.proof)
                .chain(&kept.pop)
                .find(|p| unhex(p).is_ok_and(|b| scaas_ua::keccak256(&b) == want))
                .cloned()
                .ok_or(SdkError::RegistrationPopInvalid)?;
            drafts.push(Draft {
                entry: "storePqzPop",
                args: json!({"ua": hex(&b.ua), "version": 0, "pqzPop": pop}),
                landed: Landed::PqzPop(0),
                signs: vec![],
            });
        }
        if req.attrs.kem {
            // the chain's commit decides, whatever form this build would register in: another sender may have landed it
            if let Some(args) = super::register::kem_fill(pool, registry, &b.ua, &b.kem_pk).await? {
                drafts.push(Draft {
                    entry: "setKemKey",
                    args,
                    landed: Landed::Kem(0),
                    signs: vec![],
                });
            }
        }
        // a generation answers for its own payment KEM records alone: asked where the write goes, the UA's holder
        let holder = match b.records.is_empty() {
            true => registry,
            false => {
                crate::line::write_target(pool, registry, "setPaymentKemKey", b.ua, None).await?
            }
        };
        for r in &b.records {
            let l = Landed::PaymentKem(r.family, r.version);
            if !super::register::read_record(pool, holder, l, &b.ua).await? {
                drafts.push(split(r, &full)?);
            }
        }
        priced = of.fit(&drafts).await?;
    }
    let mut out = vec![];
    for (d, g) in drafts.into_iter().zip(priced) {
        let plan = plan
            .clone()
            .filter(|_| !matches!(d.landed, Landed::Cached(_)));
        out.push(of.unsigned(d, g, plan, registered, &b.records).await?);
    }
    Ok(out)
}

/// `chainUid:ua`, what a registration's kept parts are named by: two chains may share a chain id.
pub(super) fn kept_key(sdk: &Sdk, chain: &str, ua: &[u8; 32]) -> Result<String, SdkError> {
    let (p, _, _) = evm(sdk, chain)?;
    Ok(format!("{}:{}", p.chain_uid.to_ascii_lowercase(), hex(ua)))
}

async fn review(sdk: &Arc<Sdk>, req: Register) -> Result<Arc<UnsignedRegistration>, SdkError> {
    let asked = req.attrs.payment_kem.families()?;
    let (chain_profile, _, pool) = evm(sdk, &req.chain)?;
    // a kind this chain disables is refused by its name, before anything else the chain profile lacks
    if let KeyRef::Ua { kind, .. } = &req.key {
        crate::op::ua_kind_enabled(&chain_profile, *kind)?;
    }
    let registry = super::register::registry_of(sdk, &req.chain)?;
    crate::op::quote::payer_address(sdk, &req.payer)?;
    let (mut families, mut left_out) = (vec![], vec![]);
    if !asked.is_empty() {
        let bits = listed(&pool, registry).await?;
        for f in asked {
            if bits.bit(usize::from(f)) {
                families.push(f);
            } else {
                left_out.push(f);
            }
        }
    }
    // the UA first, with nothing proved: a UA registered already makes no proof
    let b = built(sdk, &req, &families, false).await?;
    crate::op::ua_kind_enabled(&chain_profile, b.kind)?;
    if req.attrs.pqz_key {
        crate::op::kind_enabled(&chain_profile, "pqz")?;
        // another UA's key, before its proof is made
        let pk = super::register::pqz_public(sdk, &req.key)?;
        crate::line::pqz_key_free(sdk, &req.chain, b.ua, &pk).await?;
    }
    let ua = b.ua;
    let registered = super::register::read_record(&pool, registry, Landed::Registered, &ua).await?;
    let kept = kept_registration(sdk, &kept_key(sdk, &req.chain, &ua)?).await?;
    let b = match req.attrs.pqz_key && !registered {
        true => match with_kept_proof(sdk, &req, &b, &kept)? {
            Some(b) => b,
            None => built(sdk, &req, &families, true).await?,
        },
        false => b,
    };
    let caps = Caps::of(sdk, &req.chain, &pool).await?;
    let chain = Chain {
        pool,
        registry,
        caps,
    };
    let mut writes = writes_of(sdk, &req, &chain, &b, registered, &kept).await?;
    let mut costs = vec![];
    for w in &mut writes {
        // the review's own quote: the table's figure at the longest signatures, and the chain's fees. A kept entry's signature
        // leaves no more than one still to make
        let data = match unsigned_call(&w.entry, &w.args, &blanks(&w.entry, &w.args, b.kind)?)? {
            Some(d) => d,
            None => registry_call(&w.entry, &w.args)?,
        };
        let (gas, regular) = (w.gas.gas, w.gas.regular_gas);
        let gas = gas.ok_or(SdkError::Internal)?;
        let fig = Figure {
            gas,
            whole: gas,
            regular: regular.ok_or(SdkError::Internal)?,
            bytes: 0,
            from: w.from.clone(),
        };
        let q = registry_relay(sdk, &req.chain, &req.payer, w.to, data.into(), fig, true).await?;
        w.gas.gas = Some(q.gas_limit);
        costs.push(q.max_cost);
    }
    let v = Arc::new(UnsignedRegistration {
        id: crate::vault::uuid4()?,
        chain: req.chain,
        ua,
        key: req.key,
        payer: req.payer,
        writes: writes
            .iter()
            .zip(costs)
            .map(|(w, max_cost)| UnsignedWrite {
                entry: w.entry.clone(),
                review: w.review.clone(),
                gas: w.gas.clone(),
                max_cost,
                signatures: u32::try_from(w.signs.len()).unwrap_or(u32::MAX),
            })
            .collect(),
        left_out,
        parts: Mutex::new(Some(Parts {
            kind: b.kind,
            writes,
            proves: proves(&b),
            records: b.records,
            signer: b.signer,
        })),
    });
    let mut t = sdk
        .unsigned_registrations
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    t.retain(|_, x| x.strong_count() > 0);
    t.insert(v.id.clone(), Arc::downgrade(&v));
    Ok(v)
}

/// The signatures of the value: the PoP where a write takes one, and each named family's record.
async fn signatures(
    sdk: &Sdk,
    v: &UnsignedRegistration,
    p: &Parts,
    pop: bool,
    families: &[u8],
) -> Result<(Option<Vec<u8>>, Vec<(u8, Vec<u8>)>), SdkError> {
    let records: Vec<&PaymentKemRecord> = p
        .records
        .iter()
        .filter(|r| families.contains(&r.family))
        .collect();
    let seed_of = |k: &KeyRef| match k {
        KeyRef::Ua { seed, .. } | KeyRef::Key { seed, .. } => Ok(seed.clone()),
        _ => Err(SdkError::Argument),
    };
    let own = |r: &PaymentKemRecord| -> Result<PaymentKemKey, SdkError> {
        let s = sdk.open_seed(&seed_of(&v.key)?)?;
        Ok(s.wallet.payment_kem_key(r.ua, r.family, r.version)?)
    };
    if let KeyRef::Key { .. } = &v.key {
        let Key::External(row, _) = crate::op::key_opened(sdk, &v.key).await? else {
            return Err(SdkError::Internal);
        };
        let ask = |purpose: [u8; 32], digest: [u8; 32]| {
            let row = &row;
            async move {
                let answer = crate::op::external::answer(sdk, row, &purpose, &digest).await?;
                let device =
                    scaas_ua::wallet::ExternalKey::new(row.key_ref(), move |_| Ok(answer.clone()));
                Ok::<_, SdkError>(
                    scaas_ua::wallet::ua_sig(&device, None, &purpose, &digest)?.signature,
                )
            }
        };
        let popped = match pop {
            true => {
                let hp = scaas_ua::holder_pop_message(
                    row.kind,
                    &row.ua,
                    &row.key_data,
                    None,
                    None,
                    None,
                    None,
                )
                .map_err(|_| SdkError::Argument)?;
                Some(ask(scaas_ua::ua_portable::pop_v2_tag(), hp.registration_digest).await?)
            }
            false => None,
        };
        let mut out = vec![];
        for r in records {
            let d = scaas_ua::ua_portable::payment_kem_record_digest(
                &r.ua, r.family, r.version, &r.kem_pk,
            )
            .map_err(|_| SdkError::Argument)?;
            out.push((
                r.family,
                ask(scaas_ua::ua_portable::purpose_payment_kem(), d).await?,
            ));
        }
        return Ok((popped, out));
    }
    match key(sdk, &v.key)? {
        Key::Ua(_, k) => {
            if let (true, Signer::Fields(f)) = (pop, &p.signer) {
                let rs: Vec<PaymentKemRecord> = records.iter().map(|r| (*r).clone()).collect();
                let terms: Vec<KemVersionShown> = rs.iter().map(shown).collect();
                let s = k.registration_sign(f, &rs, &terms)?;
                let sigs = s
                    .payment_kems
                    .into_iter()
                    .map(|e| (e.family, e.sig.signature))
                    .collect();
                return Ok((Some(s.pop), sigs));
            }
            let sigs = records
                .into_iter()
                .map(|r| Ok((r.family, k.sign_payment_kem_record(&own(r)?, &shown(r))?)))
                .collect::<Result<Vec<_>, SdkError>>()?;
            Ok((None, sigs))
        }
        #[cfg(feature = "zether")]
        Key::Zether(_, z) => {
            let popped = match pop {
                true => Some(z.pop()?.1),
                false => None,
            };
            let sigs = records
                .into_iter()
                .map(|r| Ok((r.family, z.sign_payment_kem_record(&own(r)?, &shown(r))?)))
                .collect::<Result<Vec<_>, SdkError>>()?;
            Ok((popped, sigs))
        }
        _ => Err(SdkError::Argument),
    }
}

async fn prepare(
    sdk: &Arc<Sdk>,
    v: Arc<UnsignedRegistration>,
) -> Result<Vec<Arc<RegistryWrite>>, SdkError> {
    let ours = sdk
        .unsigned_registrations
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&v.id)
        .is_some_and(|x| std::ptr::eq(x.as_ptr(), Arc::as_ptr(&v)));
    // another SDK's value is refused before it is touched: its own SDK may still sign it
    if !ours {
        return Err(SdkError::PreparedUnknown);
    }
    let take = || {
        v.parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    };
    // signed once: whoever takes the parts signs them; a failed signing puts them back, nothing kept
    let mut p = take().ok_or(SdkError::PreparedUnknown)?;
    let signs = || p.writes.iter().flat_map(|w| &w.signs);
    let pop = signs().any(|s| *s == Sign::Pop);
    let mut families: Vec<u8> = signs()
        .filter_map(|s| match s {
            Sign::Record { family, .. } => Some(*family),
            Sign::Pop => None,
        })
        .collect();
    families.dedup();
    let made = signatures(sdk, &v, &p, pop, &families).await;
    let (popped, sigs) = match made {
        Ok(x) => x,
        Err(e) => {
            *v.parts.lock().unwrap_or_else(PoisonError::into_inner) = Some(p);
            return Err(e);
        }
    };
    let mut out = vec![];
    let mut proof = None;
    for w in &mut p.writes {
        for s in &w.signs {
            let sig = match s {
                Sign::Pop => popped.as_ref(),
                Sign::Record { family, .. } => {
                    sigs.iter().find(|(f, _)| f == family).map(|(_, s)| s)
                }
            };
            place(&mut w.args, s, &hex(sig.ok_or(SdkError::Internal)?))?;
        }
        if w.entry == "storePqzPop" {
            proof = w
                .args
                .get("pqzPop")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }
    // what outlives this process until its write lands (ZAP-0054 as ruled): no payload, the signatures and the proof alone
    let k = kept_key(sdk, &v.chain, &v.ua)?;
    crate::op::state::keep_registration(sdk, &k, |kept| {
        for (f, s) in &sigs {
            kept.entries.insert(*f, hex(s));
        }
        if let Some(proof) = &proof {
            if kept.proofs.iter().all(|p| p.proof != *proof) {
                kept.proofs.push(KeptProof {
                    keys: p.proves.clone(),
                    proof: proof.clone(),
                });
            }
        }
    })
    .await?;
    for w in p.writes {
        let at = blanks(&w.entry, &w.args, p.kind)?;
        out.push(super::register::keep_at(
            sdk,
            &v.chain,
            &w.entry,
            v.ua,
            &w.args,
            &v.payer,
            w.landed,
            w.shape,
            w.registration,
            w.to,
            Some((at, true)),
        )?);
    }
    Ok(out)
}

impl super::Account {
    /// The registration of `req.key` built and not signed (ZAP-0077, owner 2026-12-13): every write it takes with its review
    /// rows and its gas table quote, in the order they must land; for a UA registered already, only what it misses. The PQZ
    /// key's hedged proof is made here, once. Zero signatures, zero sends. `WalletLocked`; `Argument` (a key other than a
    /// seed's or stored UA key, an attribute its kind does not hold, a chain profile without a registry); `FeatureMissing` (a
    /// payment KEM family left on whose pool's signer this build lacks; a PQZ key without feature `pqz`);
    /// `RegistryReleaseUnsupported`; `GasUnquoted` (a write with no gas table row); `GasAboveTxCap`, `GasAboveBlockShare` (a
    /// step that fits in no split); `RegistrationPopInvalid` (registered without its proof stored, and none kept).
    pub async fn review_register(
        &self,
        req: Register,
    ) -> Result<Arc<UnsignedRegistration>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { review(&sdk, req).await }).await
    }

    /// Signs what `reviewed` holds and nothing else: its writes, every byte the reviewed one outside the signatures' fields,
    /// ready for [`Self::quote_registry_write`] in order. It reads no chain state. `PreparedUnknown`: a value this SDK's
    /// `review_register` did not return, or one signed already, nothing signed; `WalletLocked`, `AuthenticatorRefused`: the
    /// value stays, to be signed again.
    pub async fn prepare_register(
        &self,
        reviewed: Arc<UnsignedRegistration>,
    ) -> Result<Vec<Arc<RegistryWrite>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { prepare(&sdk, reviewed).await })
            .await
    }
}

#[cfg(test)]
#[path = "review_tests.rs"]
mod tests;
