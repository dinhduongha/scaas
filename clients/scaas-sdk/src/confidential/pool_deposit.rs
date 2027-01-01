// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's deposits (Zether anonymity L4 Tasks 20 and 21; ZAP-0077's deposit rows, ZAP-0059, ZAP-0075).
//!
//! The person confirms before the call: the payee's terms ([`super::Confidential::zether_anon_payee_terms`]) and, for a hidden
//! deposit, the relayer with its fee ([`super::Confidential::zether_anon_relayers`]). The prepare reads all it needs, holds
//! what it read to what was confirmed, and then makes the one facade call: `ua-rs` compares the confirmed terms with what it
//! builds and signs only then. `ua-rs` signs a pool struct nowhere else (its generic routes refuse one), so the signature
//! exists from the prepare on, in this process alone, and leaves it at `submit`. After the facade call nothing is read
//! (CLI-SDK-0010, BCF-0003): a hidden deposit's outcome shows in no request.
//!
//! What a payment to another owner needs later, the outgoing opening and the paid request by the label, is sealed into the
//! store at `submit`, before anything leaves ([`keep`]): a preview never sent keeps nothing (BCF-0005).
//!
//! A group's deposit (L6 Task 24; an `msig`, a `bls12381-multi` group): one member's wallet builds it ([`propose`]), its
//! draws are that wallet's alone, so every signer, that member too, prepares the same deposit from the fields it made
//! ([`ZetherAnonGroupDeposit`]), each derived word rebuilt here ([`stated`]). An `msig`'s is prepared over the building
//! member's attestation (`pool_custody`), checked when it is prepared and again before a slot signs; a group-key UA's
//! participants are shown that nothing names its builder. Either is signed by the SDK's own calls for a group's signature.
//! What the builder's seed must keep is sealed before the fields leave it. UNAUDITED.
use super::pool::{free, json_bytes, on_handle, spend, Door as _};
use super::pool_custody::{self as custody, ZetherAnonCustodian, ZetherAnonCustodyAttestation};
use super::pool_gas::PoolEntry;
use super::pool_notes::{keep_paid, Paid};
use super::pool_read::{terms, Terms};
use super::pool_receive::{published, request_check};
use super::pool_store::{put, Name, Scope, Shelf};
use super::receive::{AnonPayee, AnonPayeeTerms};
use super::words::W;
use super::zether::{auditor_on, ZetherAuditorChoice};
use super::zether_second::unsupported;
use super::{read, ZETHER_KIND};
use crate::op::pool_door::{linked, own, relayers, reviewed, Door, Priced, Way};
use crate::op::row::{Ends, PoolRow};
use crate::op::{
    addr20, dec, evm, field, final_block, hex, unhex, ConfirmPayerLink, Draft, Key, KeyRef, Op,
    Prepared, Reads, ReviewField, Source,
};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::facade::zether_pool::typed::{PayeeTerms, PoolDomain};
#[cfg(feature = "account")]
use scaas_ua::ua_portable::{Inner, MemberSig, MsigAt};
use scaas_ua::wallet::{
    cosign_deposit_public, DepositShown, DepositSignature, DepositSigner, Signer,
};
#[cfg(feature = "account")]
use scaas_ua::wallet::{
    custody_check, CustodyAsked, CustodyAttestation, CustodyMember, CustodyVerdict, Slot,
};
use serde_json::{json, Value};
use std::sync::Arc;

/// `associationMode` (ZAP-0044).
pub(super) const NAMED_ASP: u8 = 2;
/// The struct a public deposit's depositor signs.
pub(crate) const PUBLIC: &str = "ZetherPoolDepositPublic";
const MSIG: u16 = 0x0120;
const BLS_MULTI: u16 = scaas_ua::bls_multi::KIND;

// CLI-SDK-0002: a log line never holds a hidden amount nor a payee's request
crate::text::name_only!(ZetherAnonDepositHidden, ZetherAnonGroupDeposit);

/// A gateway a relayer-bound pool entry may go through, as it announces itself now.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonRelayer {
    /// its index in the chain profile's list
    pub gateway: u32,
    /// the native id it is paid at (`0x` + 64 hex; zero: it takes no fee)
    pub relayer: String,
    pub fee: String,
}

/// A deposit's delivery record (ZAP-0055), its named fields; every one empty and `kem_scheme` 0: none is written.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ZetherAnonDelivery {
    pub kem_scheme: u8,
    pub kem_ct: String,
    pub sealed_note: String,
    pub creator_memo: String,
}

/// What one member's wallet made of a group's public deposit ([`super::Confidential::zether_anon_deposit_propose`]): with the
/// fields of the request it was built from, all another signer needs to prepare the same one. It is handed to the group's
/// members over their own transport. Before the deposit lands a stranger who holds it can link the group to the coming
/// deposit: `right_pair`, `salt`, `label`, `leaf` and `delivery` are the very words the chain then shows, `nonce` counts the group's
/// public deposits, and `builder` names a person or a device. It holds no opening and no secret, and it is not the
/// attestation: it proves nothing of who built it or whom it pays.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonGroupDeposit {
    /// the depositor's `poolNonce` it was built at
    pub nonce: u64,
    pub right_pair: String,
    pub salt: String,
    pub delivery: ZetherAnonDelivery,
    /// the deposit's label and the note's leaf as the builder states them; every call derives both again from the public
    /// fields and refuses another of either (`LeafMismatch`)
    pub label: String,
    pub leaf: String,
    /// on a group-key UA, how the builder calls itself: shown as a statement that is not verified. None on an `msig`, whose
    /// builder the attestation names
    #[serde(default)]
    pub builder: Option<String>,
}

/// `zether_anon_deposit_public`: a public denomination of the depositor's own balance into the pool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonDepositPublic {
    /// the open set whose pool keys the note is of
    pub seed: String,
    /// the depositor's key: a UA's or a native EVM one, or a group's (`KeyRef::Msig`, `KeyRef::BlsMulti`)
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    pub denomination: String,
    /// none: a deposit for oneself
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    /// the payee's terms the person confirmed; with a payee alone
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    pub valid_until_block: u64,
    /// writes a dummy delivery record, so a deposit for oneself looks like a payment
    #[serde(default)]
    pub dummy: bool,
    /// of a group's deposit: what its builder's wallet made of these same fields
    #[serde(default)]
    pub group: Option<ZetherAnonGroupDeposit>,
    /// of an `msig`'s deposit: the building member's attestation of it (role 1)
    #[serde(default)]
    pub attestation: Option<ZetherAnonCustodyAttestation>,
    /// always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
    /// anything is read (SAU-0070)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

/// `zether_anon_deposit_hidden`: a hidden amount of the wallet's Zether account into the pool.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonDepositHidden {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub amount: String,
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    pub valid_until_block: u64,
    #[serde(default)]
    pub dummy: bool,
    /// the gateway the person confirmed, with its payee and its fee; none beside `own_account` alone
    #[serde(default)]
    pub relayer: Option<ZetherAnonRelayer>,
    /// the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
    /// and no fee, no gateway asked. Never a default; `Argument` beside a relayer
    #[serde(default)]
    pub own_account: Option<String>,
    /// that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
    #[serde(default)]
    pub own_link: Option<ConfirmPayerLink>,
    /// the nested transfer's auditor copy; absent, the token's mode decides
    #[serde(default)]
    pub auditor: Option<ZetherAuditorChoice>,
    /// the BSGS bits of the balance the proof needs, as `zether_transfer`'s
    #[serde(default)]
    pub table_bits: Option<u32>,
    #[serde(default)]
    pub bound_bits: Option<u32>,
    /// always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
    /// anything is read (SAU-0070)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

/// Where a pool entry goes: the chain profile's own words of the token. Its fields are `pub(crate)`: the FRB scan makes accessors of
/// `pub` ones, on the type `crate::line::At` names.
pub(crate) struct At<'a> {
    pub(crate) sdk: &'a Arc<Sdk>,
    pub(crate) chain: &'a str,
    pub(crate) token: [u8; 20],
    pub(crate) chain_id: u64,
    pub(crate) chain_uid: W,
}

impl<'a> At<'a> {
    pub(crate) fn of(sdk: &'a Arc<Sdk>, chain: &'a str, token: &str) -> Result<At<'a>, SdkError> {
        let (chain_profile, chain_id, _) = evm(sdk, chain)?;
        Ok(At {
            sdk,
            chain,
            token: addr20(&token.to_ascii_lowercase())?,
            chain_id,
            chain_uid: unhex(&chain_profile.chain_uid)?
                .try_into()
                .map_err(|_| SdkError::Argument)?,
        })
    }

    pub(crate) fn domain(&self) -> Value {
        json!({"contract": hex(&self.token), "chainId": self.chain_id, "chainUid": hex(&self.chain_uid)})
    }

    /// The payee's request, checked for this pool. An off-chain one asks nothing.
    async fn request(&self, p: &AnonPayee) -> Result<Value, SdkError> {
        match p {
            AnonPayee::Request { request } => {
                let v = serde_json::from_str(request).map_err(|_| SdkError::Argument)?;
                request_check(&v, &self.chain_uid, &self.token)?;
                Ok(v)
            }
            AnonPayee::Published { ua } => {
                let ua = unhex(&ua.to_ascii_lowercase())?
                    .try_into()
                    .map_err(|_| SdkError::Argument)?;
                published(self.sdk, self.chain, ua, self.token).await
            }
        }
    }

    pub(crate) fn terms_of(&self, request: &Value) -> Result<AnonPayeeTerms, SdkError> {
        let v = request_check(request, &self.chain_uid, &self.token)?;
        serde_json::from_value(v).map_err(|_| SdkError::Internal)
    }

    /// The request of `payee`, its terms the confirmed ones. `Argument`: a payee without a confirmation, a confirmation
    /// without a payee, other terms (a request replaced since), a dummy record beside a payee.
    pub(crate) async fn paying(
        &self,
        payee: Option<&AnonPayee>,
        confirmed: Option<&AnonPayeeTerms>,
        dummy: bool,
    ) -> Result<Option<Value>, SdkError> {
        let Some(p) = payee else {
            return match confirmed {
                None => Ok(None),
                Some(_) => Err(SdkError::Argument),
            };
        };
        if dummy {
            return Err(SdkError::Argument);
        }
        let v = self.request(p).await?;
        if Some(&self.terms_of(&v)?) != confirmed {
            return Err(SdkError::Argument);
        }
        Ok(Some(v))
    }

    /// The wallet's shelf of this pool.
    pub(crate) fn shelf(
        &self,
        seed: &str,
        set: &Arc<OpenSeed>,
        ua: W,
    ) -> Result<Shelf<'a>, SdkError> {
        let scope = Scope::Pool {
            chain_uid: self.chain_uid,
            ua,
            token: self.token,
        };
        Shelf::of(self.sdk, seed, set, &scope)
    }
}

/// The key that signs for a label's depositor, and what `ua-rs` is told of it.
pub(crate) struct Depositor {
    key: Own,
    pub ua: W,
    pub kind: u16,
    /// `ua-rs`'s `by`
    pub by: Value,
}

enum Own {
    Key(Key),
    /// a hidden deposit's: the Zether UA's own key
    Zether(Arc<ZetherKey>),
}

/// The signature of the checked call `call` of `ua-rs` over `body` by the key `r`, which is opened again and reads nothing:
/// at `submit`, once the person confirmed what `body` says (OPL §4 step 6).
pub(crate) async fn sign_call(
    sdk: &Sdk,
    r: &KeyRef,
    call: &str,
    body: &[u8],
) -> Result<Value, SdkError> {
    let key = match zether_key_of(sdk, r)? {
        Some(k) => Own::Zether(k),
        None => Own::Key(crate::op::key_opened(sdk, r).await?),
    };
    let sig = key.sign(sdk, |k| {
        Ok(scaas_ua::facade::zether_pool::cmd::pool_call(
            call, body, k,
        )?)
    })?;
    let sig: Value = serde_json::from_str(&sig).map_err(|_| SdkError::Internal)?;
    sig.get("ua").cloned().ok_or(SdkError::Internal)
}

/// The Zether account's own key `r` names, a hidden deposit's signer.
fn zether_key_of(sdk: &Sdk, r: &KeyRef) -> Result<Option<Arc<ZetherKey>>, SdkError> {
    let KeyRef::Ua {
        seed,
        kind: ZETHER_KIND,
        account,
        ..
    } = r
    else {
        return Ok(None);
    };
    Ok(Some(Arc::new(super::handle(sdk, seed, *account)?.1)))
}

impl Depositor {
    /// The signer `r` names; a native one's registry domain is read here, by nobody's name. `Argument`: a stored external key,
    /// for which `ua-rs` has no call of a pool struct.
    pub(crate) async fn of(at: &At<'_>, r: &KeyRef) -> Result<Depositor, SdkError> {
        if let Some(key) = zether_key_of(at.sdk, r)? {
            return Ok(Depositor {
                ua: key.ua(),
                kind: ZETHER_KIND,
                by: json!({"zether": {}}),
                key: Own::Zether(key),
            });
        }
        let key = crate::op::key_opened(at.sdk, r).await?;
        let (ua, kind, by) = match &key {
            Key::Ua(_, k) => (
                k.ua().ok_or(SdkError::Argument)?,
                k.kind(),
                json!({"ua": 0}),
            ),
            // an EVM key's native id: its address, padded
            Key::Native(_, k) => {
                let a = addr20(&k.address().ok_or(SdkError::Argument)?.to_ascii_lowercase())?;
                let bound = |_, _, _| async { Ok(()) };
                let purpose = scaas_rpc::Purpose::Plain;
                let head = BlockChoice::Latest;
                let (_, line) =
                    crate::line::read_line(at.sdk, at.chain, head, purpose, bound).await?;
                let d = line.domain(None, at.chain_id, at.chain_uid);
                let by = json!({"native": {"signer": 0, "registry": {"generation": d.generation,
                    "chainId": d.chain_id, "registry": hex(&d.registry), "chainUid": hex(&d.chain_uid)}}});
                (super::words::pad(&a), 0, by)
            }
            _ => return Err(SdkError::Argument),
        };
        Ok(Depositor {
            key: Own::Key(key),
            ua,
            kind,
            by,
        })
    }

    /// [`Own::sign`] with this signer's key.
    fn sign<T>(
        &self,
        sdk: &Sdk,
        f: impl FnOnce(&PoolHandles<'_>) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        self.key.sign(sdk, f)
    }
}

impl Own {
    /// `f` with this key's handle, counted as one signature.
    fn sign<T>(
        &self,
        #[cfg_attr(not(test), allow(unused_variables))] sdk: &Sdk,
        f: impl FnOnce(&PoolHandles<'_>) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        #[cfg(test)]
        sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self {
            Own::Zether(k) => f(&PoolHandles {
                zether: Some(k),
                ..PoolHandles::default()
            }),
            Own::Key(k) => {
                let signer: &dyn Signer = k.signer();
                f(&PoolHandles {
                    signers: &[signer],
                    ..PoolHandles::default()
                })
            }
        }
    }
}

/// The review's lines of ZAP-0075 and §12 beside the signed fields.
fn shown(t: &Terms, payee: Option<&AnonPayeeTerms>, hidden: bool, dummy: bool) -> Vec<ReviewField> {
    let line = |n: &str, v: &str| field(n, v, v, Source::Derived);
    let mut out = vec![line(
        "reveals",
        match hidden {
            true => "the depositor, the time, the label and that its Zether balance dropped; a delivery record shows a deposit for someone else",
            false => "the depositor, the denomination, the time and the label",
        },
    )];
    let Some(p) = payee else {
        out.push(line("payee", "self"));
        if dummy {
            out.push(line(
                "dummy",
                "a delivery record of a payment's lengths is written, so the deposit looks like one for someone else",
            ));
        }
        return out;
    };
    let named = |n: &str, v: &str| field(n, v, v, Source::Request);
    out.extend([
        named("payee.recipient", &p.recipient),
        named("payee.kemVersion", &p.kem_version.to_string()),
        named("payee.kemPkHash", &p.kem_pk_hash),
        named("payee.k", &p.k.to_string()),
        named("payee.aK", &p.a_k),
    ]);
    out.push(match t.creator {
        true => line(
            "payee.revocable",
            "the note stays revocable by the depositor until it is withdrawn",
        ),
        false => line(
            "payee.exit",
            "the depositor alone cannot take the note back: only the cooperative exit with the payee's proof",
        ),
    });
    if t.association == NAMED_ASP {
        out.push(line(
            "payee.locked",
            "leaving this label out of the ASP's list locks the note unless the depositor and the payee cooperate",
        ));
    }
    out
}

pub(super) fn text<'v>(v: &'v Value, k: &str) -> Result<&'v str, SdkError> {
    v.get(k).and_then(Value::as_str).ok_or(SdkError::Internal)
}

/// What both deposits hand to [`finish`] once the facade answered.
struct Built<'a> {
    at: &'a At<'a>,
    ua: W,
    seed: &'a str,
    out: Value,
    terms: Terms,
    /// the counts of the final block
    from: (u64, u64),
    /// the `poolNonce` handed; none: the nested transfer's `sendCounter`, which the facade read from the account's words
    counter: Option<u64>,
    value: u64,
    request: Option<Value>,
    signer: KeyRef,
    kind: u16,
    /// a delivery record is written
    delivery: bool,
    until: u64,
    review: Vec<ReviewField>,
    reads: Reads,
    /// a hidden deposit's path; a public one is built for none
    way: Option<Way>,
}

/// What neither the seed nor the chain gives again of a payment to another owner.
pub(crate) struct Keep {
    seed: String,
    ua: W,
    label: String,
    /// the outgoing entry's name and sealed text
    outgoing: Option<(String, String)>,
    paid: Paid,
}

/// Seals what `p`'s payment needs later, at its `submit`; nothing for any other operation.
pub(crate) async fn keep(sdk: &Arc<Sdk>, p: &Prepared) -> Result<(), SdkError> {
    let Some(k) = p.t.keep.get() else {
        return Ok(());
    };
    let chain = p.chain();
    seal_keep(&At::of(sdk, &chain, &hex(&p.t.contract))?, k).await
}

async fn seal_keep(at: &At<'_>, k: &Keep) -> Result<(), SdkError> {
    let sdk = at.sdk;
    let (set, h) = spend(sdk, &k.seed, k.ua, at.chain_uid, at.token)?;
    let shelf = at.shelf(&k.seed, &set, k.ua)?;
    if let Some((name, entry)) = &k.outgoing {
        put(&shelf, &Name::Outgoing(name.clone()), entry).await?;
    }
    keep_paid(&h, &shelf, &k.label, k.paid.clone()).await
}

/// What the build `b` of a payment to another owner has to keep, `counter` the one its label takes; nothing for oneself.
fn keeping(
    b: &Built<'_>,
    hidden: bool,
    message: &Value,
    label: &str,
    counter: u64,
) -> Result<Option<Keep>, SdkError> {
    let Some(request) = &b.request else {
        return Ok(None);
    };
    let salt = match hidden {
        true => "/statement/transfer/salt",
        false => "/salt",
    };
    let salt = message.pointer(salt).cloned().ok_or(SdkError::Internal)?;
    let outgoing = match b.out.get("outgoing").filter(|o| !o.is_null()) {
        Some(o) => Some((
            text(o, "leaf")?.trim_start_matches("0x").to_owned(),
            text(o, "entry")?.to_owned(),
        )),
        None => None,
    };
    let delivery = b.out.pointer("/fields/delivery");
    Ok(Some(Keep {
        seed: b.seed.to_owned(),
        ua: b.ua,
        label: label.to_owned(),
        outgoing,
        paid: Paid {
            request: request.clone(),
            kem_pk_hash: text(request, "kemPkHash")?.to_owned(),
            from: json!({"deposit": {"v": b.value, "source": if hidden { 1 } else { 2 },
                "nonce": counter, "salt": salt}}),
            creator_memo: match b.terms.creator {
                true => {
                    let memo = text(delivery.ok_or(SdkError::Internal)?, "creatorMemo")?;
                    Some(memo.to_owned())
                }
                false => None,
            },
        },
    }))
}

/// The prepared operation over the facade's answer, offline.
fn finish(b: Built<'_>) -> Result<Arc<Prepared>, SdkError> {
    let hidden = b.way.is_some();
    let (name, taken): (_, &[&str]) = match hidden {
        true => (
            "ZetherPoolDepositHidden",
            &["transferProof", "sigma", "depositProof", "delivery"],
        ),
        false => (PUBLIC, &["delivery"]),
    };
    let v = |p: &str| b.out.pointer(p).cloned().ok_or(SdkError::Internal);
    let fields = v("/fields")?;
    let mut extra = serde_json::Map::new();
    for k in taken {
        let x = fields.get(*k).cloned().ok_or(SdkError::Internal)?;
        extra.insert((*k).into(), x);
    }
    let message = v("/typed/message")?;
    let counter = match (
        b.counter,
        message.pointer("/statement/transfer/sendCounter"),
    ) {
        (Some(n), _) => n,
        (None, Some(n)) => u64::try_from(dec(n)?).map_err(|_| SdkError::Internal)?,
        (None, None) => return Err(SdkError::Internal),
    };
    let (label, leaf) = (
        text(&b.out, "label")?.to_owned(),
        text(&b.out, "leaf")?.to_owned(),
    );
    let keep = keeping(&b, hidden, &message, &label, counter)?;
    let mut review = b.review;
    review.push(field("label", &label, &label, Source::Derived));
    // a group's: its members sign at `submit`, or each on its own device before it
    let signed = match (hidden, matches!(b.kind, MSIG | BLS_MULTI)) {
        (true, _) => Some((v("/signature")?, b.kind)),
        (_, false) => Some((v("/signature/ua")?, b.kind)),
        (_, true) => None,
    };
    let d = Draft {
        chain: b.at.chain.to_owned(),
        name,
        kind: "zether",
        contract: b.at.token,
        message,
        extra: Value::Object(extra),
        signer: b.signer,
        expect: None,
        review,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    let paid = b.way.as_ref().map(|w| (hex(&w.relayer()), w.fee()));
    let reads = match b.way {
        Some(w) => b.reads.by(w),
        None => b.reads,
    };
    let p = Op::build(b.at.sdk, d, signed, reads, None)?;
    // the facade's digest and scaas-ua's are one
    if p.id() != text(&b.out, "digest")? {
        return Err(SdkError::Internal);
    }
    let delivery = b.delivery;
    let entry = match hidden {
        true => PoolEntry::DepositHidden { delivery },
        false => PoolEntry::DepositPublic { delivery },
    };
    let variants = entry.variants(&b.terms.facts())?;
    let row = PoolRow {
        paid,
        ends: Ends::Deposit {
            ua: hex(&b.ua),
            label,
            leaf,
            hidden,
            counter,
        },
        from: b.from,
        until: b.until,
        attempt: None,
        signer: (!hidden).then(|| hex(&b.ua)),
        variants: variants.clone(),
    };
    let kept = p.t.gas_variants.set(variants).is_ok()
        && p.t.pool.set(row).is_ok()
        && keep.is_none_or(|k| p.t.keep.set(k).is_ok());
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// The amount as the pool holds one.
pub(super) fn units(s: &str) -> Result<u64, SdkError> {
    u64::try_from(dec(&json!(s))?).map_err(|_| SdkError::Argument)
}

async fn deposit_public(
    sdk: &Arc<Sdk>,
    r: ZetherAnonDepositPublic,
) -> Result<Arc<Prepared>, SdkError> {
    unsupported(r.second_auditor.as_ref())?;
    let at = At::of(sdk, &r.chain, &r.token)?;
    let v = units(&r.denomination)?;
    match (group_of(&r.key)?, r.group.clone()) {
        (Some((ua, kind)), Some(built)) => return deposit_group(&at, &r, ua, kind, built).await,
        (None, None) if r.attestation.is_none() => {}
        _ => return Err(SdkError::Argument),
    }
    let by = Depositor::of(&at, &r.key).await?;
    if by.kind == ZETHER_KIND {
        return Err(SdkError::Argument);
    }
    let (ua, kind) = (by.ua, by.kind);
    let (_, h) = spend(sdk, &r.seed, ua, at.chain_uid, at.token)?;
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), r.dummy)
        .await?;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    let last = terms(sdk, &r.chain, at.token, &ua, final_block(&chain_profile)).await?;
    // the next nonce as the head has it: a deposit of a moment ago took one
    let t = terms(sdk, &r.chain, at.token, &ua, BlockChoice::Latest).await?;
    let reads = Op::reads(sdk, &r.chain, "zether", &r.key, None).await?;
    let body = json!({
        "args": {"domain": at.domain(), "denomination": v, "payee": request, "nonce": t.pool_nonce,
            "validUntilBlock": r.valid_until_block, "creator": t.creator, "dummy": r.dummy},
        "shown": {"amount": v, "fee": 0, "auditor": false, "payee": r.confirmed, "groupTerms": false},
        "by": by.by,
    });
    let body = json_bytes(&strip(body))?;
    let out = by.sign(sdk, |k| Ok(h.door("poolDepositPublic", &body, k)?))?;
    let review = shown(&t, r.confirmed.as_ref(), false, r.dummy);
    finish(Built {
        at: &at,
        ua,
        seed: &r.seed,
        out: serde_json::from_str(&out).map_err(|_| SdkError::Internal)?,
        terms: t,
        from: (last.deposit_count, last.spend_count),
        counter: Some(t.pool_nonce),
        value: v,
        delivery: request.is_some() || r.dummy,
        request,
        signer: r.key.clone(),
        kind,
        until: r.valid_until_block,
        review,
        reads,
        way: None,
    })
}

/// The UA and the kind of the group `r` signs for, none for a single key. `KindUnavailable`: the SDK has no signer for the
/// kind, a MuSig2 or a FROST group (`0x0110` to `0x0113`).
pub(super) fn group_of(r: &KeyRef) -> Result<Option<(W, u16)>, SdkError> {
    Ok(match r {
        KeyRef::Msig { ua, .. } => Some((custody::id(ua)?, MSIG)),
        KeyRef::BlsMulti { .. } => Some((crate::op::bls_multi::ua(r)?, BLS_MULTI)),
        KeyRef::Ua {
            kind: 0x0110..=0x0113,
            ..
        } => return Err(SdkError::Ua(scaas_ua::wallet::Error::KindUnavailable)),
        _ => None,
    })
}

/// A group's deposit from its named fields: the struct's message, what `ua-rs` derives of it.
pub(super) struct Stated {
    pub message: Value,
    digest: String,
    label: String,
    leaf: String,
}

/// The deposit of `ua` its builder stated as `g`, rebuilt from the named fields: no digest, label or leaf is taken from it.
/// `LeafMismatch`: it states another leaf or label.
pub(super) fn stated(
    at: &At<'_>,
    ua: &W,
    denomination: &str,
    until: u64,
    g: &ZetherAnonGroupDeposit,
) -> Result<Stated, SdkError> {
    let v = units(denomination)?;
    let (domain, depositor) = (at.domain(), hex(ua));
    let fields = json!({"depositor": depositor, "denomination": v, "rightPair": g.right_pair, "salt": g.salt,
        "nonce": g.nonce, "delivery": g.delivery, "validUntilBlock": until});
    let typed = free(
        "poolTypedDepositPublic",
        &json!({"domain": domain, "fields": fields}),
    )?;
    let note = free(
        "poolDepositLeaf",
        &json!({"domain": domain, "depositor": depositor, "denomination": v, "rightPair": g.right_pair,
            "nonce": g.nonce}),
    )?;
    let (label, leaf) = (text(&note, "label")?, text(&note, "leaf")?);
    let same = |own: &str, said: &str| own.eq_ignore_ascii_case(said);
    if !same(leaf, &g.leaf) || !same(label, &g.label) {
        return Err(SdkError::Ua(scaas_ua::wallet::Error::LeafMismatch));
    }
    Ok(Stated {
        message: typed
            .pointer("/signed/message")
            .cloned()
            .ok_or(SdkError::Internal)?,
        digest: text(&typed, "signedDigest")?.to_owned(),
        label: label.to_owned(),
        leaf: leaf.to_owned(),
    })
}

/// How a builder calls itself: at most 64 characters, none a control or a direction mark, since a review prints it.
fn named(builder: &str) -> Result<(), SdkError> {
    let printed = |c: char| {
        !c.is_control()
            && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    let fits = !builder.trim().is_empty() && builder.chars().count() <= 64;
    match fits && builder.chars().all(printed) {
        true => Ok(()),
        false => Err(SdkError::Argument),
    }
}

/// A builder is named by the proposal on a group-key UA alone.
fn builder_of(kind: u16, builder: Option<&String>) -> Result<(), SdkError> {
    match (kind, builder) {
        (BLS_MULTI, Some(b)) => named(b),
        (MSIG, None) => Ok(()),
        _ => Err(SdkError::Argument),
    }
}

async fn propose(
    sdk: &Arc<Sdk>,
    r: ZetherAnonDepositPublic,
    builder: Option<String>,
) -> Result<ZetherAnonGroupDeposit, SdkError> {
    unsupported(r.second_auditor.as_ref())?;
    let at = At::of(sdk, &r.chain, &r.token)?;
    let v = units(&r.denomination)?;
    let (ua, kind) = group_of(&r.key)?.ok_or(SdkError::Argument)?;
    if r.group.is_some() || r.attestation.is_some() {
        return Err(SdkError::Argument);
    }
    builder_of(kind, builder.as_ref())?;
    // the builder is a participant of the group; an `msig`'s is told by its attestation
    if kind == BLS_MULTI {
        crate::op::bls_multi::listed(sdk, &r.key)?;
    }
    let (_, h) = spend(sdk, &r.seed, ua, at.chain_uid, at.token)?;
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), r.dummy)
        .await?;
    let t = terms(sdk, &r.chain, at.token, &ua, BlockChoice::Latest).await?;
    let reads = Op::reads(sdk, &r.chain, "zether", &r.key, None).await?;
    let body = json!({
        "args": {"domain": at.domain(), "denomination": v, "payee": request, "nonce": t.pool_nonce,
            "validUntilBlock": r.valid_until_block, "creator": t.creator, "dummy": r.dummy},
        "shown": {"amount": v, "fee": 0, "auditor": false, "payee": r.confirmed, "groupTerms": false},
    });
    let out = on_handle(&h, "poolDepositPublic", &strip(body))?;
    let b = Built {
        at: &at,
        ua,
        seed: &r.seed,
        out,
        terms: t,
        from: (0, 0),
        counter: Some(t.pool_nonce),
        value: v,
        delivery: request.is_some() || r.dummy,
        request,
        signer: r.key,
        kind,
        until: r.valid_until_block,
        review: vec![],
        reads,
        way: None,
    };
    let of = |k: &str| b.out.pointer(k).cloned().ok_or(SdkError::Internal);
    let keep = keeping(
        &b,
        false,
        &of("/typed/message")?,
        text(&b.out, "label")?,
        t.pool_nonce,
    )?;
    // any member may land it from here on, with this device away
    if let Some(k) = keep {
        seal_keep(&at, &k).await?;
    }
    let word = |k: &str| Ok::<_, SdkError>(text(&of("/fields")?, k)?.to_owned());
    Ok(ZetherAnonGroupDeposit {
        nonce: t.pool_nonce,
        right_pair: word("rightPair")?,
        salt: word("salt")?,
        delivery: serde_json::from_value(of("/fields/delivery")?)
            .map_err(|_| SdkError::Internal)?,
        label: text(&b.out, "label")?.to_owned(),
        leaf: text(&b.out, "leaf")?.to_owned(),
        builder,
    })
}

/// A group's deposit another wallet, or this one, built: `g` of the group `ua`, prepared for its signatures.
async fn deposit_group(
    at: &At<'_>,
    r: &ZetherAnonDepositPublic,
    ua: W,
    kind: u16,
    g: ZetherAnonGroupDeposit,
) -> Result<Arc<Prepared>, SdkError> {
    let sdk = at.sdk;
    builder_of(kind, g.builder.as_ref())?;
    if r.attestation.is_some() != (kind == MSIG) {
        return Err(SdkError::Argument);
    }
    let v = units(&r.denomination)?;
    let built = stated(at, &ua, &r.denomination, r.valid_until_block, &g)?;
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), r.dummy)
        .await?;
    // a payment writes its record; one for the group itself, only the dummy asked for
    let delivery = !matches!(g.delivery.kem_ct.as_str(), "" | "0x");
    if delivery != (request.is_some() || r.dummy) {
        return Err(SdkError::Argument);
    }
    let attested = match &r.attestation {
        Some(a) => {
            let payee = r.confirmed.as_ref().map(serde_json::to_value).transpose();
            let asked = custody::Asked::Deposit {
                domain: at.domain(),
                deposit: built.message.clone(),
                payee: payee.map_err(|_| SdkError::Internal)?,
            };
            let c = custody::verified(sdk, at.chain, ua, &asked, a).await?;
            Some((a.clone(), c))
        }
        None => None,
    };
    let (chain_profile, _, _) = evm(sdk, at.chain)?;
    let last = terms(sdk, at.chain, at.token, &ua, final_block(&chain_profile)).await?;
    let t = terms(sdk, at.chain, at.token, &ua, BlockChoice::Latest).await?;
    // another deposit of the group took its counter: this one can no longer land
    if t.pool_nonce != g.nonce {
        return Err(SdkError::PreparedStale);
    }
    let reads = Op::reads(sdk, at.chain, "zether", &r.key, None).await?;
    let mut review = shown(&t, r.confirmed.as_ref(), false, r.dummy);
    review.extend(match &attested {
        Some((_, c)) => custody_lines(c),
        None => group_lines(g.builder.as_deref().unwrap_or_default(), request.is_some()),
    });
    let out = json!({"typed": {"message": built.message}, "digest": built.digest, "label": built.label,
        "leaf": built.leaf, "fields": {"delivery": g.delivery}});
    let p = finish(Built {
        at,
        ua,
        seed: &r.seed,
        out,
        terms: t,
        from: (last.deposit_count, last.spend_count),
        counter: Some(g.nonce),
        value: v,
        // the builder's wallet sealed what is kept of a payment, before these fields left it
        request: None,
        signer: r.key.clone(),
        kind,
        delivery,
        until: r.valid_until_block,
        review,
        reads,
        way: None,
    })?;
    if let Some((a, _)) = attested {
        let kept = p.t.attestation.set(a);
        kept.map_err(|_| SdkError::Internal)?;
    }
    Ok(p)
}

/// ZAP-0075's custody lines of an `msig`'s deposit, from the attestation the registry's member keys verify.
fn custody_lines(c: &custody::ZetherAnonCustody) -> Vec<ReviewField> {
    let line = |n: &str, v: &str, d: &str| field(n, v, d, Source::Derived);
    let who = |w: ZetherAnonCustodian| match w {
        ZetherAnonCustodian::Member => "the attesting member alone, with its own seed",
        ZetherAnonCustodian::Payee => "the payee",
        ZetherAnonCustodian::Group => "the msig, by its threshold",
        ZetherAnonCustodian::Nobody => "no one",
    };
    let member = c.member.as_deref().unwrap_or_default();
    let mut out = vec![line(ATTESTING, member, member)];
    for (n, w) in [
        ("custody.spends", c.spends),
        ("custody.recovers", c.recovers),
        ("custody.ragequits", c.ragequits),
    ] {
        out.push(line(n, who(w), who(w)));
    }
    if c.payee.is_some() {
        let v = "the payee is the attesting member's signed statement: no cosigner can open the deposit to check it";
        out.push(line("custody.payee", v, v));
    }
    out
}

/// The review's line that names an `msig`'s attesting member, and the one that says a group-key UA's custody terms.
const ATTESTING: &str = "custody.member";
const GROUP_TERMS: &str = "group.terms";

/// ZAP-0053's custody terms on a group-key UA, before any participant signs.
fn group_lines(builder: &str, paid: bool) -> Vec<ReviewField> {
    let line = |n: &str, v: &str| field(n, v, v, Source::Derived);
    let mut out = vec![line(
        GROUP_TERMS,
        "the note's secrets come from the seed of the participant whose wallet built this deposit: that participant alone holds its opening and alone withdraws a deposit for the group itself",
    )];
    let shown = format!("{builder} (named by the proposal, not verified)");
    out.push(field("group.builder", builder, &shown, Source::Request));
    if paid {
        out.push(line(
            "group.payee",
            "the payee is the proposal's statement: no participant can check from the deposit whom it pays",
        ));
    }
    out
}

fn domain_of(at: &At<'_>) -> PoolDomain {
    PoolDomain {
        contract: at.token,
        chain_id: at.chain_id,
        chain_uid: at.chain_uid,
    }
}

#[cfg(feature = "account")]
fn attestation_of(a: &ZetherAnonCustodyAttestation) -> Result<CustodyAttestation, SdkError> {
    let of = || {
        Ok::<_, SdkError>(CustodyAttestation {
            msig: custody::id(&a.msig)?,
            member: custody::id(&a.member)?,
            role: a.role,
            record_digest: custody::id(&a.record_digest)?,
            signature: unhex(&a.signature)?,
        })
    };
    of().map_err(|_| SdkError::CustodyAttestationRefused)
}

/// What the signer of the group deposit `p` was shown, read back from `p`'s review: a line left out of it is a term not
/// shown, which `ua-rs` refuses.
fn shown_of(p: &Prepared) -> Result<DepositShown, SdkError> {
    let review = p.review();
    let line = |n: &str| {
        let mut l = review.iter().filter(|f| f.name == n);
        l.next().map(|f| f.value.clone())
    };
    let of = |n: &str| line(n).ok_or(SdkError::Internal);
    let payee = match line("payee") {
        Some(_) => None,
        None => {
            let n = |k: &str| of(k)?.parse::<u64>().map_err(|_| SdkError::Internal);
            Some(PayeeTerms {
                recipient: custody::id(&of("payee.recipient")?)?,
                kem_version: n("payee.kemVersion")?,
                kem_pk_hash: custody::id(&of("payee.kemPkHash")?)?,
                k: u32::try_from(n("payee.k")?).map_err(|_| SdkError::Internal)?,
                a_k: custody::id(&of("payee.aK")?)?,
            })
        }
    };
    Ok(DepositShown {
        amount: units(&of("denomination")?)?,
        fee: 0,
        auditor: false,
        payee,
        group_terms: line(GROUP_TERMS).is_some(),
        attesting: line(ATTESTING).map(|m| custody::id(&m)).transpose()?,
    })
}

/// The partial of the participant `key` of the group `key_data` on its deposit `p`, over the terms its review shows.
pub(crate) fn partial(
    sdk: &Arc<Sdk>,
    p: &Prepared,
    key: &dyn Signer,
    key_data: &[u8],
) -> Result<Vec<u8>, SdkError> {
    let chain = p.chain();
    let at = At::of(sdk, &chain, &hex(&p.t.contract))?;
    let by = DepositSigner::Group { key, key_data };
    match cosign_deposit_public(&domain_of(&at), &p.t.message, &shown_of(p)?, &by)? {
        DepositSignature::Partial(s) => Ok(s),
        _ => Err(SdkError::Internal),
    }
}

/// An `msig`'s deposit as each of its slots signs it: over the building member's attestation, never without.
#[cfg(feature = "account")]
pub(crate) struct Cosign {
    domain: PoolDomain,
    deposit: Value,
    shown: DepositShown,
    attestation: CustodyAttestation,
    /// the members' keys of the last read
    members: Vec<CustodyMember>,
}

#[cfg(feature = "account")]
impl Cosign {
    /// Of the prepared `p`, its attestation checked again over the `msig` a final block holds now.
    pub(crate) async fn of(sdk: &Sdk, p: &Prepared) -> Result<Cosign, SdkError> {
        let KeyRef::Msig { ua, .. } = p.signer() else {
            return Err(SdkError::Argument);
        };
        let ua = custody::id(&ua)?;
        let a = p.t.attestation.get();
        let a = a.ok_or(SdkError::CustodyAttestationRefused)?;
        let (chain_profile, chain_id, _) = evm(sdk, &p.chain())?;
        let mut c = Cosign {
            domain: PoolDomain {
                contract: p.t.contract,
                chain_id,
                chain_uid: custody::id(&chain_profile.chain_uid)?,
            },
            deposit: p.t.message.clone(),
            shown: shown_of(p)?,
            attestation: attestation_of(a)?,
            members: vec![],
        };
        let r = custody::read(sdk, &p.chain(), ua, None).await?;
        let now = |id: W, v: Option<u64>| {
            (id == ua && v.is_none()).then(|| (r.current.clone(), r.enabled, r.version))
        };
        let member = |(kind, id, key_data): &(u16, W, Vec<u8>)| CustodyMember {
            kind: *kind,
            id: *id,
            key_data: key_data.clone(),
        };
        c.members = r.members.iter().map(member).collect();
        c.checked(&ua, &r.first, &now)?;
        Ok(c)
    }

    /// The attestation holds for this deposit and the payee shown, over the `msig` as `first` and `current` give it.
    fn checked(&self, ua: &W, first: &[u8], current: &MsigAt<'_>) -> Result<(), SdkError> {
        let asked = CustodyAsked::Deposit {
            domain: &self.domain,
            deposit: &self.deposit,
            payee: self.shown.payee.as_ref(),
        };
        let a = &self.attestation;
        match custody_check(ua, first, current, &self.members, &asked, a) {
            Ok(CustodyVerdict::Verified { .. }) => Ok(()),
            _ => Err(SdkError::CustodyAttestationRefused),
        }
    }

    /// The `MemberSig` of `slot`, the `msig` by the latest `current`: one updated since the final block refuses too.
    pub(crate) fn sign_slot(
        &self,
        first: &[u8],
        current: &MsigAt<'_>,
        inner: &Inner<'_>,
        registry: Option<&scaas_ua::Domain>,
        slot: &Slot<'_>,
    ) -> Result<MemberSig, SdkError> {
        let ua = self.attestation.msig;
        self.checked(&ua, first, current)?;
        let by = DepositSigner::Msig {
            first,
            current,
            inner,
            slot,
            registry,
            attestation: &self.attestation,
            members: &self.members,
        };
        match cosign_deposit_public(&self.domain, &self.deposit, &self.shown, &by)? {
            DepositSignature::Member(m) => Ok(m),
            _ => Err(SdkError::Internal),
        }
    }
}

/// `v` without its null members: the facade takes an absent field, never a null one.
pub(super) fn strip(v: Value) -> Value {
    match v {
        Value::Object(o) => o
            .into_iter()
            .filter(|(_, x)| !x.is_null())
            .map(|(k, x)| (k, strip(x)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        v => v,
    }
}

async fn deposit_hidden(
    sdk: &Arc<Sdk>,
    r: ZetherAnonDepositHidden,
) -> Result<Arc<Prepared>, SdkError> {
    unsupported(r.second_auditor.as_ref())?;
    let own = own(r.own_account.as_ref(), r.relayer.is_some())?;
    linked(own, r.own_link.as_ref())?;
    let at = At::of(sdk, &r.chain, &r.token)?;
    let v = units(&r.amount)?;
    super::pool_srs::ready()?;
    let (_, key) = super::handle(sdk, &r.seed, r.account)?;
    let (y, ua) = (key.y(), key.ua());
    let (_, h) = spend(sdk, &r.seed, ua, at.chain_uid, at.token)?;
    // --- every read first (CLI-SDK-0010, BCF-0003): the same ones whatever the balance and whatever the proof answers ---
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), r.dummy)
        .await?;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    // OPL-0005: a debit of the account, held as one and before its words
    let held = super::hold::debit(sdk, &r.chain, (&at.token, "zether"), &ua, None).await?;
    let t = terms(sdk, &r.chain, at.token, &ua, final_block(&chain_profile)).await?;
    let words = read::zether(sdk, &r.chain, &r.token, Some(&y), ua, &[]).await?;
    let way = match own {
        Some(a) => Way::Own(a),
        None => {
            let doors = doors(&at, t.confidential_fee).await?;
            let relayer = r.relayer.as_ref().ok_or(SdkError::Argument)?;
            Way::Gateway(confirmed(doors, relayer)?)
        }
    };
    let signer = KeyRef::Ua {
        seed: r.seed.clone(),
        kind: ZETHER_KIND,
        account: r.account,
        index: 0,
    };
    let reads = Op::reads(sdk, &r.chain, "zether", &signer, None)
        .await?
        .held_by(held.over(words.block))
        .with_quote(sdk, &r.chain, &signer, at.token)
        .await?;
    // --- and nothing asked from here ---
    // CLI-SDK-0042: an entry no block takes is refused before the decryption and the proof
    let delivery = request.is_some() || r.dummy;
    let variants = PoolEntry::DepositHidden { delivery }.variants(&t.facts())?;
    let op = ("ZetherPoolDepositHidden", "zether");
    reads.fits(sdk, &r.chain, op, &signer, &Value::Null, &variants)?;
    let audited = auditor_on(words.auditor_mode, words.y_aud.as_deref(), r.auditor)?;
    let account = words.words;
    let (pool, sink) = (
        hex(&at.token),
        zether_prover::pool::h_pool_bytes(&at.chain_uid, &at.token),
    );
    let body = json!({
        "args": {"domain": at.domain(), "amount": v, "payee": request, "compact": t.compact, "hPool": hex(&sink),
            "auditor": audited.then(|| words.y_aud.as_deref().map(hex)).flatten(), "fee": way.fee(),
            "beneficiary": hex(&way.relayer()), "validUntilBlock": r.valid_until_block, "creator": t.creator,
            "dummy": r.dummy, "account": account},
        "shown": {"amount": v, "fee": way.fee(), "auditor": audited, "payee": r.confirmed, "groupTerms": false},
    });
    let mut review = shown(&t, r.confirmed.as_ref(), true, r.dummy);
    let line = |n: &str, v: &str, s| field(n, v, v, s);
    review.extend([
        line("request.amount", &r.amount, Source::Request),
        line("pool", &pool, Source::Derived),
        line("fee", &way.fee().to_string(), Source::Derived),
        line(
            "auditor",
            if audited { "include" } else { "omit" },
            Source::Derived,
        ),
    ]);
    review.extend(way.lines(
        "this account sends it: the chain shows it beside the depositor and this deposit for good",
    ));
    super::pool::room(sdk, &r.seed).await?;
    // the proof off the runtime's own threads
    let out = {
        let mut body = strip(body);
        let bits = (r.table_bits, r.bound_bits);
        sdk.heavy(move || {
            let account = body.pointer_mut("/args/account");
            with_balance(&key, account.ok_or(SdkError::Internal)?, bits)?;
            let body = json_bytes(&body)?;
            let handles = PoolHandles {
                zether: Some(&key),
                ..PoolHandles::default()
            };
            Ok(h.door("poolDepositHidden", &body, &handles))
        })
        .await?
    };
    finish(Built {
        at: &at,
        ua,
        seed: &r.seed,
        out: serde_json::from_str(&out?).map_err(|_| SdkError::Internal)?,
        terms: t,
        from: (t.deposit_count, t.spend_count),
        counter: None,
        value: v,
        delivery: request.is_some() || r.dummy,
        request,
        signer,
        kind: ZETHER_KIND,
        until: r.valid_until_block,
        review,
        reads,
        way: Some(way),
    })
}

/// Puts beside the account's `words` the balance they hold, searched for with the caller's bits, in the holder's own
/// sealed box: the debit takes no bits (zether-prover `state::debit`) and checks the box against the words.
fn with_balance(
    key: &ZetherKey,
    words: &mut Value,
    (table, bound): (Option<u32>, Option<u32>),
) -> Result<(), SdkError> {
    if table.is_none() && bound.is_none() {
        return Ok(());
    }
    let mut ask = words.clone();
    for (k, b) in [("tableBits", table), ("boundBits", bound)] {
        if let Some(b) = b {
            super::set(&mut ask, k, json!(b))?;
        }
    }
    let out = zeroize::Zeroizing::new(key.call("balance", &json_bytes(&ask)?)?);
    let out: Value = serde_json::from_str(&out).map_err(|_| SdkError::Internal)?;
    let of = |k: &str| words.get(k).and_then(Value::as_str);
    let name = of("ua").zip(of("token")).ok_or(SdkError::Internal)?;
    let entry = json!({"balance": super::at(&out, &["amount"])?, "accSeq": super::at(&out, &["state", "accSeq"])?});
    let mut all = serde_json::Map::new();
    all.insert(format!("{}:{}", name.0, name.1), entry);
    let sealed = key.seal_balance_cache(&json_bytes(&all)?)?;
    let sealed = serde_json::from_str(&sealed).map_err(|_| SdkError::Internal)?;
    super::set(words, "cacheBox", sealed)
}

/// The gateways a hidden deposit may go through as they announce themselves now, at the token's `fee`.
async fn doors(at: &At<'_>, fee: u64) -> Result<Vec<Door>, SdkError> {
    let e = Priced::DepositHidden {
        confidential_fee: fee,
    };
    relayers(at.sdk, at.chain, &at.token, e).await
}

/// The gateway `c` the person confirmed, of those that announce the entry now, `all`: its payee and its fee are the ones the proof
/// gets, field by field (`#door-fee-and-relayer`). `SubmitPathNone`: it is not among them; `Argument`: its payee or its fee is another,
/// nothing proved.
pub(super) fn confirmed(all: Vec<Door>, c: &ZetherAnonRelayer) -> Result<Door, SdkError> {
    let d = all.into_iter().find(|d| d.gateway == c.gateway);
    let d = d.ok_or(SdkError::SubmitPathNone)?;
    if hex(&d.relayer) != c.relayer.to_ascii_lowercase() || d.fee != units(&c.fee)? {
        return Err(SdkError::Argument);
    }
    Ok(d)
}

impl super::Confidential {
    /// The terms of `payee` for `token` on `chain`, for the person to confirm (ZAP-0075). An off-chain request asks no
    /// node. `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified`.
    pub async fn zether_anon_payee_terms(
        &self,
        chain: String,
        token: String,
        payee: AnonPayee,
    ) -> Result<AnonPayeeTerms, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &chain, &token)?;
                at.terms_of(&at.request(&payee).await?)
            })
            .await
    }

    /// The gateways a hidden deposit into `token`'s pool may go through, each with its payee and what it is paid there: the
    /// token's `confidentialFee`, nothing to a zero payee (CTR-ZTH-0005). `SubmitPathNone`: none.
    pub async fn zether_anon_relayers(
        &self,
        chain: String,
        token: String,
    ) -> Result<Vec<ZetherAnonRelayer>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &chain, &token)?;
                let (chain_profile, _, _) = evm(&sdk, &chain)?;
                let last = final_block(&chain_profile);
                let t = terms(&sdk, &chain, at.token, &[0; 32], last).await?;
                let e = Priced::DepositHidden {
                    confidential_fee: t.confidential_fee,
                };
                let all = relayers(&sdk, &chain, &at.token, e).await?;
                Ok(all
                    .into_iter()
                    .map(|d| ZetherAnonRelayer {
                        gateway: d.gateway,
                        relayer: hex(&d.relayer),
                        fee: d.fee.to_string(),
                    })
                    .collect())
            })
            .await
    }

    /// Prepares a public deposit (ZAP-0077): the review names what it reveals, the payee and the label; signed here, in
    /// memory, and released by `submit`. The deposit is found with its leaf index by the next `zether_anon_scan` after it
    /// landed. A group's deposit is prepared from what its builder's wallet made (`group`), unsigned: an `msig`'s over the
    /// builder's `attestation`, its slots signing by [`Op::member_sign`] or at `submit`; a `bls12381-multi` group's by
    /// [`Op::bls_multi_part`] and [`Op::submit_bls_multi`], its review saying that the builder is not verified.
    /// The payee's refusals ([`Self::zether_anon_payee_terms`]); `CustodyAttestationRefused`; `LeafMismatch`;
    /// `PreparedStale`: the group's counter moved past the build's; `KindUnavailable`: a MuSig2 or FROST group, for which the
    /// SDK has no signer; `Argument`: other terms than the confirmed ones, a dummy record beside a payee, a group's deposit
    /// without what its builder made, a signer this layer signs no deposit with. The user's own account sends it by its path alone:
    /// `Op::submit_linked` or `Op::submit_bls_multi_linked`, or `submit` where that account is the depositor.
    pub async fn zether_anon_deposit_public(
        &self,
        req: ZetherAnonDepositPublic,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, deposit_public(&sdk, req).await?).await })
            .await
    }

    /// Builds a group's public deposit on this member's wallet (ZAP-0053), for the group's members to sign: `req.key` the
    /// group's (`KeyRef::Msig`, `KeyRef::BlsMulti`), `req.group` and `req.attestation` absent. Nothing is signed or sent.
    /// What a payment needs later is sealed into this wallet's store first. Every signer, this one too, then prepares with
    /// [`Self::zether_anon_deposit_public`] over the same fields and this answer; on an `msig` this member attests it
    /// ([`Self::zether_anon_custody_attest`]) before that. `builder`: how this participant of a group-key UA calls itself, at
    /// most 64 printed characters. `ConfirmationMissing`, before any read, until the person was told (`told`) that this
    /// wallet's seed alone will hold and recover the note and alone withdraws a deposit for the group itself.
    /// `AnonTierRefused`: on a view key `from`; `KindUnavailable`: a MuSig2 or FROST group, for which the SDK has no signer;
    /// `Argument`: a single key, a `builder` on an `msig` or none on a group-key UA.
    pub async fn zether_anon_deposit_propose(
        &self,
        req: ZetherAnonDepositPublic,
        builder: Option<String>,
        told: bool,
        from: Option<Arc<super::pool_view::ZetherAnonViewKey>>,
    ) -> Result<ZetherAnonGroupDeposit, SdkError> {
        if from.is_some() {
            return Err(SdkError::AnonTierRefused);
        }
        if !told {
            return Err(SdkError::ConfirmationMissing);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { propose(&sdk, req, builder).await })
            .await
    }

    /// Prepares a hidden deposit (ZAP-0077): proved and signed here once every read is made; the reference string must be
    /// loaded (`PoolTranscript`). `Argument`: other terms than the confirmed ones, a gateway whose payee or fee is not the
    /// confirmed one, an auditor choice the token's mode refuses, a balance below the amount and the fee. With `own_account` it is built
    /// for that account once `own_link` names it (`ConfirmationMissing`: nothing read or proved), with no beneficiary and no fee, no
    /// gateway asked, and `submit` sends it from there alone. `SubmitPathNone`: no gateway takes it and no own account was chosen.
    pub async fn zether_anon_deposit_hidden(
        &self,
        req: ZetherAnonDepositHidden,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, deposit_hidden(&sdk, req).await?).await })
            .await
    }
}

#[cfg(test)]
#[path = "pool_deposit_tests.rs"]
pub(crate) mod tests;
