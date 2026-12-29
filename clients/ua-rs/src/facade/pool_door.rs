// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the two pool command doors read alike (zether-pool L3 Task 24, pqz-pool L3 Task 22): named fields with their
//! allow-lists, `0x` hex, counts before elements, and the inputs both families' signing calls take (an `msig`'s
//! structures and slot, a custody attestation, the two payment records). Each family's commands, handles and doors are
//! its own file's (`zether_pool/cmd.rs`, `pqz_pool/cmd.rs`). UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::json::{members_json, sig_json};
use crate::ua_portable::{Inner, MsigAt, PaymentRequestRecord};
use crate::wallet::{
    from_hex, to_hex, CheckedExclusion, CustodyAttestation, CustodyMember, DepositSignature, Error,
    KemVersionShown, NotOwnSeed, PaymentKemRecord, RecordCustody, RecordSigner, RequestShown,
    Result, Signer, Slot,
};
use crate::Domain;
use serde_json::{json, Map, Value};

type Word = [u8; 32];

/// The members of an `msig` a custody command names, and the structures and inner members a slot names.
pub(crate) const MEMBERS_MAX: usize = 256;

thread_local! {
    static COUNT_REFUSED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// How many lists on this thread a door refused by their count, before any element was read.
#[cfg(feature = "vectors")]
pub(crate) fn count_refusals() -> usize {
    COUNT_REFUSED.with(|n| n.get())
}

pub(crate) struct F<'a>(pub(crate) &'a Map<String, Value>);

pub(crate) fn of<'a>(v: &'a Value, list: &[&str]) -> Result<F<'a>> {
    let o = v.as_object().ok_or(Error::Argument)?;
    if !o.keys().all(|k| list.contains(&k.as_str())) {
        return Err(Error::Argument);
    }
    Ok(F(o))
}

pub(crate) fn hexv(v: &Value) -> Result<Vec<u8>> {
    from_hex(v.as_str().ok_or(Error::Argument)?).ok_or(Error::Argument)
}

pub(crate) fn arrv<const N: usize>(v: &Value) -> Result<[u8; N]> {
    hexv(v)?.try_into().map_err(|_| Error::Argument)
}

/// A `u64`: a JSON number, or its decimal digits as a string (the rows' form, exact past 2^53).
pub(crate) fn u64v(v: &Value) -> Result<u64> {
    match v {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(|_| Error::Argument)
        }
        _ => v.as_u64().ok_or(Error::Argument),
    }
}

pub(crate) fn listv(v: &Value, max: usize) -> Result<&Vec<Value>> {
    let a = v.as_array().ok_or(Error::Argument)?;
    if a.len() > max {
        COUNT_REFUSED.with(|n| n.set(n.get() + 1));
        return Err(Error::Argument);
    }
    Ok(a)
}

impl<'a> F<'a> {
    pub(crate) fn v(&self, k: &str) -> Result<&'a Value> {
        self.0.get(k).ok_or(Error::Argument)
    }
    /// `None` for an absent field or `null`.
    pub(crate) fn opt(&self, k: &str) -> Option<&'a Value> {
        self.0.get(k).filter(|v| !v.is_null())
    }
    pub(crate) fn hex(&self, k: &str) -> Result<Vec<u8>> {
        hexv(self.v(k)?)
    }
    pub(crate) fn arr<const N: usize>(&self, k: &str) -> Result<[u8; N]> {
        arrv(self.v(k)?)
    }
    pub(crate) fn word(&self, k: &str) -> Result<Word> {
        self.arr::<32>(k)
    }
    pub(crate) fn u64(&self, k: &str) -> Result<u64> {
        u64v(self.v(k)?)
    }
    pub(crate) fn u32(&self, k: &str) -> Result<u32> {
        u32::try_from(self.u64(k)?).map_err(|_| Error::Argument)
    }
    pub(crate) fn u16(&self, k: &str) -> Result<u16> {
        u16::try_from(self.u64(k)?).map_err(|_| Error::Argument)
    }
    pub(crate) fn u8(&self, k: &str) -> Result<u8> {
        u8::try_from(self.u64(k)?).map_err(|_| Error::Argument)
    }
    pub(crate) fn bool(&self, k: &str) -> Result<bool> {
        self.v(k)?.as_bool().ok_or(Error::Argument)
    }
    /// `false` for an absent field or `null`.
    #[cfg(feature = "zether")]
    pub(crate) fn opt_bool(&self, k: &str) -> Result<bool> {
        self.opt(k)
            .map_or(Ok(false), |v| v.as_bool().ok_or(Error::Argument))
    }
    pub(crate) fn list(&self, k: &str, max: usize) -> Result<&'a Vec<Value>> {
        listv(self.v(k)?, max)
    }
    pub(crate) fn obj(&self, k: &str, list: &[&str]) -> Result<F<'a>> {
        of(self.v(k)?, list)
    }
    pub(crate) fn words(&self, k: &str, max: usize) -> Result<Vec<Word>> {
        self.list(k, max)?.iter().map(arrv::<32>).collect()
    }
    pub(crate) fn u64s(&self, k: &str, max: usize) -> Result<Vec<u64>> {
        self.list(k, max)?.iter().map(u64v).collect()
    }
    #[cfg(feature = "zether")]
    pub(crate) fn strings(&self, k: &str, max: usize) -> Result<Vec<String>> {
        self.list(k, max)?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or(Error::Argument))
            .collect()
    }
}

pub(crate) fn hx(b: &[u8]) -> Value {
    to_hex(b).into()
}

pub(crate) fn registry_domain(v: &Value) -> Result<Domain> {
    let f = of(v, &["generation", "chainId", "registry", "chainUid"])?;
    Ok(Domain {
        generation: f.u32("generation")?,
        chain_id: f.u64("chainId")?,
        registry: f.arr("registry")?,
        chain_uid: f.word("chainUid")?,
    })
}

pub(crate) fn kem_record(v: &Value) -> Result<PaymentKemRecord> {
    let f = of(v, &["ua", "family", "version", "kemPk", "kemPkHash"])?;
    Ok(PaymentKemRecord {
        ua: f.word("ua")?,
        family: f.u8("family")?,
        version: f.u64("version")?,
        kem_pk: f.hex("kemPk")?,
        kem_pk_hash: f.word("kemPkHash")?,
    })
}

pub(crate) fn request_record(v: &Value) -> Result<PaymentRequestRecord> {
    let f = of(
        v,
        &[
            "ua",
            "family",
            "chainUid",
            "token",
            "seq",
            "kemVersion",
            "kemPkHash",
            "k",
            "aK",
        ],
    )?;
    Ok(PaymentRequestRecord {
        ua: f.word("ua")?,
        family: f.u8("family")?,
        chain_uid: f.word("chainUid")?,
        token: f.arr("token")?,
        seq: f.u32("seq")?,
        kem_version: f.u64("kemVersion")?,
        kem_pk_hash: f.word("kemPkHash")?,
        k: f.u32("k")?,
        a_k: f.hex("aK")?,
    })
}

pub(crate) fn request_shown(v: &Value) -> Result<RequestShown> {
    let f = of(
        v,
        &[
            "chainUid",
            "token",
            "version",
            "k",
            "kemPkHash",
            "zeroLimit",
            "notOwnSeed",
        ],
    )?;
    // absent: the address is the signing wallet's own; "differs" / "noSeed": the statement shown (owner ruling 2026-12-23)
    let not_own_seed = match f.opt("notOwnSeed").map(|v| v.as_str()) {
        None => None,
        Some(Some("differs")) => Some(NotOwnSeed::Differs),
        Some(Some("noSeed")) => Some(NotOwnSeed::NoSeed),
        _ => return Err(Error::Argument),
    };
    Ok(RequestShown {
        chain_uid: f.word("chainUid")?,
        token: f.arr("token")?,
        version: f.u64("version")?,
        k: f.u32("k")?,
        kem_pk_hash: f.word("kemPkHash")?,
        zero_limit: f.bool("zeroLimit")?,
        not_own_seed,
    })
}

pub(crate) fn kem_shown(v: &Value) -> Result<KemVersionShown> {
    let f = of(v, &["family", "version", "kemPkHash", "custodyTerms"])?;
    Ok(KemVersionShown {
        family: f.u8("family")?,
        version: f.u64("version")?,
        kem_pk_hash: f.word("kemPkHash")?,
        custody_terms: f.bool("custodyTerms")?,
    })
}

pub(crate) fn custody_member(v: &Value) -> Result<CustodyMember> {
    let f = of(v, &["kind", "id", "keyData"])?;
    Ok(CustodyMember {
        kind: f.u16("kind")?,
        id: f.word("id")?,
        key_data: f.hex("keyData")?,
    })
}

pub(crate) fn attestation(v: &Value) -> Result<CustodyAttestation> {
    let f = of(v, &["msig", "member", "role", "recordDigest", "signature"])?;
    Ok(CustodyAttestation {
        msig: f.word("msig")?,
        member: f.word("member")?,
        role: f.u8("role")?,
        record_digest: f.word("recordDigest")?,
        signature: f.hex("signature")?,
    })
}

pub(crate) fn attestation_json(a: &CustodyAttestation) -> Value {
    json!({"msig": hx(&a.msig), "member": hx(&a.member), "role": a.role,
        "recordDigest": hx(&a.record_digest), "signature": hx(&a.signature)})
}

pub(crate) fn signer<'a>(h: &[&'a dyn Signer], v: &Value) -> Result<&'a dyn Signer> {
    let i = usize::try_from(u64v(v)?).map_err(|_| Error::Argument)?;
    h.get(i).copied().ok_or(Error::Argument)
}

/// An `msig`'s public structures as `msig_slot_sig_current` reads them: `structures` ([`structures`]), `inner` `[{id, keyData}]`, the slot `{index, signer}` or `{index, members: [{index,
/// signer}]}` (the signers by position in the call's signers).
/// One structure: the id, its version (`None`: the current one), key data, `enabled` word, version tag.
pub(crate) type Structure = (Word, Option<u64>, Vec<u8>, Word, u64);

pub(crate) struct Msig<'a> {
    pub(crate) first: Vec<u8>,
    pub(crate) structures: Vec<Structure>,
    pub(crate) inner: Vec<(Word, Vec<u8>)>,
    pub(crate) slot: Slot<'a>,
}

/// `structures` `[{id, version, keyData, enabled, tag}]`, [`MsigAt`]'s answers (CTR-UA-0074): `version` null is the
/// `msig`'s current structure, `tag` its version (0 or none listed: never updated, the first with every slot); a number
/// is that version's. Re-review RR1-4: an `msig` with a numbered structure and no current one, or two structures of one
/// `(id, version)`, is `Argument` (never read as "not updated").
pub(crate) fn structures(f: &F<'_>) -> Result<Vec<Structure>> {
    let ss: Vec<Structure> = f
        .list("structures", MEMBERS_MAX)?
        .iter()
        .map(|s| {
            let s = of(s, &["id", "version", "keyData", "enabled", "tag"])?;
            Ok((
                s.word("id")?,
                s.opt("version").map(u64v).transpose()?,
                s.hex("keyData")?,
                s.word("enabled")?,
                s.u64("tag")?,
            ))
        })
        .collect::<Result<_>>()?;
    // ponytail: O(n²) over at most MEMBERS_MAX entries
    for (i, s) in ss.iter().enumerate() {
        if ss.iter().take(i).any(|t| (t.0, t.1) == (s.0, s.1))
            || (s.1.is_some() && !ss.iter().any(|t| t.0 == s.0 && t.1.is_none()))
        {
            return Err(Error::Argument);
        }
    }
    Ok(ss)
}

/// The [`MsigAt`] read of `structures`: the structure of `(id, version)`, its `enabled` word and version tag.
pub(crate) fn at_of(
    structures: &[Structure],
) -> impl Fn(Word, Option<u64>) -> Option<(Vec<u8>, Word, u64)> + '_ {
    |id, v| {
        structures
            .iter()
            .find(|s| s.0 == id && s.1 == v)
            .map(|s| (s.2.clone(), s.3, s.4))
    }
}

pub(crate) fn msig<'a>(h: &[&'a dyn Signer], f: &F<'_>) -> Result<Msig<'a>> {
    let structures = structures(f)?;
    let inner = f
        .list("inner", MEMBERS_MAX)?
        .iter()
        .map(|s| {
            let s = of(s, &["id", "keyData"])?;
            Ok((s.word("id")?, s.hex("keyData")?))
        })
        .collect::<Result<_>>()?;
    let s = f.obj("slot", &["index", "signer", "members"])?;
    let slot = match s.opt("members") {
        None => Slot::Member {
            index: s.u16("index")?,
            key: signer(h, s.v("signer")?)?,
        },
        Some(m) => Slot::Msig {
            index: s.u16("index")?,
            members: listv(m, MEMBERS_MAX)?
                .iter()
                .map(|x| {
                    let x = of(x, &["index", "signer"])?;
                    Ok((x.u16("index")?, signer(h, x.v("signer")?)?))
                })
                .collect::<Result<_>>()?,
        },
    };
    Ok(Msig {
        first: f.hex("first")?,
        structures,
        inner,
        slot,
    })
}

impl Msig<'_> {
    pub(crate) fn at(&self) -> impl Fn(Word, Option<u64>) -> Option<(Vec<u8>, Word, u64)> + '_ {
        at_of(&self.structures)
    }
    pub(crate) fn inner(&self) -> impl Fn(Word) -> Option<Vec<u8>> + '_ {
        |id| self.inner.iter().find(|s| s.0 == id).map(|s| s.1.clone())
    }
}

/// `poolSignExclude`'s signature of `x`: without `by`, signer 0's `UASig`; with `by` = `{msig: {first, structures, inner, slot,
/// registry}}`, that slot's `{member}` (CTR-GOV-0038). `Argument`, nothing signed: a `registry` of another chain than the
/// exclusion's (a native member signs in that domain).
pub(crate) fn sign_exclusion(
    h: &[&dyn Signer],
    by: Option<&Value>,
    x: &CheckedExclusion,
    chain_uid: &Word,
) -> Result<Value> {
    let Some(by) = by else {
        return Ok(sig_json(&x.sign(*h.first().ok_or(Error::Argument)?)?));
    };
    let m = of(by, &["msig"])?.obj(
        "msig",
        &["first", "structures", "inner", "slot", "registry"],
    )?;
    let ms = msig(h, &m)?;
    let registry = m.opt("registry").map(registry_domain).transpose()?;
    if registry.as_ref().is_some_and(|r| r.chain_uid != *chain_uid) {
        return Err(Error::Argument);
    }
    let s = x.sign_slot(
        &ms.first,
        &ms.at(),
        &ms.inner(),
        registry.as_ref(),
        &ms.slot,
    )?;
    Ok(deposit_sig_json(&DepositSignature::Member(s)))
}

/// `custody` of a KEM version. A published request's adds `kept` (null: none kept), and the PQZ pool's `readsAgreed`: each
/// family's door names its own list.
pub(crate) const KEM_CUSTODY: &[&str] = &["attestation", "members", "member"];

/// The attestation an `msig` member signs a payment record over ([`RecordCustody`]) with the `msig`'s structures: `custody` of the
/// fields `list`.
fn with_record_custody<T>(
    v: &Value,
    list: &[&str],
    first: &[u8],
    current: &MsigAt<'_>,
    f: impl FnOnce(RecordCustody<'_>) -> Result<T>,
) -> Result<T> {
    let c = of(v, list)?;
    let members = c
        .list("members", MEMBERS_MAX)?
        .iter()
        .map(custody_member)
        .collect::<Result<Vec<_>>>()?;
    let kept = c.opt("kept").map(attestation).transpose()?;
    f(RecordCustody {
        first,
        current,
        members: &members,
        attestation: &attestation(c.v("attestation")?)?,
        member: c.word("member")?,
        kept: kept.as_ref(),
        reads_agreed: list.contains(&"readsAgreed") && c.bool("readsAgreed")?,
    })
}

/// `msig` of `poolCosignPaymentRequest`: `{first, structures, custody}`, `custody` of the fields `list`.
pub(crate) fn with_request_custody<T>(
    v: &Value,
    list: &[&str],
    f: impl FnOnce(&RecordCustody<'_>) -> Result<T>,
) -> Result<T> {
    let m = of(v, &["first", "structures", "custody"])?;
    let (first, ss) = (m.hex("first")?, structures(&m)?);
    let at = at_of(&ss);
    with_record_custody(m.v("custody")?, list, &first, &at, |c| f(&c))
}

/// `by` of a payment record: `{group: {signer, keyData}}` or `{msig: {first, structures, inner, slot, custody}}`, `custody` of
/// the fields `list`.
pub(crate) fn with_record_signer<T>(
    h: &[&dyn Signer],
    v: &Value,
    list: &[&str],
    f: impl FnOnce(&RecordSigner<'_>) -> Result<T>,
) -> Result<T> {
    let b = of(v, &["group", "msig"])?;
    if b.0.len() != 1 {
        return Err(Error::Argument);
    }
    if let Some(g) = b.opt("group") {
        let g = of(g, &["signer", "keyData"])?;
        let key_data = g.hex("keyData")?;
        return f(&RecordSigner::Group {
            key: signer(h, g.v("signer")?)?,
            key_data: &key_data,
        });
    }
    let m = b.obj("msig", &["first", "structures", "inner", "slot", "custody"])?;
    let ms = msig(h, &m)?;
    let (at, inner) = (ms.at(), ms.inner());
    with_record_custody(m.v("custody")?, list, &ms.first, &at, |custody| {
        f(&RecordSigner::Msig {
            custody,
            inner: &inner as &Inner,
            slot: &ms.slot,
        })
    })
}

pub(crate) fn deposit_sig_json(s: &DepositSignature) -> Value {
    match s {
        DepositSignature::Ua(u) => json!({"ua": sig_json(u)}),
        DepositSignature::Partial(p) => json!({"partial": hx(p)}),
        DepositSignature::Member(m) => {
            json!({"member": members_json(core::slice::from_ref(m)).get(0).cloned()})
        }
    }
}
