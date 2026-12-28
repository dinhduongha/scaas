// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQP-0115's wire forms (pqz-pool L3 Task 5; clientkeys `src/pqz-pool.js` `poolRequestForm` / `poolResendForm`, rows
//! `smartcontracts/vectors/pqz-pool/<set>/requests.json`): a payment request, its payout-key bundle and the off-chain
//! resend come from another party, so each is read from named fields, every field and no other, each a `0x` hex string of
//! its fixed length; the lengths of all of them, the bundle's too, are checked on the strings before any field is decoded
//! (`Argument`). Then the form's rules, each `Argument`: family 2; `k ≥ 1` (0 is the unversioned self address `d_0`, never
//! a request's, refused before any derivation; `2^32 − 1` taken); every word of `a_k` `< q` of the build's set; a bundle
//! only on a request offering a hidden PQZ-account payout, never on a published one (ZAP-0054: note-only); its `scope` 1
//! `registry` (no opening field), 2 `offchain-shared` or 3 `offchain-token` (`openKemHash` always, zero exactly when
//! `openKem` is absent); `pqzKey` the build's PQZ key length. The payer's checks against a held key or the registry
//! (`KemHashMismatch`, the bundle's hashes, chain and token) are Task 6's ([`super::request`]). A build without a pool (`n2816-kmax65536`)
//! answers `PqzSetMismatch` (controller call 8). Zether ≠ PQZ: the Zether forms' shape (ZAP-0076), not their code. Public
//! data only. UNAUDITED.
use super::derive::q_of;
use crate::wallet::{from_hex, Error, Result};
use pqz_ffi::pool::hash::PoolSet;
use serde_json::{json, Map, Value};

/// A canonical family-2 KEM public key (`0x01 ‖ ek ‖ x25519`, controller call 64); an opening key has the same form.
pub(super) const KEM_PK: usize = 1_601;
const REQUEST: [(&str, usize); 9] = [
    ("recipient", 32),
    ("family", 1),
    ("kemVersion", 8),
    ("kemPkHash", 32),
    ("chainUid", 32),
    ("token", 20),
    ("k", 4),
    ("aK", 64),
    ("kemPk", KEM_PK),
];
const BUNDLE: [(&str, usize); 4] = [
    ("scope", 1),
    ("version", 8),
    ("pqzKey", pqz_ffi::pqzl::PK_BYTES),
    ("pqzKeyHash", 32),
];
const OPENING: [(&str, usize); 2] = [("openKem", KEM_PK), ("openKemHash", 32)];
const RESEND: [(&str, usize); 7] = [
    ("chainUid", 32),
    ("token", 20),
    ("depositNo", 8),
    ("leafIndex", 4),
    ("kemVersion", 8),
    ("kemCt", 1_600),
    ("sealedNote", 133),
];

thread_local! {
    static DECODES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many wire fields this thread decoded (a length refusal comes before any).
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_wire_decodes() -> usize {
    DECODES.with(|n| n.get())
}

/// The build's pool set: `PqzSetMismatch` in a build without one.
pub(super) fn pool_set() -> Result<PoolSet> {
    PoolSet::from_name(pqz_ffi::stmt::SET).ok_or(Error::PqzSetMismatch)
}

/// `f`'s named fields: every name in `form`, `optional` or `nested`; every name of `form` present; each field a string
/// `0x` + twice its length in digits. Nothing decoded.
pub(super) fn lengths<'a>(
    f: &'a Value,
    form: &[(&str, usize)],
    optional: &[(&str, usize)],
    nested: Option<&str>,
) -> Result<&'a Map<String, Value>> {
    let o = f.as_object().ok_or(Error::Argument)?;
    let known = |k: &str| form.iter().chain(optional).any(|(n, _)| *n == k);
    if o.keys().any(|k| Some(k.as_str()) != nested && !known(k)) {
        return Err(Error::Argument);
    }
    for (name, len) in form.iter().chain(optional) {
        match o.get(*name) {
            None if optional.iter().any(|(n, _)| n == name) => {}
            None => return Err(Error::Argument),
            Some(v) => {
                let s = v.as_str().ok_or(Error::Argument)?;
                if s.len() != 2 + 2 * len || !s.starts_with("0x") {
                    return Err(Error::Argument);
                }
            }
        }
    }
    Ok(o)
}

/// A field whose length was checked, decoded (counted).
pub(super) fn field(o: &Map<String, Value>, name: &str) -> Result<Vec<u8>> {
    DECODES.with(|n| n.set(n.get() + 1));
    from_hex(o[name].as_str().ok_or(Error::Argument)?).ok_or(Error::Argument)
}

pub(super) fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().expect("its checked length")
}

/// Where a payment request was read: handed off-chain by the payee (it may offer a hidden PQZ-account payout, with its
/// bundle), or built by the payer from a published request's words (ZAP-0054: note-only, no bundle).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolRequestOrigin {
    OffChain,
    Published,
}

/// A request's payout-key bundle (PQP-0092) as read: its form only, not yet checked against a record (Task 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolBundle {
    pub(crate) scope: u8,
    pub(crate) version: u64,
    pub(crate) pqz_key: Vec<u8>,
    pub(crate) pqz_key_hash: [u8; 32],
    pub(crate) open_kem: Option<Vec<u8>>,
    pub(crate) open_kem_hash: Option<[u8; 32]>,
}

impl PqzPoolBundle {
    /// 1 `registry`, 2 `offchain-shared`, 3 `offchain-token`.
    pub fn scope(&self) -> u8 {
        self.scope
    }
    pub fn version(&self) -> u64 {
        self.version
    }
}

/// A payment request whose form passed (only [`PqzPoolRequest::read`] makes one):
/// ```compile_fail,E0451
/// let _ = scaas_ua::facade::pqz_pool::PqzPoolRequest {
///     recipient: [0; 32], kem_version: 1, kem_pk_hash: [0; 32], chain_uid: [0; 32], token: [0; 20], k: 1,
///     a_k: [0; 8], kem_pk: vec![], bundle: None,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolRequest {
    pub(crate) recipient: [u8; 32],
    pub(crate) kem_version: u64,
    pub(crate) kem_pk_hash: [u8; 32],
    pub(crate) chain_uid: [u8; 32],
    pub(crate) token: [u8; 20],
    pub(crate) k: u32,
    pub(crate) a_k: [u64; 8],
    pub(crate) kem_pk: Vec<u8>,
    pub(crate) bundle: Option<PqzPoolBundle>,
}

impl PqzPoolRequest {
    /// A request's named fields read as `origin` says: every length first, then the form's rules (module doc).
    pub fn read(f: &Value, origin: PqzPoolRequestOrigin) -> Result<Self> {
        let q = q_of(pool_set()?);
        let o = lengths(f, &REQUEST, &[], Some("bundle"))?;
        let b = match o.get("bundle") {
            None => None,
            Some(_) if origin == PqzPoolRequestOrigin::Published => return Err(Error::Argument),
            Some(b) => Some(lengths(b, &BUNDLE, &OPENING, None)?),
        };
        let [recipient, family, v, h, c, t, k, a, pk] = REQUEST.map(|(n, _)| field(o, n));
        let k = u32::from_be_bytes(arr(&k?));
        let a = a?;
        let a_k: [u64; 8] = core::array::from_fn(|i| u64::from_be_bytes(arr(&a[8 * i..8 * i + 8])));
        if family? != [2] || k == 0 || a_k.iter().any(|w| *w >= q) {
            return Err(Error::Argument);
        }
        let bundle = b.map(bundle).transpose()?;
        Ok(PqzPoolRequest {
            recipient: arr(&recipient?),
            kem_version: u64::from_be_bytes(arr(&v?)),
            kem_pk_hash: arr(&h?),
            chain_uid: arr(&c?),
            token: arr(&t?),
            k,
            a_k,
            kem_pk: pk?,
            bundle,
        })
    }
    pub fn kem_version(&self) -> u64 {
        self.kem_version
    }
    pub fn k(&self) -> u32 {
        self.k
    }
    pub fn a_k(&self) -> [u64; 8] {
        self.a_k
    }
    pub fn bundle(&self) -> Option<&PqzPoolBundle> {
        self.bundle.as_ref()
    }
}

/// A payout-key bundle alone, in the request's `bundle` form (the issuer's own, Task 6): every length first, then its
/// scope's opening fields (`Argument`).
pub(super) fn read_bundle(f: &Value) -> Result<PqzPoolBundle> {
    pool_set()?;
    bundle(lengths(f, &BUNDLE, &OPENING, None)?)
}

/// The bundle's fields (lengths checked), then its scope's opening fields.
fn bundle(o: &Map<String, Value>) -> Result<PqzPoolBundle> {
    let [s, v, key, kh] = BUNDLE.map(|(n, _)| field(o, n));
    let open_kem = o
        .contains_key("openKem")
        .then(|| field(o, "openKem"))
        .transpose()?;
    let open_kem_hash = o
        .contains_key("openKemHash")
        .then(|| field(o, "openKemHash").map(|h| arr::<32>(&h)))
        .transpose()?;
    let scope = s?[0];
    // scope 2 (`offchain-shared`) always carries the opening key (`UARegistryAuxLib`: its class takes it), scope 3 as its
    // token's `pqzOpening` says, which the payer's check holds it to (Codex P2-3)
    let opening_ok = match (scope, &open_kem_hash) {
        (1, None) => open_kem.is_none(),
        (2, Some(h)) => open_kem.is_some() && *h != [0; 32],
        (3, Some(h)) => open_kem.is_some() == (*h != [0; 32]),
        _ => false,
    };
    if !opening_ok {
        return Err(Error::Argument);
    }
    Ok(PqzPoolBundle {
        scope,
        version: u64::from_be_bytes(arr(&v?)),
        pqz_key: key?,
        pqz_key_hash: arr(&kh?),
        open_kem,
        open_kem_hash,
    })
}

/// A resend whose form passed (PQP-0039): its position, the request's KEM version and the delivery's two sealed fields.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolResend {
    pub(crate) chain_uid: [u8; 32],
    pub(crate) token: [u8; 20],
    pub(crate) deposit_no: u64,
    pub(crate) leaf_index: u32,
    pub(crate) kem_version: u64,
    pub(crate) kem_ct: Vec<u8>,
    pub(crate) sealed_note: Vec<u8>,
}

name_alone!(PqzPoolResend);

impl PqzPoolResend {
    /// A resend's named fields, by length, then its integers (`depositNo = 2^64 − 1` and `leafIndex = 2^32 − 1` are the
    /// delivery record's sentinels, values like any other).
    pub fn read(f: &Value) -> Result<Self> {
        pool_set()?;
        let o = lengths(f, &RESEND, &[], None)?;
        let [c, t, d, i, v, ct, note] = RESEND.map(|(n, _)| field(o, n));
        Ok(PqzPoolResend {
            chain_uid: arr(&c?),
            token: arr(&t?),
            deposit_no: u64::from_be_bytes(arr(&d?)),
            leaf_index: u32::from_be_bytes(arr(&i?)),
            kem_version: u64::from_be_bytes(arr(&v?)),
            kem_ct: ct?,
            sealed_note: note?,
        })
    }
    /// Its named fields: what [`PqzPoolResend::read`] reads.
    pub fn fields(&self) -> Value {
        let to_hex = crate::wallet::to_hex;
        json!({"chainUid": to_hex(&self.chain_uid), "token": to_hex(&self.token),
            "depositNo": to_hex(&self.deposit_no.to_be_bytes()), "leafIndex": to_hex(&self.leaf_index.to_be_bytes()),
            "kemVersion": to_hex(&self.kem_version.to_be_bytes()), "kemCt": to_hex(&self.kem_ct),
            "sealedNote": to_hex(&self.sealed_note)})
    }
    pub fn deposit_no(&self) -> u64 {
        self.deposit_no
    }
    pub fn leaf_index(&self) -> u32 {
        self.leaf_index
    }
    pub fn kem_version(&self) -> u64 {
        self.kem_version
    }
}
