// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0076's wire forms and the payer's checks (ZAP-0055's payer refusal): a payment request and a resend arrive as
//! named fields, every field and no other, each a `0x` hex string of its fixed length; the lengths of all of them are
//! checked on the strings before any field is decoded (`Argument`). Then, for a request paid into `(chainUid, token)`:
//! family 1, `a_k < r`, `keccak256(kemPk) = kemPkHash` (`KemHashMismatch`), the request's chain word and token those of
//! the pool paid (`AnonRequestForeign`). Public data only. UNAUDITED.
use super::tree::Word;
use crate::wallet::{from_hex, Error, Result};
use serde_json::Value;

/// A family-1 payment KEM public key (ML-KEM-1024 ‖ X25519, with its scheme byte), a KEM ciphertext, a sealed note.
pub const KEM_PK: usize = 1_601;
pub const KEM_CT: usize = 1_600;
pub const SEALED_NOTE: usize = 93;

const REQUEST: [(&str, usize); 9] = [
    ("chainUid", 32),
    ("token", 20),
    ("recipient", 32),
    ("family", 1),
    ("kemVersion", 8),
    ("kemPkHash", 32),
    ("kemPk", KEM_PK),
    ("k", 4),
    ("aK", 32),
];
const RESEND: [(&str, usize); 6] = [
    ("chainUid", 32),
    ("token", 20),
    ("leafIndex", 8),
    ("kemVersion", 8),
    ("kemCt", KEM_CT),
    ("sealedNote", SEALED_NOTE),
];
/// The BLS12-381 group order `r`, big-endian.
const R: Word = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

thread_local! {
    static DECODES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many wire fields this thread decoded (a length refusal comes before any).
#[cfg(feature = "vectors")]
pub fn vectors_decodes() -> usize {
    DECODES.with(|n| n.get())
}

/// The form's fields of `f` in order: every name and no other, each string `0x` + twice its length in digits, all
/// checked before the first decode.
fn fields<const N: usize>(form: &[(&str, usize); N], f: &Value) -> Result<[Vec<u8>; N]> {
    let o = f.as_object().ok_or(Error::Argument)?;
    if o.len() != N {
        return Err(Error::Argument);
    }
    let mut s = [""; N];
    for (i, (name, len)) in form.iter().enumerate() {
        s[i] = o
            .get(*name)
            .and_then(Value::as_str)
            .ok_or(Error::Argument)?;
        if s[i].len() != 2 + 2 * len || !s[i].starts_with("0x") {
            return Err(Error::Argument);
        }
    }
    let mut out: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
    for i in 0..N {
        DECODES.with(|n| n.set(n.get() + 1));
        out[i] = from_hex(s[i]).ok_or(Error::Argument)?;
    }
    Ok(out)
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().expect("its fixed length")
}

/// A payment request that passed the payer's checks for the pool it pays (only [`request_check`] makes one: a seal
/// takes no request built otherwise, Task 10):
/// ```compile_fail,E0451
/// let _ = scaas_ua::facade::zether_pool::wire::PaymentRequest {
///     chain_uid: [0; 32], token: [0; 20], recipient: [0; 32], kem_version: 1, kem_pk_hash: [0; 32],
///     kem_pk: vec![], k: 1, a_k: [0; 32],
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRequest {
    pub(crate) chain_uid: Word,
    pub(crate) token: [u8; 20],
    pub(crate) recipient: Word,
    pub(crate) kem_version: u64,
    pub(crate) kem_pk_hash: Word,
    pub(crate) kem_pk: Vec<u8>,
    pub(crate) k: u32,
    pub(crate) a_k: Word,
}

impl PaymentRequest {
    pub fn recipient(&self) -> Word {
        self.recipient
    }
    pub fn kem_version(&self) -> u64 {
        self.kem_version
    }
    pub fn kem_pk_hash(&self) -> Word {
        self.kem_pk_hash
    }
    pub fn k(&self) -> u32 {
        self.k
    }
    pub fn a_k(&self) -> Word {
        self.a_k
    }
}

/// The payer's checks of a request's named fields for paying `(chain_uid, token)`: `Argument` for a family other than
/// 1, an `a_k ≥ r` or `k = 0` (review F-4, ZAP-0053: a receiving address has `k ≥ 1`, and the payee's open refuses a
/// delivered `k = 0`).
pub fn request_check(f: &Value, chain_uid: &Word, token: &[u8; 20]) -> Result<PaymentRequest> {
    let [c, t, recipient, family, v, h, pk, k, a] = fields(&REQUEST, f)?;
    if family[0] != 1 || arr::<32>(&a) >= R || k == [0; 4] {
        return Err(Error::Argument);
    }
    if crate::keccak256(&pk) != arr::<32>(&h) {
        return Err(Error::KemHashMismatch);
    }
    if arr::<32>(&c) != *chain_uid || arr::<20>(&t) != *token {
        return Err(Error::AnonRequestForeign);
    }
    Ok(PaymentRequest {
        chain_uid: arr(&c),
        token: arr(&t),
        recipient: arr(&recipient),
        kem_version: u64::from_be_bytes(arr(&v)),
        kem_pk_hash: arr(&h),
        kem_pk: pk,
        k: u32::from_be_bytes(arr(&k)),
        a_k: arr(&a),
    })
}

/// A resend's fields (ZAP-0055): its position, the KEM version and the delivery's two sealed fields.
#[derive(Clone, PartialEq, Eq)]
pub struct Resend {
    pub(crate) chain_uid: Word,
    pub(crate) token: [u8; 20],
    pub(crate) leaf_index: u64,
    pub(crate) kem_version: u64,
    pub(crate) kem_ct: Vec<u8>,
    pub(crate) sealed_note: Vec<u8>,
}

name_alone!(Resend);

impl Resend {
    pub fn leaf_index(&self) -> u64 {
        self.leaf_index
    }
    pub fn kem_version(&self) -> u64 {
        self.kem_version
    }
}

/// A resend's named fields, by length, then its integers.
pub fn resend_check(f: &Value) -> Result<Resend> {
    let [c, t, i, v, ct, note] = fields(&RESEND, f)?;
    Ok(Resend {
        chain_uid: arr(&c),
        token: arr(&t),
        leaf_index: u64::from_be_bytes(arr(&i)),
        kem_version: u64::from_be_bytes(arr(&v)),
        kem_ct: ct,
        sealed_note: note,
    })
}
