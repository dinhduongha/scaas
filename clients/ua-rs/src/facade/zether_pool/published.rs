// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0076's published request (ZAP-0054's payer rule; controller calls 79, 93, 94, 102 and 105): the request form
//! built from the registry's storage words at the pinned layout (`UAStore.Layout` at slot 0, `UAStoreLayout.t.sol`)
//! and the code of the `SSTORE2` pointers they name, as `registrationOf`, `msigStateOf` / `msigAt`, `paymentKemAt(ua, 1,
//! v)` and `paymentRequests(ua, 1, token, seq, 1)` read them. Both stored signatures are verified by the portable record
//! checks ([`check_payment_kem_record_current`], [`check_payment_request_record`], both over `check_portable_current`,
//! CTR-UA-0074's reader rule for an `msig`) under the key data `registrationOf` returns, hashed whole against the id;
//! an `msig` payee only when the caller's reads agreed (ARCH-POS-0015's majority option, at least three nodes). Any
//! failure `AnonRequestUnverified`, nothing built; then the request form's checks (`a_k < r`, `kemPk` against the key
//! record's `kemPkHash` and against the request's own non-zero word, `KemHashMismatch`). Public data only. UNAUDITED.
use super::tree::Word;
use super::wire::{request_check, PaymentRequest, KEM_PK};
use crate::ua_portable::{
    check_payment_kem_record_current, check_payment_request_record, decode_member_sigs,
    split_stored_tag, Accepted, PaymentRequestRecord, UASig,
};
use crate::wallet::{Error, Result};
use std::collections::BTreeMap;

/// The most storage words, pointers and bytes of one pointer's code a check takes (`Argument` past them, before any
/// read): a family-1 request reads about 30 words and 6 pointers; an `msig` of 16 slots updated a few times stays far
/// under. A pointer's code is at most `SSTORE2.write`'s bound plus its STOP byte.
pub const PUB_WORDS_MAX: usize = 4_096;
pub const PUB_CODE_MAX: usize = 256;
pub const PUB_CODE_LEN_MAX: usize = 0x1_0000;

const MSIG: u16 = 0x0120;
const BLS_MULTI: u16 = 0x0121;

/// `UAStore.vkLength`: the stored `vk`'s length of a stored kind (its key data's prefix in `keyPtr`), 0 otherwise;
/// `bls12381-multi` takes its own branch.
fn vk_length(kind: u16) -> usize {
    match kind {
        0x0110 | 0x0111 => 33,
        0x0112 | 0x0113 => 64,
        0x0141 => 128,
        0x0130 => 1312,
        0x0131 => 1952,
        0x0132 => 897,
        0x0133 => 32,
        0x0134 => 2592,
        0x0135 => 1793,
        _ => 0,
    }
}

fn unverified<T>(_: T) -> Error {
    Error::AnonRequestUnverified
}

fn at(n: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

/// Solidity's mapping slot of `key` in the mapping at `slot`.
fn map(key: &Word, slot: &Word) -> Word {
    crate::keccak256(&[&key[..], &slot[..]].concat())
}

/// `w + n` modulo 2^256 (an array element's slot).
fn plus(w: &Word, n: u64) -> Word {
    let mut out = *w;
    let mut carry = n as u128;
    for b in out.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        let s = *b as u128 + (carry & 0xff);
        *b = s as u8;
        carry = (carry >> 8) + (s >> 8);
    }
    out
}

fn addr(w: &[u8]) -> Result<[u8; 20]> {
    w.try_into().map_err(unverified)
}

fn small(w: &Word) -> Result<u64> {
    if w[..24].iter().any(|b| *b != 0) {
        return Err(Error::AnonRequestUnverified);
    }
    Ok(u64::from_be_bytes(w[24..].try_into().map_err(unverified)?))
}

/// The reads given: each slot once, each pointer's data (its code after the STOP byte).
struct Reads<'a> {
    words: BTreeMap<Word, Word>,
    code: BTreeMap<[u8; 20], &'a [u8]>,
}

impl<'a> Reads<'a> {
    fn of(words: &[(Word, Word)], code: &'a [([u8; 20], Vec<u8>)]) -> Result<Self> {
        if words.len() > PUB_WORDS_MAX
            || code.len() > PUB_CODE_MAX
            || code.iter().any(|(_, c)| c.len() > PUB_CODE_LEN_MAX)
        {
            return Err(Error::Argument);
        }
        let mut r = Reads {
            words: BTreeMap::new(),
            code: BTreeMap::new(),
        };
        for (s, v) in words {
            if r.words.insert(*s, *v).is_some_and(|o| o != *v) {
                return Err(Error::Argument);
            }
        }
        for (a, c) in code {
            if r.code.insert(*a, c).is_some_and(|o| o != c.as_slice()) {
                return Err(Error::Argument);
            }
        }
        Ok(r)
    }

    /// The word at `slot`: a slot not given is no answer.
    fn word(&self, slot: &Word) -> Result<Word> {
        self.words
            .get(slot)
            .copied()
            .ok_or(Error::AnonRequestUnverified)
    }

    /// `SSTORE2.read(ptr)`: no code read as empty data, as the registry does; a pointer named and not given, no answer.
    fn data(&self, ptr: &[u8; 20]) -> Result<&'a [u8]> {
        if *ptr == [0; 20] {
            return Ok(&[]);
        }
        let c = self.code.get(ptr).ok_or(Error::AnonRequestUnverified)?;
        Ok(c.get(1..).unwrap_or(&[]))
    }

    /// `SSTORE2.readChunks` of the pointer array at `slot`.
    fn chunks(&self, slot: &Word) -> Result<Vec<u8>> {
        let n = small(&self.word(slot)?)?;
        if n > PUB_CODE_MAX as u64 {
            return Err(Error::AnonRequestUnverified);
        }
        let base = crate::keccak256(slot);
        let mut out = Vec::new();
        for i in 0..n {
            let p = self.word(&plus(&base, i))?;
            out.extend_from_slice(self.data(&addr(&p[12..])?)?);
        }
        Ok(out)
    }
}

/// `abi.decode(blob, (bytes, bytes))`'s first item (the registration blob's `keyRest`).
fn first_bytes(blob: &[u8]) -> Result<&[u8]> {
    let w = |o: usize| crate::verify::word_usize(blob, o).ok_or(Error::AnonRequestUnverified);
    let o = w(0)?;
    let n = w(o)?;
    let s = o.checked_add(32).ok_or(Error::AnonRequestUnverified)?;
    blob.get(s..s.checked_add(n).ok_or(Error::AnonRequestUnverified)?)
        .ok_or(Error::AnonRequestUnverified)
}

/// One structure of an `msig`: its CTR-UA-0009 bytes, its `enabled` word, its version.
type Structure = (Vec<u8>, [u8; 32], u64);

/// The structures of the `msig` whose registration bytes are `first` and whose record's `keyPtr` is `ptr`, current
/// first, each `updateMsig` blob's `prev` followed to version 0 (`msigAt`, CTR-UA-0074).
fn structures(reads: &Reads, first: &[u8], mut ptr: [u8; 20]) -> Result<Vec<Structure>> {
    let n = |d: &[u8]| -> Result<usize> {
        let c = d.get(2..4).ok_or(Error::AnonRequestUnverified)?;
        Ok(4 + 36 * usize::from(u16::from_be_bytes([c[0], c[1]])))
    };
    let mut out = Vec::new();
    while ptr != [0; 20] {
        let d = reads.data(&ptr)?;
        let (len, cut) = (d.len(), n(d)?);
        if len != cut + 60 || out.len() >= PUB_CODE_MAX {
            return Err(Error::AnonRequestUnverified);
        }
        let enabled: [u8; 32] = d[cut..cut + 32].try_into().map_err(unverified)?;
        let v = u64::from_be_bytes(d[cut + 32..cut + 40].try_into().map_err(unverified)?);
        if v == 0
            || out
                .last()
                .is_some_and(|(_, _, p): &Structure| Some(*p) != v.checked_add(1))
        {
            return Err(Error::AnonRequestUnverified);
        }
        out.push((d[..cut].to_vec(), enabled, v));
        ptr = addr(&d[cut + 40..])?;
    }
    if out.last().is_some_and(|(_, _, v)| *v != 1) || n(first)? != first.len() {
        return Err(Error::AnonRequestUnverified);
    }
    let slots = (first.len() - 4) / 36;
    let mut all = [0u8; 32];
    for i in 0..slots.min(256) {
        all[31 - i / 8] |= 1 << (i % 8);
    }
    out.push((first.to_vec(), all, 0));
    Ok(out)
}

/// A stored portable signature (`UAPayKem.sigBytes`) as its `UASig`: a single key's raw signature; an `msig`'s
/// `abi.encode(MemberSig[])` and its version tag.
fn sig_of(kind: u16, stored: &[u8]) -> Result<UASig> {
    if kind != MSIG {
        return Ok(UASig {
            signature: stored.to_vec(),
            ..UASig::default()
        });
    }
    let (body, tag) = split_stored_tag(stored);
    Ok(UASig {
        key_data: vec![],
        signature: tag.to_vec(),
        members: decode_member_sigs(body).ok_or(Error::AnonRequestUnverified)?,
    })
}

/// The request form of `payee`'s published request `seq` for `token` (family 1) on the registry whose chain word is
/// `chain_uid`, from the words and the pointer code `reads` gives, `agreed` whether those reads agreed under
/// ARCH-POS-0015's majority option with at least three nodes. `Argument`: more reads than the bounds, a slot or a
/// pointer given twice with two values (before any is used).
pub fn published_request_check(
    words: &[(Word, Word)],
    code: &[([u8; 20], Vec<u8>)],
    chain_uid: &Word,
    payee: &Word,
    token: &[u8; 20],
    seq: u32,
    agreed: bool,
) -> Result<PaymentRequest> {
    let reads = Reads::of(words, code)?;
    // registrationOf: the record (kind, keyPtr) and the blob's key data
    let rec = reads.word(&map(payee, &at(0)))?;
    let kind = u16::from_be_bytes([rec[30], rec[31]]);
    let key_ptr = addr(&rec[5..25])?;
    let blob = reads.chunks(&map(payee, &at(6)))?;
    let rest = first_bytes(&blob)?;
    let key_data = match kind {
        0 => return Err(Error::AnonRequestUnverified),
        BLS_MULTI => {
            let p = reads.data(&key_ptr)?;
            crate::bls_multi::expand(p.get(32..).ok_or(Error::AnonRequestUnverified)?)
                .map_err(unverified)?
        }
        k if vk_length(k) == 0 => rest.to_vec(),
        _ => [reads.data(&key_ptr)?, rest].concat(),
    };
    // an msig's structures by version and its accepted slots
    let (versions, accepted) = if kind == MSIG {
        (
            structures(&reads, rest, key_ptr)?,
            reads.word(&map(payee, &at(15)))?,
        )
    } else {
        (Vec::new(), [0; 32])
    };
    let msig_at = |id: Word, v: Option<u64>| -> Option<Structure> {
        if id != *payee {
            return None;
        }
        match v {
            None => versions.first().cloned(),
            Some(v) => versions.iter().find(|s| s.2 == v).cloned(),
        }
    };
    let acc = |id: Word, i: u16| -> bool {
        id == *payee && i < 256 && accepted[31 - usize::from(i / 8)] >> (i % 8) & 1 == 1
    };
    let members = |_: Word| None;
    let accepted = agreed.then_some(&acc as &Accepted);
    // paymentRequests(payee, 1, token, seq, 1): the list's length, then the element's words
    let mut t = [0u8; 32];
    t[12..].copy_from_slice(token);
    let list = map(&t, &map(&at(1), &map(payee, &at(30))));
    if small(&reads.word(&list)?)? <= u64::from(seq) {
        return Err(Error::AnonRequestUnverified);
    }
    let e = plus(&crate::keccak256(&list), 4 * u64::from(seq));
    let w0 = reads.word(&e)?;
    let a_k = reads.word(&plus(&e, 1))?;
    let request_hash = reads.word(&plus(&e, 3))?;
    let kem_version = u64::from_be_bytes(w0[24..].try_into().map_err(unverified)?);
    let k = u32::from_be_bytes(w0[20..24].try_into().map_err(unverified)?);
    let req_sig = sig_of(kind, reads.data(&addr(&w0[..20])?)?)?;
    // paymentKemAt(payee, 1, kemVersion): the record `kemPk ‖ sig` and its hash
    let kem_at = |slot: u64| map(&at(kem_version), &map(&at(1), &map(payee, &at(slot))));
    let kem = reads.chunks(&kem_at(27))?;
    let key_hash = reads.word(&kem_at(28))?;
    let (kem_pk, kem_sig) = kem
        .split_at_checked(KEM_PK)
        .ok_or(Error::AnonRequestUnverified)?;
    let kem_sig = sig_of(kind, kem_sig)?;
    let record = PaymentRequestRecord {
        ua: *payee,
        family: 1,
        chain_uid: *chain_uid,
        token: *token,
        seq,
        kem_version,
        kem_pk_hash: request_hash,
        k,
        a_k: a_k.to_vec(),
    };
    check_payment_kem_record_current(
        kind,
        &key_data,
        payee,
        1,
        kem_version,
        kem_pk,
        &kem_sig,
        &members,
        &msig_at,
        accepted,
    )
    .map_err(unverified)?;
    check_payment_request_record(
        kind, &key_data, &record, &req_sig, &members, &msig_at, accepted,
    )
    .map_err(unverified)?;
    // the request form, with the payer's checks of a request that came as fields (`a_k < r`, `kemPk` against the key
    // record's hash), then the request's own word
    let hx = |b: &[u8]| {
        format!(
            "0x{}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        )
    };
    let form = serde_json::json!({
        "chainUid": hx(chain_uid),
        "token": hx(token),
        "recipient": hx(payee),
        "family": "0x01",
        "kemVersion": hx(&kem_version.to_be_bytes()),
        "kemPkHash": hx(&key_hash),
        "kemPk": hx(kem_pk),
        "k": hx(&k.to_be_bytes()),
        "aK": hx(&a_k),
    });
    let q = request_check(&form, chain_uid, token)?;
    if request_hash != [0; 32] && request_hash != crate::keccak256(kem_pk) {
        return Err(Error::KemHashMismatch);
    }
    Ok(q)
}
