// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! EIP-712 (spec §5.3; T4): [`TypedData`] `{types, primaryType, domain, message}` as `eth_signTypedData_v4`, read through
//! `bounded::json` with the caps of spec §9.3 (1.25 MiB, JSON depth 8, ≤ 32 struct types, ≤ 64 fields each, type references acyclic
//! and ≤ 8 deep, arrays ≤ 1,024), and one generic hasher (`encodeType` with the referenced types sorted, `hashStruct`,
//! `0x1901 ‖ domain ‖ struct`). **The hasher is faithful** (clientkeys `hashTypedData`): it hashes the values supplied, never
//! rewrites one; a field missing from `message` is its zero value, a field not in its type is refused, `int` is two's complement,
//! `bytesN` exact, `T[k]` of length k; the `EIP712Domain` type is the fields present in `domain` in EIP-712 order (a supplied one
//! must be exactly that). Stricter than the JS where a value cannot be what it claims (a `uintN` past 2^N, a string as a number, a
//! number as a bool): refused, never coerced.
//!
//! **Canonical form, SCaaS records only** ([`scaas_typed_data`], clientkeys `opTypedData` / `canonical`): a step of the SCaaS
//! builders, never of the hasher, of `Any` or of the checked path (`policy`): every struct value with the fields `mode`, `relayer`
//! and `feeRecipient` gets `relayer = 0` unless `mode & 1` and `feeRecipient = 0` unless `mode & 2` (`MetaTxLib.canon`), nested
//! structs and arrays too. The builders know the SCaaS structs by the op table below (clientkeys `STRUCTS` / `OPS`, every row held
//! to `vectors/typed/typed_ops.json` by `tests/wallet_typed.rs`). UNAUDITED.
#[cfg(any(feature = "zether", feature = "pqz"))]
use super::sign::PoolFamily;
use super::signer::SignRequest;
use super::{bounded, Error, Result};
use crate::{keccak256, Domain, REGISTRY_NAME};
use serde_json::{Map, Value};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

/// A PQZ debit's typed data holds its proof in hex: 655,362 characters at the PQZH bound of 327,680 B. The node's own cap for a
/// job (`OP_BODY_MAX`).
const MAX_LEN: usize = 1_310_720;
const MAX_JSON_DEPTH: usize = 8;
const MAX_TYPES: usize = 32;
const MAX_FIELDS: usize = 64;
const MAX_TYPE_DEPTH: usize = 8;
const MAX_ARRAY: usize = 1024;
/// The absent values (missing or `null`: a zero-filled `T[k]` item, a missing field, an absent struct or array) one digest or
/// canonical pass encodes, all levels counted; past it `Argument`. The caps per dimension and depth do not bound the product of
/// fixed dimensions an absent value expands to (`uint8[1024]…[1024]` with `{}`); this does (T21 L38; clientkeys `MAX_FILL`).
const MAX_FILL: usize = 2048;

/// One more absent value of a pass; `Argument` past [`MAX_FILL`].
fn fill(v: Option<&Value>, n: &Cell<usize>) -> Result<()> {
    if matches!(v, None | Some(Value::Null)) {
        n.set(n.get() + 1);
        if n.get() > MAX_FILL {
            return Err(Error::Argument);
        }
    }
    Ok(())
}

/// One pass over a value: its absent values so far, and what each type's text stands for, looked up once. A struct's name and its
/// `encodeType` are as long as the input makes them, so comparing or hashing them for every value would cost their length times
/// the number of values. The key of `at` is where the text stands in `types`, which the pass borrows.
#[derive(Default)]
struct Pass<'a> {
    absent: Cell<usize>,
    at: RefCell<BTreeMap<(*const u8, usize), Option<Struct<'a>>>>,
    hashes: RefCell<BTreeMap<&'a str, [u8; 32]>>,
}
/// A struct's fields and its type hash.
type Struct<'a> = (&'a Fields, [u8; 32]);

const DOMAIN: &str = "EIP712Domain";
/// The `EIP712Domain` fields in EIP-712 order.
const DOMAIN_FIELDS: [(&str, &str); 5] = [
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
    ("verifyingContract", "address"),
    ("salt", "bytes32"),
];
pub(crate) const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";

/// `(name, type)` in declaration order.
pub(crate) type Fields = Vec<(String, String)>;

/// A typed-data value as `eth_signTypedData_v4` takes it, checked against the caps; the hashes come from [`TypedData::digest`] and
/// its parts, the value itself (for a clear-signing screen) from [`TypedData::to_value`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedData {
    /// The structs, `EIP712Domain` apart (it follows `domain`).
    types: BTreeMap<String, Fields>,
    primary_type: String,
    domain: Map<String, Value>,
    message: Value,
}

fn ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == '$')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '$')
}

/// `T[k]` / `T[]` → `(T, Some(k) / None)` (the outer dimension); not an array → `Ok(None)`.
fn outer(ty: &str) -> Result<Option<(&str, Option<usize>)>> {
    let Some(body) = ty.strip_suffix(']') else {
        return Ok(None);
    };
    let i = body.rfind('[').ok_or(Error::Argument)?;
    let (elem, k) = (
        body.get(..i).ok_or(Error::Argument)?,
        body.get(i + 1..).ok_or(Error::Argument)?,
    );
    if k.is_empty() {
        return Ok(Some((elem, None)));
    }
    let n: usize = k.parse().map_err(|_| Error::Argument)?;
    if n.to_string() != k || n > MAX_ARRAY {
        return Err(Error::Argument);
    }
    Ok(Some((elem, Some(n))))
}

/// The struct or atom under every array dimension, and the number of dimensions.
fn base(ty: &str) -> Result<(&str, usize)> {
    let (mut t, mut dims) = (ty, 0);
    while let Some((elem, _)) = outer(t)? {
        t = elem;
        dims += 1;
    }
    Ok((t, dims))
}

/// `N` of `bytesN` (1–32), `uintN` / `intN` (8–256, a multiple of 8).
fn size_of(ty: &str, prefix: &str, ok: impl Fn(usize) -> bool) -> Option<usize> {
    let d = ty.strip_prefix(prefix)?;
    let n: usize = d.parse().ok()?;
    (n.to_string() == d && ok(n)).then_some(n)
}
fn bytes_n(ty: &str) -> Option<usize> {
    size_of(ty, "bytes", |n| (1..=32).contains(&n))
}
fn uint_bits(ty: &str) -> Option<usize> {
    size_of(ty, "uint", |n| {
        n.is_multiple_of(8) && (8..=256).contains(&n)
    })
}
fn int_bits(ty: &str) -> Option<usize> {
    size_of(ty, "int", |n| n.is_multiple_of(8) && (8..=256).contains(&n))
}
fn atom(ty: &str) -> bool {
    matches!(ty, "string" | "bytes" | "address" | "bool")
        || bytes_n(ty).is_some()
        || uint_bits(ty).is_some()
        || int_bits(ty).is_some()
}
/// A service-pull operation's field type (spec 2026-11-09-service-pull C3, clientkeys `OP_FIELD`): an atom but `intN` (C3's too, not
/// in the reference builder: refused, never mis-encoded).
pub(crate) fn pull_atom(ty: &str) -> bool {
    atom(ty) && int_bits(ty).is_none()
}

/// An atom's ABI form: its head word, or the raw bytes of a `bytes` / `string` (EIP-712 hashes those, the ABI passes them).
pub(crate) enum Abi {
    Word([u8; 32]),
    Raw(Vec<u8>),
}
pub(crate) fn abi_atom(ty: &str, v: Option<&Value>) -> Result<Abi> {
    match (ty, v) {
        ("string", Some(Value::String(s))) => Ok(Abi::Raw(s.as_bytes().to_vec())),
        ("string", _) => Err(Error::Argument),
        ("bytes", _) => hex_of(v)?.map(Abi::Raw).ok_or(Error::Argument),
        _ => encode_atom(ty, v).map(Abi::Word),
    }
}

// --- 256-bit unsigned integers, big-endian bytes (array order is numeric order) ---

pub(crate) type U256 = [u8; 32];

pub(crate) fn u256_from(v: u64) -> U256 {
    let mut w = [0u8; 32];
    for (o, b) in w.iter_mut().rev().zip(v.to_le_bytes()) {
        *o = b;
    }
    w
}
/// `x · m + a`, `None` past 2^256.
pub(crate) fn u256_mul_add(x: &U256, m: u64, a: u64) -> Option<U256> {
    let (mut out, mut carry) = ([0u8; 32], u128::from(a));
    for (o, b) in out.iter_mut().rev().zip(x.iter().rev()) {
        let v = u128::from(*b) * u128::from(m) + carry;
        *o = v as u8;
        carry = v >> 8;
    }
    (carry == 0).then_some(out)
}
pub(crate) fn u256_add(x: &U256, y: &U256) -> Option<U256> {
    let (mut out, mut carry) = ([0u8; 32], 0u16);
    for ((o, a), b) in out.iter_mut().rev().zip(x.iter().rev()).zip(y.iter().rev()) {
        let v = u16::from(*a) + u16::from(*b) + carry;
        *o = v as u8;
        carry = v >> 8;
    }
    (carry == 0).then_some(out)
}
/// `(x / d, x % d)`, `d > 0`.
pub(crate) fn u256_div(x: &U256, d: u64) -> (U256, u64) {
    let (mut q, mut rem) = ([0u8; 32], 0u128);
    for (o, b) in q.iter_mut().zip(x) {
        let cur = (rem << 8) | u128::from(*b);
        *o = (cur / u128::from(d)) as u8;
        rem = cur % u128::from(d);
    }
    (q, rem as u64)
}
fn bit_len(x: &U256) -> usize {
    x.iter().position(|b| *b != 0).map_or(0, |i| {
        (32 - i) * 8 - x.get(i).map_or(0, |b| b.leading_zeros() as usize)
    })
}
/// Decimal digits only.
pub(crate) fn u256_dec(s: &str) -> Option<U256> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.bytes()
        .try_fold([0u8; 32], |x, c| u256_mul_add(&x, 10, u64::from(c - b'0')))
}
fn u256_hex(s: &str) -> Option<U256> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    s.bytes().try_fold([0u8; 32], |x, c| {
        u256_mul_add(&x, 16, u64::from((c as char).to_digit(16)?))
    })
}
pub(crate) fn u256_to_dec(x: &U256) -> String {
    let (mut x, mut digits) = (*x, Vec::new());
    loop {
        let (q, r) = u256_div(&x, 10);
        digits.push(char::from(b'0' + r as u8));
        x = q;
        if x == [0; 32] {
            break;
        }
    }
    digits.iter().rev().collect()
}

/// A JSON number (u64) or a string of decimal digits or `0x` hex, as clientkeys `word` takes it; missing is 0.
pub(crate) fn uint_value(v: Option<&Value>) -> Result<U256> {
    match v {
        None | Some(Value::Null) => Ok([0; 32]),
        Some(Value::Number(n)) => n.as_u64().map(u256_from).ok_or(Error::Argument),
        Some(Value::String(s)) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) => u256_hex(h),
            None => u256_dec(s),
        }
        .ok_or(Error::Argument),
        _ => Err(Error::Argument),
    }
}

/// `intN` as its 32-byte two's-complement word; a number or a decimal string with an optional `-`.
fn int_word(v: Option<&Value>, bits: usize) -> Result<U256> {
    let (neg, mag) = match v {
        Some(Value::Number(n)) => match (n.as_u64(), n.as_i64()) {
            (Some(u), _) => (false, u256_from(u)),
            (None, Some(i)) => (true, u256_from(i.unsigned_abs())),
            _ => return Err(Error::Argument),
        },
        Some(Value::String(s)) => match s.strip_prefix('-') {
            Some(d) => (true, u256_dec(d).ok_or(Error::Argument)?),
            None => (false, uint_value(v)?),
        },
        other => (false, uint_value(other)?),
    };
    // a positive value below 2^(N-1), a negative one at most 2^(N-1) in magnitude
    let limit = bits - 1;
    let ok = if neg {
        mag == [0; 32] || bit_len(&u256_sub_one(&mag)) <= limit
    } else {
        bit_len(&mag) <= limit
    };
    if !ok {
        return Err(Error::Argument);
    }
    if !neg || mag == [0; 32] {
        return Ok(mag);
    }
    let mut w = mag.map(|b| !b);
    for b in w.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
    Ok(w)
}
fn u256_sub_one(x: &U256) -> U256 {
    let mut w = *x;
    for b in w.iter_mut().rev() {
        let (v, borrow) = b.overflowing_sub(1);
        *b = v;
        if !borrow {
            break;
        }
    }
    w
}

/// Hex with an optional `0x` / `0X` (clientkeys `fromHex`): even length, hex digits.
pub(crate) fn from_hex(s: &str) -> Option<Vec<u8>> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    // hex digits only: `u8::from_str_radix` takes a sign, so "+2" read as 2 where another reader refuses it (Codex P3-10)
    if !h.len().is_multiple_of(2) || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // the whole length first: a grown buffer leaves its earlier part behind, and `s` may be a plaintext
    let mut b = Vec::with_capacity(h.len() / 2);
    for i in 0..h.len() / 2 {
        b.push(u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?);
    }
    Some(b)
}
pub(crate) fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
fn hex_of(v: Option<&Value>) -> Result<Option<Vec<u8>>> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => from_hex(s).map(Some).ok_or(Error::Argument),
        _ => Err(Error::Argument),
    }
}

pub(crate) fn encode_atom(ty: &str, v: Option<&Value>) -> Result<[u8; 32]> {
    let mut w = [0u8; 32];
    match ty {
        "string" => match v {
            None | Some(Value::Null) => Ok(keccak256(b"")),
            Some(Value::String(s)) => Ok(keccak256(s.as_bytes())),
            _ => Err(Error::Argument),
        },
        "bytes" => Ok(keccak256(&hex_of(v)?.unwrap_or_default())),
        "address" => {
            let a = hex_of(v)?.unwrap_or_else(|| vec![0; 20]);
            w.get_mut(12..)
                .filter(|_| a.len() == 20)
                .ok_or(Error::Argument)?
                .copy_from_slice(&a);
            Ok(w)
        }
        "bool" => match v {
            None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(w),
            Some(Value::Bool(true)) => Ok(u256_from(1)),
            _ => Err(Error::Argument),
        },
        _ => {
            if let Some(n) = bytes_n(ty) {
                let b = hex_of(v)?.unwrap_or_else(|| vec![0; n]);
                w.get_mut(..n)
                    .filter(|_| b.len() == n)
                    .ok_or(Error::Argument)?
                    .copy_from_slice(&b);
                Ok(w)
            } else if let Some(bits) = uint_bits(ty) {
                let x = uint_value(v)?;
                if bit_len(&x) > bits {
                    return Err(Error::Argument);
                }
                Ok(x)
            } else if let Some(bits) = int_bits(ty) {
                int_word(v, bits)
            } else {
                Err(Error::Argument)
            }
        }
    }
}

/// The present domain fields in EIP-712 order.
fn domain_fields(domain: &Map<String, Value>) -> Fields {
    DOMAIN_FIELDS
        .iter()
        .filter(|(n, _)| domain.contains_key(*n))
        .map(|(n, t)| (n.to_string(), t.to_string()))
        .collect()
}
fn type_string(name: &str, fields: &Fields) -> String {
    format!(
        "{name}({})",
        fields
            .iter()
            .map(|(n, t)| format!("{t} {n}"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
/// `"t1 n1,t2 n2"` → fields.
fn parse_fields(list: &str) -> Result<Fields> {
    list.split(',')
        .filter(|f| !f.is_empty())
        .map(|f| {
            f.split_once(' ')
                .map(|(t, n)| (n.to_string(), t.to_string()))
                .ok_or(Error::Argument)
        })
        .collect()
}

impl TypedData {
    /// The typed data of `json` (`eth_signTypedData_v4`'s object), within the caps of spec §9.3; `Argument` otherwise.
    pub fn from_json(json: &[u8]) -> Result<TypedData> {
        TypedData::from_value(bounded::json(json, MAX_LEN, MAX_JSON_DEPTH)?)
    }

    pub(crate) fn from_value(v: Value) -> Result<TypedData> {
        let Value::Object(mut o) = v else {
            return Err(Error::Argument);
        };
        let (
            Some(Value::Object(types)),
            Some(Value::String(primary_type)),
            Some(Value::Object(domain)),
            Some(message),
        ) = (
            o.remove("types"),
            o.remove("primaryType"),
            o.remove("domain"),
            o.remove("message"),
        )
        else {
            return Err(Error::Argument);
        };
        if !o.is_empty() || types.len() > MAX_TYPES {
            return Err(Error::Argument);
        }
        let (mut structs, mut domain_type) = (BTreeMap::new(), None);
        for (name, fields) in types {
            let Value::Array(fields) = fields else {
                return Err(Error::Argument);
            };
            if !ident(&name) || fields.len() > MAX_FIELDS {
                return Err(Error::Argument);
            }
            let mut list = Fields::new();
            for f in fields {
                let Value::Object(mut f) = f else {
                    return Err(Error::Argument);
                };
                let (Some(Value::String(n)), Some(Value::String(t))) =
                    (f.remove("name"), f.remove("type"))
                else {
                    return Err(Error::Argument);
                };
                if !f.is_empty() || !ident(&n) || list.iter().any(|(m, _)| *m == n) {
                    return Err(Error::Argument);
                }
                list.push((n, t));
            }
            if name == DOMAIN {
                domain_type = Some(list);
            } else {
                structs.insert(name, list);
            }
        }
        if domain
            .keys()
            .any(|k| !DOMAIN_FIELDS.iter().any(|(n, _)| n == k))
            || domain_type.is_some_and(|t| t != domain_fields(&domain))
        {
            return Err(Error::Argument);
        }
        let td = TypedData {
            types: structs,
            primary_type,
            domain,
            message,
        };
        td.validate()?;
        Ok(td)
    }

    /// The primary type is a struct; every field type an atom or a struct of `types` under array dimensions of at most 1,024;
    /// references acyclic and at most 8 deep (a struct of atoms is 1 deep, each struct or array level adds 1).
    fn validate(&self) -> Result<()> {
        if !self.types.contains_key(&self.primary_type) {
            return Err(Error::Argument);
        }
        let mut memo = BTreeMap::new();
        for name in self.types.keys() {
            self.depth(name, &mut memo)?;
        }
        Ok(())
    }
    fn depth(&self, name: &str, memo: &mut BTreeMap<String, Option<usize>>) -> Result<usize> {
        match memo.get(name) {
            Some(Some(d)) => return Ok(*d),
            Some(None) => return Err(Error::Argument), // a cycle
            None => {}
        }
        memo.insert(name.to_string(), None);
        let mut d = 1;
        for (_, ty) in self.types.get(name).ok_or(Error::Argument)? {
            let (b, dims) = base(ty)?;
            let inner = if self.types.contains_key(b) {
                self.depth(b, memo)?
            } else if atom(b) {
                0
            } else {
                return Err(Error::Argument);
            };
            d = d.max(1 + inner + dims);
        }
        if d > MAX_TYPE_DEPTH {
            return Err(Error::Argument);
        }
        memo.insert(name.to_string(), Some(d));
        Ok(d)
    }

    pub fn primary_type(&self) -> &str {
        &self.primary_type
    }

    /// `{types, primaryType, domain, message}` as hashed (`EIP712Domain` the fields present in `domain`).
    pub fn to_value(&self) -> Value {
        let mut types: Map<String, Value> = Map::new();
        let list = |f: &Fields| {
            Value::Array(
                f.iter()
                    .map(|(n, t)| serde_json::json!({"name": n, "type": t}))
                    .collect(),
            )
        };
        types.insert(DOMAIN.to_string(), list(&domain_fields(&self.domain)));
        for (n, f) in &self.types {
            types.insert(n.clone(), list(f));
        }
        serde_json::json!({"types": types, "primaryType": self.primary_type, "domain": self.domain, "message": self.message})
    }

    /// EIP-712 `encodeType` of the primary type: it, then every struct it references, sorted by name.
    pub fn encode_type(&self) -> String {
        self.encode_type_of(&self.primary_type)
    }
    fn encode_type_of(&self, primary: &str) -> String {
        let mut deps = BTreeSet::new();
        self.walk(primary, primary, &mut deps);
        std::iter::once(primary)
            .chain(deps.iter().map(String::as_str))
            .filter_map(|t| self.types.get(t).map(|f| type_string(t, f)))
            .collect()
    }
    fn walk(&self, t: &str, primary: &str, deps: &mut BTreeSet<String>) {
        for (_, ty) in self.types.get(t).map_or(&[][..], |f| f.as_slice()) {
            if let Ok((b, _)) = base(ty) {
                if self.types.contains_key(b) && b != primary && deps.insert(b.to_string()) {
                    self.walk(b, primary, deps);
                }
            }
        }
    }

    /// The struct the type text `ty` (a part of `self`) names, `None` for an atom.
    fn structure<'a>(&'a self, ty: &'a str, p: &Pass<'a>) -> Option<Struct<'a>> {
        let key = (ty.as_ptr(), ty.len());
        if let Some(s) = p.at.borrow().get(&key) {
            return *s;
        }
        let s = self.types.get_key_value(ty).map(|(name, fields)| {
            let mut hashes = p.hashes.borrow_mut();
            let hash = hashes
                .entry(name)
                .or_insert_with(|| keccak256(self.encode_type_of(name).as_bytes()));
            (fields, *hash)
        });
        p.at.borrow_mut().insert(key, s);
        s
    }

    fn hash_struct<'a>(
        &'a self,
        (fields, type_hash): Struct<'a>,
        v: Option<&Value>,
        p: &Pass<'a>,
    ) -> Result<[u8; 32]> {
        let empty = Map::new();
        let o = match v {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(o)) => o,
            _ => return Err(Error::Argument),
        };
        if o.keys().any(|k| !fields.iter().any(|(n, _)| n == k)) {
            return Err(Error::Argument);
        }
        let mut enc = type_hash.to_vec();
        for (f, ty) in fields {
            enc.extend_from_slice(&self.encode_value(ty, o.get(f), p)?);
        }
        Ok(keccak256(&enc))
    }

    fn encode_value<'a>(
        &'a self,
        ty: &'a str,
        v: Option<&Value>,
        p: &Pass<'a>,
    ) -> Result<[u8; 32]> {
        fill(v, &p.absent)?;
        if let Some((elem, len)) = outer(ty)? {
            let items = items(v, len)?;
            let mut enc = Vec::with_capacity(32 * items.len());
            for x in items {
                enc.extend_from_slice(&self.encode_value(elem, x, p)?);
            }
            return Ok(keccak256(&enc));
        }
        if let Some(s) = self.structure(ty, p) {
            return self.hash_struct(s, v, p);
        }
        encode_atom(ty, v)
    }

    /// `hashStruct(EIP712Domain, domain)` over the fields present.
    pub fn domain_separator(&self) -> Result<[u8; 32]> {
        let fields = domain_fields(&self.domain);
        let mut enc = keccak256(type_string(DOMAIN, &fields).as_bytes()).to_vec();
        for (n, ty) in &fields {
            enc.extend_from_slice(&encode_atom(ty, self.domain.get(n))?);
        }
        Ok(keccak256(&enc))
    }
    /// `hashStruct(primaryType, message)`.
    pub fn struct_hash(&self) -> Result<[u8; 32]> {
        let p = Pass::default();
        let s = self
            .structure(&self.primary_type, &p)
            .ok_or(Error::Argument)?;
        self.hash_struct(s, Some(&self.message), &p)
    }
    /// `keccak256(0x1901 ‖ domain separator ‖ struct hash)`: the digest a signature is over.
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(eip712_digest(
            &self.domain_separator()?,
            &self.struct_hash()?,
        ))
    }

    /// The domain's `name` and `verifyingContract` as given (the policy's checks read them).
    pub(crate) fn domain(&self) -> &Map<String, Value> {
        &self.domain
    }
    pub(crate) fn message(&self) -> &Value {
        &self.message
    }
    /// The fields of struct `name` (`EIP712Domain` apart), and how many structs the value declares.
    pub(crate) fn fields_of(&self, name: &str) -> Option<&Fields> {
        self.types.get(name)
    }
    /// Whether a `bytes32` of the message, a nested struct's or an array's too, has the value `w`, however its hex is spelled.
    pub(crate) fn names_word(&self, w: &[u8; 32]) -> bool {
        self.word_in(&self.primary_type, &self.message, w, &Pass::default())
    }
    fn word_in<'a>(&'a self, ty: &'a str, v: &Value, w: &[u8; 32], p: &Pass<'a>) -> bool {
        if let Ok(Some((elem, _))) = outer(ty) {
            return v
                .as_array()
                .is_some_and(|a| a.iter().any(|x| self.word_in(elem, x, w, p)));
        }
        match self.structure(ty, p) {
            Some((fields, _)) => fields
                .iter()
                .any(|(n, t)| v.get(n).is_some_and(|x| self.word_in(t, x, w, p))),
            None => ty == "bytes32" && encode_atom(ty, Some(v)).is_ok_and(|x| x == *w),
        }
    }
    pub(crate) fn struct_count(&self) -> usize {
        self.types.len()
    }

    /// clientkeys `canonical` (the SCaaS builders only): every field present (missing: its zero), `uint` ≤ 32 bits as a JSON number,
    /// wider as a decimal string, `bytes` / `bytesN` lower-case hex, and in each struct with `mode`, `relayer` and `feeRecipient`
    /// the unbound ones zeroed. An `int` of at most 32 bits a JSON number (`LiquidityOrder`'s ticks); a wider `int`: refused.
    fn canonical(&self, ty: &str, v: Option<&Value>, c: &Cell<usize>) -> Result<Value> {
        fill(v, c)?;
        if let Some((elem, len)) = outer(ty)? {
            return items(v, len)?
                .into_iter()
                .map(|x| self.canonical(elem, x, c))
                .collect::<Result<Vec<_>>>()
                .map(Value::Array);
        }
        if let Some(fields) = self.types.get(ty) {
            let empty = Map::new();
            let o = match v {
                None | Some(Value::Null) => &empty,
                Some(Value::Object(o)) => o,
                _ => return Err(Error::Argument),
            };
            if o.keys().any(|k| !fields.iter().any(|(n, _)| n == k)) {
                return Err(Error::Argument);
            }
            let mut m = Map::new();
            for (n, t) in fields {
                m.insert(n.clone(), self.canonical(t, o.get(n), c)?);
            }
            if ["mode", "relayer", "feeRecipient"]
                .iter()
                .all(|k| m.contains_key(*k))
            {
                let mode = uint_value(m.get("mode"))?.last().copied().unwrap_or(0);
                if mode & 1 == 0 {
                    m.insert("relayer".into(), ZERO_ADDRESS.into());
                }
                if mode & 2 == 0 {
                    m.insert("feeRecipient".into(), ZERO_ADDRESS.into());
                }
            }
            return Ok(Value::Object(m));
        }
        encode_atom(ty, v)?; // the value checks
        Ok(match ty {
            "address" => v
                .filter(|x| !x.is_null())
                .cloned()
                .unwrap_or_else(|| ZERO_ADDRESS.into()),
            "bool" => Value::Bool(matches!(v, Some(Value::Bool(true)))),
            "string" => v
                .filter(|x| !x.is_null())
                .cloned()
                .unwrap_or_else(|| "".into()),
            "bytes" => to_hex(&hex_of(v)?.unwrap_or_default()).into(),
            _ => {
                if let Some(n) = bytes_n(ty) {
                    to_hex(&hex_of(v)?.unwrap_or_else(|| vec![0; n])).into()
                } else if let Some(bits) = uint_bits(ty) {
                    let x = uint_value(v)?;
                    if bits <= 32 {
                        Value::from(u64::from(u32::from_be_bytes(
                            x.get(28..)
                                .and_then(|b| b.try_into().ok())
                                .ok_or(Error::Argument)?,
                        )))
                    } else {
                        u256_to_dec(&x).into()
                    }
                } else if int_bits(ty).is_some_and(|b| b <= 32) {
                    // `int24` of `LiquidityOrder` (T21 L40): a JSON number, as clientkeys writes it; the range is `encode_atom`'s
                    match v {
                        None | Some(Value::Null) => Value::from(0),
                        Some(Value::Number(n)) => Value::from(n.as_i64().ok_or(Error::Argument)?),
                        Some(Value::String(s)) => {
                            Value::from(s.parse::<i64>().map_err(|_| Error::Argument)?)
                        }
                        _ => return Err(Error::Argument),
                    }
                } else {
                    return Err(Error::Argument);
                }
            }
        })
    }
}

/// The two wallets that answer ERC-1271 through ERC-7739 (CTR-ACC-0002, owner 2026-11-12: ERC-7739 only), by their domain name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Erc7739Wallet {
    /// A key of a `SmartKeyAccount` (`SCaaS SmartKeyAccount`).
    SmartKeyAccount,
    /// A `MandateWallet`'s (or `HederaMandateWallet`'s) native owner (`SCaaS MandateWallet`).
    MandateWallet,
}

impl TypedData {
    /// clientkeys `erc7739TypedData` (T21 O6, owner 2026-11-16): the ERC-7739 `TypedDataSign` a wallet key signs for the
    /// wallet's ERC-1271 answer over this app typed data: its message nested as `contents` (its fields stay readable), the
    /// wallet's own domain fields (`name` of `wallet`, version `"1"`, `chainId`, `verifyingContract` = `address`, `salt` =
    /// `chainUid`) beside it, in the app's domain. `Argument` when the app's types already define `TypedDataSign`, or for a
    /// contents name the wallet refuses (empty, starting `a`-`z`, or holding `,` space `(` `)` or NUL: `ERC7739Lib`, EIP-7739).
    /// Its digest is what the key signs; [`TypedData::erc7739_signature`] wraps the signature.
    pub fn erc7739(
        &self,
        wallet: Erc7739Wallet,
        address: &[u8; 20],
        chain_id: u64,
        chain_uid: &[u8; 32],
    ) -> Result<TypedData> {
        let name = &self.primary_type;
        let bad = |c: char| matches!(c, ',' | ' ' | '(' | ')' | '\0');
        if self.types.contains_key("TypedDataSign")
            || name.is_empty()
            || name.starts_with(|c: char| c.is_ascii_lowercase())
            || name.chars().any(bad)
        {
            return Err(Error::Argument);
        }
        let wallet_name = match wallet {
            Erc7739Wallet::SmartKeyAccount => "SCaaS SmartKeyAccount",
            Erc7739Wallet::MandateWallet => "SCaaS MandateWallet",
        };
        let mut types = self.types.clone();
        types.insert("TypedDataSign".into(), parse_fields(&format!(
            "{name} contents,string name,string version,uint256 chainId,address verifyingContract,bytes32 salt"))?);
        let message = serde_json::json!({"contents": self.message, "name": wallet_name, "version": "1",
            "chainId": chain_id.to_string(), "verifyingContract": to_hex(address), "salt": to_hex(chain_uid)});
        let td = TypedData {
            types,
            primary_type: "TypedDataSign".into(),
            domain: self.domain.clone(),
            message,
        };
        td.validate()?;
        Ok(td)
    }

    /// clientkeys `erc7739Signature`: what the wallet's `isValidSignature(digest(app), ·)` takes, `inner ‖ app domain separator
    /// ‖ hashStruct(contents) ‖ contentsDescription ‖ uint16(len)`. The description is the contents' types sorted by name:
    /// implicit mode when the primary type sorts first, else explicit (`contentsType ‖ contentsName`). `inner`: the key's
    /// signature (a `SmartKeyAccount`'s `abi.encode(keyIndex, proof, sig)`). `Argument` past 65,535 bytes of description.
    pub fn erc7739_signature(&self, inner: &[u8]) -> Result<Vec<u8>> {
        let mut deps = BTreeSet::new();
        self.walk(&self.primary_type, &self.primary_type, &mut deps);
        deps.insert(self.primary_type.clone());
        let names: Vec<&String> = deps.iter().collect();
        let mut descr: String = names
            .iter()
            .filter_map(|t| self.types.get(*t).map(|f| type_string(t, f)))
            .collect();
        if names.first().map(|n| n.as_str()) != Some(self.primary_type.as_str()) {
            descr.push_str(&self.primary_type);
        }
        let len = u16::try_from(descr.len()).map_err(|_| Error::Argument)?;
        Ok([
            inner,
            &self.domain_separator()?,
            &self.struct_hash()?,
            descr.as_bytes(),
            &len.to_be_bytes(),
        ]
        .concat())
    }
}

/// An array value's items: missing is `[]` (dynamic) or k zeros (`T[k]`); at most 1,024; `T[k]` exactly k.
fn items(v: Option<&Value>, len: Option<usize>) -> Result<Vec<Option<&Value>>> {
    let items: Vec<Option<&Value>> = match v {
        None | Some(Value::Null) => vec![None; len.unwrap_or(0)],
        Some(Value::Array(a)) => a.iter().map(Some).collect(),
        _ => return Err(Error::Argument),
    };
    if items.len() > MAX_ARRAY || len.is_some_and(|k| k != items.len()) {
        return Err(Error::Argument);
    }
    Ok(items)
}

pub(crate) fn eip712_digest(domain_separator: &[u8; 32], struct_hash: &[u8; 32]) -> [u8; 32] {
    keccak256(&[&[0x19, 0x01][..], domain_separator, struct_hash].concat())
}

/// The request for `td`'s digest, the value carried for a clear-signing screen.
pub(crate) fn request(td: &TypedData) -> Result<SignRequest> {
    Ok(SignRequest::Eip712 {
        domain_separator: td.domain_separator()?,
        struct_hash: td.struct_hash()?,
        typed_data: Box::new(td.clone()),
    })
}

/// `UAAuth(ua, purpose, digest)` under the registry's domain `("SCaaS UARegistry", generation, chainId, registry, chainUid)`: what a
/// native signer behind the registry signs (CTR-UA-0024, CTR-MTX-0014); its digest is `crate::ua_auth_digest`.
pub(crate) fn ua_auth(
    d: &Domain,
    ua: &[u8; 32],
    purpose: &[u8; 32],
    digest: &[u8; 32],
) -> Result<TypedData> {
    let b32 = |n: &str| serde_json::json!({"name": n, "type": "bytes32"});
    TypedData::from_value(serde_json::json!({
        "types": {"UAAuth": [b32("ua"), b32("purpose"), b32("digest")]},
        "primaryType": "UAAuth",
        "domain": {"name": REGISTRY_NAME, "version": d.generation.to_string(), "chainId": d.chain_id.to_string(),
            "verifyingContract": to_hex(&d.registry), "salt": to_hex(&d.chain_uid)},
        "message": {"ua": to_hex(ua), "purpose": to_hex(purpose), "digest": to_hex(digest)},
    }))
}

/// `UAMembership{ua, member}` in the portable domain (CTR-UA-0037): what a native member signs to accept its slot.
pub(crate) fn membership(ua: &[u8; 32], member: &[u8; 32]) -> Result<TypedData> {
    let b32 = |n: &str| serde_json::json!({"name": n, "type": "bytes32"});
    TypedData::from_value(serde_json::json!({
        "types": {"UAMembership": [b32("ua"), b32("member")]},
        "primaryType": "UAMembership",
        "domain": {"name": crate::ua_portable::PORTABLE_DOMAIN_NAME, "version": crate::ua_portable::PORTABLE_DOMAIN_VERSION},
        "message": {"ua": to_hex(ua), "member": to_hex(member)},
    }))
}

// --- the SCaaS structs (clientkeys `STRUCTS`, `OPS`; plan Part C, Appendix X.4 of typed signing) ---

macro_rules! envelope {
    () => {
        "uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient"
    };
}
const E: &str = envelope!();
macro_rules! order {
    ($id:literal) => {
        concat!($id, " from,address receiveToken,uint256 amount,uint256 receiveAmount,uint256 minFill,uint256 fee,address relayer,",
            "address dex,", $id, " destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil")
    };
}
macro_rules! wrap_order {
    ($id:literal) => {
        concat!($id, " from,address wrappedToken,uint256 amount,uint256 minMinted,uint256 minFill,uint256 fee,address relayer,",
            $id, " destination,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil")
    };
}
macro_rules! relay_fee {
    ($id:literal) => {
        concat!(
            $id,
            " from,address target,bytes32 callDataHash,",
            $id,
            " payee,uint256 value,uint256 batch,uint256 nonce,",
            "uint256 validUntil,address relayer"
        )
    };
}

/// Every struct a signed type nests, and the builder-only structs of the generic path (`MetaTransaction`, `UAMetaTransfer`, the
/// orders, the nonce invalidations). ua-mtx-merge (CTR-MTX-0030, R12, R39, R46): the token's address `MetaTransfer`, `TradeOrder`
/// and `WrapOrder` left; `TradeOrder` stays nested in the DEX's `DexOrder`. Group 3g (KV-8): `keyVersion` after `fromUA`. Group 3h
/// (proof-path spec §3.2, PP-3): `bytes32 ownTag` after `salt` (`PqzTransferArgs`, `PqzMultiArgs`) and after `beneficiaryUA`
/// (`PqzBurnArgs`). The three-key model (CTR-PQZ-0038, -0040; clientkeys `STRUCTS`): `uFrom` after `vAuditor` and the two sealed
/// openings (`PqzOpening`) last in `PqzTransferArgs`, all three empty on a token without the opening.
const STRUCTS: &[(&str, &str)] = &[
    ("TradeOrder", order!("address")),
    ("UATradeOrder", order!("bytes32")),
    ("DexOrder", "address sellToken,TradeOrder order"),
    ("UAWrapOrder", wrap_order!("bytes32")),
    ("UAMetaTransfer", concat!("bytes32 from,bytes32 to,uint256 value,bytes32 entryRef,", envelope!())),
    ("MetaTransaction", concat!("address from,bytes data,", envelope!())),
    ("UAMetaTransaction", concat!("bytes32 from,bytes data,", envelope!())),
    ("InvalidateNonces", "address from,uint256 batch,uint256 minNonce"),
    ("UAInvalidateNonces", "bytes32 from,uint256 batch,uint256 minNonce"),
    ("PqzTransferArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor"),
    ("PqzOpening", "bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed"),
    ("PqzLeg", "bytes32 ua,bytes v,bytes vAuditor"),
    ("PqzMultiArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,uint256 decoyFee,bytes16 salt,bytes32 ownTag,bytes[] u,PqzLeg[] legs,bytes vFrom,bytes sealedMemo"),
    // PTX-0031: the taxed confidential payment of the kinds 12 and 13
    ("PqzPayWithTaxArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes vFrom,bytes uFrom,bytes sealedMemo,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax,bytes sealedRef,bytes uPay,bytes vNet,bytes vTax,bytes vNetAuditor,bytes vTaxAuditor,bytes uFee,bytes vFee,bytes vFeeAuditor,PqzOpening openingPayee,PqzOpening openingTax,PqzOpening openingAuditor,PqzOpening openingFeePayee,PqzOpening openingFeeAuditor"),
    // SAU-0030: what a payment with a second auditor C adds to its twin's arguments, signed whole
    ("PqzSecondAuditorArgs", "bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes[] vSecondAuditor,bytes uFrom,PqzOpening openingTo,PqzOpening openingAuditor,PqzOpening openingSecondAuditor,bytes32 payId,uint8 recordMode"),
    ("PqzTaxSecondAuditorArgs", "bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes vNetSecondAuditor,bytes uTax,PqzOpening openingSecondAuditor"),
    ("PqzBurnArgs", "uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 beneficiaryUA,bytes32 ownTag,bytes u,bytes vFrom"),
    ("Unwrap", "address underlying,bytes32 recipient,uint256 amount,uint256 minOut"),
    ("G1", "bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1"),
    ("ZetherSingle", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 yTo,G1 cOut,G1 dOut,G1 cDeb,G1 cAud"),
    ("ZetherLeg", "G1 yTo,G1 cOut,G1 cAud,G1 dAud"),
    ("ZetherMulti", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo"),
    ("ZetherBurn", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes32 beneficiaryUA,G1 yFrom"),
    // ZTX-0020: the taxed payment from the confidential balance (kinds 10, 11)
    ("ZetherTaxPay", "uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,bytes16 salt,bytes32 beneficiaryUA,G1 yFrom,G1 dOut,G1 cDeb,bytes sealedMemo,ZetherLeg net,ZetherLeg tax,ZetherLeg relayFee,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes envelopePayee,uint64 kemVersionPayee,bytes envelopeTax,uint64 kemVersionTax"),
    // ZAP-0015: the hidden deposit's statement, nested in `ZetherPoolDepositHidden` (`transfer` the transfer entries' `ZetherMulti`)
    ("ZetherPoolDepositHiddenStatement", "bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock"),
    // ZAP-0022: the ragequit's statement, nested in `ZetherPoolRagequit`
    // ZPX-0010 (pool taxed payment): the taxed withdraw's named arguments, as its context hashes them
    ("ZetherPoolPayWithTax", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass"),
    ("ZetherPoolRagequitStatement", "bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock"),
    // ZAP-0020, ZAP-0061 (zether-pool L3 Task 4): the withdraws' statements, unsigned, their digests the `ctx` of the proofs
    ("ZetherPoolWithdraw", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock"),
    ("ZetherPoolWithdrawCtx", "ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash"),
    ("ZetherPoolWithdrawHidden", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock"),
    ("ZetherPoolWithdrawHiddenCtx", "ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash"),
    // SAU-0033, SAU-0014: the same two payments with a second auditor, its UA (and the reference's commitment) in the statement
    ("ZetherPoolWithdrawHiddenSecondAuditor", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId"),
    ("ZetherPoolWithdrawHiddenSecondAuditorCtx", "ZetherPoolWithdrawHiddenSecondAuditor w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash"),
    ("ZetherPoolPayWithTaxSecondAuditor", "bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass,bytes32 secondAuditorUA"),
    ("ZetherPoolPayWithTaxSecondAuditorCtx", "ZetherPoolPayWithTaxSecondAuditor p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash"),
    ("GrantTerms", "uint128 min,uint128 max,uint128 total,uint128 perWindow,uint32 window,uint64 validUntil,uint32 maxUses,bool delegable,bytes32 scope"),
    // the router ops of the wrap limits, the environments and the chain entries (clientkeys `STRUCTS`)
    ("WrapLimit", "uint24 perUser,uint64 tokenWide,uint32 period"),
    ("WrapLegLimits", "address underlying,uint8 unitExp,uint16 decayDays,WrapLimit wrapShort,WrapLimit wrapLong,WrapLimit unwrapShort,WrapLimit unwrapLong"),
    // CTR-GOV-0034: the members of the router's `UAPqzPoolExclude.path`
    ("PqzPoolDigest", "uint256 w0,uint256 w1"),
    // PQP-0081: a PQZ pool entry's delivery, a member of `UAPqzPoolDepositHidden`
    ("PqzPoolDelivery", "uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo"),
    // PQP-0109: the PQZ pool's three signed structs and the `ctx` structs its proofs bind ([`pqz_pool_typed_data`])
    ("PqzPoolPublicDeposit", "bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,PqzPoolDigest precommitment,bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock"),
    ("PqzPoolRagequitAuth", "PqzPoolRagequit op,bytes32 proofHash"),
    ("PqzPoolAspRoot", "bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock"),
    ("PqzPoolRagequit", "bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock"),
    ("PqzPoolNoteIn", "bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock"),
    ("PqzPoolWithdraw", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 amount,address relayer,uint64 fee,bytes32 feeRecipient,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock"),
    ("PqzPoolWithdrawHidden", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock"),
    ("PqzPoolWithdrawStepA", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock"),
    ("PqzPoolWithdrawStepB", "bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    // the taxed step B (spec 2026-12-22-pqz-pool-taxed-payment PPX-0041)
    ("PqzPoolPayWithTax", "bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    // SAU-0033, SAU-0039: the four payouts with a second auditor, C's fields after the twin's; the taxed one names no `payId`, its step A did
    ("PqzPoolWithdrawHiddenSecondAuditor", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId"),
    ("PqzPoolWithdrawStepASecondAuditor", "bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock,bytes32 secondAuditorUA,bytes32 payId"),
    ("PqzPoolWithdrawStepBSecondAuditor", "bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock,uint64 secondAuditorKeyVersion"),
    ("PqzPoolPayWithTaxSecondAuditor", "bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes16 salt,bytes32 taxAccount,bytes32 feePayee,uint64 payeeKeyVersion,uint64 taxKeyVersion,uint64 feeKeyVersion,uint64 secondAuditorKeyVersion,uint8 taxClass,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    ("PqzPoolLinkOpen", "bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes32 linkHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock"),
    ("Env", "address registry,address smartKeyAccountImpl,bool hedera,address[] deps,bytes32[] params,address[] libs,bytes32[] libCodeHashes"),
    ("ChainEntries", "address relayFeeRouter,bytes32 relayFeeRouterCodeHash,bytes32 relayFeeExecutorCodeHash,address complianceRegistry,bytes32 complianceRegistryCodeHash,address smartKeyAccountFactory,bytes32 smartKeyAccountFactoryCodeHash,address zetherStatements,bytes32 zetherStatementsCodeHash"),
    // T21 L40: the DEX's liquidity order (`trade/LiquidityLib.sol`, CTR-DEX-0030, -0031; [`liquidity_order_typed_data`])
    ("LiquidityToken", "address token,uint256 amount"),
    ("LiquidityOrder", "bytes32 from,LiquidityToken[] inputs,LiquidityToken[] outputs,address positionManager,address positionReader,uint256 positionIn,bytes32 positionPool,int24 tickLower,int24 tickUpper,uint128 minLiquidity,bytes32 recipient,uint256 fee,address relayer,uint8 flags,uint256 batch,uint256 nonce,uint256 validUntil"),
    // group 3f (PQZ verifier mode spec §5.1): what a PQZ verifier UA signs in the token's domain ([`pqz_verdict_typed_data`])
    ("PqzVerdict", "address token,uint256 chainId,bytes32 proofSystemId,bytes32 statementHash,bytes32 proofHash,uint32 pqzVerifierEpoch,uint64 validUntil"),
    // PQP-0113, VS-0003 (pqz-pool L3 Task 21): what a verifier request's subject signs, by its checked call alone
    ("PqzVerifyRequest", "bytes32 requestId,bytes32 statementHash,bytes32 proofHash,bytes32 verifier,bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt"),
];

const M: &str = "SCaaS MetaToken";
const Z: &str = "SCaaS ZetherToken";
const P: &str = "SCaaS PqzToken";
const WALLET: &str = "SCaaS MandateWallet";
const ACCOUNT: &str = "SCaaS SmartKeyAccount";
const DEX: &str = "SCaaS Dex";
const ROUTER: &str = "SCaaS GovernanceRouter";
/// The domains of clientkeys' contract groups, by name: `TOKENS` = `NORMAL` = `WRAPPED` = `REGULATED`, `CONFIDENTIAL` =
/// `WRAPPED_CONFIDENTIAL`, `ZETHER`, `PQZ`.
const TOKENS: &[&str] = &[M, Z, P];
const CONFIDENTIAL: &[&str] = &[Z, P];

/// One signed struct (clientkeys `OPS`), by its row name `name`: the struct `primary` (the row name but for `UAPqzRollOver`, the
/// PQZ `UARollOver`), `fields` the op's own (`<primary>(bytes32 from,<fields>,E)` for a `UA` name, else `address from`), or
/// with `raw` the whole struct; `on` its domains; `amount` the field of an AMOUNT fee class.
struct Op {
    name: &'static str,
    primary: &'static str,
    fields: &'static str,
    raw: bool,
    on: &'static [&'static str],
    amount: Option<&'static str>,
}
const fn op(
    name: &'static str,
    fields: &'static str,
    on: &'static [&'static str],
    amount: Option<&'static str>,
) -> Op {
    Op {
        name,
        primary: name,
        fields,
        raw: false,
        on,
        amount,
    }
}
const fn raw(name: &'static str, fields: &'static str, on: &'static [&'static str]) -> Op {
    Op {
        name,
        primary: name,
        fields,
        raw: true,
        on,
        amount: None,
    }
}
/// ua-mtx-merge (CTR-MTX-0030): one signed entry per operation, `UA<Op>` the merged entry on ids; an address struct only where the op
/// has no merged entry (the five wraps, every op of `SmartKeyAccount`).
const OPS: &[Op] = &[
    op("CancelNonce", "uint256 lane", &[ACCOUNT], None),
    op("UACancelNonce", "uint256 lane", &[M, Z, P, WALLET, ROUTER], None),
    op("UABurn", "uint256 amount", TOKENS, Some("amount")),
    op("Wrap", "uint256 amount", TOKENS, None),
    op("WrapLeg", "address underlying,uint256 amount", TOKENS, None),
    op("UAUnwrap", "uint256 wrapped,address recipient,uint256 minOut", TOKENS, Some("wrapped")),
    op("UAUnwrapLeg", "address underlying,uint256 wrapped,address recipient,uint256 minOut", TOKENS, Some("wrapped")),
    op("AddReserve", "address underlying,uint256 amount", TOKENS, None),
    op("WrapToUA", "address underlying,uint256 amount,bytes32 to", TOKENS, None),
    op("UAUnwrapToUA", "address underlying,uint256 wrapped,bytes32 to,uint256 minOut", TOKENS, Some("wrapped")),
    op("UAShield", "bytes32 toUA,uint256 amount", CONFIDENTIAL, None),
    op("WrapShield", "address underlying,uint256 amountIn,bytes32 toUA", CONFIDENTIAL, None),
    // group 3g (KV-10): Zether keeps `UARollOver(…,bytes32 ua,uint256 n,…)`; the PQZ rollover and prepare name the key version
    op("UARollOver", "bytes32 ua,uint256 n", &[Z], None),
    Op { name: "UAPqzRollOver", primary: "UARollOver", fields: "bytes32 ua,uint64 keyVersion,uint256 n", raw: false, on: &[P], amount: None },
    op("UAPrepareAcc", "bytes32 ua,uint64 keyVersion,uint256 half", &[P], None),
    op("UASetMandate", "address token,bytes32 delegate,uint128 maxPerPayment,uint128 maxPerPeriod,uint64 periodSeconds,uint64 expiry", &[WALLET], None),
    op("UASetPayee", "address token,bytes32 payee,bool allowed", &[WALLET], None),
    op("UARevokeMandate", "address token", &[WALLET], None),
    op("UAPayUnderMandate", "address token,bytes32 payee,uint256 amount,bytes32 entryRef,uint64 epoch", &[WALLET], None),
    op("UADelegateRevoke", "address token,uint64 epoch", &[WALLET], None),
    op("UAExecute", "address target,uint256 value,bytes data", &[WALLET], None),
    op("AddKey", "uint8 kind,bytes32 x,bytes32 y,bytes32 rpIdHash,bytes32 originHash", &[ACCOUNT], None),
    op("RemoveKey", "uint256 index", &[ACCOUNT], None),
    op("RotateKey", "uint256 index,uint8 kind,bytes32 x,bytes32 y,bytes32 rpIdHash,bytes32 originHash", &[ACCOUNT], None),
    op("SetGuardian", "address guardian", &[ACCOUNT], None),
    op("CancelRecovery", "", &[ACCOUNT], None),
    op("Execute", "address target,uint256 value,bytes data", &[ACCOUNT], None),
    op("UAPqzTransferSingle", "PqzTransferArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint", &[P], None),
    op("UAPqzTransferSingleCompact", "PqzTransferArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint", &[P], None),
    // PQP-0020 (pqz-pool L2 Task 10): the PQZ pool's hidden deposit, step 1 (op 1 to `POOL_SINK`), the envelope twin
    op("UAPqzPoolDepositHidden", "PqzTransferArgs args,PqzPoolDigest commitment,PqzPoolDelivery delivery,bytes proof,bytes accHint", &[P], None),
    // PTX-0030: the taxed confidential payment (op 16), the kinds 12 and 13 only
    op("UAPqzPayWithTax", "PqzPayWithTaxArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint", &[P], None),
    op("UAPqzTransfer", "PqzMultiArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint", &[P], None),
    op("UAPqzTransferCompact", "PqzMultiArgs args,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes proof,bytes accHint", &[P], None),
    op("UAPqzUnshield", "PqzBurnArgs args,uint256 amount,bytes32 recipient,bytes proof,bytes accHint", &[P], None),
    op("UAPqzUnshieldUnwrap", "PqzBurnArgs args,Unwrap unwrap,bytes proof,bytes accHint", &[P], None),
    op("UAZetherTransferSingle", "ZetherSingle args,bytes32 auditorUA,uint8 auditorCheck,bytes proof", &[Z], None),
    op("UAZetherTransfer", "ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof", &[Z], None),
    op("UAZetherTransferCompact", "ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes proof", &[Z], None),
    op("UAZetherUnshield", "ZetherBurn args,uint256 amount,bytes32 recipient,bytes proof", &[Z], None),
    op("UAZetherUnshieldUnwrap", "ZetherBurn args,Unwrap unwrap,bytes proof", &[Z], None),
    op("UAZetherPayWithTax", "ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes proof", &[Z], None),
    // SAU-0031: the two signed payments with a second auditor (`typed_ops_second_auditor.json`)
    op("UAZetherTransferSecondAuditor", "ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes32 payId,uint8 recordMode,bytes proof", &[Z], None),
    op("UAZetherPayWithTaxSecondAuditor", "ZetherTaxPay args,bytes32 auditorUA,uint8 auditorCheck,bytes32 secondAuditorUA,bytes proof", &[Z], None),
    // the same two of the PQZ token (`typed_ops_second_auditor_pqz.json`)
    op("UAPqzTransferSecondAuditor", "PqzMultiArgs args,PqzSecondAuditorArgs second,bytes proof,bytes accHint", &[P], None),
    op("UAPqzPayWithTaxSecondAuditor", "PqzPayWithTaxArgs args,PqzTaxSecondAuditorArgs second,bytes proof,bytes accHint", &[P], None),
    op("UARollOverSigned", "bytes32 ua,uint64 expectedPendingSeq,uint64 validUntilBlock", &[Z], None),
    op("UASetRollOverMode", "bytes32 ua,uint8 rollOverMode,uint64 validUntilBlock", &[Z], None),
    op("UARollOverBatch", "bytes32[] uas", &[Z], None),
    raw("UAPayeeFee", "UAMetaTransfer payment,uint256 fee,address feeRecipient,uint256 validUntil", TOKENS),
    // pay-meta-tax spec §5.2: the regulated kinds 8-13 sign in the base kinds' domains
    raw("UAPayWithTax", "UAMetaTransfer payment,uint8 taxMode,uint256 tax", TOKENS),
    raw("UARelayFee", relay_fee!("bytes32"), TOKENS),
    raw("UAWrapOrder", wrap_order!("bytes32"), TOKENS),
    raw("CancelUAOrder", "UATradeOrder order", TOKENS),
    raw("CancelUAWrapOrder", "UAWrapOrder order", TOKENS),
    raw("CancelDexOrder", "DexOrder order", &[DEX]),
    raw("ZetherRollOver", "bytes32 ua,uint64 accSeq,uint64 expectedPendingSeq,uint64 validUntilBlock", &[Z]),
    // the three-key model (CTR-PQZ-0038, CTR-PQZ-0040): the holder-signed rollover of an opening token, its own struct (no envelope)
    raw("PqzRollOver", "bytes32 ua,uint64 keyVersion,uint64 rollSeq,uint64 rolled,uint64 n,uint64[] skip,bytes32 entriesHash,uint64 validUntilBlock,bytes32 chainUid", &[P]),
    raw("ZetherSetRollOverMode", "bytes32 ua,uint8 mode,uint64 modeNonce,uint64 validUntilBlock", &[Z]),
    // ZAP-0017 (anonymity contract spec §5.2): the depositor's public deposit, its own struct (no envelope)
    raw("ZetherPoolDepositPublic", "bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock", &[Z]),
    // ZAP-0015 (anonymity contract spec §5.1): the depositor's hidden deposit, its own struct over its statement (no envelope)
    raw("ZetherPoolDepositHidden", "ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,bytes32 sigmaHash,bytes32 depositProofHash", &[Z]),
    // ZAP-0022 (anonymity contract spec §5.4): the depositor's ragequit, its own struct over its statement (no envelope)
    raw("ZetherPoolRagequit", "ZetherPoolRagequitStatement statement,bytes32 proofHash", &[Z]),
    // ZAP-0026 (anonymity contract spec §5.6): the pool's ASP posts a root, its own struct (no envelope)
    raw("ZetherPoolAspRoot", "bytes32 chainUid,bytes32 root,uint64 seq,uint64 validUntilBlock", &[Z]),
    // CTR-GOV-0033 Change (owner 2026-11-24): the keyed cancel, `lane` in the map the router checks for an op on `target`
    op("UACancelNonceFor", "address target,uint256 lane", &[ROUTER], None),
    op("UAGrantRole", "address target,uint8 bit,bytes32 account,bytes32 chainUid", &[ROUTER], None),
    op("UARevokeRole", "address target,uint8 bit,bytes32 account,bytes32 chainUid", &[ROUTER], None),
    op("UASetGrant", "address target,uint8 bit,bytes32 holder,GrantTerms terms,bytes32 chainUid", &[ROUTER], None),
    op("UACancelGrant", "address target,uint8 bit,bytes32 account,bytes32 chainUid", &[ROUTER], None),
    op("UADisableFeature", "address target,uint8 bit,bytes32 chainUid", &[ROUTER], None),
    // CTR-GOV-0038: who may be granted a role from now on
    op("UASetRoleHolderLevel", "address target,uint8 level,bytes32 chainUid", &[ROUTER], None),
    // ua-mtx-fix2 (P3-1, CTR-GOV-0027): the admin ops replace UA*Ownership; ua-mtx-fix3: every router op names `chainUid`
    op("UATransferAdmin", "address target,bytes32 newAdmin,bytes32 chainUid", &[ROUTER], None),
    op("UAAcceptAdmin", "address target", &[ROUTER], None),
    op("UARenounceAdmin", "address target,bytes32 chainUid", &[ROUTER], None),
    op("UARenounceRole", "address target,uint8 bit,bytes32 chainUid", &[ROUTER], None),
    op("UAMint", "address target,address to,uint256 amount,bytes32 chainUid", &[ROUTER], None),
    op("UAMintToUA", "address target,bytes32 to,uint256 amount,bytes32 chainUid", &[ROUTER], None),
    op("UADisableWrap", "address target,address leg,bytes32 reason,bytes32 chainUid", &[ROUTER], None),
    op("UAProposeRate", "address target,address leg,uint96 num,uint96 den,bytes32 chainUid", &[ROUTER], None),
    op("UACancelRate", "address target,bytes32 chainUid", &[ROUTER], None),
    op("UAExecuteRate", "address target,bytes32 chainUid", &[ROUTER], None),
    op("UASetMarket", "address target,address base,address quote,bool listed,bytes32 chainUid", &[ROUTER], None),
    op("UASetExchangeTarget", "address target,address exchangeTarget,bool listed,bytes32 chainUid", &[ROUTER], None),
    op("UASetListedOnly", "address target,bool on,bytes32 chainUid", &[ROUTER], None),
    op("UASetFeeSplit", "address target,uint32 relayerSharePpm,address treasury,bytes32 chainUid", &[ROUTER], None),
    // the factory's creations through the router (chain-neutral spec §4.4, S3; ua-mtx-merge T76): `target` the chain's
    // `OpenFactory`, the signing UA the creator, `initHash = keccak256(initArgs)` (`initCall` for an instance) signed
    op("UACreateToken", "address target,uint8 kind,uint64 version,bytes32 initHash,bytes32 salt", &[ROUTER], None),
    op("UACreateDex", "address target,uint64 version,bytes32 initHash,bytes32 salt", &[ROUTER], None),
    op("UACreateInstance", "address target,uint16 contractClass,uint16 kind,uint64 version,bytes32 initHash,bytes32 salt", &[ROUTER], None),
    // the regulated kinds' controls (regulated-kinds spec §3.1) and bit 23 `TAX` (pay-meta-tax spec §6.2)
    op("UAFreeze", "address target,bytes32 account,bytes32 ref,bytes32 recordId,bytes32 chainUid", &[ROUTER], None),
    op("UAUnfreeze", "address target,bytes32 account,bytes32 ref,bytes32 chainUid", &[ROUTER], None),
    op("UAForceTransfer", "address target,bytes32 recordId,uint256 amount,bytes32 chainUid", &[ROUTER], None),
    op("UAPause", "address target,bytes32 ref,uint64 until,bytes32 chainUid", &[ROUTER], None),
    op("UAUnpause", "address target,bytes32 ref,bytes32 chainUid", &[ROUTER], None),
    op("UARecordOrder", "address target,bytes32 orderId,bytes32 documentHash,bytes32 subject,bytes32 beneficiary,uint256 maxAmount,uint64 freezeUntil,bytes32 chainUid", &[ROUTER], None),
    op("UARevokeOrder", "address target,bytes32 recordId,bytes32 reasonRef,bytes32 chainUid", &[ROUTER], None),
    op("UAOperatorTransfer", "address target,bytes32 account,bytes32 to,uint256 amount,bytes32 ref,bytes32 chainUid", &[ROUTER], None),
    op("UASetTaxRate", "address target,uint32 ratePpm,bytes32 chainUid", &[ROUTER], None),
    op("UASetTaxRecipient", "address target,bytes32 taxRecipient,bytes32 chainUid", &[ROUTER], None),
    // the taxed confidential payment's configuration (PTX-0005 to PTX-0008; bits 23, 33, 34 of kinds 10 to 13)
    op("UASetConfTaxClass", "address target,uint8 taxClass,uint8 taxMode,uint32 rateMinPpm,uint32 rateMaxPpm,bool capped,uint64 floor,bytes32 chainUid", &[ROUTER], None),
    op("UARetireConfTaxClass", "address target,uint8 taxClass,bytes32 chainUid", &[ROUTER], None),
    op("UASetConfMinAmt", "address target,uint64 minAmt,bytes32 chainUid", &[ROUTER], None),
    op("UASetConfFeeFloors", "address target,uint32 feeRatePpm,uint64 feeFloor,bytes32 chainUid", &[ROUTER], None),
    op("UASetConfTaxAccount", "address target,bytes32 account,bytes32 chainUid", &[ROUTER], None),
    op("UASetTaxAccountOf", "address target,bytes32 seller,bytes32 account,bytes32 chainUid", &[ROUTER], None),
    // the PQZ verifier UA of the PQZ kinds 4, 5, 12, 13 (group 3f, PQZ verifier mode spec §4.2, §4.3): the owner's, no bit
    op("UAPqzSetVerifier", "address target,bytes32 next,bytes32 chainUid", &[ROUTER], None),
    op("UAPqzCancelVerifier", "address target,bytes32 chainUid", &[ROUTER], None),
    op("UAPqzRevokeVerifier", "address target,bytes32 chainUid", &[ROUTER], None),
    // round 3t (verifier fee), the wrap limits, the supply caps, the lists, the catalogue and the chain entries (clientkeys `OPS`)
    op("UASetVerifierFee", "address target,uint64 next,bytes32 chainUid", &[ROUTER], None),
    // group 3h (proof-path spec §5, PP-5): bit 24 `PQZ_PROOF`'s router op, the token's `proofStore` from its next debit
    op("UASetProofStore", "address target,uint8 next,bytes32 chainUid", &[ROUTER], None),
    // set-auditor (spec §8, CTR-GOV-0031): bit 32 `AUDITOR`'s two router ops (the new auditor's consent rides beside them)
    op("UASetAuditorKey", "address target,bytes newKey,uint32 epoch,bytes32 chainUid", &[ROUTER], None),
    op("UASetAuditorUA", "address target,bytes32 newAuditor,uint32 epoch,bytes32 chainUid", &[ROUTER], None),
    // the auditor list (ABS-0003 to ABS-0006), bit 32 too
    op("UAEnrolAuditorUA", "address target,bytes32 auditor,bytes32 chainUid", &[ROUTER], None),
    op("UAEnrolAuditorKey", "address target,bytes key,bytes32 chainUid", &[ROUTER], None),
    op("UAEnableAuditor", "address target,bytes32 auditorUA,bytes32 chainUid", &[ROUTER], None),
    op("UADisableAuditor", "address target,bytes32 auditorUA,bytes32 chainUid", &[ROUTER], None),
    op("UASetUaAuditor", "address target,bytes32 ua,bytes32 auditorUA,bytes32 chainUid", &[ROUTER], None),
    op("UASetUaAuditorGroup", "address target,bytes32 ua,uint32 group,bytes32 chainUid", &[ROUTER], None),
    op("UASetGroupAuditor", "address target,uint32 group,bytes32 auditorUA,bytes32 chainUid", &[ROUTER], None),
    op("UASetWrapLimits", "address target,WrapLegLimits[] legs,bool netUnwrap,bool wrapList,bool unwrapList,bytes32 chainUid", &[ROUTER], None),
    op("UASetWrapMember", "address target,bytes32 account,bool canWrap,bool canUnwrap,bytes32 chainUid", &[ROUTER], None),
    op("UASetMaxSupply", "address target,uint256 maxSupply,bytes32 chainUid", &[ROUTER], None),
    op("UASetMaxWrapSupply", "address target,uint256 maxWrapSupply,bytes32 chainUid", &[ROUTER], None),
    op("UASetAllowed", "address target,bytes32[] accounts,bool on,bytes32 chainUid", &[ROUTER], None),
    op("UASetDenied", "address target,bytes32[] accounts,bool on,bytes32 chainUid", &[ROUTER], None),
    op("UAEnableFeature", "address target,uint8 bit,bytes32 chainUid", &[ROUTER], None),
    // CTR-GOV-0034: bit 5's holder relays a pool exclusion, one op per entry shape
    op("UAPqzPoolExclude", "address target,uint64 depositNo,bytes32 ref,PqzPoolDigest[] path,bytes32 chainUid", &[ROUTER], None),
    op("UAZetherPoolExclude", "address target,bytes32 label,bytes32 ref,bytes32[32] siblings,bytes32 chainUid", &[ROUTER], None),
    op("UAPublishTokenEnv", "address target,uint8 kind,uint16 envVersion,bytes32 chainUid,Env env", &[ROUTER], None),
    op("UAPublishDexEnv", "address target,uint16 envVersion,bytes32 chainUid,Env env", &[ROUTER], None),
    op("UAPublishClassEnv", "address target,uint16 contractClass,uint16 kind,uint16 envVersion,bytes32 chainUid,Env env", &[ROUTER], None),
    op("UAApproveTokenRelease", "address target,uint8 kind,uint64 version,uint16 envVersion,bytes32 initcodeHash,bytes32 implArgsHash,bytes32 chainUid,address factory,uint32 adminGeneration,uint64 until", &[ROUTER], None),
    op("UAApproveDexRelease", "address target,uint64 version,uint16 envVersion,bytes32 initcodeHash,bytes32 implArgsHash,bytes32 chainUid,address factory,uint32 adminGeneration,uint64 until", &[ROUTER], None),
    op("UAApproveRelease", "address target,uint16 contractClass,uint16 kind,uint64 version,uint16 envVersion,bytes4 initSelector,bytes4 interfaceId,bytes32 initcodeHash,bytes32 implArgsHash,bytes32 chainUid,address factory,uint32 adminGeneration,uint64 until", &[ROUTER], None),
    op("UARevokeApproval", "address target,bytes32 key,bytes32 chainUid", &[ROUTER], None),
    op("UADeprecateToken", "address target,uint8 kind,uint64 version,bytes32 chainUid,string reason", &[ROUTER], None),
    op("UADeprecateDex", "address target,uint64 version,bytes32 chainUid,string reason", &[ROUTER], None),
    op("UADeprecateRelease", "address target,uint16 contractClass,uint16 kind,uint64 version,bytes32 chainUid,string reason", &[ROUTER], None),
    op("UASetTokenKindEnabled", "address target,uint8 kind,bool on,bytes32 chainUid", &[ROUTER], None),
    op("UASetClassKindEnabled", "address target,uint16 contractClass,uint16 kind,bool on,bytes32 chainUid", &[ROUTER], None),
    op("UASetKycProvider", "address target,bytes32 provider,bool enabled,bytes32 chainUid", &[ROUTER], None),
    op("UASetCompliance", "address target,bytes32[] accounts,uint64[] flags,uint64[] until,bytes32 chainUid", &[ROUTER], None),
    op("UASetChainEntries", "address target,ChainEntries entries,bytes32 chainUid", &[ROUTER], None),
    // set-auditor (spec §5.2): the new auditor's consent in a confidential token's domain (PQZ: its UA signature under
    // `auditor-consent`; Zether: the proof of possession over the digest)
    // ZPX-0003: the context the taxed pool withdraw is proven over; no entry of its own, nobody signs it
    raw("ZetherPoolPayWithTaxCtx", "ZetherPoolPayWithTax p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash", &[Z]),
    raw("AuditorConsent", "address token,bytes32 auditor,uint32 epoch,bytes32 chainUid", CONFIDENTIAL),
    // ABS-0006: an auditor's consent to a token's list
    raw("AuditorListConsent", "address token,bytes32 auditor,uint64 keyVersion,bytes32 chainUid", CONFIDENTIAL),
    // PTX-0032: the buyer's authorization of a taxed payment (purpose `pqz-tax-auth`); no typed route signs it (`policy.rs`)
    raw("PqzTaxAuth", "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck", &[P]),
    // SAU-0031: the payer's authorization of a payment with a second auditor, signed by the payment's own calls alone (`policy.rs`)
    raw("PqzSecondAuditorAuth", "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion,bytes32 payId,uint8 recordMode", &[P]),
    raw("PqzTaxSecondAuditorAuth", "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,bytes32 envHash,uint8 taxClass,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck,bytes32 secondAuditorUA,uint64 secondAuditorKeyVersion", &[P]),
    raw("PqzAuth", "uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck", &[P]),
];
/// The generic path's builders (clientkeys `metaTxTypedData`, `uaMetaTxTypedData`, `uaMetaTransferTypedData`,
/// `uaTradeOrderTypedData`, `tradeOrderTypedData` (a `DexOrder`), `invalidateNoncesTypedData`, `uaInvalidateNoncesTypedData`):
/// any domain name, this one when none is given (`MetaTransaction`: none, a name is required).
const FREE: &[(&str, Option<&str>)] = &[
    ("MetaTransaction", None),
    ("UAMetaTransaction", Some(M)),
    ("UAMetaTransfer", Some(M)),
    ("UATradeOrder", Some(M)),
    ("DexOrder", Some(DEX)),
    ("InvalidateNonces", Some(M)),
    ("UAInvalidateNonces", Some(M)),
];

/// A SCaaS struct: its primary type and own fields, its domains (empty: a generic-path struct, any name), its default domain name,
/// whether it closes with the envelope `E`, and its amount field.
pub(crate) struct Def {
    pub(crate) primary: &'static str,
    own: String,
    domains: &'static [&'static str],
    default_name: Option<&'static str>,
    pub(crate) envelope: bool,
    pub(crate) amount: Option<&'static str>,
}
fn op_def(o: &Op) -> Def {
    let own = if o.raw {
        o.fields.to_string()
    } else {
        let from = if o.primary.starts_with("UA") {
            "bytes32 from"
        } else {
            "address from"
        };
        [from, o.fields, E]
            .iter()
            .filter(|f| !f.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(",")
    };
    let default_name = match o.on {
        [one] => Some(*one),
        _ => None,
    };
    Def {
        primary: o.primary,
        own,
        domains: o.on,
        default_name,
        envelope: !o.raw,
        amount: o.amount,
    }
}
fn free_def(name: &str) -> Option<Def> {
    let (primary, default_name) = FREE.iter().find(|(n, _)| *n == name)?;
    let (_, own) = STRUCTS.iter().find(|(n, _)| n == primary)?;
    Some(Def {
        primary,
        own: own.to_string(),
        domains: &[],
        default_name: *default_name,
        envelope: false,
        amount: None,
    })
}
/// The SCaaS struct of row `name` (clientkeys `TYPED_OPS[name]`), or a generic-path struct.
pub(crate) fn def(name: &str) -> Option<Def> {
    OPS.iter()
        .find(|o| o.name == name)
        .map(op_def)
        .or_else(|| free_def(name))
}
/// A row of the op table only (clientkeys `TYPED_OPS[name]`; `checkOp` takes no generic-path struct).
pub(crate) fn op_row(name: &str) -> Option<Def> {
    OPS.iter().find(|o| o.name == name).map(op_def)
}
/// The SCaaS struct of primary type `primary` signed in the domain `name` (omitted: the only struct of that primary type).
fn def_in(primary: &str, name: Option<&str>) -> Result<Def> {
    let mut of = OPS.iter().filter(|o| o.primary == primary).peekable();
    if of.peek().is_none() {
        return free_def(primary).ok_or(Error::Argument);
    }
    let found: Vec<&Op> = of
        .filter(|o| name.is_none_or(|n| o.on.contains(&n)))
        .collect();
    match found.as_slice() {
        [o] => Ok(op_def(o)),
        _ => Err(Error::Argument),
    }
}

/// The SCaaS struct of row `name` (or a generic-path struct) and every struct it nests, keyed by type.
pub(crate) fn op_types(name: &str) -> Result<BTreeMap<String, Fields>> {
    types_of(&def(name).ok_or(Error::Argument)?)
}
fn types_of(d: &Def) -> Result<BTreeMap<String, Fields>> {
    let mut types = BTreeMap::new();
    types.insert(d.primary.to_string(), parse_fields(&d.own)?);
    let mut todo = vec![d.primary.to_string()];
    while let Some(t) = todo.pop() {
        for (_, ty) in types.get(&t).cloned().unwrap_or_default() {
            let (b, _) = base(&ty)?;
            if !atom(b) && !types.contains_key(b) {
                let (_, list) = STRUCTS
                    .iter()
                    .find(|(n, _)| *n == b)
                    .ok_or(Error::Argument)?;
                types.insert(b.to_string(), parse_fields(list)?);
                todo.push(b.to_string());
            }
        }
    }
    Ok(types)
}

/// clientkeys `opTypedData` and the generic builders: the SCaaS struct `primary_type` of the contract `contract` in its salted
/// domain `(name, "1", chain_id, contract, chain_uid)`, its message `message` in the canonical form (unbound `relayer` /
/// `feeRecipient` zeroed, nested too; spec §5.3). `name` must be one of the struct's domains (omitted: its only one); a primary type
/// signed as two structs (`UARollOver`: Zether's, and the PQZ row `UAPqzRollOver` with `keyVersion`) is the one of the domain named,
/// never chosen without one; a generic-path struct takes any name. `Argument`: no SCaaS struct of that name, another domain, a value
/// its type refuses.
pub fn scaas_typed_data(
    primary_type: &str,
    name: Option<&str>,
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    typed_data_of(
        &def_in(primary_type, name)?,
        name,
        contract,
        chain_id,
        chain_uid,
        message,
    )
}

/// The pool's statement structs (§5, ZAP-0019, ZAP-0061; zether-pool L3 Task 4): unsigned, each a statement digest under the
/// Zether token's salted domain, whose `digest mod r` is the proof's `ctx`.
#[cfg(feature = "zether")]
const POOL_STATEMENTS: [&str; 6] = [
    "ZetherPoolDepositHiddenStatement",
    "ZetherPoolRagequitStatement",
    "ZetherPoolWithdrawCtx",
    "ZetherPoolWithdrawHiddenCtx",
    "ZetherPoolWithdrawHiddenSecondAuditorCtx",
    "ZetherPoolPayWithTaxSecondAuditorCtx",
];

/// A pool statement struct `primary` ([`POOL_STATEMENTS`], or the taxed payment's) in the Zether token's salted domain, its message canonical.
/// `Argument`: another struct, a value its type refuses.
#[cfg(feature = "zether")]
pub fn pool_statement_typed_data(
    primary: &str,
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    // the taxed payment's (ZPX-0003) is a row of the typed-data table itself
    if primary == "ZetherPoolPayWithTaxCtx" {
        return scaas_typed_data(primary, Some(Z), contract, chain_id, chain_uid, message);
    }
    let primary = POOL_STATEMENTS
        .iter()
        .find(|p| **p == primary)
        .ok_or(Error::Argument)?;
    let (_, own) = STRUCTS
        .iter()
        .find(|(n, _)| n == primary)
        .ok_or(Error::Argument)?;
    let d = Def {
        primary,
        own: own.to_string(),
        domains: &[Z],
        default_name: Some(Z),
        envelope: false,
        amount: None,
    };
    typed_data_of(&d, Some(Z), contract, chain_id, chain_uid, message)
}

/// A pool family's custody attestation (ZAP-0053, PQP-0112) `ZetherPoolCustody` / `PqzPoolCustody{msig, member, role,
/// recordDigest}` in the portable domain (the registry's, as `UAMembership`): what the building member signs, a native
/// member the typed digest, a UA member `uaMessage(kind, the family's pool purpose, digest)`.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) fn pool_custody(
    family: PoolFamily,
    msig: &[u8; 32],
    member: &[u8; 32],
    role: u8,
    record_digest: &[u8; 32],
) -> Result<TypedData> {
    let f = |n: &str, t: &str| serde_json::json!({"name": n, "type": t});
    let (name, _, _) = family.custody_types();
    TypedData::from_value(serde_json::json!({
        "types": {name: [f("msig", "bytes32"), f("member", "bytes32"), f("role", "uint8"), f("recordDigest", "bytes32")]},
        "primaryType": name,
        "domain": {"name": crate::ua_portable::PORTABLE_DOMAIN_NAME, "version": crate::ua_portable::PORTABLE_DOMAIN_VERSION},
        "message": {"msig": to_hex(msig), "member": to_hex(member), "role": role, "recordDigest": to_hex(record_digest)},
    }))
}

/// "Role 1 binds the payee" (ZAP-0053, PQP-0112; controller call 298): `ZetherPoolCustodyDeposit` / `PqzPoolCustodyDeposit
/// {depositDigest, recipient, kemVersion, kemPkHash, k, aK}` in the portable domain; its struct hash is role 1's
/// `recordDigest`. The five payee terms are the request's the deposit was built on, for a self-deposit all zero (family 2's
/// `aK`, a `bytes`, empty).
#[cfg(any(feature = "zether", feature = "pqz"))]
pub(crate) fn pool_custody_deposit(
    family: PoolFamily,
    deposit_digest: &[u8; 32],
    recipient: &[u8; 32],
    kem_version: u64,
    kem_pk_hash: &[u8; 32],
    k: u32,
    a_k: &[u8],
) -> Result<TypedData> {
    let f = |n: &str, t: &str| serde_json::json!({"name": n, "type": t});
    let (_, name, a_k_type) = family.custody_types();
    TypedData::from_value(serde_json::json!({
        "types": {name: [f("depositDigest", "bytes32"), f("recipient", "bytes32"),
            f("kemVersion", "uint64"), f("kemPkHash", "bytes32"), f("k", "uint32"), f("aK", a_k_type)]},
        "primaryType": name,
        "domain": {"name": crate::ua_portable::PORTABLE_DOMAIN_NAME, "version": crate::ua_portable::PORTABLE_DOMAIN_VERSION},
        "message": {"depositDigest": to_hex(deposit_digest), "recipient": to_hex(recipient),
            "kemVersion": kem_version, "kemPkHash": to_hex(kem_pk_hash), "k": k, "aK": to_hex(a_k)},
    }))
}

/// The EIP-712 `encodeType` of a pool struct of §5 by name (a nested statement struct too). `Argument` for another name.
#[cfg(feature = "zether")]
pub(crate) fn pool_type_string(name: &str) -> Result<String> {
    if !name.starts_with("ZetherPool") {
        return Err(Error::Argument);
    }
    let d = match op_row(name) {
        Some(d) => d,
        None => {
            let (primary, own) = STRUCTS
                .iter()
                .find(|(n, _)| *n == name)
                .ok_or(Error::Argument)?;
            Def {
                primary,
                own: own.to_string(),
                domains: &[Z],
                default_name: Some(Z),
                envelope: false,
                amount: None,
            }
        }
    };
    let td = TypedData {
        types: types_of(&d)?,
        primary_type: d.primary.to_string(),
        domain: Map::new(),
        message: Value::Null,
    };
    Ok(td.encode_type())
}

/// The struct `primary` of `STRUCTS` valued `message` in the PQZ token's salted domain, no envelope.
fn pqz_token_struct(
    primary: &str,
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    let (primary, own) = STRUCTS
        .iter()
        .find(|(n, _)| *n == primary)
        .ok_or(Error::Argument)?;
    let d = Def {
        primary,
        own: own.to_string(),
        domains: &[P],
        default_name: Some(P),
        envelope: false,
        amount: None,
    };
    typed_data_of(&d, None, contract, chain_id, chain_uid, message)
}

/// The `PqzVerifyRequest` (VS-0003, PQP-0113; pqz-pool L3 Task 21) `message` in the PQZ token's salted domain: the facade's checked
/// call builds it from the request and signs it; the generic routes refuse it.
#[cfg(feature = "pqz")]
pub(crate) fn pqz_verify_request_typed_data(
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    pqz_token_struct("PqzVerifyRequest", contract, chain_id, chain_uid, message)
}

/// The fields of the PQZ pool's struct `name` (`type name,...`), for its ABI form.
#[cfg(feature = "pqz")]
pub(super) fn pqz_pool_fields(name: &str) -> Option<&'static str> {
    PQZ_POOL_STRUCTS.contains(&name).then_some(())?;
    STRUCTS.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
}

/// clientkeys `pqzVerdictTypedData` (group 3f, PQZ verifier mode spec §5.1): the `PqzVerdict` a PQZ verifier UA signs, in the PQZ
/// token's salted domain `("SCaaS PqzToken", "1", chain_id, contract, chain_uid)`, under the purpose `pqz-verdict` (a native verifier
/// over the registry's `uaAuthDigest`, a derived one over `uaMessage`). `message.token` and `message.chainId` repeat the domain (the
/// token checks them equal): another value is `Argument`, as is a value its type refuses.
pub fn pqz_verdict_typed_data(
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    let td = pqz_token_struct("PqzVerdict", contract, chain_id, chain_uid, message)?;
    let field = |f: &str, ty: &str| encode_atom(ty, td.message.get(f));
    if field("token", "address")? != encode_atom("address", Some(&to_hex(contract).into()))?
        || field("chainId", "uint256")? != encode_atom("uint256", Some(&chain_id.into()))?
    {
        return Err(Error::Argument);
    }
    Ok(td)
}

/// The structs of the PQZ pool with no row in the op table (PQP-0109; pqz-pool L3 Task 11): three signed by the pool's
/// checked calls alone, and the twelve whose `hashStruct` is a proof's `ctx`. `UAPqzPoolDepositHidden`, the relayed envelope,
/// is an op.
const PQZ_POOL_STRUCTS: [&str; 15] = [
    "PqzPoolPublicDeposit",
    "PqzPoolRagequitAuth",
    "PqzPoolAspRoot",
    "PqzPoolRagequit",
    "PqzPoolNoteIn",
    "PqzPoolWithdraw",
    "PqzPoolWithdrawHidden",
    "PqzPoolWithdrawStepA",
    "PqzPoolWithdrawStepB",
    "PqzPoolPayWithTax",
    "PqzPoolLinkOpen",
    "PqzPoolWithdrawHiddenSecondAuditor",
    "PqzPoolWithdrawStepASecondAuditor",
    "PqzPoolWithdrawStepBSecondAuditor",
    "PqzPoolPayWithTaxSecondAuditor",
];

/// Every `PqzPoolDigest` of the struct `ty` valued `v`, nested structs' included: each 64-bit lane of `w0` and `w1` below
/// the build's set's q (`PqzPoolTypes.canonical`).
#[cfg(feature = "pqz")]
fn digests_canonical(types: &BTreeMap<String, Fields>, ty: &str, v: &Value) -> Result<bool> {
    let Some(fields) = types.get(ty) else {
        return Ok(true);
    };
    for (n, t) in fields {
        let x = v.get(n).ok_or(Error::Argument)?;
        if t == "PqzPoolDigest" {
            for w in ["w0", "w1"] {
                let word = encode_atom("uint256", x.get(w))?;
                let below = |l: &[u8; 8]| u64::from_be_bytes(*l) < pqz_ffi::stmt::Q;
                if !word.as_chunks::<8>().0.iter().all(below) {
                    return Ok(false);
                }
            }
        } else if !digests_canonical(types, t, x)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `v` names every field of struct `ty` of `types`, a nested struct's too (none of them is an array's element).
fn complete(types: &BTreeMap<String, Fields>, ty: &str, v: &Value) -> bool {
    types.get(ty).is_none_or(|fields| {
        fields.iter().all(|(n, t)| {
            v.get(n)
                .is_some_and(|x| !x.is_null() && complete(types, t, x))
        })
    })
}

/// `Argument` unless `message`, a struct of the PQZ pool or the envelope that carries one, names every field of `td`'s type, a
/// nested struct's too (one missing is never signed as its zero), and every lane of its `PqzPoolDigest`s is below the set's q
/// (PQP-0008), as the token's `canonical` holds them at every entry (`PoolNotCanonical`): a struct it refuses is never signed
/// (Codex P2-4).
pub(crate) fn pqz_pool_form(td: &TypedData, message: &Value) -> Result<()> {
    let primary = td.primary_type();
    if !complete(&td.types, primary, message) {
        return Err(Error::Argument);
    }
    #[cfg(feature = "pqz")]
    if !digests_canonical(&td.types, primary, &td.message)? {
        return Err(Error::Argument);
    }
    Ok(())
}

/// Op 1's `PqzAuth` in the PQZ token's salted domain, every field given by its name (one missing: `Argument`, never its
/// zero; the domain's `token`, `chainId` and `chainUid` repeated): a hidden deposit's step 1 as its custody attestation
/// reads it (pqz-pool L3 Task 9). It signs nothing.
#[cfg(feature = "pqz")]
pub(crate) fn pqz_auth_typed_data(
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    let td = scaas_typed_data("PqzAuth", Some(P), contract, chain_id, chain_uid, message)?;
    let field = |f: &str, ty: &str| encode_atom(ty, td.message.get(f));
    if !complete(&td.types, "PqzAuth", message)
        || field("token", "address")? != encode_atom("address", Some(&to_hex(contract).into()))?
        || field("chainId", "uint256")? != encode_atom("uint256", Some(&chain_id.into()))?
        || field("chainUid", "bytes32")? != *chain_uid
    {
        return Err(Error::Argument);
    }
    Ok(td)
}

/// The PQZ pool struct `primary` (PQP-0109, clientkeys `POOL_TYPES`) in the PQZ token's salted domain `("SCaaS PqzToken", "1",
/// chain_id, contract, chain_uid)`, every field given by its name, a nested struct's too (one missing: `Argument`, never
/// its zero). [`TypedData::struct_hash`] is the `ctx` of the proof an unsigned
/// struct belongs to. `chainUid` and `token` (`PqzPoolRagequitAuth`: its `op`'s) repeat the domain (the token checks them
/// equal): another value is `Argument`, as is another struct or a value its type refuses. A signature over a signed one is a
/// checked call's (`facade::pqz_pool`); the generic routes refuse them all.
pub fn pqz_pool_typed_data(
    primary: &str,
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    if !PQZ_POOL_STRUCTS.contains(&primary) {
        return Err(Error::Argument);
    }
    let td = pqz_token_struct(primary, contract, chain_id, chain_uid, message)?;
    pqz_pool_form(&td, message)?;
    let m = td.message.get("op").unwrap_or(&td.message);
    if encode_atom("address", m.get("token"))?
        != encode_atom("address", Some(&to_hex(contract).into()))?
        || encode_atom("bytes32", m.get("chainUid"))? != *chain_uid
    {
        return Err(Error::Argument);
    }
    Ok(td)
}

/// clientkeys `liquidityOrderTypedData` (T21 L40; spec 2026-11-10-dex-liquidity.md §4.2): a `LiquidityOrder` in its DEX's
/// salted domain `("SCaaS Dex", "1", chain_id, dex, chain_uid)`, ids of 32 bytes (a native address zero-padded), every field
/// signed (no unbound field to zero), an unset field 0. Pinned by `vectors/ua/liquidity_kat.json`. `Argument` for a value its
/// type refuses (an `int24` tick out of range is refused, never zero-extended).
pub fn liquidity_order_typed_data(
    dex: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    order: &Value,
) -> Result<TypedData> {
    let (primary, own) = STRUCTS
        .iter()
        .find(|(n, _)| *n == "LiquidityOrder")
        .ok_or(Error::Argument)?;
    let d = Def {
        primary,
        own: own.to_string(),
        domains: &[DEX],
        default_name: Some(DEX),
        envelope: false,
        amount: None,
    };
    let td = typed_data_of(&d, None, dex, chain_id, chain_uid, order)?;
    td.digest()?; // every value in range
    Ok(td)
}

/// What a `RescueVault`'s admin signs (CTR-GOV-0025; spec 2026-11-12-rescue-vault.md), by its named fields; `seq` is the vault's
/// shared order, from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RescueVaultOp {
    /// `setRescuer(seq, newRescuer)`: `new_rescuer` not the zero address.
    SetRescuer { seq: u64, new_rescuer: [u8; 20] },
    /// `rotateAdmin(seq, newAdmin)`: `new_admin` a native UA (an EOA address in the low 160 bits, not 0).
    RotateAdmin { seq: u64, new_admin: [u8; 32] },
}

/// clientkeys `rescueVaultSetRescuerTypedData` / `rescueVaultRotateAdminTypedData` (T21 L40): `SetRescuer(uint64 seq,address
/// newRescuer)` / `RotateAdmin(uint64 seq,bytes32 newAdmin)` in the vault's chain-neutral domain `("SCaaS RescueVault", "1",
/// vault)` (no chainId, no salt: one signature serves the vault's address on every chain). Pinned by
/// `vectors/governance/rescue_vault_kat.json`. `Argument`: `seq` 0, a zero rescuer, a `newAdmin` that is 0 or not a native UA.
pub fn rescue_vault_typed_data(vault: &[u8; 20], op: RescueVaultOp) -> Result<TypedData> {
    let (primary, field, ty, seq, value) = match op {
        RescueVaultOp::SetRescuer { seq, new_rescuer } if new_rescuer != [0; 20] => (
            "SetRescuer",
            "newRescuer",
            "address",
            seq,
            to_hex(&new_rescuer),
        ),
        RescueVaultOp::RotateAdmin { seq, new_admin }
            if new_admin.get(..12) == Some(&[0; 12][..]) && new_admin != [0; 32] =>
        {
            (
                "RotateAdmin",
                "newAdmin",
                "bytes32",
                seq,
                to_hex(&new_admin),
            )
        }
        _ => return Err(Error::Argument),
    };
    if seq == 0 {
        return Err(Error::Argument);
    }
    let mut types = BTreeMap::new();
    types.insert(
        primary.to_string(),
        parse_fields(&format!("uint64 seq,{ty} {field}"))?,
    );
    let mut domain = Map::new();
    domain.insert("name".into(), "SCaaS RescueVault".into());
    domain.insert("version".into(), "1".into());
    domain.insert("verifyingContract".into(), to_hex(vault).into());
    let mut message = Map::new();
    message.insert("seq".into(), seq.to_string().into());
    message.insert(field.into(), value.into());
    let td = TypedData {
        types,
        primary_type: primary.into(),
        domain,
        message: Value::Object(message),
    };
    td.validate()?;
    Ok(td)
}

/// Root (c)'s derivation message (scaas-sdk spec §6.6; `wallet::roots::key_derivation_typed_data` gives the fixed fields):
/// `KeyDerivation(string warning,address account,uint32 set)` in the chain-free domain `("SCaaS key derivation", "1", salt)`.
#[cfg(feature = "roots")]
pub(crate) fn key_derivation_typed_data(
    account: &[u8; 20],
    set: u32,
    warning: &str,
    salt: &[u8; 32],
) -> Result<TypedData> {
    let mut types = BTreeMap::new();
    types.insert(
        "KeyDerivation".to_string(),
        parse_fields("string warning,address account,uint32 set")?,
    );
    let mut domain = Map::new();
    domain.insert("name".into(), "SCaaS key derivation".into());
    domain.insert("version".into(), "1".into());
    domain.insert("salt".into(), to_hex(salt).into());
    let mut message = Map::new();
    message.insert("warning".into(), warning.into());
    message.insert("account".into(), to_hex(account).into());
    message.insert("set".into(), set.to_string().into());
    let td = TypedData {
        types,
        primary_type: "KeyDerivation".into(),
        domain,
        message: Value::Object(message),
    };
    td.validate()?;
    Ok(td)
}

/// [`scaas_typed_data`] of one struct (a row of the op table: `checkOp` builds the op it was asked for, never another struct of the
/// same primary type).
pub(crate) fn typed_data_of(
    d: &Def,
    name: Option<&str>,
    contract: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<TypedData> {
    let name = match name {
        Some(n) if d.domains.is_empty() || d.domains.contains(&n) => n,
        None => d.default_name.ok_or(Error::Argument)?,
        Some(_) => return Err(Error::Argument),
    };
    let types = types_of(d)?;
    let mut domain = Map::new();
    domain.insert("name".into(), name.into());
    domain.insert("version".into(), "1".into());
    domain.insert("chainId".into(), chain_id.to_string().into());
    domain.insert("verifyingContract".into(), to_hex(contract).into());
    domain.insert("salt".into(), to_hex(chain_uid).into());
    let mut td = TypedData {
        types,
        primary_type: d.primary.to_string(),
        domain,
        message: Value::Null,
    };
    td.validate()?;
    td.message = td.canonical(d.primary, Some(message), &Cell::new(0))?;
    Ok(td)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A digest looks each type's text up once and hashes each struct's `encodeType` once, however many values stand under it:
    /// what the pass kept is what the next value gets, so a kept hash changed here changes the digest.
    #[test]
    fn a_type_is_looked_up_once_per_pass() {
        let td = TypedData::from_value(serde_json::json!({
            "types": {"S": [{"name": "v", "type": "T[]"}], "T": [{"name": "a", "type": "U[]"}],
                "U": [{"name": "x", "type": "uint8"}]},
            "primaryType": "S", "domain": {},
            "message": {"v": vec![serde_json::json!({"a": [{"x": 1}, {"x": 2}]}); 1024]},
        }))
        .unwrap();
        fn hashed<'a>(td: &'a TypedData, p: &Pass<'a>) -> [u8; 32] {
            let s = td.structure(&td.primary_type, p).unwrap();
            td.hash_struct(s, Some(&td.message), p).unwrap()
        }
        let p = Pass::default();
        let own = hashed(&td, &p);
        assert_eq!(own, td.struct_hash().unwrap());
        // S, T, U and `uint8`; the hashes of the three structs
        let kept = (p.at.borrow().len(), p.hashes.borrow().len());
        assert_eq!(kept, (4, 3));
        for s in p.at.borrow_mut().values_mut().flatten() {
            s.1[0] ^= 1;
        }
        assert_ne!(hashed(&td, &p), own, "a text looked up again");
        p.at.borrow_mut().clear();
        assert_eq!(hashed(&td, &p), own);
        p.at.borrow_mut().clear();
        for h in p.hashes.borrow_mut().values_mut() {
            h[0] ^= 1;
        }
        assert_ne!(hashed(&td, &p), own, "a type hashed again");
    }
}
