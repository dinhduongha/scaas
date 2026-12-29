// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A payload and its parts (CLI-QR-0004, §5): one info part that is complete on its own, then the numbered chunks of the payee's
//! signature object, then those of the payout keys. A chunk is a transport frame of one object's bytes; no chunk is read as a
//! parameter.
use crate::cbor::{decode, encode, Fields, Value};
use crate::request::{keccak, named, pairs, small, Bundle, PayRequest};
use crate::{QrError, BULK, BULK_PARTS, DATA, DATA_LEAST, LINES, PART, SIG_PARTS};

type Word = [u8; 32];

const MAGIC: &[u8] = b"SQ";
const VERSION: u8 = 1;
const PREFIX: usize = 3;
const INFO_TAG: &[u8] = b"scaas.qr.info.v1";
const SLOT: &str = "payee";
const PQZ_KEY: &str = "pool.bundle.pqzKey";
const OPEN_KEM: &str = "pool.bundle.openKem";
/// The signature object: 16 parts of the largest.
const SIGNATURE: usize = SIG_PARTS as usize * DATA;

/// The payee's signature object (`UASig`, CTR-UA-0036) with the digest its maker says it is over. Neither is checked here.
#[derive(Clone, PartialEq, Eq)]
pub struct PayeeSignature {
    pub digest: Word,
    pub sig: UaSig,
}

#[derive(Clone, PartialEq, Eq)]
pub struct UaSig {
    /// empty: the registry holds the key
    pub key_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub members: Vec<Member>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Member {
    pub index: u16,
    pub sig: Vec<u8>,
    pub members: Vec<NestedMember>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NestedMember {
    pub index: u16,
    pub sig: Vec<u8>,
}

/// The keys of a PQZ payout bundle, as `ua-rs` checks them against the bundle's own hashes.
#[derive(Clone, PartialEq, Eq)]
pub struct PayoutKeys {
    pub pqz_key: Vec<u8>,
    pub open_kem: Option<Vec<u8>>,
}

/// A whole request: its fields, its signature where it has one, its payout keys where it offers them.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload {
    pub request: PayRequest,
    pub signature: Option<PayeeSignature>,
    pub payout: Option<PayoutKeys>,
}

crate::name_only!(
    PayeeSignature,
    UaSig,
    Member,
    NestedMember,
    PayoutKeys,
    Payload
);

/// The CRC-32 of IEEE 802.3, reflected. ponytail: bit by bit over at most 82 KB, a table if it ever shows in a profile.
fn crc32(b: &[u8]) -> u32 {
    !b.iter().fold(!0u32, |c, x| {
        (0..8).fold(c ^ u32::from(*x), |c, _| {
            (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg())
        })
    })
}

fn part(m: Vec<(String, Value)>) -> Vec<u8> {
    [MAGIC, &[VERSION], &encode(&m)].concat()
}

/// The map of a part's canonical bytes.
fn open(bytes: &[u8]) -> Result<Fields, QrError> {
    if bytes.len() > PART {
        return Err(QrError::TooLarge);
    }
    match bytes.split_at_checked(PREFIX) {
        Some(([b'S', b'Q', VERSION], m)) => decode(m, PART - PREFIX).map(Fields::of),
        Some(([b'S', b'Q', _], _)) => Err(QrError::Version),
        _ => Err(QrError::Malformed),
    }
}

/// The fewest pieces no longer than `max` of one length, the last padded with zeros.
fn chunks(object: &[u8], max: usize) -> Vec<Vec<u8>> {
    let len = object.len().div_ceil(object.len().div_ceil(max).max(1));
    let pad = |c: &[u8]| {
        let mut v = c.to_vec();
        v.resize(len, 0);
        v
    };
    object.chunks(len.max(1)).map(pad).collect()
}

fn count(object: &[u8], max: usize, most: u32) -> Result<u32, QrError> {
    u32::try_from(object.len().div_ceil(max))
        .ok()
        .filter(|n| *n <= most)
        .ok_or(QrError::TooLarge)
}

fn frames(info: &Word, slot: Option<&str>, object: &[u8], max: usize) -> Vec<Vec<u8>> {
    let pieces = chunks(object, max);
    let n = pieces.len() as u64;
    let crc = crc32(object);
    pieces
        .into_iter()
        .zip(1u64..)
        .map(|(data, seq)| {
            let kind = if slot.is_some() { "sig" } else { "bulk" };
            part(pairs(vec![
                ("part", Some(Value::Text(kind.into()))),
                ("info", Some(Value::Bytes(info.to_vec()))),
                ("slot", slot.map(|s| Value::Text(s.into()))),
                ("seq", Some(Value::Uint(seq))),
                ("count", Some(Value::Uint(n))),
                ("len", Some(Value::Uint(object.len() as u64))),
                ("crc32", Some(Value::Uint(crc.into()))),
                ("data", Some(Value::Bytes(data))),
            ]))
        })
        .collect()
}

/// One frame of an object.
struct Frame {
    info: Word,
    signature: bool,
    seq: u32,
    count: u32,
    len: usize,
    crc: u32,
    data: Vec<u8>,
}

impl Frame {
    fn read(mut f: Fields) -> Result<Self, QrError> {
        let need = QrError::Malformed;
        let signature = match f.text("part", 64)?.as_deref() {
            Some("sig") => true,
            Some("bulk") => false,
            _ => return Err(need),
        };
        let x = Frame {
            info: f.word("info")?.ok_or(need)?,
            signature,
            seq: small(f.uint("seq")?)?.ok_or(need)?,
            count: f
                .uint("count")?
                .ok_or(need)?
                .try_into()
                .map_err(|_| QrError::TooLarge)?,
            len: small(f.uint("len")?)?.ok_or(need)?,
            crc: small(f.uint("crc32")?)?.ok_or(need)?,
            data: f.bytes("data")?.ok_or(need)?,
        };
        if signature && f.text("slot", 64)?.as_deref() != Some(SLOT) {
            return Err(need);
        }
        f.end()?;
        let (most, longest) = match signature {
            true => (SIG_PARTS, SIGNATURE),
            false => (BULK_PARTS, BULK),
        };
        if x.count > most || x.len > longest {
            return Err(QrError::TooLarge);
        }
        if x.count == 0 || x.len == 0 {
            return Err(need);
        }
        if x.seq == 0 || (signature && x.seq > x.count) {
            return Err(QrError::PartIndex);
        }
        if x.seq > x.count {
            // a repair frame, which only an animated display makes
            return Err(QrError::NotBuilt);
        }
        // one length for every piece, and no piece that is padding alone
        let count = x.count as usize;
        let one = x.len.div_ceil(count);
        if x.data.len() != one || (count - 1) * one >= x.len {
            return Err(need);
        }
        Ok(x)
    }
}

/// The object whose `frames` these are, all of one `count`: checked whole against its own length and CRC-32.
fn join(frames: Vec<Frame>, count: u32) -> Result<Result<Vec<u8>, u32>, QrError> {
    let mut held: Vec<Option<Frame>> = (0..count).map(|_| None).collect();
    let mut first: Option<(usize, u32)> = None;
    for f in frames {
        if f.count != count {
            return Err(QrError::PartCount);
        }
        if *first.get_or_insert((f.len, f.crc)) != (f.len, f.crc) {
            return Err(QrError::PartConflict);
        }
        let at = f.seq as usize - 1;
        let place = held.get_mut(at).ok_or(QrError::PartIndex)?;
        match place {
            Some(x) if x.data != f.data => return Err(QrError::PartConflict),
            _ => *place = Some(f),
        }
    }
    let missing = held.iter().filter(|x| x.is_none()).count() as u32;
    let Some((len, crc)) = first.filter(|_| missing == 0) else {
        return Ok(Err(missing));
    };
    let mut object =
        held.into_iter()
            .flatten()
            .map(|f| f.data)
            .fold(Vec::with_capacity(len), |mut o, d| {
                o.extend_from_slice(&d);
                o
            });
    if object.iter().skip(len).any(|b| *b != 0) {
        return Err(QrError::NotCanonical);
    }
    object.truncate(len);
    match crc32(&object) == crc {
        true => Ok(Ok(object)),
        false => Err(QrError::BulkMismatch),
    }
}

impl UaSig {
    fn encode(&self) -> Vec<u8> {
        let bytes = |b: &[u8]| Some(Value::Bytes(b.to_vec()));
        let nested = |m: &NestedMember| {
            named(vec![
                ("index", Some(Value::Uint(m.index.into()))),
                ("sig", bytes(&m.sig)),
            ])
        };
        let member = |m: &Member| {
            named(vec![
                ("index", Some(Value::Uint(m.index.into()))),
                ("sig", bytes(&m.sig)),
                (
                    "members",
                    Some(Value::Array(m.members.iter().map(nested).collect())),
                ),
            ])
        };
        encode(&pairs(vec![
            ("keyData", bytes(&self.key_data)),
            ("signature", bytes(&self.signature)),
            (
                "members",
                Some(Value::Array(self.members.iter().map(member).collect())),
            ),
        ]))
    }

    fn decode(object: &[u8]) -> Result<Self, QrError> {
        let need = QrError::Malformed;
        let mut f = Fields::of(decode(object, SIGNATURE)?);
        let members = f
            .array("members")?
            .ok_or(need)?
            .into_iter()
            .map(|mut m| {
                let nested = m.array("members")?.ok_or(need)?.into_iter().map(|mut n| {
                    let x = NestedMember {
                        index: small(n.uint("index")?)?.ok_or(need)?,
                        sig: n.bytes("sig")?.ok_or(need)?,
                    };
                    n.end()?;
                    Ok(x)
                });
                let x = Member {
                    members: nested.collect::<Result<_, _>>()?,
                    index: small(m.uint("index")?)?.ok_or(need)?,
                    sig: m.bytes("sig")?.ok_or(need)?,
                };
                m.end()?;
                Ok(x)
            })
            .collect::<Result<_, _>>()?;
        let s = UaSig {
            key_data: f.bytes("keyData")?.ok_or(need)?,
            signature: f.bytes("signature")?.ok_or(need)?,
            members,
        };
        f.end()?;
        Ok(s)
    }
}

impl PayoutKeys {
    /// By the literal paths a request may pin.
    fn by_path(&self) -> Vec<(&'static str, &[u8])> {
        let open = self.open_kem.as_deref().map(|k| (OPEN_KEM, k));
        [Some((PQZ_KEY, self.pqz_key.as_slice())), open]
            .into_iter()
            .flatten()
            .collect()
    }

    fn encode(&self) -> Vec<u8> {
        let v = |(p, k): (&'static str, &[u8])| (p, Some(Value::Bytes(k.to_vec())));
        encode(&pairs(self.by_path().into_iter().map(v).collect()))
    }

    fn fits(&self, b: &Bundle) -> bool {
        self.open_kem.is_some() == b.opens() && self.by_path().iter().all(|(_, k)| !k.is_empty())
    }
}

/// What the info part declares of the bulk.
struct Bulk {
    len: u64,
    k: u32,
    /// `(path, length, keccak256)`
    pins: Vec<(&'static str, u64, Word)>,
}

fn pins(mut f: Fields, bundle: &Bundle) -> Result<Vec<(&'static str, u64, Word)>, QrError> {
    let open = bundle.opens().then_some(OPEN_KEM);
    let mut v = vec![];
    for path in [Some(PQZ_KEY), open].into_iter().flatten() {
        // a pin the bundle asks for is a field that is missing
        let mut p = f.map(path)?.ok_or(QrError::Malformed)?;
        let len = p.uint("len")?.ok_or(QrError::Malformed)?;
        v.push((path, len, p.word("hash")?.ok_or(QrError::Malformed)?));
        p.end()?;
    }
    let sum = v.iter().fold(0u64, |a, (_, l, _)| a.saturating_add(*l));
    if !f.rest().is_empty() || v.iter().any(|(_, l, _)| *l == 0) || sum > BULK as u64 {
        return Err(QrError::PinRefused);
    }
    Ok(v)
}

/// An info part: the request, its signature slot and its bulk as declared.
struct Info {
    request: PayRequest,
    slot: Option<(Word, u32)>,
    bulk: Option<Bulk>,
}

impl Info {
    fn read(mut f: Fields) -> Result<Self, QrError> {
        let need = QrError::Malformed;
        let request = PayRequest::read(&mut f)?;
        let mut sigs = f.map("sigs")?.ok_or(need)?;
        let slot = match sigs.map(SLOT)? {
            None => None,
            Some(mut s) => {
                let digest = s.word("digest")?.ok_or(need)?;
                let n = s.uint("count")?.ok_or(need)?;
                s.end()?;
                if n > SIG_PARTS.into() {
                    return Err(QrError::TooLarge);
                }
                Some((
                    digest,
                    u32::try_from(n).ok().filter(|n| *n > 0).ok_or(need)?,
                ))
            }
        };
        sigs.end()?;
        let bundle = request.pool.as_ref().and_then(|p| p.bundle.as_ref());
        let bulk = match bundle {
            // beside no bundle it is an unknown field
            None => None,
            Some(b) => {
                let mut m = f.map("bulk")?.ok_or(need)?;
                let len = m.uint("len")?.ok_or(need)?;
                let k = m.uint("k")?.ok_or(need)?;
                if len > BULK as u64 || k > BULK_PARTS.into() {
                    return Err(QrError::TooLarge);
                }
                let pins = pins(m.map("pins")?.ok_or(need)?, b)?;
                m.end()?;
                // §5.4: the fragments' count is the length's own, so one object has one set of parts
                if k == 0 || k != len.div_ceil(DATA_LEAST as u64) {
                    return Err(need);
                }
                let k = u32::try_from(k).map_err(|_| need)?;
                Some(Bulk { len, k, pins })
            }
        };
        f.end()?;
        Ok(Info {
            request,
            slot,
            bulk,
        })
    }
}

impl Bulk {
    fn open(&self, object: &[u8]) -> Result<PayoutKeys, QrError> {
        if object.len() as u64 != self.len {
            return Err(QrError::BulkMismatch);
        }
        let mut f = Fields::of(decode(object, BULK)?);
        let mut keys = vec![];
        for (path, len, hash) in &self.pins {
            let k = f.bytes(path)?.ok_or(QrError::BulkMissing)?;
            if k.len() as u64 != *len || keccak(&[&k]) != *hash {
                return Err(QrError::BulkMismatch);
            }
            keys.push(k);
        }
        f.end().map_err(|_| QrError::BulkMismatch)?;
        let mut keys = keys.into_iter();
        Ok(PayoutKeys {
            pqz_key: keys.next().ok_or(QrError::BulkMissing)?,
            open_kem: keys.next(),
        })
    }
}

impl Payload {
    /// The request's fields and what goes with them agree.
    pub(crate) fn check(&self) -> Result<(), QrError> {
        self.request.check()?;
        let bundle = self.request.pool.as_ref().and_then(|p| p.bundle.as_ref());
        match (bundle, &self.payout) {
            (None, None) => Ok(()),
            (Some(b), Some(k)) if k.fits(b) => Ok(()),
            (Some(_), None) => Err(QrError::BulkMissing),
            _ => Err(QrError::Malformed),
        }
    }

    /// The payload's parts in file order: the info part, the signature's, the bulk's. `data_max` is the most data a signature
    /// part carries, [`DATA_LEAST`] to [`DATA`].
    pub fn parts(&self, data_max: usize) -> Result<Vec<Vec<u8>>, QrError> {
        self.check()?;
        if !(DATA_LEAST..=DATA).contains(&data_max) {
            return Err(QrError::TooLarge);
        }
        let sig = match &self.signature {
            None => None,
            Some(s) => {
                let object = s.sig.encode();
                let n = count(&object, data_max, SIG_PARTS)?;
                Some((s.digest, n, object))
            }
        };
        let bulk = match &self.payout {
            None => None,
            Some(keys) => {
                let object = keys.encode();
                if object.len() > BULK {
                    return Err(QrError::TooLarge);
                }
                let k = count(&object, DATA_LEAST, BULK_PARTS)?;
                let pin = |(path, key): (&'static str, &[u8])| {
                    let pin = named(vec![
                        ("len", Some(Value::Uint(key.len() as u64))),
                        ("hash", Some(Value::Bytes(keccak(&[key]).to_vec()))),
                    ]);
                    (path, Some(pin))
                };
                let map = named(vec![
                    ("len", Some(Value::Uint(object.len() as u64))),
                    ("k", Some(Value::Uint(k.into()))),
                    (
                        "pins",
                        Some(named(keys.by_path().into_iter().map(pin).collect())),
                    ),
                ]);
                Some((map, object))
            }
        };
        let slot = sig.as_ref().map(|(digest, n, _)| {
            named(vec![
                ("digest", Some(Value::Bytes(digest.to_vec()))),
                ("count", Some(Value::Uint((*n).into()))),
            ])
        });
        let mut m = self.request.fields();
        m.extend(pairs(vec![
            ("sigs", Some(named(vec![(SLOT, slot)]))),
            ("bulk", bulk.as_ref().map(|(map, _)| map.clone())),
        ]));
        let info = part(m);
        if info.len() > PART {
            return Err(QrError::InfoTooLarge);
        }
        let bound = keccak(&[INFO_TAG, &info]);
        let mut parts = vec![info];
        if let Some((.., object)) = &sig {
            parts.extend(frames(&bound, Some(SLOT), object, data_max));
        }
        if let Some((_, object)) = &bulk {
            parts.extend(frames(&bound, None, object, DATA_LEAST));
        }
        Ok(parts)
    }

    /// The payload of `parts`, in any order; a part given twice is one. Every declared part must be there, and none may be of
    /// another payload.
    pub fn from_parts<P: AsRef<[u8]>>(parts: &[P]) -> Result<Self, QrError> {
        // the count and each length before any is decoded
        if parts.len() > LINES || parts.iter().any(|p| p.as_ref().len() > PART) {
            return Err(QrError::TooLarge);
        }
        let mut info: Option<(&[u8], Info)> = None;
        let (mut sig, mut bulk, mut bound) = (vec![], vec![], vec![]);
        for p in parts {
            let p = p.as_ref();
            let f = open(p)?;
            if f.holds("part") {
                let x = Frame::read(f)?;
                bound.push(x.info);
                if x.signature { &mut sig } else { &mut bulk }.push(x);
                continue;
            }
            match &info {
                Some((held, _)) if *held == p => {}
                Some(_) => return Err(QrError::InfoConflict),
                None => info = Some((p, Info::read(f)?)),
            }
        }
        let Some((bytes, info)) = info else {
            return Err(match parts.is_empty() {
                true => QrError::Malformed,
                false => QrError::Incomplete {
                    signature: 0,
                    bulk: 0,
                },
            });
        };
        let hash = keccak(&[INFO_TAG, bytes]);
        if bound.iter().any(|b| *b != hash) {
            return Err(QrError::PartForeign);
        }
        let none = bulk.is_empty();
        let sig = match info.slot {
            None if sig.is_empty() => None,
            // a frame of a slot, or of a bulk, that is not declared
            None => return Err(QrError::PartCount),
            Some((digest, n)) => Some((digest, join(sig, n)?)),
        };
        let bulk = match info.bulk {
            None if bulk.is_empty() => None,
            None => return Err(QrError::PartCount),
            Some(b) => {
                let object = join(bulk, b.k)?;
                Some((b, object))
            }
        };
        let gone = |x: Option<&Result<Vec<u8>, u32>>| match x {
            Some(Err(n)) => *n,
            _ => 0,
        };
        let missing = (
            gone(sig.as_ref().map(|s| &s.1)),
            gone(bulk.as_ref().map(|b| &b.1)),
        );
        let (signature, payout) = match (missing, sig, bulk) {
            ((0, 0), sig, bulk) => (sig, bulk),
            // the keys travel by another channel, which this call does not take
            ((0, _), ..) if none => return Err(QrError::BulkMissing),
            ((signature, bulk), ..) => return Err(QrError::Incomplete { signature, bulk }),
        };
        let signature = match signature {
            Some((digest, Ok(object))) => Some(PayeeSignature {
                digest,
                sig: UaSig::decode(&object)?,
            }),
            _ => None,
        };
        let payout = match payout {
            Some((b, Ok(object))) => Some(b.open(&object)?),
            _ => None,
        };
        let p = Payload {
            request: info.request,
            signature,
            payout,
        };
        p.check()?;
        Ok(p)
    }
}
