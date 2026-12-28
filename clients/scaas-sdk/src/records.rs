// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The registry records a stored portable signature is checked against (CTR-UA-0074's reader rule): the signer's, an `msig`'s
//! members' two levels down, and an `msig`'s structure at the version a signature names. Read at one block of one endpoint, an
//! app core's record check ([`crate::app_core`]) and a payment KEM record's (`crate::confidential`) alike. UNAUDITED.
#![cfg_attr(not(any(feature = "app-core", feature = "pqz")), allow(dead_code))]
use crate::line::{call_at, At};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::ua_portable::{MsigMember, MsigStructure, UASig};
use std::collections::BTreeMap;

/// One registry record as a stored portable signature's check reads it: `(kind, keyData)` of `registrationOf`, an `msig`'s current
/// structure with its `enabled` word (`None`: never updated) and `version`, the structures of the versions the record's tags
/// name (`msigAt`, CTR-UA-0074: [`tagged_versions`]) and its accepted bits (`msigStateOf.accepted`: acceptance is per slot and
/// permanent, CTR-UA-0037; each check masks them by the `enabled` word of the version it reads, the reader rule's step 4).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rec {
    kind: u16,
    key_data: Vec<u8>,
    current: Option<(Vec<u8>, [u8; 32])>,
    version: u64,
    at: BTreeMap<u64, (Vec<u8>, [u8; 32])>,
    active: [u8; 32],
}

/// The records one read takes at most: a UA, its members and their members (two levels).
// ponytail: a fixed cap of records per verification; past it the rest is unread and the verdict false (fail closed)
const RECORDS_MAX: usize = 512;
/// A registered key's data read from `registrationOf`, at most (an `msig` of 256 slots is 9,220 bytes).
const KEY_DATA_MAX: u64 = 1 << 16;
pub(crate) const MSIG: u16 = 0x0120;

/// A stored portable signature of a signer of `kind` (a single key's bytes; an `msig`'s `MemberSig[]` and its version tag);
/// `None`: it does not decode.
#[cfg(feature = "pqz")]
pub(crate) fn stored_sig(kind: u16, stored: &[u8]) -> Option<UASig> {
    if kind != MSIG {
        return Some(UASig {
            signature: stored.to_vec(),
            ..UASig::default()
        });
    }
    let (body, tag) = scaas_ua::ua_portable::split_stored_tag(stored);
    Some(UASig {
        key_data: vec![],
        signature: tag.to_vec(),
        members: scaas_ua::ua_portable::decode_member_sigs(body)?,
    })
}

/// The records of one read, by id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Recs(BTreeMap<[u8; 32], Rec>);

impl Recs {
    #[cfg(feature = "app-core")]
    pub(crate) fn is_msig(&self, id: &[u8; 32]) -> bool {
        self.0.get(id).is_some_and(|r| r.kind == MSIG)
    }

    /// `ua_portable::Members`: `(kind, key data)` of a record read.
    pub(crate) fn members(&self, id: [u8; 32]) -> Option<(u16, Vec<u8>)> {
        self.0.get(&id).map(|r| (r.kind, r.key_data.clone()))
    }

    /// `ua_portable::MsigAt` over the versions read (`None`: the current one; version 0 the first structure, every slot).
    pub(crate) fn msig_at(
        &self,
        id: [u8; 32],
        version: Option<u64>,
    ) -> Option<(Vec<u8>, [u8; 32], u64)> {
        let r = self.0.get(&id)?;
        match version {
            Some(v) if v != r.version => r.at.get(&v).map(|(d, en)| (d.clone(), *en, v)),
            _ => r.current.clone().map(|(d, en)| (d, en, r.version)),
        }
    }

    /// `ua_portable::Accepted`: slot `i` of `id` agreed.
    pub(crate) fn accepted(&self, id: [u8; 32], i: u16) -> bool {
        self.0.get(&id).is_some_and(|r| bit(&r.active, i))
    }

    /// The records as a list, a map's keys being no JSON names.
    #[cfg(feature = "pqz")]
    pub(crate) fn to_list(&self) -> Vec<([u8; 32], Rec)> {
        self.0.iter().map(|(k, r)| (*k, r.clone())).collect()
    }

    #[cfg(feature = "pqz")]
    pub(crate) fn of_list(l: Vec<([u8; 32], Rec)>) -> Self {
        Self(l.into_iter().collect())
    }
}

pub(crate) fn word(out: &[u8], at: usize) -> Option<[u8; 32]> {
    out.get(at..at.checked_add(32)?)?.try_into().ok()
}

/// A word that is a number at most `max`.
pub(crate) fn small(out: &[u8], at: usize, max: u64) -> Option<usize> {
    let w = word(out, at)?;
    let (hi, lo) = w.split_at(24);
    let n = u64::from_be_bytes(lo.try_into().ok()?);
    (hi.iter().all(|b| *b == 0) && n <= max)
        .then(|| usize::try_from(n).ok())
        .flatten()
}

/// `bytes` at the head offset `head` of the tuple at `base`, at most `max` bytes.
pub(crate) fn dyn_bytes(out: &[u8], base: usize, head: usize, max: u64) -> Option<Vec<u8>> {
    let o = base.checked_add(small(out, head, 1 << 24)?)?;
    let n = small(out, o, max)?;
    out.get(o + 32..o + 32 + n).map(<[u8]>::to_vec)
}

/// `msigOf(ua)`: `(uint16 threshold, (uint16 kind, bytes32 id, uint16 weight)[] members)`, at most 256 members, as key data.
pub(crate) fn decode_structure(out: &[u8]) -> Option<Vec<u8>> {
    let base = small(out, 0, 1 << 20)?;
    let threshold = u16::try_from(small(out, base, u64::from(u16::MAX))?).ok()?;
    let list = base.checked_add(small(out, base + 32, 1 << 20)?)?;
    let n = small(out, list, 256)?;
    let members = (0..n)
        .map(|i| {
            let at = list + 32 + 96 * i;
            Some(MsigMember {
                kind: u16::try_from(small(out, at, u64::from(u16::MAX))?).ok()?,
                id: out.get(at + 32..at + 64)?.try_into().ok()?,
                weight: u16::try_from(small(out, at + 64, u64::from(u16::MAX))?).ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(MsigStructure { threshold, members }.key_data())
}

fn bit(w: &[u8; 32], i: u16) -> bool {
    let i = usize::from(i);
    i < 256 && w.get(31 - i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1)
}

/// The records of `ua`, its members and theirs (two levels, at most [`RECORDS_MAX`]) at the read's block, each read at the
/// generation that holds it (F2, [`crate::line::Line`]): an unregistered id has none, a malformed answer is unread (the
/// verdict false, never another endpoint's answer: R7 of spec §9.4).
pub(crate) async fn records(
    pool: &EvmPool,
    at: &At,
    line: &crate::line::Line,
    ua: [u8; 32],
) -> Result<Recs, ReadError> {
    let mut out = BTreeMap::new();
    let mut todo = vec![(ua, 0u8)];
    while let Some((id, depth)) = todo.pop() {
        if out.len() >= RECORDS_MAX || out.contains_key(&id) || scaas_ua::in_native_space(&id) {
            continue;
        }
        let Some(registry) = line.holder(pool, at, id).await? else {
            continue;
        };
        let r = call_at(pool, at, registry, "registrationOf(bytes32)", &[id]).await?;
        let Some(kind) = small(&r, 0, u64::from(u16::MAX)).and_then(|k| u16::try_from(k).ok())
        else {
            continue;
        };
        let Some(key_data) = dyn_bytes(&r, 0, 32, KEY_DATA_MAX) else {
            continue;
        };
        if kind == 0 {
            continue;
        }
        let mut rec = Rec {
            kind,
            key_data,
            current: None,
            version: 0,
            at: BTreeMap::new(),
            active: [0; 32],
        };
        if kind == MSIG {
            let st = call_at(pool, at, registry, "msigStateOf(bytes32)", &[id]).await?;
            let (Some(version), Some(enabled), Some(accepted)) =
                (small(&st, 0, u64::MAX), word(&st, 32), word(&st, 64))
            else {
                continue;
            };
            let structure = if version != 0 {
                let c = call_at(pool, at, registry, "msigOf(bytes32)", &[id]).await?;
                let Some(c) = decode_structure(&c) else {
                    continue;
                };
                rec.current = Some((c.clone(), enabled));
                rec.version = version as u64;
                c
            } else {
                rec.key_data.clone()
            };
            // CTR-UA-0074 step 4: the accepted bits as they are; the version a record names gives its `enabled` word
            rec.active = accepted;
            if depth < 2 {
                if let Ok(m) = scaas_ua::ua_portable::MsigStructure::from_key_data(&structure) {
                    todo.extend(m.members.iter().map(|x| (x.id, depth + 1)));
                }
            }
        }
        out.insert(id, rec);
    }
    Ok(Recs(out))
}

/// CTR-UA-0074 (the reader rule): `msigAt` of each version the tags of `sig` name, the signer `id`'s (`signature`) and each signing
/// `msig` member slot's (`MemberSig.sig`, at most 16), into `recs`: a kept record is judged at the version it names, never the
/// current one. A tag that does not decode or names version 0 reads nothing (version 0 is the registration's structure); an
/// answer that does not decode is unread (the verdict false).
pub(crate) async fn tagged_versions(
    pool: &EvmPool,
    at: &At,
    line: &crate::line::Line,
    id: [u8; 32],
    sig: &UASig,
    recs: &mut Recs,
) -> Result<(), ReadError> {
    use scaas_ua::ua_portable::{tag_version, MsigStructure};
    let Some(r) = recs.0.get(&id).filter(|r| r.kind == MSIG) else {
        return Ok(());
    };
    let mut want = vec![(id, tag_version(&sig.signature))];
    if let Ok(s) = MsigStructure::from_key_data(r.current.as_ref().map_or(&r.key_data, |c| &c.0)) {
        for m in &sig.members {
            if let Some(x) = s
                .members
                .get(usize::from(m.index))
                .filter(|x| x.kind == MSIG)
            {
                want.push((x.id, tag_version(&m.sig)));
            }
        }
    }
    // a quorum names at most 16 slots (CTR-UA-0009): one read for each version named, at most 17
    want.sort_unstable();
    want.dedup();
    for (x, v) in want.into_iter().take(17) {
        let Some(v) = v.filter(|v| *v > 0) else {
            continue;
        };
        let Some(registry) = line.holder(pool, at, x).await? else {
            continue;
        };
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        let out = call_at(pool, at, registry, "msigAt(bytes32,uint64)", &[x, w]).await?;
        if let (Some(d), Some(en), Some(r)) =
            (decode_structure(&out), word(&out, 32), recs.0.get_mut(&x))
        {
            r.at.insert(v, (d, en));
        }
    }
    Ok(())
}
