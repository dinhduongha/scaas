// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 21 (PQP-0099): the `UASig` of an `msig` verifier assembled from its members' parts: at accepted, enabled slots,
//! verifying, one a slot, by index, the shortest prefix that reaches the threshold, the version's tag. Every assembled answer is
//! accepted by the ordinary check (`check_authorization_current`). UNAUDITED.
use pqz_ffi::stmt as st;
use scaas_ua::facade::pqz_pool::{assemble_verdict, pqz_pool_call, PqzPoolDomain, PqzPoolHandles};
use scaas_ua::ua_portable::{
    check_authorization_current, MemberSig, MsigMember, MsigStructure, UASig,
};
use scaas_ua::wallet::{
    msig_slot_sig_current, pqz_verdict_typed_data, Error, Network, Signer, Slot, Wallet,
};
use scaas_ua::{derive_ua, purpose_tag, Domain};
use serde_json::{json, Value};

#[path = "support/pool_body.rs"]
mod pool_body;

type Word = [u8; 32];
/// A member's id, kind and `keyData`.
type Id = (Word, u16, Vec<u8>);
const UID: Word = [0xC1; 32];
const DOMAIN: PqzPoolDomain = PqzPoolDomain {
    contract: [0x11; 20],
    chain_id: 22779,
    chain_uid: UID,
};
const REG: Domain = Domain {
    generation: 1,
    chain_id: 22779,
    registry: [0x22; 20],
    chain_uid: UID,
};

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn verdict(until: u64) -> Value {
    json!({"token": hx(&DOMAIN.contract), "chainId": DOMAIN.chain_id, "proofSystemId": hx(&st::PQZL_ID),
        "statementHash": hx(&[0x5a; 32]), "proofHash": hx(&[0xb9; 32]), "pqzVerifierEpoch": 2,
        "validUntil": until.to_string()})
}
const UNTIL: u64 = 1_800_000_420;

/// A verifier `msig` of three members, one of them a native key, at `version` (0: its first structure).
struct Quorum {
    _w: Wallet,
    keys: Vec<Box<dyn Signer>>,
    ids: Vec<Id>,
    first: Vec<u8>,
    now: Option<(Vec<u8>, Word, u64)>,
}
impl Quorum {
    fn new(threshold: u16, weights: [u16; 3]) -> Quorum {
        #[cfg(feature = "vectors")]
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let w = Wallet::from_mnemonic(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "",
        )
        .unwrap();
        let mut m: Vec<(Box<dyn Signer>, Id)> = vec![];
        for i in 0..2 {
            let k = w.ua_key(0x0131, i, 0).unwrap();
            let d = k.key_data();
            m.push((
                Box::new(k),
                (derive_ua(0x0131, &d, false).unwrap(), 0x0131, d),
            ));
        }
        let k = w.native_key(Network::Evm, 0, None).unwrap();
        let mut id = [0; 32];
        id[12..].copy_from_slice(&hex::decode(&k.address().unwrap()[2..]).unwrap());
        m.push((Box::new(k), (id, 0x0001, vec![])));
        m.sort_by_key(|x| x.1 .0);
        let (keys, ids): (Vec<_>, Vec<_>) = m.into_iter().unzip();
        let members = ids.iter().zip(weights);
        let members = members.map(|(m, weight)| MsigMember {
            kind: m.1,
            id: m.0,
            weight,
        });
        let first = MsigStructure {
            threshold,
            members: members.collect(),
        }
        .key_data();
        Quorum {
            _w: w,
            keys,
            ids,
            first,
            now: None,
        }
    }
    /// The structure as it stands at `version`, the slots of `off` disabled.
    fn at(mut self, version: u64, off: &[usize]) -> Quorum {
        let mut en = [0xff; 32];
        off.iter().for_each(|i| en[31] &= !(1 << i));
        self.now = Some((self.first.clone(), en, version));
        self
    }
    fn ua(&self) -> Word {
        derive_ua(0x0120, &self.first, false).unwrap()
    }
    fn read(&self, id: Word, v: Option<u64>) -> Option<(Vec<u8>, Word, u64)> {
        let now = self.now.clone().filter(|_| id == self.ua())?;
        v.is_none_or(|v| v == now.2).then_some(now)
    }
    /// Slot `i`'s part for `v`.
    fn part(&self, i: usize, v: &Value) -> MemberSig {
        let d = &DOMAIN;
        let td = pqz_verdict_typed_data(&d.contract, d.chain_id, &d.chain_uid, v).unwrap();
        let slot = Slot::Member {
            index: i as u16,
            key: &*self.keys[i],
        };
        msig_slot_sig_current(
            &self.first,
            &|id, v| self.read(id, v),
            &|_| None,
            &purpose_tag("pqz-verdict").unwrap(),
            &td.digest().unwrap(),
            Some(&REG),
            None,
            &slot,
        )
        .unwrap()
    }
    fn members(&self, id: Word) -> Option<(u16, Vec<u8>)> {
        let m = self.ids.iter().find(|m| m.0 == id)?;
        Some((m.1, m.2.clone()))
    }
    fn assemble(&self, v: &Value, parts: &[MemberSig], accepted: &[u16]) -> Option<UASig> {
        let ok = |id: Word, i: u16| id == self.ua() && accepted.contains(&i);
        let (at, who) = (|id, v| self.read(id, v), |id| self.members(id));
        let s = assemble_verdict(&DOMAIN, v, &self.first, &at, &who, &ok, &REG, parts).unwrap()?;
        assert!(s.key_data.is_empty());
        // the ordinary check takes every answer
        let d = &DOMAIN;
        let td = pqz_verdict_typed_data(&d.contract, d.chain_id, &d.chain_uid, v).unwrap();
        check_authorization_current(
            &self.first,
            &self.ua(),
            &purpose_tag("pqz-verdict").unwrap(),
            &td.digest().unwrap(),
            &s.signature,
            &s.members,
            &REG,
            &who,
            &at,
            Some(&ok),
        )
        .unwrap();
        Some(s)
    }
}
fn slots(s: &Option<UASig>) -> Option<Vec<u16>> {
    s.as_ref()
        .map(|s| s.members.iter().map(|m| m.index).collect())
}
const ALL: &[u16] = &[0, 1, 2];

#[test]
fn shortest_prefix_reaches_threshold() {
    let (q, v) = (Quorum::new(2, [1, 1, 1]), verdict(UNTIL));
    let [a, b, c] = [0, 1, 2].map(|i| q.part(i, &v));
    let all = [c.clone(), a.clone(), b.clone()];
    assert_eq!(
        slots(&q.assemble(&v, &all, ALL)),
        Some(vec![0, 1]),
        "by index, no member after the threshold"
    );
    assert_eq!(slots(&q.assemble(&v, &[c, b], ALL)), Some(vec![1, 2]));
    assert_eq!(
        assemble_verdict(
            &PqzPoolDomain {
                contract: [0x12; 20],
                ..DOMAIN
            },
            &v,
            &q.first,
            &|_, _| None,
            &|id| q.members(id),
            &|_, _| true,
            &REG,
            &all
        ),
        Err(Error::Argument),
        "another token's verdict"
    );
}

#[test]
fn duplicate_part_counts_once() {
    let (q, v) = (Quorum::new(2, [1, 1, 1]), verdict(UNTIL));
    let (a, b) = (q.part(0, &v), q.part(1, &v));
    assert_eq!(q.assemble(&v, &[a.clone(), a.clone()], ALL), None);
    let both = [a.clone(), a.clone(), b];
    assert_eq!(
        slots(&q.assemble(&v, &both, ALL)),
        Some(vec![0, 1]),
        "control"
    );
    // a bad copy delivered first does not take the slot
    let mut bad = a.clone();
    bad.sig[0] ^= 1;
    assert_eq!(
        slots(&q.assemble(&v, &[bad, a, q.part(2, &v)], ALL)),
        Some(vec![0, 2])
    );
}

#[test]
fn disabled_or_unaccepted_slot_dropped() {
    let v = verdict(UNTIL);
    let q = Quorum::new(2, [1, 1, 1]).at(1, &[0]);
    let all = [1, 2].map(|i| q.part(i, &v));
    // slot 0's part, signed while the slot was enabled
    let on = Quorum::new(2, [1, 1, 1]).at(1, &[]);
    let parts = [on.part(0, &v), all[0].clone(), all[1].clone()];
    assert_eq!(
        slots(&on.assemble(&v, &parts, ALL)),
        Some(vec![0, 1]),
        "control: enabled"
    );
    assert_eq!(
        slots(&q.assemble(&v, &parts, ALL)),
        Some(vec![1, 2]),
        "disabled"
    );
    assert_eq!(
        slots(&on.assemble(&v, &parts, &[1, 2])),
        Some(vec![1, 2]),
        "not accepted"
    );
    let mut far = parts[0].clone();
    far.index = 9;
    assert_eq!(
        slots(&on.assemble(&v, &[far, parts[1].clone()], ALL)),
        None,
        "no such slot"
    );
}

#[test]
fn invalid_part_dropped() {
    let (q, v) = (Quorum::new(2, [1, 1, 1]), verdict(UNTIL));
    let mut p = [0, 1, 2].map(|i| q.part(i, &v));
    assert_eq!(slots(&q.assemble(&v, &p, ALL)), Some(vec![0, 1]), "control");
    p[0].sig[7] ^= 1;
    assert_eq!(slots(&q.assemble(&v, &p, ALL)), Some(vec![1, 2]));
    // another slot's part under this index
    p[0] = MemberSig {
        index: 0,
        ..p[1].clone()
    };
    assert_eq!(slots(&q.assemble(&v, &p, ALL)), Some(vec![1, 2]));
}

#[test]
fn fewer_than_threshold_gives_none() {
    let (q, v) = (Quorum::new(3, [1, 1, 1]), verdict(UNTIL));
    let p = [0, 1, 2].map(|i| q.part(i, &v));
    assert_eq!(q.assemble(&v, &p[..2], ALL), None);
    assert_eq!(q.assemble(&v, &[], ALL), None);
    assert_eq!(
        slots(&q.assemble(&v, &p, ALL)),
        Some(vec![0, 1, 2]),
        "control"
    );
}

#[test]
fn version_tag_empty_at_0_else_be8() {
    let v = verdict(UNTIL);
    for (q, tag) in [
        (Quorum::new(2, [1, 1, 1]), vec![]),
        (
            Quorum::new(2, [1, 1, 1]).at(0x0102, &[]),
            vec![0, 0, 0, 0, 0, 0, 1, 2],
        ),
    ] {
        let p = [0, 1].map(|i| q.part(i, &v));
        assert_eq!(q.assemble(&v, &p, ALL).unwrap().signature, tag);
    }
}

#[test]
fn parts_of_different_valid_until_never_combine() {
    let (q, v, later) = (
        Quorum::new(2, [1, 1, 1]),
        verdict(UNTIL),
        verdict(UNTIL + 60),
    );
    let (a, b, b2) = (q.part(0, &v), q.part(1, &v), q.part(1, &later));
    assert_eq!(q.assemble(&v, &[a.clone(), b2.clone()], ALL), None);
    assert_eq!(q.assemble(&later, &[a.clone(), b2.clone()], ALL), None);
    assert_eq!(
        slots(&q.assemble(&v, &[a, b2, b], ALL)),
        Some(vec![0, 1]),
        "control"
    );
}

#[test]
fn weighted_quorum_threshold_3_two_members_weight_3() {
    let (q, v) = (Quorum::new(3, [1, 3, 3]), verdict(UNTIL));
    let p = [0, 1, 2].map(|i| q.part(i, &v));
    assert_eq!(
        slots(&q.assemble(&v, &p[2..], ALL)),
        Some(vec![2]),
        "one of weight 3 alone"
    );
    assert_eq!(
        slots(&q.assemble(&v, &p[1..], ALL)),
        Some(vec![1]),
        "the first alone"
    );
    assert_eq!(q.assemble(&v, &p[..1], ALL), None, "weight 1");
    // the prefix by index, though slot 1 alone would do: no minimality in this predicate
    assert_eq!(slots(&q.assemble(&v, &p, ALL)), Some(vec![0, 1]));
}

/// `poolAssembleVerdict` by name (L6; PQP-0115): each field of its body read, the answer the call's.
#[test]
fn assemble_verdict_by_name() {
    let (q, v) = (Quorum::new(2, [1, 1, 1]).at(3, &[]), verdict(UNTIL));
    let parts = [0, 1].map(|i| q.part(i, &v));
    let domain =
        json!({"contract": hx(&DOMAIN.contract), "chainId": DOMAIN.chain_id, "chainUid": hx(&UID)});
    // the structure as it stands, and at the version the tag names
    let now =
        json!({"id": hx(&q.ua()), "keyData": hx(&q.first), "enabled": hx(&[0xff; 32]), "tag": 3});
    let mut at = now.clone();
    at["version"] = json!(3);
    let body = json!({
        "domain": domain, "verdict": v, "first": hx(&q.first),
        "structures": [now, at],
        "members": q.ids.iter().map(|m| json!({"kind": m.1, "id": hx(&m.0), "keyData": hx(&m.2)})).collect::<Vec<_>>(),
        "accepted": ALL.iter().map(|i| json!({"id": hx(&q.ua()), "index": i})).collect::<Vec<_>>(),
        "registry": {"generation": REG.generation, "chainId": REG.chain_id, "registry": hx(&REG.registry),
            "chainUid": hx(&REG.chain_uid)},
        "parts": parts.iter().map(|p| json!({"index": p.index, "members": [], "sig": hx(&p.sig)})).collect::<Vec<_>>(),
    });
    let objects = [
        "",
        "/domain",
        "/structures/0",
        "/structures/1",
        "/members/0",
        "/accepted/0",
        "/registry",
        "/parts/0",
    ];
    let cmd = "poolAssembleVerdict";
    let got = pool_body::decoded(cmd, &body, &objects, &[], |b| {
        pqz_pool_call(cmd, b, &PqzPoolHandles::default())
    });
    let s = q.assemble(&v, &parts, ALL).expect("two of three");
    let members = |m: &MemberSig| json!({"index": m.index, "members": [], "sig": hx(&m.sig)});
    let got = &got["signature"];
    assert_eq!(got["signature"], hx(&s.signature));
    assert_eq!(got["keyData"], hx(&s.key_data));
    assert_eq!(
        got["members"],
        s.members.iter().map(members).collect::<Value>()
    );
}
