// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! An `msig` whose members sign its payment records, and the building member's attestation each signs over (Codex S2-01; the
//! Changes of 2026-12-27 in ZAP-0053 and PQP-0090), the same for both pool families. The attesting members are native keys: their
//! raw door signs any statement, so each row below is a well-signed one that differs in one thing.
// each test file uses some of it
#![allow(dead_code)]
use scaas_ua::ua_portable::{MsigMember, MsigStructure, PaymentRequestRecord};
use scaas_ua::wallet::{
    sign_group_kem_record, sign_group_request, AllowRawDigest, CustodyAttestation, CustodyMember,
    DepositSignature, Error, KemVersionShown, NativeKey, Network, PaymentKemRecord, RecordCustody,
    RecordSigner, RequestShown, Result, Signer, Slot, TypedData, UaKey, Wallet,
};
use scaas_ua::{bls_multi::build_key_data_unweighted, derive_ua};
use serde_json::{json, Value};

type Word = [u8; 32];

pub fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn never(_: Word, _: Option<u64>) -> Option<(Vec<u8>, Word, u64)> {
    None
}
fn no_inner(_: Word) -> Option<Vec<u8>> {
    None
}
/// The digest of a struct of the portable domain.
fn digest(primary: &str, fields: &[(&str, &str)], message: Value) -> Word {
    let f: Vec<Value> = fields
        .iter()
        .map(|(n, t)| json!({"name": n, "type": t}))
        .collect();
    let v = json!({"types": {primary: f}, "primaryType": primary, "message": message,
        "domain": {"name": "SCaaS UA Portable", "version": "1"}});
    TypedData::from_json(v.to_string().as_bytes())
        .unwrap()
        .digest()
        .unwrap()
}
/// The digest of the `UAPaymentKemRecord` the registry holds for the hash `kem_pk_hash`.
fn landed(ua: &Word, family: u8, version: u64, kem_pk_hash: &Word) -> Word {
    let fields = [
        ("ua", "bytes32"),
        ("family", "uint8"),
        ("version", "uint64"),
        ("scheme", "uint8"),
        ("kemPkHash", "bytes32"),
    ];
    let m = json!({"ua": hx(ua), "family": family, "version": version, "scheme": 1, "kemPkHash": hx(kem_pk_hash)});
    digest("UAPaymentKemRecord", &fields, m)
}

/// An `msig` of threshold 1: two native keys and the UA keys given.
pub struct Group {
    pub nat: [NativeKey; 2],
    /// a native key that is no member
    outsider: NativeKey,
    pub kd: Vec<u8>,
    pub ua: Word,
    /// the members as read, the outsider with them
    members: Vec<CustodyMember>,
}
/// A record's attestation and, for a request, the version's one kept.
#[derive(Clone)]
pub struct Attested {
    pub own: CustodyAttestation,
    pub kept: Option<CustodyAttestation>,
}

impl Group {
    pub fn new(w: &Wallet, keys: &[&UaKey]) -> Self {
        let nat = |i| w.native_key(Network::Evm, i, None).unwrap();
        let (nat, outsider) = ([nat(0), nat(1)], nat(2));
        let mut members: Vec<CustodyMember> = [&nat[0], &nat[1], &outsider]
            .iter()
            .map(|n| CustodyMember {
                kind: 0x0001,
                id: Self::id(n),
                key_data: vec![],
            })
            .collect();
        members.extend(keys.iter().map(|k| CustodyMember {
            kind: k.kind(),
            id: derive_ua(k.kind(), &k.key_data(), false).unwrap(),
            key_data: k.key_data(),
        }));
        let mut of: Vec<MsigMember> = members
            .iter()
            .filter(|m| m.id != Self::id(&outsider))
            .map(|m| MsigMember {
                kind: m.kind,
                id: m.id,
                weight: 1,
            })
            .collect();
        of.sort_by_key(|m| m.id);
        let kd = MsigStructure {
            threshold: 1,
            members: of,
        }
        .key_data();
        Group {
            ua: derive_ua(0x0120, &kd, false).unwrap(),
            nat,
            outsider,
            kd,
            members,
        }
    }
    pub fn id(n: &NativeKey) -> Word {
        let mut id = [0; 32];
        id[12..].copy_from_slice(&hex::decode(&n.address().unwrap()[2..]).unwrap());
        id
    }
    pub fn index(&self, id: &Word) -> u16 {
        let s = MsigStructure::from_key_data(&self.kd).unwrap();
        s.members.iter().position(|m| m.id == *id).unwrap() as u16
    }
    /// `by`'s statement as `member`.
    fn statement(
        by: &NativeKey,
        member: Word,
        family: u8,
        msig: Word,
        role: u8,
        record_digest: Word,
    ) -> CustodyAttestation {
        let name = ["ZetherPoolCustody", "PqzPoolCustody"][usize::from(family) - 1];
        let fields = [
            ("msig", "bytes32"),
            ("member", "bytes32"),
            ("role", "uint8"),
            ("recordDigest", "bytes32"),
        ];
        let m = json!({"msig": hx(&msig), "member": hx(&member), "role": role, "recordDigest": hx(&record_digest)});
        CustodyAttestation {
            msig,
            member,
            role,
            record_digest,
            signature: by
                .sign_digest(&digest(name, &fields, m), AllowRawDigest)
                .unwrap(),
        }
    }
    /// Member 0's statement of the record `record_digest`.
    fn attest(&self, family: u8, role: u8, record_digest: Word) -> CustodyAttestation {
        let n = &self.nat[0];
        Self::statement(n, Self::id(n), family, self.ua, role, record_digest)
    }
    /// The attestation of the KEM record `r`.
    pub fn of_kem(&self, r: &PaymentKemRecord) -> Attested {
        Attested {
            own: self.attest(
                r.family,
                2,
                landed(&self.ua, r.family, r.version, &r.kem_pk_hash),
            ),
            kept: None,
        }
    }
    /// The attestation of the request `r` and the one of its version, whose registered hash is `registered`.
    pub fn of_request(&self, r: &PaymentRequestRecord, registered: &Word) -> Attested {
        let version = landed(&self.ua, r.family, r.kem_version, registered);
        Attested {
            own: self.attest(r.family, 3, r.digest().unwrap()),
            kept: Some(self.attest(r.family, 2, version)),
        }
    }
    /// What a signer checks: `a`, its member shown.
    pub fn custody<'a>(&'a self, a: &'a Attested) -> RecordCustody<'a> {
        RecordCustody {
            first: &self.kd,
            current: &never,
            members: &self.members,
            attestation: &a.own,
            member: a.own.member,
            kept: a.kept.as_ref(),
            reads_agreed: true,
        }
    }
    /// [`Group::custody`] as the doors read it: of a KEM version, or of a request of the family `request`.
    pub fn custody_json(&self, a: &Attested, request: Option<u8>) -> Value {
        let att = |a: &CustodyAttestation| {
            json!({"msig": hx(&a.msig), "member": hx(&a.member), "role": a.role,
                "recordDigest": hx(&a.record_digest), "signature": hx(&a.signature)})
        };
        let members: Vec<Value> = self
            .members
            .iter()
            .map(|m| json!({"kind": m.kind, "id": hx(&m.id), "keyData": hx(&m.key_data)}))
            .collect();
        let mut c =
            json!({"attestation": att(&a.own), "members": members, "member": hx(&a.own.member)});
        if request.is_some() {
            c["kept"] = a.kept.as_ref().map_or(Value::Null, att);
        }
        if request == Some(2) {
            c["readsAgreed"] = json!(true);
        }
        c
    }

    /// `good` with one thing changed, each a well-signed statement but the first.
    fn off(&self, good: &Attested, family: u8) -> Vec<(&'static str, Attested)> {
        let (g, kept) = (&good.own, &good.kept);
        let (n, id) = (&self.nat, Self::id);
        let by = |k: &NativeKey, as_: Word, msig, role, d| Attested {
            own: Self::statement(k, as_, family, msig, role, d),
            kept: kept.clone(),
        };
        let mut unsigned = good.clone();
        unsigned.own.signature[7] ^= 1;
        let mut rows = vec![
            ("a signature that does not verify", unsigned),
            (
                "another role",
                by(&n[0], g.member, g.msig, 5 - g.role, g.record_digest),
            ),
            (
                "another msig",
                by(&n[0], g.member, [0x5a; 32], g.role, g.record_digest),
            ),
            (
                "another record",
                by(&n[0], g.member, g.msig, g.role, [9; 32]),
            ),
            (
                "another member's signature",
                by(&n[1], g.member, g.msig, g.role, g.record_digest),
            ),
            (
                "a key read as a member, not in the structure",
                by(
                    &self.outsider,
                    id(&self.outsider),
                    g.msig,
                    g.role,
                    g.record_digest,
                ),
            ),
        ];
        if let Some(k) = kept {
            let with = |kept| Attested {
                own: g.clone(),
                kept,
            };
            let by =
                |n: &NativeKey, role, d| Some(Self::statement(n, id(n), family, k.msig, role, d));
            rows.extend([
                ("no attestation kept for the version", with(None)),
                (
                    "the version another member's",
                    with(by(&n[1], 2, k.record_digest)),
                ),
                (
                    "the kept one not the landed version's",
                    with(by(&n[0], 2, [9; 32])),
                ),
                (
                    "the kept one of role 3",
                    with(by(&n[0], 3, k.record_digest)),
                ),
            ]);
        }
        rows
    }
}

/// Each of the three calls signs an `msig`'s record over the building member's attestation of that record alone: every row of
/// [`Group::off`], another member shown and, for a PQZ pool's request, reads not agreed are `Argument` with no key asked; the control
/// signs. The same through the family's door `call` (the command, its JSON, the signers and the UA key), where the custody left
/// out is refused too. A `bls12381-multi` participant signs on the shown terms, as before.
pub fn signers_hold_the_check(
    w: &Wallet,
    family: u8,
    a_k: Vec<u8>,
    ua_signs: fn() -> u64,
    call: impl Fn(&str, &[u8], &[&dyn Signer], Option<&UaKey>) -> Result<String>,
) {
    let a = w.ua_key(0x0108, 0, 0).unwrap();
    let g = Group::new(w, &[&a]);
    let index = g.index(&derive_ua(0x0108, &a.key_data(), false).unwrap());
    let records = |ua: Word| {
        let k = w.payment_kem_key(ua, family, 1).unwrap();
        let kem = PaymentKemRecord {
            ua,
            family,
            version: 1,
            kem_pk: k.kem_pk(),
            kem_pk_hash: k.kem_pk_hash(),
        };
        let kem_shown = KemVersionShown {
            family,
            version: 1,
            kem_pk_hash: kem.kem_pk_hash,
            custody_terms: true,
        };
        let q = PaymentRequestRecord {
            ua,
            family,
            chain_uid: [0x22; 32],
            token: [0x33; 20],
            seq: 1,
            kem_version: 1,
            kem_pk_hash: kem.kem_pk_hash,
            k: 1,
            a_k: a_k.clone(),
        };
        let q_shown = RequestShown {
            chain_uid: q.chain_uid,
            token: q.token,
            version: 1,
            k: 1,
            kem_pk_hash: q.kem_pk_hash,
            zero_limit: false,
            not_own_seed: None,
        };
        (kem, kem_shown, q, q_shown)
    };
    let (kem, kem_shown, q, q_shown) = records(g.ua);
    let reg = kem.kem_pk_hash;
    let slot = Slot::Member { index, key: &a };
    let sign = |cmd: &str, custody: RecordCustody<'_>| -> Result<()> {
        let by = RecordSigner::Msig {
            custody,
            inner: &no_inner,
            slot: &slot,
        };
        match cmd {
            "poolSignGroupKemRecord" => sign_group_kem_record(&kem, &kem_shown, &by).map(drop),
            "poolSignGroupRequest" => sign_group_request(&q, &reg, &q_shown, q.seq, &by).map(drop),
            _ => a
                .cosign_payment_request(&q, &reg, &q_shown, &custody, q.seq)
                .map(drop),
        }
    };
    let kem_json = json!({"record": {"ua": hx(&kem.ua), "family": family, "version": 1, "kemPk": hx(&kem.kem_pk),
            "kemPkHash": hx(&reg)},
        "shown": {"family": family, "version": 1, "kemPkHash": hx(&reg), "custodyTerms": true}});
    let q_json = json!({"record": {"ua": hx(&q.ua), "family": family, "chainUid": hx(&q.chain_uid), "token": hx(&q.token),
            "seq": 1, "kemVersion": 1, "kemPkHash": hx(&reg), "k": 1, "aK": hx(&q.a_k)},
        "registered": hx(&reg), "count": 1,
        "shown": {"chainUid": hx(&q.chain_uid), "token": hx(&q.token), "version": 1, "k": 1, "kemPkHash": hx(&reg),
            "zeroLimit": false}});
    let door_at = |cmd: &str, custody: Option<Value>, structures: Value| -> Result<()> {
        let mut m = json!({"first": hx(&g.kd), "structures": structures});
        if let Some(c) = custody {
            m["custody"] = c;
        }
        let mut b = if cmd == "poolSignGroupKemRecord" {
            kem_json.clone()
        } else {
            q_json.clone()
        };
        if cmd == "poolCosignPaymentRequest" {
            b["msig"] = m;
            return call(cmd, b.to_string().as_bytes(), &[], Some(&a)).map(drop);
        }
        m["inner"] = json!([]);
        m["slot"] = json!({"index": index, "signer": 0});
        b["by"] = json!({"msig": m});
        call(cmd, b.to_string().as_bytes(), &[&a], None).map(drop)
    };
    let door = |cmd: &str, custody| door_at(cmd, custody, json!([]));
    // the current structure, version 1: the first one's members, that of one native key's slot off
    let without = |i: usize| {
        let slot = usize::from(g.index(&Group::id(&g.nat[i])));
        let mut enabled = [0xff; 32];
        enabled[31 - slot / 8] ^= 1 << (slot % 8);
        enabled
    };
    let refused = Err(Error::Argument);
    for (cmd, good) in [
        ("poolSignGroupKemRecord", g.of_kem(&kem)),
        ("poolSignGroupRequest", g.of_request(&q, &reg)),
        ("poolCosignPaymentRequest", g.of_request(&q, &reg)),
    ] {
        let request = good.kept.as_ref().map(|_| family);
        let n = ua_signs();
        for (what, off) in g.off(&good, family) {
            assert_eq!(sign(cmd, g.custody(&off)), refused, "{cmd}: {what}");
            let c = g.custody_json(&off, request);
            assert_eq!(door(cmd, Some(c)), refused, "{cmd}, the door: {what}");
        }
        let mut other = g.custody(&good);
        other.member = Group::id(&g.nat[1]);
        assert_eq!(sign(cmd, other), refused, "{cmd}: another member shown");
        let all = g.custody_json(&good, request);
        // who is a member is the current structure's to say: the attesting one's slot off, then (the control) the other's
        let now = |i: usize| {
            let enabled = without(i);
            let at = |id: Word, _: Option<u64>| (id == g.ua).then(|| (g.kd.clone(), enabled, 1));
            let mut c = g.custody(&good);
            c.current = &at;
            let s =
                json!([{"id": hx(&g.ua), "keyData": hx(&g.kd), "enabled": hx(&enabled), "tag": 1}]);
            (sign(cmd, c), door_at(cmd, Some(all.clone()), s))
        };
        let (rust, json) = now(0);
        assert_eq!(rust, refused, "{cmd}: the attesting member removed since");
        assert_eq!(json, refused, "{cmd}, the door: the member removed since");
        // the PQZ pool's custody check asks it, the Zether pool's does not
        let mut unagreed = g.custody(&good);
        unagreed.reads_agreed = false;
        if request == Some(2) {
            assert_eq!(sign(cmd, unagreed), refused, "{cmd}: the reads not agreed");
            let mut c = all.clone();
            c["readsAgreed"] = json!(false);
            assert_eq!(door(cmd, Some(c)), refused, "{cmd}, the door: reads");
        }
        assert_eq!(door(cmd, None), refused, "{cmd}, the door: no custody");
        let mut c = all.clone();
        c.as_object_mut().unwrap().remove("attestation");
        assert_eq!(door(cmd, Some(c)), refused, "{cmd}: no attestation");
        assert_eq!(ua_signs(), n, "{cmd}: no key asked");
        assert_eq!(sign(cmd, g.custody(&good)), Ok(()), "{cmd}: the control");
        assert_eq!(
            door(cmd, Some(all.clone())),
            Ok(()),
            "{cmd}, the door: the control"
        );
        let counted = if cfg!(feature = "vectors") { 2 } else { 0 };
        assert_eq!(ua_signs(), n + counted, "{cmd}: the controls' keys");
        assert_eq!(now(1), (Ok(()), Ok(())), "{cmd}: another one removed");
        if request != Some(2) {
            assert_eq!(sign(cmd, unagreed), Ok(()), "{cmd}: no such statement");
        }
    }

    let bls: Vec<UaKey> = (0..2).map(|i| w.ua_key(0x0121, i, 0).unwrap()).collect();
    let pk = |k: &UaKey| -> [u8; 256] { k.key_data().try_into().unwrap() };
    let (kd, _) = build_key_data_unweighted(&[pk(&bls[0]), pk(&bls[1])], 2).unwrap();
    let (kem, kem_shown, q, q_shown) = records(derive_ua(0x0121, &kd, false).unwrap());
    let by = RecordSigner::Group {
        key: &bls[0],
        key_data: &kd,
    };
    for s in [
        sign_group_kem_record(&kem, &kem_shown, &by),
        sign_group_request(&q, &q.kem_pk_hash, &q_shown, q.seq, &by),
    ] {
        assert!(
            matches!(s, Ok(DepositSignature::Partial(_))),
            "a group-key participant on the shown terms"
        );
    }
}
