// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 9 (ua-rs spec PQP-0090, PQP-0112; controller calls 53, 83 and 298 of the overview): a group's building
//! member attests the deposit, KEM version or published request its own seed made, and no other (nothing signed); a cosigner
//! accepts only an attestation bound to the record and the payee before it, signed by the member it names as itself, and
//! for a published request by the member that made the version, as the cosigner's own kept role-2 attestation says. Rows:
//! `pqz-pool/<set>/typed-signer.json` `custody` (clientkeys `signed`): one `msig`, the same seven records built by member
//! A's seed (native `evm-eoa`) and by member B's (ML-DSA-65). UNAUDITED.
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use scaas_ua::facade::pqz_pool::{
    custody_check, custody_deposit_typed_data, custody_typed_data, Elem, PqzPoolCustodyAsked,
    PqzPoolCustodyRecord, PqzPoolCustodyShown, PqzPoolCustodyVerdict, PqzPoolDepositRecord,
    PqzPoolDomain, PqzPoolIssueRead, PqzPoolPublishRead, PqzPoolRequest, PqzPoolRequestOrigin,
    PqzPoolSpend, PqzPoolToken, PqzPoolVerifiedRecord,
};
use scaas_ua::ua_portable::{
    payment_kem_record_digest, MsigAt, MsigMember, MsigStructure, PaymentRequestRecord,
};
use scaas_ua::wallet::{
    pqz_pool_typed_data, scaas_typed_data, AllowRawDigest, CustodyAttestation, CustodyAttested,
    CustodyMember, Error, KeyRef, NativeKey, Network, PaymentKemRecord, PqzPoolPayee, Result,
    SignRequest, Signer, TypedData, UaKey, Wallet,
};
use scaas_ua::{derive_ua, keccak256, ua_message};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};

type Word = [u8; 32];
const NATIVE: u16 = 0x0001;
const MLDSA65: u16 = 0x0131;
const RECORDS: [&str; 7] = [
    "public/self",
    "public/X",
    "hidden/self",
    "hidden/X",
    "kem",
    "request",
    "request/zero",
];
const DEPOSITS: [&str; 4] = ["public/self", "public/X", "hidden/self", "hidden/X"];

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn elem(b: &[u8]) -> Elem {
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}
fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}
fn pool_tag() -> Word {
    keccak256(b"scaas.ua.purpose.pqz-pool.v1")
}

/// A key whose signatures are counted: "nothing signed" is a count that did not move.
struct Counted<'a>(&'a dyn Signer, AtomicU32);
impl Signer for Counted<'_> {
    fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
        self.0.wallet_store()
    }
    fn key_ref(&self) -> KeyRef {
        self.0.key_ref()
    }
    fn sign_request(&self, req: &SignRequest) -> Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign_request(req)
    }
}

fn wallet(id: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = list(&k, "mnemonics").iter().find(|m| m["id"] == id);
    let m = m.unwrap();
    let words = m["words"].as_str().unwrap();
    Wallet::from_mnemonic(words, m["passphrase"].as_str().unwrap()).unwrap()
}

/// A record of a row, owned: what the attesting call and the cosigner's check borrow.
#[derive(Clone)]
struct Record {
    role: u8,
    token: PqzPoolToken,
    domain: PqzPoolDomain,
    value: Value,
    /// step 1's `(op_memo_hash, commitment, delivery)`
    step1: Option<(Word, Elem, Value)>,
    creator: bool,
    request: Option<PqzPoolRequest>,
    payee: Option<PqzPoolPayee>,
    kem: Option<PaymentKemRecord>,
    published: Option<PaymentRequestRecord>,
    read: PqzPoolPublishRead,
}
impl Record {
    fn deposit(&self) -> PqzPoolDepositRecord<'_> {
        match &self.step1 {
            Some((m1, c, delivery)) => PqzPoolDepositRecord::Hidden {
                auth: &self.value,
                op_memo_hash: m1,
                commitment: c,
                delivery,
            },
            None => PqzPoolDepositRecord::Public {
                deposit: &self.value,
            },
        }
    }
    fn typed(&self) -> TypedData {
        let (d, v) = (&self.domain, &self.value);
        let (contract, uid) = (&d.contract, &d.chain_uid);
        if self.step1.is_some() {
            scaas_typed_data(
                "PqzAuth",
                Some("SCaaS PqzToken"),
                contract,
                d.chain_id,
                uid,
                v,
            )
        } else {
            pqz_pool_typed_data("PqzPoolPublicDeposit", contract, d.chain_id, uid, v)
        }
        .unwrap()
    }
    /// The digest the attestation carries as `recordDigest`, by the public builders.
    fn digest(&self) -> Word {
        match (&self.kem, &self.published) {
            (Some(k), _) => {
                payment_kem_record_digest(&k.ua, k.family, k.version, &k.kem_pk).unwrap()
            }
            (_, Some(q)) => q.digest().unwrap(),
            _ => {
                let d = self.typed().digest().unwrap();
                let r = custody_deposit_typed_data(&d, self.payee.as_ref()).unwrap();
                r.struct_hash().unwrap()
            }
        }
    }
}

struct Scene {
    rows: Value,
    set: PoolSet,
    msig: Word,
    first: Vec<u8>,
    members: Vec<CustodyMember>,
    a: Side,
    b: Side,
}
struct Side {
    w: Wallet,
    h: PqzPoolSpend,
    id: Word,
    native: Option<NativeKey>,
    ua: Option<UaKey>,
}
impl Side {
    fn key(&self) -> &dyn Signer {
        match &self.native {
            Some(n) => n,
            None => self.ua.as_ref().unwrap(),
        }
    }
    fn shown(&self, r: &Record) -> PqzPoolCustodyShown {
        PqzPoolCustodyShown {
            msig: self.h.ua(),
            member: self.id,
            role: r.role,
            payee: r.payee,
        }
    }
    /// The attesting call under `shown`, and how many signatures it made.
    fn try_attest(
        &self,
        key: &dyn Signer,
        r: &Record,
        shown: &PqzPoolCustodyShown,
    ) -> (Result<CustodyAttested>, u32) {
        self.try_attest_confirmed(key, r, shown, None)
    }
    /// [`Member::try_attest`] with the decoded fields `confirmed` the member was shown (`None`: the record's own).
    fn try_attest_confirmed(
        &self,
        key: &dyn Signer,
        r: &Record,
        shown: &PqzPoolCustodyShown,
        confirmed: Option<&Value>,
    ) -> (Result<CustodyAttested>, u32) {
        let c = Counted(key, AtomicU32::new(0));
        let rec = match (&r.kem, &r.published) {
            (Some(k), _) => PqzPoolCustodyRecord::KemRecord(k),
            (_, Some(q)) => PqzPoolCustodyRecord::Request {
                token: &r.token,
                record: q,
                read: &r.read,
            },
            _ => PqzPoolCustodyRecord::Deposit {
                token: &r.token,
                domain: &r.domain,
                deposit: r.deposit(),
                payee: r.request.as_ref(),
                creator: r.creator,
            },
        };
        // the decoded fields shown: the record's own (a record the rebuild refuses has none; it is refused before them)
        let own = self.h.custody_decode(&rec).unwrap_or_default();
        let a = self
            .h
            .custody_attest(&c, &rec, shown, confirmed.unwrap_or(&own));
        let n = c.1.load(Ordering::SeqCst);
        (a, n)
    }
    fn attest(&self, r: &Record) -> CustodyAttestation {
        let (a, n) = self.try_attest(self.key(), r, &self.shown(r));
        assert_eq!(n, 1);
        a.unwrap().attestation
    }
    fn refused(&self, what: &str, r: &Record) {
        let (a, n) = self.try_attest(self.key(), r, &self.shown(r));
        assert_eq!((a.err(), n), (Some(Error::Argument), 0), "{what}");
    }
}

/// `None` at a build without a pool set (`n2816-kmax65536`).
fn scene() -> Option<Scene> {
    let set = PoolSet::from_name(pqz_ffi::stmt::SET)?;
    let rows = load(&format!("pqz-pool/{}/typed-signer.json", set.name()));
    assert_eq!(rows["set"], set.name());
    let m = &rows["custodyMsig"];
    let msig: Word = arr(&m["id"]);
    let first = bytes(&m["first"]);
    let members: Vec<CustodyMember> = list(m, "members")
        .iter()
        .map(|m| CustodyMember {
            kind: num(&m["kind"]) as u16,
            id: arr(&m["id"]),
            key_data: bytes(&m["keyData"]),
        })
        .collect();
    let side = |i: usize| {
        let row = &list(m, "members")[i];
        let w = wallet(row["mnemonic"].as_str().unwrap());
        let native =
            (members[i].kind == NATIVE).then(|| w.native_key(Network::Evm, 0, None).unwrap());
        let ua = (members[i].kind != NATIVE).then(|| w.ua_key(members[i].kind, 0, 0).unwrap());
        Side {
            h: w.pqz_pool_spend(msig).unwrap(),
            id: members[i].id,
            native,
            ua,
            w,
        }
    };
    let (a, b) = (side(0), side(1));
    Some(Scene {
        set,
        msig,
        first,
        a,
        b,
        members,
        rows,
    })
}
impl Scene {
    fn row(&self, name: &str) -> &Value {
        let mut r = list(&self.rows, "custody").iter();
        r.find(|r| r["name"] == name).unwrap()
    }
    fn token(&self) -> PqzPoolToken {
        PqzPoolToken {
            chain_uid: [7; 32],
            token: [0x11; 20],
            set: self.set,
            matrix: PoolMatrix::Mds,
            pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
        }
    }
    fn record(&self, name: &str) -> Record {
        let row = self.row(name);
        let (r, v) = (&row["record"], &row["record"]["value"]);
        let role = num(&row["value"]["role"]) as u8;
        let (who, _) = name.split_once('/').unwrap();
        let kem_pk = bytes(&self.row(&format!("{who}/kem"))["record"]["value"]["kemPk"]);
        let kem_pk_hash = keccak256(&kem_pk);
        let paid = !r["payee"].is_null();
        let request = paid.then(|| {
            let f = load(&format!("pqz-pool/{}/requests.json", self.set.name()));
            let q = &list(&f, "requests")[0];
            assert_eq!(q["name"], "genuine/note-only");
            PqzPoolRequest::read(&q["fields"], PqzPoolRequestOrigin::OffChain).unwrap()
        });
        Record {
            role,
            token: self.token(),
            domain: PqzPoolDomain {
                contract: [0x11; 20],
                chain_id: 1,
                chain_uid: [7; 32],
            },
            value: v.clone(),
            step1: r.get("opMemoHash").map(|m1| {
                let c = [bytes(&r["commitment"]["w0"]), bytes(&r["commitment"]["w1"])];
                (arr(m1), elem(&c.concat()), r["delivery"].clone())
            }),
            creator: r["creator"] == true,
            request,
            payee: paid.then(|| {
                let p = &r["payee"];
                PqzPoolPayee {
                    recipient: arr(&p["recipient"]),
                    kem_version: num(&p["kemVersion"]),
                    kem_pk_hash: arr(&p["kemPkHash"]),
                    k: num(&p["k"]) as u32,
                    a_k: elem(&bytes(&p["aK"])),
                }
            }),
            kem: (role == 2).then(|| PaymentKemRecord {
                ua: arr(&v["ua"]),
                family: num(&v["family"]) as u8,
                version: num(&v["version"]),
                kem_pk: kem_pk.clone(),
                kem_pk_hash,
            }),
            published: (role == 3).then(|| PaymentRequestRecord {
                ua: arr(&v["ua"]),
                family: num(&v["family"]) as u8,
                chain_uid: arr(&v["chainUid"]),
                token: arr(&v["token"]),
                seq: num(&v["seq"]) as u32,
                kem_version: num(&v["kemVersion"]),
                kem_pk_hash: arr(&v["kemPkHash"]),
                k: num(&v["k"]) as u32,
                a_k: bytes(&v["aK"]),
            }),
            read: PqzPoolPublishRead {
                kem_pk_hash,
                request_count: 4,
                reads_agreed: true,
            },
        }
    }
    /// Member A's signature of any statement: the native key's raw door, which no check of the pool's stands behind (class
    /// (d)). What a member that lies would send.
    fn forged(&self, member: Word, role: u8, record_digest: Word) -> CustodyAttestation {
        let td = custody_typed_data(&self.msig, &member, role, &record_digest).unwrap();
        let key = self.a.native.as_ref().unwrap();
        CustodyAttestation {
            msig: self.msig,
            member,
            role,
            record_digest,
            signature: key
                .sign_digest(&td.digest().unwrap(), AllowRawDigest)
                .unwrap(),
        }
    }
    /// The cosigner's check of `a` for `r`, the payee `payee` shown and `kept` its own role-2 attestation.
    fn check(
        &self,
        r: &Record,
        payee: Option<&PqzPoolPayee>,
        kept: Option<&CustodyAttestation>,
        a: &CustodyAttestation,
    ) -> Result<PqzPoolCustodyVerdict> {
        self.check_of(&self.members, &|_, _| None, r, payee, kept, a)
    }
    #[allow(clippy::too_many_arguments)]
    fn check_of(
        &self,
        members: &[CustodyMember],
        at: &MsigAt<'_>,
        r: &Record,
        payee: Option<&PqzPoolPayee>,
        kept: Option<&CustodyAttestation>,
        a: &CustodyAttestation,
    ) -> Result<PqzPoolCustodyVerdict> {
        let asked = match (&r.kem, &r.published) {
            (Some(k), _) => PqzPoolCustodyAsked::KemRecord(k),
            (_, Some(record)) => PqzPoolCustodyAsked::Request {
                record,
                registered: r.read.kem_pk_hash,
                reads_agreed: r.read.reads_agreed,
                kept,
            },
            _ => PqzPoolCustodyAsked::Deposit {
                domain: &r.domain,
                deposit: r.deposit(),
                payee,
            },
        };
        custody_check(&self.msig, &self.first, at, members, &asked, a)
    }
    fn verified(
        &self,
        what: &str,
        r: &Record,
        kept: Option<&CustodyAttestation>,
        a: &CustodyAttestation,
    ) -> Word {
        match self.check(r, r.payee.as_ref(), kept, a) {
            Ok(PqzPoolCustodyVerdict::Verified(v)) => {
                assert_eq!(v.msig(), self.msig);
                v.member()
            }
            other => panic!("{what}: {other:?}"),
        }
    }
    /// The cosigner refuses `a`, which binds exactly the record `r`: only the record's own defect can refuse it.
    fn defect_refused(&self, what: &str, r: &Record) {
        let a = self.forged(self.a.id, r.role, r.digest());
        let kept = self.a.attest(&self.record("A/kem"));
        let v = self.check(r, r.payee.as_ref(), Some(&kept), &a);
        assert_eq!(v, Err(Error::Argument), "cosigner: {what}");
    }
}
const REFUSED: Result<PqzPoolCustodyVerdict> = Err(Error::Argument);

/// Every row, both member forms: the two structs' types, the attestation's and the record's hashes recomputed and what the
/// member signs; then the building member attests its own record: the row's digest, a signature over the row's message, and
/// the cosigner's answer names the member and what it bound.
#[test]
fn custody_rows() {
    let Some(s) = scene() else { return };
    let zero = [0u8; 32];
    let types = [
        custody_typed_data(&zero, &zero, 1, &zero).unwrap(),
        custody_deposit_typed_data(&zero, None).unwrap(),
    ];
    assert_eq!(list(&s.rows, "custodyTypes").len(), types.len());
    for (t, td) in list(&s.rows, "custodyTypes").iter().zip(&types) {
        assert_eq!(t["struct"], td.primary_type());
        assert_eq!(t["typeString"], td.encode_type());
        assert_eq!(keccak256(td.encode_type().as_bytes()), arr(&t["typehash"]));
    }
    let names: Vec<String> = ["A", "B"]
        .iter()
        .flat_map(|m| RECORDS.map(|r| format!("{m}/{r}")))
        .collect();
    let rows = list(&s.rows, "custody");
    assert_eq!(
        rows.iter().map(|r| r["name"].clone()).collect::<Vec<_>>(),
        names
    );
    for (row, name) in rows.iter().zip(&names) {
        let (side, kind, form) = if name.starts_with('A') {
            (&s.a, NATIVE, "typedDigest")
        } else {
            (&s.b, MLDSA65, "uaMessage")
        };
        let (r, v) = (s.record(name), &row["value"]);
        let record = &row["record"];
        let rd: Word = arr(&v["recordDigest"]);
        // the record attested
        if r.role == 1 {
            let td = r.typed();
            assert_eq!(record["struct"], td.primary_type(), "{name}");
            assert_eq!(
                record["domain"],
                json!({"contract": hx(&[0x11; 20]), "chainId": 1, "chainUid": hx(&[7; 32])})
            );
            assert_eq!(
                td.struct_hash().unwrap(),
                arr(&record["hashStruct"]),
                "{name}"
            );
            let digest = td.digest().unwrap();
            assert_eq!(digest, arr(&record["digest"]), "{name}");
            let d = &record["deposit"];
            let td = custody_deposit_typed_data(&digest, r.payee.as_ref()).unwrap();
            assert_eq!(d["struct"], td.primary_type(), "{name}");
            assert_eq!(td.to_value()["message"], d["value"], "{name}");
            assert_eq!(td.struct_hash().unwrap(), arr(&d["hashStruct"]), "{name}");
        } else {
            assert_eq!(record["domain"], row["domain"], "{name}");
            assert_eq!(r.digest(), arr(&record["digest"]), "{name}");
            assert_eq!(rd, arr(&record["digest"]), "{name}");
        }
        assert_eq!(r.digest(), rd, "{name}: recordDigest");
        // the attestation
        assert_eq!((arr(&v["msig"]), arr(&v["member"])), (s.msig, side.id));
        let td = custody_typed_data(&s.msig, &side.id, r.role, &rd).unwrap();
        assert_eq!(td.to_value()["message"], *v, "{name}");
        assert_eq!(td.to_value()["domain"], row["domain"], "{name}");
        assert_eq!(row["struct"], td.primary_type());
        assert_eq!(td.struct_hash().unwrap(), arr(&row["hashStruct"]), "{name}");
        let digest = td.digest().unwrap();
        assert_eq!(digest, arr(&row["digest"]), "{name}: digest");
        assert_eq!(row["purpose"], "scaas.ua.purpose.pqz-pool.v1");
        assert_eq!(pool_tag(), arr(&row["purposeTag"]));
        let message = match kind {
            NATIVE => digest,
            k => ua_message(k, &pool_tag(), &digest).unwrap(),
        };
        let signs = json!([{"form": form, "kind": kind, "message": hx(&message)}]);
        assert_eq!(row["signs"], signs, "{name}: what the member signs");
        // its own seed's record, signed over exactly that message
        let a = side.attest(&r);
        assert_eq!((a.msig, a.member, a.role), (s.msig, side.id, r.role));
        assert_eq!(a.record_digest, rd, "{name}: the digest attested");
        let kd = &s.members.iter().find(|m| m.id == side.id).unwrap().key_data;
        let ok = if kind == NATIVE {
            let addr = kd[..].try_into().unwrap();
            scaas_ua::verify::native_ecdsa(&addr, &message, &a.signature)
        } else {
            scaas_ua::verify::verify(kind, kd, &message, &a.signature, false, false)
        };
        assert!(ok, "{name}: signed over the row's message");
        let who = name.split_once('/').unwrap().0;
        let kept = side.attest(&s.record(&format!("{who}/kem")));
        let Ok(PqzPoolCustodyVerdict::Verified(got)) =
            s.check(&r, r.payee.as_ref(), Some(&kept), &a)
        else {
            panic!("{name}: not verified")
        };
        assert_eq!((got.msig(), got.member()), (s.msig, side.id), "{name}");
        let want = match r.role {
            1 => PqzPoolVerifiedRecord::Deposit {
                digest: arr(&record["digest"]),
                payee: r.payee,
            },
            2 => PqzPoolVerifiedRecord::KemRecord { digest: rd },
            _ => PqzPoolVerifiedRecord::Request { digest: rd },
        };
        assert_eq!(*got.record(), want, "{name}: what it covers");
    }
}

/// The right transaction, the proposal naming C while A attested: the check takes no name from the proposal and shows A,
/// whatever the order of the members as read.
#[test]
fn proposal_names_c_attested_by_a_shows_a() {
    let Some(s) = scene() else { return };
    let r = s.record("A/public/self");
    let a = s.a.attest(&r);
    let mut members = s.members.clone();
    members.rotate_left(2);
    assert_eq!(members[0].id, s.members[2].id, "C first");
    let v = s.check_of(&members, &|_, _| None, &r, None, None, &a);
    let Ok(PqzPoolCustodyVerdict::Verified(v)) = v else {
        panic!("{v:?}")
    };
    assert_eq!(v.member(), s.a.id);
}

/// A statement naming C, signed by A's key: refused; the same door naming A (the control): verified. B's own attestation
/// with C's id put in: refused.
#[test]
fn attestation_naming_c_signed_by_a_refused() {
    let Some(s) = scene() else { return };
    let c = s.members[2].id;
    for name in ["A/public/self", "A/hidden/X", "A/kem"] {
        let r = s.record(name);
        let by_a = |member| s.forged(member, r.role, r.digest());
        assert_eq!(s.verified(name, &r, None, &by_a(s.a.id)), s.a.id);
        let v = s.check(&r, r.payee.as_ref(), None, &by_a(c));
        assert_eq!(v, REFUSED, "{name}: names C, signed by A");
    }
    let r = s.record("B/kem");
    let mut a = s.b.attest(&r);
    assert_eq!(s.verified("B/kem", &r, None, &a), s.b.id);
    a.member = c;
    assert_eq!(s.check(&r, None, None, &a), REFUSED, "B's, C put in");
}

/// An attestation of the same member and role, bound to another record: refused, for each role; one of another role or of
/// another `msig` too.
#[test]
fn attestation_for_other_record_digest_refused() {
    let Some(s) = scene() else { return };
    let kept = s.a.attest(&s.record("A/kem"));
    let mut v2 = s.record("A/kem");
    v2.kem.as_mut().unwrap().version = 2;
    for (name, other) in [
        ("A/public/self", s.record("A/hidden/self")),
        ("A/hidden/X", s.record("A/public/X")),
        ("A/kem", v2),
        ("A/request", s.record("A/request/zero")),
    ] {
        let r = s.record(name);
        let a = s.a.attest(&r);
        assert_eq!(s.verified(name, &r, Some(&kept), &a), s.a.id);
        let v = s.check(&other, other.payee.as_ref(), Some(&kept), &a);
        assert_eq!(v, REFUSED, "role {}: another record", r.role);
        // the right digest under another role
        for role in (0..=4).filter(|x| *x != r.role) {
            let a = s.forged(s.a.id, role, r.digest());
            let v = s.check(&r, r.payee.as_ref(), Some(&kept), &a);
            assert_eq!(v, REFUSED, "{name}: attested as role {role}");
        }
        // and for another msig
        let td = custody_typed_data(&[9; 32], &s.a.id, r.role, &r.digest()).unwrap();
        let sig = s.a.native.as_ref().unwrap();
        let a = CustodyAttestation {
            msig: [9; 32],
            signature: sig
                .sign_digest(&td.digest().unwrap(), AllowRawDigest)
                .unwrap(),
            ..a
        };
        let v = s.check(&r, r.payee.as_ref(), Some(&kept), &a);
        assert_eq!(v, REFUSED, "{name}: another msig's");
    }
}

/// Call 83: A's role-3 attestation of a request under a version B made, the cosigner holding B's role-2 attestation:
/// refused. B's own (the control) verified.
#[test]
fn role3_under_other_members_version_refused() {
    let Some(s) = scene() else { return };
    let kept = s.b.attest(&s.record("B/kem"));
    for name in ["B/request", "B/request/zero"] {
        let r = s.record(name);
        assert_eq!(s.verified(name, &r, Some(&kept), &s.b.attest(&r)), s.b.id);
        let a = s.forged(s.a.id, 3, r.digest());
        assert_eq!(s.check(&r, None, Some(&kept), &a), REFUSED, "{name}");
    }
}

/// Call 83: any member can sign a role-2 attestation naming itself for any registered version. A's, handed with its role-3
/// attestation for B's version, does not count against the one the cosigner kept; were it taken as the kept one, the answer
/// would be A (the hazard, shown).
#[test]
fn role3_with_handed_role2_refused_against_kept() {
    let Some(s) = scene() else { return };
    let (version, r) = (s.record("B/kem"), s.record("B/request"));
    let kept = s.b.attest(&version);
    let handed = s.forged(s.a.id, 2, version.digest());
    let a = s.forged(s.a.id, 3, r.digest());
    assert_eq!(s.verified("handed taken", &r, Some(&handed), &a), s.a.id);
    assert_eq!(s.check(&r, None, Some(&kept), &a), REFUSED);
}

/// None kept, or one that is not a verified role-2 attestation of the record the registry holds: "not verified", neither a
/// refusal nor an approval.
#[test]
fn no_kept_role2_is_not_verified() {
    let Some(s) = scene() else { return };
    let not = Ok(PqzPoolCustodyVerdict::NotVerified);
    let r = s.record("A/request");
    let a = s.a.attest(&r);
    let kept = s.a.attest(&s.record("A/kem"));
    assert_eq!(s.verified("kept", &r, Some(&kept), &a), s.a.id);
    assert_eq!(s.check(&r, None, None, &a), not, "none kept");
    let landed = s.record("A/kem").digest();
    let mut spoiled = kept.clone();
    spoiled.signature[10] ^= 1;
    let mut v2 = s.record("A/kem");
    v2.kem.as_mut().unwrap().version = 2;
    for (what, k) in [
        ("another member's record", s.b.attest(&s.record("B/kem"))),
        ("another version's", s.forged(s.a.id, 2, v2.digest())),
        ("a signature that does not verify", spoiled),
        ("another role's", s.forged(s.a.id, 1, landed)),
    ] {
        assert_eq!(s.check(&r, None, Some(&k), &a), not, "{what}");
    }
    // the same key registered as version 2 too: the attestation kept for version 1 says nothing of it
    let mut under_v2 = r;
    under_v2.published.as_mut().unwrap().kem_version = 2;
    let a = s.forged(s.a.id, 3, under_v2.digest());
    let v = s.check(&under_v2, None, Some(&kept), &a);
    assert_eq!(v, not, "kept for version 1, the request under version 2");
}

/// PQP-0112 "takes the record, never a digest": each record of the other seed, handed as the record, is refused by either
/// member with nothing signed; the own one of each (the control) signed.
#[test]
fn attest_record_of_another_seed_refused() {
    let Some(s) = scene() else { return };
    for name in RECORDS {
        let [ra, rb] = ["A", "B"].map(|m| s.record(&format!("{m}/{name}")));
        s.a.attest(&ra);
        s.b.attest(&rb);
        s.a.refused(&format!("role {}: A handed B's {name}", rb.role), &rb);
        s.b.refused(&format!("role {}: B handed A's {name}", ra.role), &ra);
    }
    // role 3, the hash rule satisfied: B's a_k in a record that names A's registered key, or none
    for name in ["A/request", "A/request/zero"] {
        let mut r = s.record(name);
        let b = s.record("B/request").published.unwrap();
        r.published.as_mut().unwrap().a_k = b.a_k;
        s.a.refused(&format!("role 3: {name} with B's a_k"), &r);
    }
    // role 2: B's key under A's hash, A's key under B's
    let (a, b) = (s.record("A/kem"), s.record("B/kem"));
    for swap in [true, false] {
        let (mut r, k) = (a.clone(), b.kem.clone().unwrap());
        let kem = r.kem.as_mut().unwrap();
        if swap {
            kem.kem_pk = k.kem_pk;
        } else {
            kem.kem_pk_hash = k.kem_pk_hash;
        }
        s.a.refused("role 2: a key and a hash of two seeds", &r);
    }
}

/// P-1: the request's own `kemPkHash` word is in the digest attested: the registered hash and zero give two digests, each
/// attested; another hash refused.
#[test]
fn role3_digest_with_zero_and_nonzero_kempkhash() {
    let Some(s) = scene() else { return };
    let (named, zero) = (s.record("A/request"), s.record("A/request/zero"));
    let hash = |r: &Record| r.published.as_ref().unwrap().kem_pk_hash;
    assert_eq!(
        (hash(&named), hash(&zero)),
        (named.read.kem_pk_hash, [0; 32])
    );
    let (a, b) = (s.a.attest(&named), s.a.attest(&zero));
    assert_eq!(a.record_digest, named.digest());
    assert_eq!(b.record_digest, zero.digest());
    assert_ne!(a.record_digest, b.record_digest);
    let mut other = named;
    other.published.as_mut().unwrap().kem_pk_hash = [1; 32];
    s.a.refused("another hash", &other);
}

/// P-9: a derived member's attestation is `uaMessage(kind, PURPOSE_PQZ_POOL, digest)`. Its signature in the form of a
/// member of the `msig` (`sign_member`, a route that sees no struct) is refused; its own form is the control.
#[test]
fn custody_in_the_membership_form_refused() {
    let Some(s) = scene() else { return };
    let r = s.record("B/public/self");
    let own = s.b.attest(&r);
    assert_eq!(s.verified("own form", &r, None, &own), s.b.id);
    let td = custody_typed_data(&s.msig, &s.b.id, 1, &r.digest()).unwrap();
    let digest = td.digest().unwrap();
    let key = s.b.ua.as_ref().unwrap();
    for (what, m) in [
        ("over the digest", digest),
        (
            "over the msig's uaMessage",
            ua_message(0x0120, &pool_tag(), &digest).unwrap(),
        ),
    ] {
        let a = CustodyAttestation {
            signature: key.sign_member(&s.msig, &m).unwrap(),
            ..own.clone()
        };
        assert_eq!(s.check(&r, None, None, &a), REFUSED, "{what}");
    }
}

/// A second payee's valid request: issued by its own handle, passing the payer's reader.
fn payee_y(s: &Scene) -> PqzPoolPayee {
    let ua = [0x59; 32];
    let h = s.b.w.pqz_pool_spend(ua).unwrap();
    let kem_pk_hash = s.b.w.payment_kem_key(ua, 2, 1).unwrap().kem_pk_hash();
    let read = PqzPoolIssueRead {
        kem_pk_hash,
        record: None,
        reads_agreed: true,
    };
    let f = h.issue_request(&s.token(), 1, 3, &read, None).unwrap();
    PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap();
    PqzPoolPayee {
        recipient: ua,
        kem_version: 1,
        kem_pk_hash,
        k: 3,
        a_k: elem(&bytes(&f["aK"])),
    }
}

/// Call 298, for a public and for a hidden deposit: X's deposit and attestation beside Y's valid request, then beside
/// "self": refused. Beside X's request (the control): verified, X the payee bound.
#[test]
fn role1_payee_swapped_in_the_proposal_refused() {
    let Some(s) = scene() else { return };
    let y = payee_y(&s);
    for name in ["A/public/X", "A/hidden/X", "B/public/X", "B/hidden/X"] {
        let r = s.record(name);
        let side = if name.starts_with('A') { &s.a } else { &s.b };
        let a = side.attest(&r);
        let v = s.check(&r, r.payee.as_ref(), None, &a);
        let Ok(PqzPoolCustodyVerdict::Verified(v)) = v else {
            panic!("{name}: X's request: {v:?}")
        };
        let digest = r.typed().digest().unwrap();
        let payee = r.payee;
        assert_eq!(
            *v.record(),
            PqzPoolVerifiedRecord::Deposit { digest, payee }
        );
        assert_eq!(s.check(&r, Some(&y), None, &a), REFUSED, "{name}: Y shown");
        assert_eq!(s.check(&r, None, None, &a), REFUSED, "{name}: self shown");
    }
}

/// A self-deposit's attestation is approved as "self" and refused beside any request, a request of zero terms too. The
/// delivery's form would refuse it first, so the binding is also read on its own: the digests differ.
#[test]
fn role1_self_attestation_refused_beside_a_request() {
    let Some(s) = scene() else { return };
    let x = s.record("A/public/X").payee.unwrap();
    let zero = PqzPoolPayee {
        recipient: [0; 32],
        kem_version: 0,
        kem_pk_hash: [0; 32],
        k: 0,
        a_k: [0; 8],
    };
    for name in ["A/public/self", "A/hidden/self"] {
        let r = s.record(name);
        let a = s.a.attest(&r);
        assert_eq!(s.verified(name, &r, None, &a), s.a.id);
        let d = r.typed().digest().unwrap();
        for p in [x, payee_y(&s), zero] {
            assert_eq!(s.check(&r, Some(&p), None, &a), REFUSED, "{name}: {p:?}");
            let bound = custody_deposit_typed_data(&d, Some(&p)).unwrap();
            assert_ne!(bound.struct_hash().unwrap(), a.record_digest, "{name}");
        }
    }
}

/// Each of the five terms changed alone beside X's attestation: refused, for both deposits.
#[test]
fn role1_each_term_changed_alone_refused() {
    let Some(s) = scene() else { return };
    type Change = (&'static str, fn(&mut PqzPoolPayee));
    let changes: [Change; 5] = [
        ("recipient", |p| p.recipient[31] ^= 1),
        ("kemVersion", |p| p.kem_version += 1),
        ("kemPkHash", |p| p.kem_pk_hash[0] ^= 1),
        ("k", |p| p.k += 1),
        ("aK", |p| p.a_k[7] ^= 1),
    ];
    for name in ["A/public/X", "A/hidden/X"] {
        let r = s.record(name);
        let a = s.a.attest(&r);
        s.verified(name, &r, None, &a);
        for (term, change) in changes {
            let mut p = r.payee.unwrap();
            change(&mut p);
            assert_eq!(s.check(&r, Some(&p), None, &a), REFUSED, "{name}: {term}");
        }
    }
}

/// PQP-0114's custody row: the `msig`, the member, the role and the payee shown, each changed alone: nothing signed. And a
/// key of another wallet, which is not the seed's member.
#[test]
fn attest_refused_on_changed_shown_term() {
    let Some(s) = scene() else { return };
    let y = payee_y(&s);
    for name in RECORDS {
        let r = s.record(&format!("A/{name}"));
        let ok = s.a.shown(&r);
        let other = if r.payee.is_some() { None } else { Some(y) };
        let changed = [
            (
                "msig",
                PqzPoolCustodyShown {
                    msig: [1; 32],
                    ..ok
                },
            ),
            (
                "member",
                PqzPoolCustodyShown {
                    member: s.members[2].id,
                    ..ok
                },
            ),
            (
                "role",
                PqzPoolCustodyShown {
                    role: r.role % 3 + 1,
                    ..ok
                },
            ),
            (
                "payee Y",
                PqzPoolCustodyShown {
                    payee: Some(y),
                    ..ok
                },
            ),
            ("payee or self", PqzPoolCustodyShown { payee: other, ..ok }),
        ];
        for (term, shown) in changed {
            let (a, n) = s.a.try_attest(s.a.key(), &r, &shown);
            assert_eq!((a.err(), n), (Some(Error::Argument), 0), "{name}: {term}");
        }
        assert!(s.a.try_attest(s.a.key(), &r, &ok).0.is_ok(), "{name}");
    }
    // A's seed, B's key: the counting wrapper has no store, so the keys go in bare
    let r = s.record("A/kem");
    let rec = PqzPoolCustodyRecord::KemRecord(r.kem.as_ref().unwrap());
    let by_b = PqzPoolCustodyShown {
        member: s.b.id,
        ..s.a.shown(&r)
    };
    let confirmed = s.a.h.custody_decode(&rec).unwrap();
    let a = s.a.h.custody_attest(s.b.key(), &rec, &by_b, &confirmed);
    assert_eq!(a.err(), Some(Error::Argument), "another wallet's key");
    let own = s.a.w.ua_key(0x0108, 0, 0).unwrap();
    let as_own = PqzPoolCustodyShown {
        member: derive_ua(0x0108, &own.key_data(), false).unwrap(),
        ..by_b
    };
    let a = s.a.h.custody_attest(&own, &rec, &as_own, &confirmed);
    assert!(a.is_ok(), "the wallet's own key: control");
}

/// What the attesting member is shown is the record given, decoded: its fields, the deposit's digest and the payee bound.
#[test]
fn attested_record_shown_decoded() {
    let Some(s) = scene() else { return };
    for name in RECORDS {
        let r = s.record(&format!("A/{name}"));
        let row = s.row(&format!("A/{name}"));
        let (a, _) = s.a.try_attest(s.a.key(), &r, &s.a.shown(&r));
        let got = a.unwrap().record;
        assert_eq!(got["role"], r.role);
        assert_eq!(
            (&got["msig"], &got["member"]),
            (&row["value"]["msig"], &row["value"]["member"])
        );
        assert_eq!(got["recordDigest"], row["value"]["recordDigest"]);
        let (shown, record) = (&got["record"], &row["record"]);
        match r.role {
            1 => {
                assert_eq!(shown["struct"], record["struct"]);
                assert_eq!(shown["fields"], record["value"]);
                assert_eq!(shown["depositDigest"], record["digest"]);
                assert_eq!(
                    shown["payee"], record["payee"],
                    "{name}: X, or null for self"
                );
            }
            2 => assert_eq!(shown["kemPkHash"], hx(&r.read.kem_pk_hash)),
            _ => {
                for (k, v) in record["value"].as_object().unwrap() {
                    assert_eq!(shown[k], *v, "{name}: {k}");
                }
            }
        }
    }
}

/// A deposit record that is not one, by one change each: refused by the attesting member (nothing signed) and, whatever
/// attestation binds it, by the cosigner.
#[test]
fn malformed_deposit_record_refused() {
    let Some(s) = scene() else { return };
    let with = |name: &str, f: &dyn Fn(&mut Record)| {
        let mut r = s.record(name);
        f(&mut r);
        r
    };
    let set = |field: &'static str, v: Value| {
        move |r: &mut Record| {
            assert_ne!(r.value[field], v);
            r.value[field] = v.clone();
        }
    };
    for (what, r) in [
        ("op 2", with("A/hidden/self", &set("op", 2.into()))),
        (
            "not to the sink",
            with("A/hidden/self", &set("to", hx(&[0x22; 32]).into())),
        ),
        (
            "another memoHash",
            with("A/hidden/self", &set("memoHash", hx(&[1; 32]).into())),
        ),
        (
            "another op-1 memoHash",
            with("A/hidden/self", &|r| r.step1.as_mut().unwrap().0[0] ^= 1),
        ),
        (
            "another commitment",
            with("A/hidden/self", &|r| r.step1.as_mut().unwrap().1[7] ^= 1),
        ),
        (
            "another delivery",
            with("A/hidden/X", &|r| {
                r.step1.as_mut().unwrap().2["sealedNote"] = hx(&[0x5e; 133]).into()
            }),
        ),
        (
            "another depositor's step 1",
            with("A/hidden/self", &set("from", hx(&[0x21; 32]).into())),
        ),
        (
            "another depositor",
            with("A/public/self", &set("depositor", hx(&[0x21; 32]).into())),
        ),
        (
            "a payee's deposit without a delivery",
            with("A/public/X", &|r| {
                r.value["delivery"] = s.record("A/public/self").value["delivery"].clone()
            }),
        ),
        (
            "a self-deposit with one",
            with("A/public/self", &|r| {
                r.value["delivery"] = s.record("A/public/X").value["delivery"].clone()
            }),
        ),
    ] {
        s.a.refused(what, &r);
        s.defect_refused(what, &r);
    }
    // the domain's words repeated in step 1, and a field left out or added: no digest to bind
    let a = s.a.attest(&s.record("A/hidden/self"));
    for (what, r) in [
        (
            "another token",
            with("A/hidden/self", &set("token", hx(&[0x12; 20]).into())),
        ),
        (
            "another chain",
            with("A/hidden/self", &set("chainId", "2".into())),
        ),
        (
            "another chain word",
            with("A/hidden/self", &set("chainUid", hx(&[8; 32]).into())),
        ),
        (
            "a digest beside the fields",
            with("A/hidden/self", &|r| {
                r.value["digest"] = hx(&[1; 32]).into()
            }),
        ),
        (
            "a field left out",
            with("A/hidden/self", &|r| {
                r.value.as_object_mut().unwrap().remove("shieldIn");
            }),
        ),
        (
            "a field of the public deposit left out",
            with("A/public/self", &|r| {
                r.value.as_object_mut().unwrap().remove("batch");
            }),
        ),
    ] {
        s.a.refused(what, &r);
        assert_eq!(s.check(&r, None, None, &a), REFUSED, "cosigner: {what}");
    }
}

/// Step 1's delivery is held to its form too, its `memoHash` folding it (feature `vectors`: the fold).
#[cfg(feature = "vectors")]
#[test]
fn step1_delivery_form() {
    use scaas_ua::facade::pqz_pool::vectors_pqz_pool_fold_memo_hash as fold;
    let Some(s) = scene() else { return };
    let refold = |r: &mut Record| {
        let (m1, c, d) = r.step1.as_ref().unwrap();
        r.value["memoHash"] = hx(&fold(m1, c, d).unwrap()).into();
    };
    let mut own = s.record("A/hidden/X");
    own.step1.as_mut().unwrap().2["sealedNote"] = hx(&[0x5e; 133]).into();
    refold(&mut own);
    s.a.attest(&own); // the control: other bytes of the same form
    let mut short = own.clone();
    short.step1.as_mut().unwrap().2["sealedNote"] = hx(&[0x5e; 132]).into();
    refold(&mut short);
    s.a.refused("a short sealed note", &short);
    s.defect_refused("a short sealed note", &short);
}

/// The commitment holds `passed`: a deposit for X built under `CREATOR` is not this seed's under `LINEAGE`, nor a payee's
/// deposit a self-deposit's; and the token named must be the domain's and its instance the `poolPsid`'s.
#[test]
fn attest_holds_the_mode_and_the_pool() {
    let Some(s) = scene() else { return };
    for name in ["A/public/X", "A/hidden/X"] {
        let mut r = s.record(name);
        r.creator = false;
        s.a.refused(&format!("{name} under LINEAGE"), &r);
    }
    for name in ["A/public/self", "A/hidden/self"] {
        let mut r = s.record(name);
        r.creator = true;
        s.a.attest(&r); // self: `passed` 0 under both modes
    }
    for name in DEPOSITS.map(|n| format!("A/{n}")) {
        let mut r = s.record(&name);
        r.token.token = [0x12; 20];
        s.a.refused(&format!("{name}: another token"), &r);
        let mut r = s.record(&name);
        r.token.pool_psid = [1; 32];
        let (a, n) = s.a.try_attest(s.a.key(), &r, &s.a.shown(&r));
        assert_eq!((a.err(), n), (Some(Error::PqzSetMismatch), 0), "{name}");
        // the other salt: another ρ
        let mut r = s.record(&name);
        r.value["salt"] = if r.step1.is_some() {
            "5".into()
        } else {
            hx(&[5; 16]).into()
        };
        s.a.refused(&format!("{name}: another salt"), &r);
    }
    // the request passes the payer's checks first: its token is the pool's
    let mut r = s.record("A/public/X");
    let f = load(&format!("pqz-pool/{}/requests.json", s.set.name()));
    let mut q = list(&f, "requests")[0]["fields"].clone();
    q["token"] = hx(&[0x12; 20]).into();
    r.request = Some(PqzPoolRequest::read(&q, PqzPoolRequestOrigin::OffChain).unwrap());
    let (a, n) = s.a.try_attest(s.a.key(), &r, &s.a.shown(&r));
    assert_eq!((a.err(), n), (Some(Error::AnonRequestForeign), 0));
}

/// Role 3's reads: agreed, and the record at the token's current count (as its own signature asks).
#[test]
fn attest_request_reads() {
    let Some(s) = scene() else { return };
    let mut r = s.record("A/request");
    r.read.reads_agreed = false;
    s.a.refused("reads that disagree", &r);
    r.read.reads_agreed = true;
    s.a.attest(&r);
    r.read.request_count += 1;
    s.a.refused("another seq", &r);
}

/// The request's own `kemPkHash` word is zero or the registered hash of its version for the cosigner too (PQP-0090):
/// another word is `KemHashMismatch`, whoever attested it; both others (the controls) are verified.
#[test]
fn cosigner_holds_the_requests_hash_word() {
    let Some(s) = scene() else { return };
    let kept = s.a.attest(&s.record("A/kem"));
    for name in ["A/request", "A/request/zero"] {
        let r = s.record(name);
        assert_eq!(s.verified(name, &r, Some(&kept), &s.a.attest(&r)), s.a.id);
    }
    let mut r = s.record("A/request");
    r.published.as_mut().unwrap().kem_pk_hash = [1; 32];
    let a = s.forged(s.a.id, 3, r.digest());
    for kept in [Some(&kept), None] {
        let v = s.check(&r, None, kept, &a);
        assert_eq!(v, Err(Error::KemHashMismatch), "another hash word");
    }
}

/// PQP-0117 (ARCH-POS-0015's decryption-read rule for a read that feeds an acceptance): the registered hash decides which
/// member's version landed, so a cosigner whose reads did not agree gets no answer, as the attesting side.
#[test]
fn cosigner_refuses_reads_that_disagree() {
    let Some(s) = scene() else { return };
    let kept = s.a.attest(&s.record("A/kem"));
    let mut r = s.record("A/request");
    let a = s.a.attest(&r);
    s.verified("agreed", &r, Some(&kept), &a);
    r.read.reads_agreed = false;
    assert_eq!(s.check(&r, None, Some(&kept), &a), REFUSED, "disagree");
    assert_eq!(s.check(&r, None, None, &a), REFUSED, "disagree, none kept");
}

/// The cosigner's record is its own `msig`'s and family 2's, a KEM record's key the one its hash names.
#[test]
fn cosigner_refuses_a_record_not_the_msigs() {
    let Some(s) = scene() else { return };
    for name in ["A/request", "A/kem"] {
        for what in ["ua", "family"] {
            let mut r = s.record(name);
            let (ua, family) = match (&mut r.kem, &mut r.published) {
                (Some(k), _) => (&mut k.ua, &mut k.family),
                (_, Some(q)) => (&mut q.ua, &mut q.family),
                _ => unreachable!(),
            };
            if what == "ua" {
                *ua = [0x21; 32];
            } else {
                *family = 1;
                if let Some(q) = &mut r.published {
                    q.a_k.truncate(32);
                }
            }
            s.defect_refused(&format!("{name}: another {what}"), &r);
        }
    }
    let mut r = s.record("A/kem");
    r.kem.as_mut().unwrap().kem_pk_hash = [1; 32];
    s.defect_refused("a hash not the key's", &r);
}

/// The member is one of the `msig`'s own structure as it stands: a key the caller lists beside it is no member, nor is one
/// whose slot is disabled now.
#[test]
fn member_of_the_msigs_own_structure_only() {
    let Some(s) = scene() else { return };
    let r = s.record("A/public/self");
    // an outsider: a UA key of A's wallet, whose own attestation verifies under its own key
    let d = s.a.w.ua_key(0x0108, 0, 0).unwrap();
    let id = derive_ua(0x0108, &d.key_data(), false).unwrap();
    let shown = PqzPoolCustodyShown {
        member: id,
        ..s.a.shown(&r)
    };
    let (a, _) = s.a.try_attest(&d, &r, &shown);
    let mut members = s.members.clone();
    members.push(CustodyMember {
        kind: 0x0108,
        id,
        key_data: d.key_data(),
    });
    let first = |_: Word, _: Option<u64>| None;
    let v = s.check_of(&members, &first, &r, None, None, &a.unwrap().attestation);
    assert_eq!(v, REFUSED, "an outsider in the members as read");
    let a = s.a.attest(&r);
    let all = [0xff; 32];
    let mut off = all;
    let slot = (0..3).find(|i| s.first[4 + 36 * i + 2..][..32] == s.a.id);
    off[31] ^= 1 << slot.unwrap();
    for (enabled, ok) in [(all, true), (off, false)] {
        let now = |_: Word, _: Option<u64>| Some((s.first.clone(), enabled, 2));
        let v = s.check_of(&s.members, &now, &r, None, None, &a);
        assert_eq!(v != REFUSED, ok, "A's slot enabled: {ok}");
    }
}

/// An `msig` whose member is an `msig`: a member attests as itself, one level only. A leaf of the nested `msig` is no member of
/// the outer one, and the nested `msig` has no key of its own to attest with: both refused, listed as members or not; the
/// outer one's direct member (the control) verified.
#[test]
fn nested_msig_attests_neither_as_itself_nor_by_a_leaf() {
    let Some(s) = scene() else { return };
    let d = s.a.w.ua_key(MLDSA65, 1, 0).unwrap();
    let d_id = derive_ua(MLDSA65, &d.key_data(), false).unwrap();
    let mut slots = vec![(0x0120u16, s.msig), (MLDSA65, d_id)];
    slots.sort_by_key(|m| m.1);
    let member = |(kind, id)| MsigMember {
        kind,
        id,
        weight: 1,
    };
    let outer = MsigStructure {
        threshold: 1,
        members: slots.into_iter().map(member).collect(),
    }
    .key_data();
    let ua = derive_ua(0x0120, &outer, false).unwrap();
    // the outer msig's KEM version, made by A's seed
    let kem_pk = s.a.w.payment_kem_key(ua, 2, 1).unwrap().kem_pk();
    let k = PaymentKemRecord {
        ua,
        family: 2,
        version: 1,
        kem_pk_hash: keccak256(&kem_pk),
        kem_pk,
    };
    let digest = payment_kem_record_digest(&ua, 2, 1, &k.kem_pk).unwrap();
    let mut members = s.members.clone();
    for (kind, id, key_data) in [
        (0x0120, s.msig, s.first.clone()),
        (MLDSA65, d_id, d.key_data()),
    ] {
        members.push(CustodyMember { kind, id, key_data });
    }
    let asked = PqzPoolCustodyAsked::KemRecord(&k);
    let check =
        |a: &CustodyAttestation| custody_check(&ua, &outer, &|_, _| None, &members, &asked, a);
    let shown = PqzPoolCustodyShown {
        msig: ua,
        member: d_id,
        role: 2,
        payee: None,
    };
    let h = s.a.w.pqz_pool_spend(ua).unwrap();
    let rec = PqzPoolCustodyRecord::KemRecord(&k);
    let own = h.custody_attest(&d, &rec, &shown, &h.custody_decode(&rec).unwrap());
    let v = check(&own.unwrap().attestation);
    assert!(
        matches!(&v, Ok(PqzPoolCustodyVerdict::Verified(v)) if v.member() == d_id),
        "a direct member: control"
    );
    for (what, member) in [
        ("a leaf of the nested msig", s.a.id),
        ("the nested msig, by a leaf", s.msig),
    ] {
        let td = custody_typed_data(&ua, &member, 2, &digest).unwrap();
        let key = s.a.native.as_ref().unwrap();
        let a = CustodyAttestation {
            msig: ua,
            member,
            role: 2,
            record_digest: digest,
            signature: key
                .sign_digest(&td.digest().unwrap(), AllowRawDigest)
                .unwrap(),
        };
        assert_eq!(check(&a), REFUSED, "{what}");
    }
}

/// A newer structure that replaced A by D: A's attestation no longer counts, D's does; before the update the other way
/// round.
#[test]
fn member_replaced_in_a_newer_structure() {
    let Some(s) = scene() else { return };
    let r = s.record("A/public/self");
    let d = s.a.w.ua_key(MLDSA65, 1, 0).unwrap();
    let id = derive_ua(MLDSA65, &d.key_data(), false).unwrap();
    let mut now = MsigStructure::from_key_data(&s.first).unwrap();
    let slot = now.members.iter_mut().find(|m| m.id == s.a.id).unwrap();
    (slot.kind, slot.id) = (MLDSA65, id);
    now.members.sort_by_key(|m| m.id);
    let now = now.key_data();
    let mut members = s.members.clone();
    members.push(CustodyMember {
        kind: MLDSA65,
        id,
        key_data: d.key_data(),
    });
    let by_a = s.a.attest(&r);
    let shown = PqzPoolCustodyShown {
        member: id,
        ..s.a.shown(&r)
    };
    let by_d = s.a.try_attest(&d, &r, &shown).0.unwrap().attestation;
    let updated = |_: Word, _: Option<u64>| Some((now.clone(), [0xff; 32], 1));
    let never = |_: Word, _: Option<u64>| None;
    let check = |at: &MsigAt<'_>, a| s.check_of(&members, at, &r, None, None, a) != REFUSED;
    assert_eq!((check(&never, &by_a), check(&never, &by_d)), (true, false));
    assert_eq!(
        (check(&updated, &by_a), check(&updated, &by_d)),
        (false, true),
        "after the update"
    );
}

/// The native member's signature in its high-s form (`n − s`, the other `v`) recovers the same address and is refused, as the
/// registry does; the low-s one it was made from (the control) is verified.
#[test]
fn high_s_signature_refused() {
    let Some(s) = scene() else { return };
    let r = s.record("A/public/self");
    let mut a = s.a.attest(&r);
    assert_eq!(s.verified("low s", &r, None, &a), s.a.id);
    let sig = k256::ecdsa::Signature::from_slice(&a.signature[..64]).unwrap();
    let (x, y) = sig.split_scalars();
    let high = k256::ecdsa::Signature::from_scalars(x.to_bytes(), (-y).to_bytes()).unwrap();
    assert_ne!(high, sig);
    a.signature[..64].copy_from_slice(&high.to_bytes());
    a.signature[64] = 27 + 28 - a.signature[64];
    assert_eq!(s.check(&r, None, None, &a), REFUSED, "high s");
}

/// The terms shown and the record's own words are compared before any seed is used: on a locked wallet, where a use of the
/// seed answers `KeyRevoked` (the control), each still answers `Argument`.
#[test]
fn cheap_refusals_use_no_seed() {
    let Some(s) = scene() else { return };
    let y = payee_y(&s);
    s.a.w.lock();
    #[cfg(feature = "vectors")]
    let uses = scaas_ua::facade::pqz_pool::vectors_pqz_pool_derivations;
    #[cfg(feature = "vectors")]
    let before = uses();
    for name in RECORDS {
        let r = s.record(&format!("A/{name}"));
        let ok = s.a.shown(&r);
        for (term, shown) in [
            (
                "msig",
                PqzPoolCustodyShown {
                    msig: [1; 32],
                    ..ok
                },
            ),
            (
                "member",
                PqzPoolCustodyShown {
                    member: s.b.id,
                    ..ok
                },
            ),
            (
                "role",
                PqzPoolCustodyShown {
                    role: r.role % 3 + 1,
                    ..ok
                },
            ),
            (
                "payee",
                PqzPoolCustodyShown {
                    payee: Some(y),
                    ..ok
                },
            ),
        ] {
            let (a, n) = s.a.try_attest(s.a.key(), &r, &shown);
            assert_eq!((a.err(), n), (Some(Error::Argument), 0), "{name}: {term}");
        }
    }
    type Change = fn(&mut Record);
    let records: [(&str, &str, Change); 7] = [
        ("A/public/self", "depositor", |r| {
            r.value["depositor"] = hx(&[0x21; 32]).into()
        }),
        ("A/hidden/self", "from", |r| {
            r.value["from"] = hx(&[0x21; 32]).into()
        }),
        ("A/kem", "ua", |r| r.kem.as_mut().unwrap().ua = [0x21; 32]),
        ("A/kem", "family", |r| r.kem.as_mut().unwrap().family = 1),
        ("A/kem", "kemPkHash", |r| {
            r.kem.as_mut().unwrap().kem_pk_hash = [1; 32]
        }),
        ("A/request", "ua", |r| {
            r.published.as_mut().unwrap().ua = [0x21; 32]
        }),
        ("A/request", "family", |r| {
            r.published.as_mut().unwrap().family = 1
        }),
    ];
    for (name, word, change) in records {
        let mut r = s.record(name);
        change(&mut r);
        s.a.refused(&format!("{name}: another {word}"), &r);
    }
    #[cfg(feature = "vectors")]
    assert_eq!(uses(), before, "no line of the seed derived");
    for name in RECORDS {
        let r = s.record(&format!("A/{name}"));
        let (a, n) = s.a.try_attest(s.a.key(), &r, &s.a.shown(&r));
        assert_eq!(
            (a.err(), n),
            (Some(Error::KeyRevoked), 0),
            "{name}: control"
        );
    }
}

/// A UA member's key data is its id's: another key listed under B's id, signing a statement that names B (in the form a
/// member attests in, over the same digest), is refused; under its own id the same key's signature verifies (the control: the
/// refusal is then the structure's). The key is held by the test: no route signs a caller's digest under the pool's purpose.
#[test]
fn ua_member_key_data_bound_to_its_id() {
    let Some(s) = scene() else { return };
    let sk = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let pk = k256::PublicKey::from(sk.verifying_key());
    let point = k256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&pk, false);
    let key_data = point.as_bytes()[1..].to_vec();
    let r = s.record("B/public/self");
    let td = custody_typed_data(&s.msig, &s.b.id, 1, &r.digest()).unwrap();
    let m = ua_message(0x0108, &pool_tag(), &td.digest().unwrap()).unwrap();
    let (sig, rec) = sk.sign_prehash_recoverable(&m);
    let mut signature = sig.to_bytes().to_vec();
    signature.push(27 + rec.to_byte());
    assert!(
        scaas_ua::verify::verify(0x0108, &key_data, &m, &signature, false, true),
        "control: a valid signature of the statement by the listed key"
    );
    let a = CustodyAttestation {
        signature,
        ..s.b.attest(&r)
    };
    let mut members = s.members.clone();
    let b = members.iter().position(|m| m.id == s.b.id).unwrap();
    members[b].kind = 0x0108;
    members[b].key_data = key_data;
    let v = s.check_of(&members, &|_, _| None, &r, None, None, &a);
    assert_eq!(v, REFUSED, "another key under B's id");
}

/// The two commitments and step 1's fold against pqz-core's and clientkeys' rows: `notes.json`'s `p` and `c` of every note
/// (β 0 and 1, both hash instances), `typed.json`'s `fold`.
#[cfg(feature = "vectors")]
#[test]
fn commitments_of_the_notes_rows() {
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_commitments, vectors_pqz_pool_fold_memo_hash,
    };
    let Some(set) = PoolSet::from_name(pqz_ffi::stmt::SET) else {
        return;
    };
    let words = |v: &Value| -> Vec<u64> { v.as_array().unwrap().iter().map(num).collect() };
    let el = |v: &Value| -> Elem { words(v).try_into().unwrap() };
    let f = load(&format!("pqz-pool/{}/notes.json", set.name()));
    let mut seen = vec![];
    for n in list(&f, "notes") {
        let m = match n["matrix"].as_str().unwrap() {
            "mds" => PoolMatrix::Mds,
            "p2" => PoolMatrix::P2,
            m => panic!("{m}"),
        };
        let pi = words(&n["pi"]).try_into().unwrap();
        let beta = num(&n["beta"]);
        let got =
            vectors_pqz_pool_commitments(set, m, &pi, &el(&n["a"]), &el(&n["rho"]), beta == 1);
        assert_eq!(got.unwrap(), (el(&n["p"]), el(&n["c"])), "{m:?} {beta}");
        seen.push((m == PoolMatrix::Mds, beta));
    }
    assert_eq!(seen, [(true, 0), (true, 1), (false, 0), (false, 1)]);
    let t = load(&format!("pqz-pool/{}/typed.json", set.name()));
    assert_eq!(list(&t, "fold").len(), 2);
    for r in list(&t, "fold") {
        let c = [bytes(&r["commitment"]["w0"]), bytes(&r["commitment"]["w1"])].concat();
        let got = vectors_pqz_pool_fold_memo_hash(&arr(&r["m1"]), &elem(&c), &r["delivery"]);
        assert_eq!(got.unwrap(), arr(&r["memoHash"]));
    }
}

/// Codex P3-9: a role-3 record of `k = 0` (every payer refuses it; the registry stores it write-once): the attesting
/// member's own call refuses it, and a cosigner handed one, attested by a member that lies, approves nothing.
#[test]
fn role3_k_zero_refused() {
    let Some(s) = scene() else { return };
    let mut r = s.record("A/request");
    r.published.as_mut().unwrap().k = 0;
    s.a.refused("the attester: k = 0", &r);
    let a = s.forged(s.a.id, 3, r.digest());
    assert_eq!(
        s.check(&r, None, None, &a).err(),
        Some(Error::Argument),
        "the cosigner: k = 0"
    );
}

/// Every leaf of a JSON value, each changed alone (a string's last character, a number + 1, a boolean flipped, a null set).
fn each_leaf_changed(v: &Value) -> Vec<(String, Value)> {
    fn walk(v: &Value, path: &str, root: &Value, out: &mut Vec<(String, Value)>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    walk(x, &format!("{path}/{k}"), root, out)
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(x, &format!("{path}/{i}"), root, out)
                }
            }
            leaf => {
                let changed = match leaf {
                    Value::String(s) => {
                        let mut t = s.clone();
                        let last = t.pop().unwrap_or('0');
                        t.push(if last == '0' { '1' } else { '0' });
                        Value::String(t)
                    }
                    Value::Number(n) => serde_json::json!(n.as_u64().unwrap_or(0) + 1),
                    Value::Bool(b) => Value::Bool(!b),
                    _ => serde_json::json!(0),
                };
                let mut r = root.clone();
                *r.pointer_mut(path).unwrap() = changed;
                out.push((path.to_string(), r));
            }
        }
    }
    let mut out = Vec::new();
    walk(v, "", v, &mut out);
    out
}

/// Codex P4-3 (PQP-0114's custody row: the record's named fields decoded are shown before the signature): the member
/// confirms the decoded record `custody_decode` gives; `custody_attest` compares it with the record it rebuilt. Each field
/// changed alone is refused, nothing signed, for the three roles; the fields as decoded the control.
#[test]
fn attest_refused_on_a_changed_decoded_field() {
    let Some(s) = scene() else { return };
    for name in ["A/public/X", "A/hidden/self", "A/kem", "A/request"] {
        let r = s.record(name);
        let shown = s.a.shown(&r);
        let (ok, n) = s.a.try_attest(s.a.key(), &r, &shown);
        assert!(ok.is_ok() && n == 1, "{name}: control");
        let decoded = ok.unwrap().record["record"].clone();
        let rows = each_leaf_changed(&decoded);
        assert!(rows.len() >= 3, "{name}: fields to change");
        for (path, changed) in rows {
            let (a, n) =
                s.a.try_attest_confirmed(s.a.key(), &r, &shown, Some(&changed));
            assert_eq!((a.err(), n), (Some(Error::Argument), 0), "{name}: {path}");
        }
    }
}
