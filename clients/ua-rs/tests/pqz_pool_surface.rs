// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 22 (PQP-0115; controller calls 3, 8, 11 and 12): the pool's command door is exactly PQP-0115's list,
//! each command on its doors with its key handles; no command takes a secret by any name at any depth; a view handle's
//! door refuses what its tier has not; a build whose set has no pool answers every command `PqzSetMismatch`; the test
//! door is no command of a release build; the signing routes' table is the tree; the rows that need no secret, and one
//! proving and one reading command, through the door; the largest command and answer against the caps. The C ABI's side
//! of these is `clients/ua-c`'s. UNAUDITED.
#![cfg(feature = "pqz")]
use scaas_ua::facade::pqz_pool::{
    pqz_pool_call, pqz_pool_commands_json, pqz_pool_view_import, PqzPoolHandles, PQZ_POOL_COMMANDS,
};
use scaas_ua::wallet::{Error, Result, Wallet};
use serde_json::{json, Value};

#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_body.rs"]
mod pool_body;
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_link.rs"]
mod pool_link;
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
mod pqz_chain;
#[path = "support/signing_routes.rs"]
mod signing_routes;

/// Controller call 12's claim, in full (R2-7): the routes' table says no more than this.
const CLAIM: &str = "No route that is told it signs a pool struct, is handed a pool's record, or is told the pool's \
purpose, signs without the check; PQP-0114's check is not claimed for classes (c) and (d), where the route is handed \
a digest or a message the caller built and nothing to check it against.";

const FREE: u8 = 1;
const SPEND: u8 = 2;
const FULL: u8 = 4;
const INCOMING: u8 = 8;
const SIGNERS: u8 = 1;
const UA: u8 = 2;
const PQZ: u8 = 4;
const AUDITOR: u8 = 8;
const KEM: u8 = 16;

/// PQP-0115's calls, one command each: name, doors, key handles.
const SURFACE: &[(&str, u8, u8)] = &[
    // the builders and digests: PQP-0109's structs and the envelope, the exclusion, the custody records, the verifier
    // request, the registry's two payment records
    ("poolTypedData", FREE, 0),
    ("poolTypedExclude", FREE, 0),
    ("poolTypedCustody", FREE, 0),
    ("poolTypedCustodyDeposit", FREE, 0),
    ("poolTypedVerifyRequest", FREE, 0),
    ("poolRequestId", FREE, 0),
    ("poolPaymentKemRecord", FREE, 0),
    ("poolPaymentRequestRecord", FREE, 0),
    // the public tree calls (controller call 68)
    ("poolLabel", FREE, 0),
    ("poolAssociationLeaf", FREE, 0),
    ("poolLeafTree", FREE, 0),
    ("poolAssociationTree", FREE, 0),
    ("poolWriteLeaves", FREE, 0),
    ("poolAspTree", FREE, 0),
    ("poolPathRoot", FREE, 0),
    ("poolExclusionPath", FREE, 0),
    // the wire forms and the payer's checks (PQP-0092)
    ("poolRequestRead", FREE, 0),
    ("poolResendRead", FREE, 0),
    ("poolPayerCheck", FREE, 0),
    ("poolPublishedRequest", FREE, 0),
    // the signing calls of PQP-0112 and PQP-0113 on key handles, the cosigner's checks beside them
    ("poolCustodyCheck", FREE, 0),
    ("poolHiddenDepositAmount", FREE, PQZ),
    ("poolCosignHiddenDeposit", FREE, SIGNERS | PQZ),
    ("poolCosignPublicDeposit", FREE, SIGNERS),
    ("poolSignRagequit", FREE, SIGNERS),
    ("poolSignRagequitHandoff", FREE, SIGNERS),
    ("poolSignAspRoot", FREE, SIGNERS),
    ("poolSignExclude", FREE, SIGNERS),
    ("poolSignEnvelope", FREE, SIGNERS),
    ("poolSignVerifyRequest", FREE | SPEND, SIGNERS | PQZ),
    ("poolSignGroupKemRecord", FREE, SIGNERS),
    ("poolSignGroupRequest", FREE, SIGNERS),
    ("poolCosignPaymentRequest", FREE, UA),
    ("poolSignPaymentKemRecord", FREE, UA | KEM),
    // the verdict assembly (PQP-0099)
    ("poolAssembleVerdict", FREE, 0),
    // the reading calls, the view keys (PQP-0126), the SDK's own records
    ("poolLinkRead", FREE, PQZ | AUDITOR),
    ("poolViewKeyImport", FREE, 0),
    ("poolAddress", SPEND | FULL | INCOMING, 0),
    ("poolIssueRequest", SPEND | FULL | INCOMING, 0),
    ("poolScan", SPEND | FULL | INCOMING, 0),
    ("poolImport", SPEND | FULL | INCOMING, 0),
    ("poolSealRecord", SPEND | FULL | INCOMING, 0),
    ("poolOpenRecord", SPEND | FULL | INCOMING, 0),
    ("poolViewKeyExport", SPEND | FULL | INCOMING, 0),
    ("poolRecover", SPEND | FULL, PQZ),
    // the spend handle's: the published request, the proving calls with the delivery's seal, the attesting member
    ("poolSignPaymentRequest", SPEND, UA),
    ("poolDepositHidden", SPEND, SIGNERS | PQZ),
    ("poolDepositComplete", SPEND, PQZ),
    ("poolDepositPublic", SPEND, SIGNERS),
    ("poolWithdraw", SPEND, PQZ),
    ("poolWithdrawStepA", SPEND, PQZ),
    ("poolWithdrawHidden", SPEND, PQZ),
    ("poolWithdrawStepB", SPEND, 0),
    ("poolRagequit", SPEND, PQZ),
    ("poolLink", SPEND, 0),
    ("poolResend", SPEND, 0),
    ("poolCustodyDecode", SPEND, 0),
    ("poolCustodyAttest", SPEND, SIGNERS),
];

/// A secret by any of its names (PQP-0112: `ask`, `nk`, `ρ`, a seed; a witness; a key).
const SECRETS: &[&str] = &[
    "key",
    "secret",
    "seed",
    "poolSeed",
    "fvkSeed",
    "ivkSeed",
    "ivkSeedV",
    "ask",
    "nk",
    "ak",
    "o",
    "d",
    "d0",
    "dk",
    "rho",
    "seedLeg",
    "seedOut",
    "linkSeed",
    "boxKey",
    "creatorMemoKey",
    "witness",
    "wit",
    "mnemonic",
    "m",
    "e",
    "kemSeed",
    "viewKey",
    "bytes",
    "precommitment",
];

fn wallet() -> &'static Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"].as_array().unwrap();
    let m = m.iter().find(|m| m["id"] == "pq_kat").unwrap();
    let w = Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    );
    // the wallet lives for the test: a dropped wallet revokes its handles
    Box::leak(Box::new(w.unwrap()))
}
fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
#[cfg(feature = "vectors")]
fn dispatched() -> usize {
    scaas_ua::facade::pqz_pool::vectors_pqz_pool_dispatched()
}
/// No counter in a product build: the refusals alone are held there.
#[cfg(not(feature = "vectors"))]
fn dispatched() -> usize {
    0
}
fn doors_of(doors: u8) -> impl Iterator<Item = u8> {
    [FREE, SPEND, FULL, INCOMING]
        .into_iter()
        .filter(move |d| doors & d != 0)
}

#[test]
fn surface_is_exactly_pqp_0115() {
    let got: Vec<_> = PQZ_POOL_COMMANDS
        .iter()
        .map(|c| (c.name, c.doors, c.keys))
        .collect();
    let extra: Vec<_> = got.iter().filter(|c| !SURFACE.contains(c)).collect();
    let missing: Vec<_> = SURFACE.iter().filter(|c| !got.contains(c)).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "not PQP-0115's: {extra:?}; absent: {missing:?}"
    );
    assert_eq!(got.len(), SURFACE.len());
    // the text the wrappers read is this list
    let j: Value = serde_json::from_str(&pqz_pool_commands_json()).unwrap();
    for (c, j) in PQZ_POOL_COMMANDS.iter().zip(j.as_array().unwrap()) {
        assert_eq!(
            *j,
            json!({"name": c.name, "doors": c.doors, "keys": c.keys, "fields": c.fields})
        );
    }
}

/// The test door's commands are none of the product's, whatever the build; a build without `vectors` has no such door
/// (`vectors_pqz_pool_call` does not exist there).
#[test]
fn release_build_has_no_vectors_commands() {
    for cmd in [
        "unlock",
        "counters",
        "line",
        "chain",
        "paymentKem",
        "seal",
        "open",
        "memoOpen",
        "bodies",
        "keyed",
    ] {
        assert!(PQZ_POOL_COMMANDS.iter().all(|c| c.name != cmd), "{cmd}");
        let r = pqz_pool_call(cmd, b"{}", &PqzPoolHandles::default());
        assert_eq!(r.err(), Some(Error::Argument), "{cmd}");
    }
    let raw = ["poolraw", "decrypt", "vectors", "secret"];
    assert!(PQZ_POOL_COMMANDS
        .iter()
        .all(|c| raw.iter().all(|w| !c.name.to_lowercase().contains(w))));
}

#[test]
fn signing_routes_table_is_complete() {
    signing_routes::routes_are_the_tree();
    // this pool's routes are all checked calls, a class (b) route names both pools' refusals
    for (f, n, class, what) in signing_routes::ROUTES {
        if f.starts_with("facade/pqz_pool/") && !n.contains("seal") {
            assert_eq!(*class, "a", "{f} {n}");
        }
        if *class == "b" && !what.contains("every SCaaS purpose") {
            assert!(
                what.contains("zether-pool") && what.contains("pqz-pool"),
                "{f} {n}: {what}"
            );
        }
    }
    assert!(
        CLAIM.contains("(c) and (d)")
            && CLAIM.contains("the pool's purpose")
            && CLAIM.contains("PQP-0114")
    );
}

/// The door's nested allow-lists, from its source: no list names a secret. The only `rho`, `seedLeg` or `m` a door reads
/// are the test door's (`cmd/vectors.rs`).
#[test]
fn no_allow_list_names_a_secret() {
    let p = format!("{}/src/facade/pqz_pool/cmd.rs", env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(p).unwrap();
    let lists = |src: &str| -> Vec<String> {
        // every `&[ "…", … ]` of the file
        src.split("&[")
            .skip(1)
            .filter_map(|x| x.split_once(']'))
            .flat_map(|(l, _)| {
                l.split(',')
                    .map(|w| w.trim().trim_matches('"').to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    assert_eq!(
        lists("of(v, &[\"a\", \"seed\"])"),
        ["a", "seed"],
        "the reader's control"
    );
    let names = lists(&src);
    assert!(names.len() > 300, "{}", names.len());
    let bad: Vec<_> = names
        .iter()
        .filter(|n| SECRETS.contains(&n.as_str()))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
}

#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
mod pool {
    use super::*;
    use pqz_ffi::pool::hash::PoolSet;
    use scaas_ua::facade::pqz::PqzKey;
    use scaas_ua::facade::pqz_pool::{PqzPoolSpend, PqzPoolViewHandle, POOL_SCAN_MAX};
    use scaas_ua::pqz3k::{PqzKeyHandle, Scope};
    use scaas_ua::wallet::{PaymentKemKey, Signer, UaKey};

    const COUNTED: usize = cfg!(feature = "vectors") as usize;

    fn rows(f: &str) -> Value {
        load(&format!("pqz-pool/{}/{f}", pqz_ffi::stmt::SET))
    }
    fn unhex(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }
    fn hx(b: &[u8]) -> String {
        format!("0x{}", hex::encode(b))
    }
    fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
        v[k].as_array().unwrap()
    }

    /// Every class of handle, live.
    struct All {
        spend: PqzPoolSpend,
        full: PqzPoolViewHandle,
        incoming: PqzPoolViewHandle,
        ua: UaKey,
        pqz: PqzKey,
        auditor: PqzKeyHandle,
        kem: PaymentKemKey,
    }
    fn import(name: &str, ua: [u8; 32], chain_uid: &Value) -> Result<(PqzPoolViewHandle, String)> {
        let v = load("pqz-pool/viewkeys.json");
        let r = list(&v, "viewKeys")
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()
            .clone();
        let body = json!({"ua": hx(&ua), "chainUid": chain_uid, "records": v["kemRecords"], "readsAgreed": true});
        pqz_pool_view_import(wallet(), &unhex(&r["bytes"]), body.to_string().as_bytes())
    }
    fn all() -> All {
        let w = wallet();
        let ua: [u8; 32] = unhex(&rows("delivery.json")["payee"]).try_into().unwrap();
        let scope = Scope {
            account: 0,
            index: 0,
            ua,
            kind: 0x0130,
            chain_uid: [7; 32],
            token: None,
            version: 1,
        };
        All {
            spend: w.pqz_pool_spend(ua).unwrap(),
            full: import("full/default", ua, &json!(hx(&[7; 32]))).unwrap().0,
            incoming: import("shared/default", ua, &json!(hx(&[7; 32])))
                .unwrap()
                .0,
            ua: w.ua_key(0x0108, 0, 0).unwrap(),
            pqz: w.pqz_key(0, 0).unwrap(),
            auditor: w.pqz_scoped_key(&scope).unwrap(),
            kem: w.payment_kem_key(ua, 2, 1).unwrap(),
        }
    }
    fn on(a: &All, door: u8, cmd: &str, body: &[u8], h: &PqzPoolHandles<'_>) -> Result<String> {
        match door {
            FREE => pqz_pool_call(cmd, body, h),
            SPEND => a.spend.pool_call(cmd, body, h),
            FULL => a.full.pool_call(cmd, body, h),
            _ => a.incoming.pool_call(cmd, body, h),
        }
    }
    fn token() -> Value {
        let t = pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS;
        json!({"chainUid": hx(&[7; 32]), "token": hx(&[0x11; 20]), "set": pqz_ffi::stmt::SET, "hashMatrix": 0,
            "poolPsid": hx(&t)})
    }

    #[test]
    fn view_handle_commands_refused_at_the_door() {
        let a = all();
        for c in PQZ_POOL_COMMANDS {
            for door in [FREE, SPEND, FULL, INCOMING] {
                let n = dispatched();
                let r = on(&a, door, c.name, b"{}", &PqzPoolHandles::default());
                assert_eq!(r.err(), Some(Error::Argument), "{} on door {door}", c.name);
                // `{}` reaches the command on its own doors alone (the positive control)
                let own = usize::from(c.doors & door != 0) * COUNTED;
                assert_eq!(dispatched() - n, own, "{} on door {door}", c.name);
            }
        }
    }

    /// PQP-0112's property: a secret offered by name is refused before anything is read, at the top of every command and in
    /// every object of bodies that are answered without it.
    #[test]
    fn secret_field_refused_at_any_depth() {
        let a = all();
        for c in PQZ_POOL_COMMANDS {
            for door in doors_of(c.doors) {
                for s in SECRETS {
                    let n = dispatched();
                    let body = json!({*s: hx(&[1; 32])}).to_string();
                    let r = on(
                        &a,
                        door,
                        c.name,
                        body.as_bytes(),
                        &PqzPoolHandles::default(),
                    );
                    assert_eq!(r.err(), Some(Error::Argument), "{} {s}", c.name);
                    assert_eq!(dispatched(), n, "{} {s}: refused at the allow-list", c.name);
                }
            }
        }
        let e = hx(&[0; 64]);
        let bodies = [
            (FREE, "poolLabel", json!({"token": token(), "depositNo": 7})),
            (
                FREE,
                "poolLeafTree",
                json!({"token": token(), "pages": [[e]], "from": {"next": 0, "frontier": []},
                "follow": {"index": 0}}),
            ),
            (
                FREE,
                "poolTypedData",
                json!({"struct": "PqzPoolNoteIn", "domain": {"contract": hx(&[0x11; 20]), "chainId": 1,
                "chainUid": hx(&[7; 32])}, "message": {"chainUid": hx(&[7; 32]), "token": hx(&[0x11; 20]),
                "depositNo": 17, "leaf": {"w0": "1", "w1": "2"}, "validUntilBlock": 9}}),
            ),
            (
                SPEND,
                "poolAddress",
                json!({"token": token(), "version": 1, "k": 1}),
            ),
            (
                SPEND,
                "poolSealRecord",
                json!({"type": 1, "scope": {"pool": {"chainUid": hx(&[7; 32]),
                "token": hx(&[0x11; 20])}}, "plaintext": "0x01"}),
            ),
        ];
        for (door, cmd, body) in bodies {
            let call = |b: &Value| {
                on(
                    &a,
                    door,
                    cmd,
                    b.to_string().as_bytes(),
                    &PqzPoolHandles::default(),
                )
            };
            assert!(call(&body).is_ok(), "{cmd}: the control: {:?}", call(&body));
            for at in objects(&body, String::new()) {
                for s in SECRETS {
                    let mut b = body.clone();
                    b.pointer_mut(&at).unwrap()[*s] = json!(hx(&[1; 32]));
                    assert_eq!(call(&b).err(), Some(Error::Argument), "{cmd} {at} {s}");
                }
            }
        }
    }
    /// The JSON pointers of the objects of `v`, itself first.
    fn objects(v: &Value, at: String) -> Vec<String> {
        let sub = |k: String, v: &Value| objects(v, format!("{at}/{k}"));
        match v {
            Value::Object(o) => {
                let l = o
                    .iter()
                    .flat_map(|(k, v)| sub(k.clone(), v))
                    .collect::<Vec<_>>();
                [vec![at.clone()], l].concat()
            }
            Value::Array(l) => l
                .iter()
                .enumerate()
                .flat_map(|(i, v)| sub(i.to_string(), v))
                .collect(),
            _ => vec![],
        }
    }

    /// R2-4: a command given its own class of handle is reached; given any other class, refused before its body is read; and
    /// one that needs a handle, given none, makes nothing.
    #[test]
    fn each_command_with_its_handle_class() {
        let a = all();
        let signers: [&dyn Signer; 1] = [&a.ua];
        let one = |k: u8| PqzPoolHandles {
            signers: if k == SIGNERS { &signers } else { &[] },
            ua: (k == UA).then_some(&a.ua),
            pqz: (k == PQZ).then_some((&a.pqz).into()),
            auditor: (k == AUDITOR).then_some(&a.auditor),
            payment_kem: (k == KEM).then_some(&a.kem),
            verified: None,
        };
        for c in PQZ_POOL_COMMANDS
            .iter()
            .filter(|c| c.name != "poolViewKeyImport")
        {
            for door in doors_of(c.doors) {
                for k in [SIGNERS, UA, PQZ, AUDITOR, KEM] {
                    let n = dispatched();
                    let r = on(&a, door, c.name, b"{}", &one(k));
                    assert_eq!(r.err(), Some(Error::Argument), "{} with {k}", c.name);
                    let own = usize::from(c.keys & k != 0) * COUNTED;
                    assert_eq!(dispatched() - n, own, "{} with {k}", c.name);
                }
            }
        }
        // a tree call takes no handle at all, and is answered with none
        let body = json!({"token": token(), "depositNo": 7}).to_string();
        assert!(pqz_pool_call("poolLabel", body.as_bytes(), &PqzPoolHandles::default()).is_ok());
        for k in [SIGNERS, UA, PQZ, AUDITOR, KEM] {
            assert_eq!(
                pqz_pool_call("poolLabel", body.as_bytes(), &one(k)).err(),
                Some(Error::Argument)
            );
        }
        // the constructor: no pool handle held, the handle it returns answers a call of its tier (its control: `all`)
        let ua = unhex(&rows("delivery.json")["payee"]).try_into().unwrap();
        let (h, answer) = import("full/default", ua, &json!(hx(&[7; 32]))).unwrap();
        let answer: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!((&answer["tier"], &answer["scope"]), (&json!(2), &json!(0)));
        let body = json!({"token": token(), "version": 1, "k": 1}).to_string();
        let got = h.pool_call("poolAddress", body.as_bytes(), &PqzPoolHandles::default());
        assert_eq!(
            got,
            a.spend
                .pool_call("poolAddress", body.as_bytes(), &PqzPoolHandles::default())
        );
        assert!(got.is_ok());
    }

    fn free(cmd: &str, body: &Value) -> Result<Value> {
        pqz_pool_call(cmd, body.to_string().as_bytes(), &PqzPoolHandles::default())
            .map(|s| serde_json::from_str(&s).unwrap())
    }

    /// The envelope of a hidden deposit's step 1 is built as the pool's own structs are (PQP-0008, PQP-0109): with a field left
    /// out, a nested struct's too, or a lane of its commitment at q or above, `Argument`, never a digest over a zero.
    #[test]
    fn envelope_form_through_the_door() {
        let t = rows("typed.json");
        let r = list(&t, "signed")
            .iter()
            .find(|r| r["struct"] == "UAPqzPoolDepositHidden")
            .unwrap();
        let ask = |m: &Value| {
            let q = json!({"struct": r["struct"], "domain": r["domain"], "message": m});
            free("poolTypedData", &q)
        };
        let m = &r["value"];
        for at in ["", "/args", "/args/openingTo", "/commitment", "/delivery"] {
            let of = m.pointer(at).unwrap().as_object().unwrap();
            for k in of.keys() {
                let mut less = m.clone();
                let o = less.pointer_mut(at).unwrap().as_object_mut().unwrap();
                o.remove(k);
                let e = ask(&less).err();
                assert_eq!(e, Some(Error::Argument), "left out: {at}/{k}");
            }
        }
        let q = pqz_ffi::stmt::Q;
        for w in ["w0", "w1"] {
            for lane in 0..4 {
                let with = |x: u64| {
                    let mut v = m.clone();
                    let mut word = [0u8; 32];
                    word[8 * lane..][..8].copy_from_slice(&x.to_be_bytes());
                    v["commitment"][w] = json!(hx(&word));
                    ask(&v).err()
                };
                assert_eq!(with(q), Some(Error::Argument), "{w}, lane {lane} = q");
                assert_eq!(with(q - 1), None, "{w}, lane {lane} = q - 1");
            }
        }
        assert_eq!(ask(m).unwrap()["digest"], r["digest"], "control");
    }

    /// The typed rows through the door: every struct of `typed.json`, `auth.json` and `typed-signer.json`.
    #[test]
    fn typed_rows_through_the_door() {
        let (t, g, s) = (
            rows("typed.json"),
            rows("auth.json"),
            rows("typed-signer.json"),
        );
        let mut n = 0;
        for r in [
            list(&t, "signed"),
            list(&g, "signed"),
            list(&s, "poolSigned"),
        ]
        .into_iter()
        .flatten()
        {
            let mut q = json!({"struct": r["struct"], "domain": r["domain"],
                "message": r.get("message").unwrap_or(&r["value"])});
            let o = free("poolTypedData", &q).unwrap();
            assert_eq!(o["digest"], r["digest"], "{}", r["struct"]);
            for x in r["signs"].as_array().into_iter().flatten() {
                q["kind"] = x["kind"].clone();
                let o = free("poolTypedData", &q).unwrap();
                assert_eq!(
                    (&o["message"], &o["purpose"]),
                    (&x["message"], &r["purposeTag"])
                );
                n += 1;
            }
            n += 1;
        }
        assert_eq!(n, 4 + 1 + 3 + 6);
        for r in list(&s, "custody") {
            let mut q = r["value"].clone();
            let o = free("poolTypedCustody", &q).unwrap();
            assert_eq!(
                (&o["digest"], &o["structHash"]),
                (&r["digest"], &r["hashStruct"]),
                "{}",
                r["name"]
            );
            for x in list(r, "signs").iter().filter(|x| x["form"] == "uaMessage") {
                q["kind"] = x["kind"].clone();
                assert_eq!(
                    free("poolTypedCustody", &q).unwrap()["message"],
                    x["message"]
                );
            }
        }
        for r in list(&s, "verifyRequests") {
            assert_eq!(
                free("poolRequestId", &json!({"request": r["request"]})).unwrap()["requestId"],
                r["requestId"]
            );
            let q = json!({"domain": r["domain"], "class": r["class"], "requestId": r["requestId"],
                "request": r["request"]});
            assert_eq!(
                free("poolTypedVerifyRequest", &q).unwrap()["digest"],
                r["digest"],
                "{}",
                r["name"]
            );
        }
        for r in list(&s, "verifyWire") {
            assert_eq!(
                free("poolRequestId", &json!({"request": r["request"]})).unwrap()["requestId"],
                r["requestId"],
                "{}",
                r["name"]
            );
        }
        assert_eq!(
            ["custody", "verifyRequests", "verifyWire"].map(|k| list(&s, k).len()),
            [14, 9, 18]
        );
    }

    /// `cmd` of the free door with no key handle, each field of `objects` read.
    fn named(cmd: &str, body: &Value, objects: &[&str], optional: &[&str]) -> Value {
        pool_body::decoded(cmd, body, objects, optional, |b| {
            pqz_pool_call(cmd, b, &PqzPoolHandles::default())
        })
    }

    /// `poolTypedCustodyDeposit` over the role-1 rows of `typed-signer.json` (L6; the wrappers' record, finding 3).
    #[test]
    fn custody_deposit_rows_through_the_door() {
        let s = rows("typed-signer.json");
        let role1: Vec<_> = list(&s, "custody")
            .iter()
            .filter(|r| r["record"].get("deposit").is_some())
            .collect();
        assert_eq!(role1.len(), 8);
        for r in role1 {
            let (d, payee) = (&r["record"]["deposit"], &r["record"]["payee"]);
            let body = json!({"depositDigest": r["record"]["digest"], "payee": payee});
            let objects: &[&str] = if payee.is_null() {
                &[]
            } else {
                &["", "/payee"]
            };
            let o = named("poolTypedCustodyDeposit", &body, objects, &["payee"]);
            assert_eq!(
                (&o["structHash"], &o["typed"]["message"]),
                (&d["hashStruct"], &d["value"]),
                "{}",
                r["name"]
            );
        }
    }

    /// `poolAssociationLeaf`, `poolWriteLeaves` and `poolExclusionPath` by name (L6): `trees.json`'s association rows, and a
    /// store written from nothing as the typed call writes it.
    #[test]
    fn tree_commands_by_name() {
        use pqz_ffi::pool::hash::PoolMatrix;
        use pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS;
        use scaas_ua::facade::pqz_pool::tree::Trees;
        use scaas_ua::facade::pqz_pool::Elem;
        let t = rows("trees.json");
        let words = |v: &Value| -> Elem {
            let w = v.as_array().unwrap().iter();
            let w: Vec<u64> = w.map(|x| x.as_str().unwrap().parse().unwrap()).collect();
            w.try_into().unwrap()
        };
        let ex = |e: &Elem| {
            json!(hx(&e
                .iter()
                .flat_map(|w| w.to_be_bytes())
                .collect::<Vec<_>>()))
        };
        let el = |v: &Value| ex(&words(v));
        let els = |v: &Value| v.as_array().unwrap().iter().map(el).collect::<Value>();
        let token = json!({"chainUid": t["chainUid"], "token": t["token"], "set": pqz_ffi::stmt::SET, "hashMatrix": 0,
            "poolPsid": hx(&PQZH_POOL_ID_MDS)});
        let assoc: Vec<_> = list(&t, "association")
            .iter()
            .filter(|r| r["matrix"] == "mds")
            .collect();
        assert_eq!(assoc.len(), 2);
        for r in assoc {
            let (x, p) = (&r["exclusion"], &r["path"]);
            let label = json!({"token": token, "depositNo": x["depositNo"]});
            let label = free("poolLabel", &label).unwrap()["label"].clone();
            let body = json!({"token": token, "label": label});
            let o = named("poolAssociationLeaf", &body, &["", "/token"], &[]);
            assert_eq!(o["leaf"], el(&p["leaf"]));

            let mut body = json!({"token": token, "step": r["step"], "depositNo": x["depositNo"], "root": el(&r["root"])});
            let mut objects = vec!["", "/token"];
            if r["step"] == 1 {
                body["path"] = json!({"index": p["index"], "leaf": el(&p["leaf"]), "siblings": els(&p["siblings"])});
                objects.push("/path");
            }
            let o = named("poolExclusionPath", &body, &objects, &[]);
            assert_eq!(o["path"], els(&x["path"]), "step {}", r["step"]);
        }

        let trees = Trees::new(
            PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(),
            PoolMatrix::Mds,
            &unhex(&t["chainUid"]).try_into().unwrap(),
            &unhex(&t["token"]).try_into().unwrap(),
        );
        let leaf = words(&list(&t, "association")[0]["path"]["leaf"]);
        let (root, stored) = trees.write_leaves(&[], &[(5, leaf)]).unwrap();
        let write = |nodes: &Value, index: u32| json!({"token": token, "nodes": nodes, "writes": [{"index": index, "leaf": ex(&leaf)}]});
        let first = free("poolWriteLeaves", &write(&json!([]), 5)).unwrap();
        assert_eq!(first["root"], ex(&root));
        let body = write(&first["nodes"], 4);
        let objects = ["", "/token", "/nodes/0", "/writes/0"];
        let o = named("poolWriteLeaves", &body, &objects, &[]);
        let (root, written) = trees.write_leaves(&stored, &[(4, leaf)]).unwrap();
        assert_eq!(o["root"], ex(&root));
        assert_eq!(list(&o, "nodes").len(), written.len());
    }

    /// `poolOpenRecord` on each pool handle's door, over what `poolSealRecord` made there, for both scopes (L6).
    #[test]
    fn open_record_by_name() {
        let (a, none) = (all(), PqzPoolHandles::default());
        let pool = json!({"pool": {"chainUid": hx(&[7; 32]), "token": hx(&[0x11; 20])}});
        for door in [SPEND, FULL, INCOMING] {
            for (scope, objects) in [
                (json!("ua"), &[""][..]),
                (pool.clone(), &["", "/scope", "/scope/pool"]),
            ] {
                let seal = json!({"type": 2, "scope": scope, "plaintext": "0x0102"}).to_string();
                let r = on(&a, door, "poolSealRecord", seal.as_bytes(), &none).unwrap();
                let r: Value = serde_json::from_str(&r).unwrap();
                let body = json!({"type": 2, "scope": scope, "record": r["record"]});
                let cmd = "poolOpenRecord";
                let o =
                    pool_body::decoded(cmd, &body, objects, &[], |b| on(&a, door, cmd, b, &none));
                assert_eq!(o, json!({"plaintext": "0x0102"}), "door {door}");
            }
        }
    }

    /// `poolSignGroupKemRecord` by name, by a `bls12381-multi` participant (L6), as the typed call (deterministic).
    #[test]
    fn group_kem_record_by_name() {
        use scaas_ua::wallet::{
            sign_group_kem_record, DepositSignature, KemVersionShown, PaymentKemRecord,
            RecordSigner,
        };
        let w = wallet();
        let bls = [0, 1].map(|i| w.ua_key(0x0121, i, 0).unwrap());
        let pks = bls.each_ref().map(|k| k.key_data().try_into().unwrap());
        let (kd, _) = scaas_ua::bls_multi::build_key_data_unweighted(&pks, 2).unwrap();
        let ua = scaas_ua::derive_ua(0x0121, &kd, false).unwrap();
        // family 2: the PQZ pool's payment KEM
        let kem = w.payment_kem_key(ua, 2, 1).unwrap();
        let (kem_pk, hash) = (kem.kem_pk(), kem.kem_pk_hash());
        let body = json!({
            "record": {"ua": hx(&ua), "family": 2, "version": 1, "kemPk": hx(&kem_pk), "kemPkHash": hx(&hash)},
            "shown": {"family": 2, "version": 1, "kemPkHash": hx(&hash), "custodyTerms": true},
            "by": {"group": {"signer": 0, "keyData": hx(&kd)}},
        });
        let signers: [&dyn Signer; 1] = [&bls[0]];
        let h = PqzPoolHandles {
            signers: &signers,
            ..PqzPoolHandles::default()
        };
        let cmd = "poolSignGroupKemRecord";
        let objects = ["", "/record", "/shown", "/by", "/by/group"];
        let got = pool_body::decoded(cmd, &body, &objects, &[], |b| pqz_pool_call(cmd, b, &h));
        let record = PaymentKemRecord {
            ua,
            family: 2,
            version: 1,
            kem_pk,
            kem_pk_hash: hash,
        };
        let shown = KemVersionShown {
            family: 2,
            version: 1,
            kem_pk_hash: hash,
            custody_terms: true,
        };
        let by = RecordSigner::Group {
            key: &bls[0],
            key_data: &kd,
        };
        let Ok(DepositSignature::Partial(p)) = sign_group_kem_record(&record, &shown, &by) else {
            panic!("no partial")
        };
        assert_eq!(got, json!({"partial": hx(&p)}));
    }

    /// The payment records' digests through the door (`ua/payment_request.json`); a `kemPkHash` handed in is no field.
    #[test]
    fn payment_rows_through_the_door() {
        let p = load("ua/payment_request.json");
        for r in list(&p, "rows") {
            let o = free("poolPaymentRequestRecord", &json!({"record": r["record"]})).unwrap();
            assert_eq!((&o["hash"], &o["digest"]), (&r["hashStruct"], &r["digest"]));
        }
        for r in list(&p, "kemRecords") {
            let mut q = json!({"record": r["record"]});
            assert_eq!(
                free("poolPaymentKemRecord", &q).unwrap()["digest"],
                r["digest"]
            );
            q["record"]["kemPkHash"] = json!(hx(&[9; 32]));
            assert_eq!(
                free("poolPaymentKemRecord", &q).err(),
                Some(Error::Argument)
            );
        }
        assert_eq!(
            (list(&p, "rows").len(), list(&p, "kemRecords").len()),
            (4, 2)
        );
    }

    /// A row's outcome: its error's code, or `accept`.
    fn code<T>(r: &Result<T>) -> String {
        r.as_ref()
            .map_or_else(|e| e.code().to_string(), |_| "accept".into())
    }
    fn want(r: &Value) -> &str {
        r["error"].as_str().unwrap_or("accept")
    }

    /// The wire and view-key rows through the door: every row's outcome, the counts, no handle on a refusal.
    #[test]
    fn wire_rows_through_the_door() {
        let q = rows("requests.json");
        for r in list(&q, "requests") {
            let got = free(
                "poolRequestRead",
                &json!({"request": r["fields"], "origin": r["origin"]}),
            );
            assert_eq!(code(&got), want(r), "{}", r["name"]);
            if let Ok(o) = got {
                assert_eq!(
                    (o["kemVersion"].as_str().unwrap(), &o["k"]),
                    (dec(&r["kemVersion"]).as_str(), &r["k"])
                );
            }
        }
        for r in list(&q, "resends") {
            let got = free("poolResendRead", &json!({"resend": r["fields"]}));
            assert_eq!(code(&got), want(r), "{}", r["name"]);
            if let Ok(o) = got {
                assert_eq!(o["depositNo"].as_str().unwrap(), dec(&r["depositNo"]));
                assert_eq!(o["leafIndex"], r["leafIndex"]);
            }
        }
        assert_eq!(
            (list(&q, "requests").len(), list(&q, "resends").len()),
            (57, 19)
        );
        let v = load("pqz-pool/viewkeys.json");
        for r in list(&v, "viewKeyMalformed") {
            let b = json!({"ua": r["ua"], "chainUid": hx(&[7; 32]), "records": v["kemRecords"], "readsAgreed": true});
            let got = pqz_pool_view_import(wallet(), &unhex(&r["bytes"]), b.to_string().as_bytes());
            assert_eq!(code(&got), want(r), "{}", r["name"]);
        }
        assert_eq!(list(&v, "viewKeyMalformed").len(), 32);
        // the export: the terms first, the bytes only for the confirmed terms, never in the JSON
        let a = all();
        let none = PqzPoolHandles::default();
        for r in list(&v, "viewKeys") {
            let mut b = json!({"tier": r["tier"], "dedications": r["dedications"]});
            for k in ["version", "knownVersions"] {
                if !r[k].is_null() {
                    b[k] = r[k].clone();
                }
            }
            let shown = a
                .spend
                .pool_call("poolViewKeyExport", b.to_string().as_bytes(), &none)
                .unwrap();
            assert!(!shown.contains("bytes"));
            let shown: Value = serde_json::from_str(&shown).unwrap();
            assert_eq!(shown["terms"]["check"], r["check"], "{}", r["name"]);
            let e = a.spend.pool_view_key_export(b.to_string().as_bytes());
            assert_eq!(e.err(), Some(Error::Argument), "{}: unconfirmed", r["name"]);
            b["confirmed"] = shown["terms"].clone();
            let e = a
                .spend
                .pool_view_key_export(b.to_string().as_bytes())
                .unwrap();
            assert_eq!(*e, unhex(&r["bytes"]), "{}", r["name"]);
            b["confirmed"]["publishStep"] = json!("another line");
            let e = a.spend.pool_view_key_export(b.to_string().as_bytes());
            assert_eq!(
                e.err(),
                Some(Error::PolicyRefused),
                "{}: other terms",
                r["name"]
            );
        }
        assert_eq!(list(&v, "viewKeys").len(), 6);
    }
    fn dec(v: &Value) -> String {
        v.as_str().map_or_else(|| v.to_string(), Into::into)
    }

    /// The link by the door (`poolLink`), read by the auditor's three-key handle (`poolLinkRead`); the same page with any
    /// other handle, or with the other path's fields beside its own, refused.
    #[test]
    fn link_made_and_read_through_the_door() {
        use pool_link::{auditor, nf_key, Page, Spender, AUD, NO, VERSION};
        use scaas_ua::facade::pqz_pool::{pqz_key_hash, PqzPoolLinkBuilt};
        let s = Spender::new();
        let k = auditor(&s.w, AUD, VERSION);
        let rec = s.withdraw();
        let el = |e: &[u64; 8]| hx(&e.map(u64::to_be_bytes).concat());
        let t = json!({"chainUid": hx(&s.t.chain_uid), "token": hx(&s.t.token), "set": pqz_ffi::stmt::SET,
            "hashMatrix": 0, "poolPsid": hx(&s.t.pool_psid)});
        let d = json!({"contract": hx(&pool_link::DOMAIN.contract), "chainId": pool_link::DOMAIN.chain_id,
            "chainUid": hx(&pool_link::DOMAIN.chain_uid)});
        let b = json!({"token": t, "domain": d, "rules": {"creator": false, "association": false, "auditorLink": true,
            "withdrawForm": 2, "auditor": true, "opening": false, "keyScope": 1, "readsAgreed": true},
            "record": {"nullifier": el(&rec.nullifier), "salt": hx(&rec.salt), "linkCommit": el(&rec.link_commit)},
            "depositNo": NO, "auditor": {"ua": hx(&AUD), "pqzKey": hx(&k.pk()), "record": {"scope": 1,
            "version": VERSION, "pqzKeyHash": hx(&pqz_key_hash(&k.pk()).unwrap()), "openKemHash": hx(&[0; 32])}},
            "sender": {"relayer": hx(&[0xAB; 20]), "feeRecipient": hx(&[0xFE; 32]), "validUntilBlock": 900}});
        let none = PqzPoolHandles::default();
        // the command the spend handle takes next, refused on the full handle (Task 15's `link_refused_on_full_handle`)
        let full = s.h.full_view().unwrap();
        assert_eq!(
            full.pool_call("poolLink", b.to_string().as_bytes(), &none)
                .err(),
            Some(Error::Argument)
        );
        let l: Value = serde_json::from_str(
            &s.h.pool_call("poolLink", b.to_string().as_bytes(), &none)
                .unwrap(),
        )
        .unwrap();
        let built = PqzPoolLinkBuilt {
            op: l["op"].clone(),
            stmt: unhex(&l["stmt"]),
            proof: unhex(&l["proof"]),
            u: unhex(&l["u"]),
            v: unhex(&l["v"]),
        };
        // the same link once it landed: the stored ciphertext in the sender's place, never beside it, never neither
        let mut landed = b.clone();
        landed["stored"] = hx(&[&built.u[..], &built.v].concat()).into();
        let mut neither = b.clone();
        neither.as_object_mut().unwrap().remove("sender");
        let mut again = landed.clone();
        again.as_object_mut().unwrap().remove("sender");
        let ask = |v: &Value| s.h.pool_call("poolLink", v.to_string().as_bytes(), &none);
        assert_eq!(ask(&landed).err(), Some(Error::Argument), "both");
        assert_eq!(ask(&neither).err(), Some(Error::Argument), "neither");
        let x: Value = serde_json::from_str(&ask(&again).unwrap()).unwrap();
        assert_eq!((&x["u"], &x["v"]), (&l["u"], &l["v"]));
        assert_eq!(
            x["op"]["validUntilBlock"].to_string().trim_matches('"'),
            "0"
        );
        let p = Page::of(&rec, &built, true);
        assert_eq!(p.key, nf_key(&rec.nullifier));
        let words = json!({"token": t, "nullifierKey": hx(&p.key), "slot": hx(&p.slot), "words": p.words.map(|w| hx(&w)),
            "pointer": hx(&p.pointer), "code": hx(&p.code), "auditor": {"mode": hx(&p.auditor.mode),
            "uaSlot": hx(&p.auditor.ua_slot), "ua": hx(&AUD)}, "readsAgreed": true});
        let q = json!({"ua": hx(&AUD), "words": words, "domain": d, "op": l["op"], "proof": l["proof"]});
        let read = |q: &Value, h: &PqzPoolHandles<'_>| {
            pqz_pool_call("poolLinkRead", q.to_string().as_bytes(), h)
        };
        let own = PqzPoolHandles {
            auditor: Some(&k),
            ..none
        };
        assert_eq!(read(&q, &own), Ok(json!({"depositNo": NO}).to_string()));
        let loads = k.secret_loads();
        let pqz = s.w.pqz_key(0, 0).unwrap();
        let a = all();
        let ua = PqzPoolHandles {
            ua: Some(&a.ua),
            auditor: Some(&k),
            ..none
        };
        for h in [
            none,
            PqzPoolHandles {
                pqz: Some((&pqz).into()),
                ..none
            },
            PqzPoolHandles {
                pqz: Some((&pqz).into()),
                ..own
            },
            ua,
        ] {
            assert_eq!(read(&q, &h).err(), Some(Error::Argument));
        }
        let mut both = q.clone();
        both["record"] = b["auditor"]["record"].clone();
        assert_eq!(read(&both, &own).err(), Some(Error::Argument));
        // no pool handle has the command
        assert_eq!(
            s.h.pool_call("poolLinkRead", q.to_string().as_bytes(), &own)
                .err(),
            Some(Error::Argument)
        );
        assert_eq!(k.secret_loads(), loads, "the key unused on a refusal");
    }

    /// The test door (feature `vectors`) answers `seeds.json`'s and `delivery.json`'s rows, taken as the files hold them.
    #[cfg(feature = "vectors")]
    #[test]
    fn secret_rows_through_the_test_door() {
        use scaas_ua::facade::pqz_pool::vectors_pqz_pool_call;
        let set = pqz_ffi::stmt::SET;
        let (s, d) = (rows("seeds.json"), rows("delivery.json"));
        let w = wallet();
        let h = |k: &str| w.pqz_pool_spend(unhex(&d[k]).try_into().unwrap()).unwrap();
        let (payee, payer) = (h("payee"), h("payer"));
        let call = |h: Option<&PqzPoolSpend>, cmd: &str, q: Value| -> Result<Value> {
            vectors_pqz_pool_call(Some(w), h, cmd, q.to_string().as_bytes())
                .map(|s| serde_json::from_str(&s).unwrap())
        };
        let mut n = 0;
        for u in list(&s, "ua") {
            for r in list(u, "lines") {
                let o = call(None, "line", json!({"set": set, "ua": u["ua"], "row": r})).unwrap();
                assert_eq!(o["out"], r["out"], "{}", r["line"]);
                n += 1;
            }
            let kem = list(&u["kem"], "versions");
            let v: Vec<_> = kem.iter().map(|k| k["version"].clone()).collect();
            let o = call(None, "paymentKem", json!({"ua": u["ua"], "versions": v})).unwrap();
            assert_eq!(o["root"], u["kem"]["root"]);
            assert!(kem
                .iter()
                .zip(list(&o, "seeds"))
                .all(|(k, s)| k["seed"] == *s));
        }
        assert_eq!(n, 48);
        for r in list(&d, "deliveries") {
            let got = call(Some(&payee), "open", json!({"row": r}));
            assert_eq!(code(&got), want(r), "{}", r["name"]);
            if let Ok(o) = got {
                assert_eq!((&o["v"], &o["k"]), (&r["opened"]["v"], &r["opened"]["k"]));
                let s = call(Some(&payer), "seal", json!({"row": r})).unwrap();
                for k in ["kemCt", "sealedNote", "creatorMemo"] {
                    assert_eq!(s[k], r[k], "{} {k}", r["name"]);
                }
            }
        }
        for r in list(&d, "memos") {
            let got = call(Some(&payer), "memoOpen", json!({"row": r}));
            assert_eq!(code(&got), want(r), "{}", r["name"]);
            if let Ok(o) = got {
                assert_eq!(o["a"], r["opened"]["a"]);
            }
        }
        assert_eq!(
            (list(&d, "deliveries").len(), list(&d, "memos").len()),
            (20, 13)
        );
    }

    /// A pool that answers: one proving and one reading command end to end on a token of `entries.json`, and the pool rows of
    /// the test door.
    #[cfg(feature = "vectors")]
    #[test]
    fn proves_and_reads_through_the_door() {
        use scaas_ua::facade::pqz_pool::vectors_pqz_pool_call as test_door;
        let a = all();
        let fx = rows("entries-fixture.json");
        let f = list(&fx, "tokens")
            .iter()
            .find(|f| f["poolConfig"]["hashMatrix"] == 0)
            .unwrap();
        let q = json!({"token": {"chainUid": fx["chainUid"], "token": f["address"], "set": pqz_ffi::stmt::SET,
            "hashMatrix": 0, "poolPsid": f["poolPsid"]}, "domain": {"contract": f["address"],
            "chainId": fx["chainId"], "chainUid": fx["chainUid"]}, "denomination": 1_000_000});
        let b = test_door(None, Some(&a.spend), "bodies", q.to_string().as_bytes()).unwrap();
        let b: Value = serde_json::from_str(&b).unwrap();
        let none = PqzPoolHandles::default();
        let w = a
            .spend
            .pool_call("poolWithdraw", b["withdraw"].to_string().as_bytes(), &none)
            .unwrap();
        let o: Value = serde_json::from_str(&w).unwrap();
        assert_eq!(o["op"]["amount"].to_string().trim_matches('"'), "400");
        let (stmt, proof) = (unhex(&o["stmt"]), unhex(&o["proof"]));
        assert!(!stmt.is_empty() && !proof.is_empty() && w.len() <= C_OUT_MAX);
        // an imported handle reads the chain it was imported for, and no other's pool
        let ua = unhex(&rows("delivery.json")["payee"]).try_into().unwrap();
        let full = import("full/default", ua, &fx["chainUid"]).unwrap().0;
        let read = b["recover"].to_string();
        let other = a.full.pool_call("poolRecover", read.as_bytes(), &none);
        assert_eq!(other.err(), Some(Error::Argument));
        for r in [
            a.spend
                .pool_call("poolRecover", b["recover"].to_string().as_bytes(), &none),
            full.pool_call("poolRecover", read.as_bytes(), &none),
        ] {
            let r: Value = serde_json::from_str(&r.unwrap()).unwrap();
            assert_eq!(
                (&r["lines"][0]["end"], &r["lines"][0]["notes"][0]["v"]),
                (&json!("live"), &json!("1000000"))
            );
        }
        // the test door's two commands that take a key: the auditor's link read, opened by the key of its scope, by no key of a
        // scope one field away; the ASP root, signed by the signer handed
        let mut q = q;
        q["ua"] = json!(hx(&ua));
        let l = test_door(
            Some(wallet()),
            Some(&a.spend),
            "keyed",
            q.to_string().as_bytes(),
        );
        let l: Value = serde_json::from_str(&l.unwrap()).unwrap();
        let own = Scope {
            account: 0,
            index: 0,
            ua,
            kind: 0x0130,
            chain_uid: unhex(&fx["chainUid"]).try_into().unwrap(),
            token: Some(unhex(&f["address"]).try_into().unwrap()),
            version: 2,
        };
        let (swapped, shared, first) = (
            Scope {
                ua: own.chain_uid,
                chain_uid: own.ua,
                ..own
            },
            Scope { token: None, ..own },
            Scope { version: 1, ..own },
        );
        for s in [own, swapped, shared, first] {
            let k = wallet().pqz_scoped_key(&s).unwrap();
            let h = PqzPoolHandles {
                auditor: Some(&k),
                ..none
            };
            let got = pqz_pool_call("poolLinkRead", l["linkRead"].to_string().as_bytes(), &h);
            let is = s == own;
            assert_eq!(hx(&k.pk()) == l["pk"].as_str().unwrap(), is, "{s:?}");
            let want = json!({"depositNo": 7}).to_string();
            assert_eq!(got, if is { Ok(want) } else { Err(Error::Argument) });
        }
        let key = wallet().ua_key(0x0131, 0, 0).unwrap();
        let signers: [&dyn Signer; 1] = [&key];
        let own = PqzPoolHandles {
            signers: &signers,
            ..none
        };
        let sign = |h| {
            pqz_pool_call(
                "poolSignAspRoot",
                l["signAspRoot"].to_string().as_bytes(),
                h,
            )
        };
        assert_eq!(sign(&own).err(), None);
        assert_eq!(sign(&none).err(), Some(Error::Argument));
        // the full view handle's door has no proving command
        assert_eq!(
            a.full
                .pool_call("poolWithdraw", b["withdraw"].to_string().as_bytes(), &none)
                .err(),
            Some(Error::Argument)
        );
    }

    /// The C ABI's output bound (`SCAAS_UA_PQZ_OUT_MAX`, `clients/ua-c/src/lib.rs`).
    const C_OUT_MAX: usize = 1_052_672;

    /// Controller call 11: the largest commands and answers, by their parts at this set, against `CMD_MAX`, `CMD_DEPTH` and
    /// the C output bound. A statement and its proof pass as input (a cosigner's, a verifier request's) and as answer.
    #[test]
    fn largest_command_and_answer_fit_the_c_bounds() {
        use scaas_ua::facade::pqz::CMD_MAX;
        let m = rows("max-proof-len.json");
        let proof = list(&m, "rows")
            .iter()
            .map(|r| r["maxProofLen"].as_u64().unwrap() as usize)
            .max()
            .unwrap();
        let entries = rows("entries.json");
        let stmt = list(&entries, "tokens")
            .iter()
            .flat_map(|t| list(t, "rows"))
            .map(|r| r["stmtLen"].as_u64().unwrap_or(0) as usize)
            .max()
            .unwrap();
        // an answer names the proof and the statement once each, a payout's ciphertexts (parts of the statement) once more in
        // `out`, and the op's own words; each byte is two digits
        let answer = 2 * (proof + 2 * stmt) + 16 * 1024;
        assert!(
            answer <= C_OUT_MAX,
            "{answer}: proof {proof}, statement {stmt}"
        );
        assert!(
            2 * answer <= CMD_MAX,
            "a command holding an answer back: {answer}"
        );

        // the largest page of deliveries is read (its count refused one past it), and the reader's own cap by one byte
        let a = all();
        let scan = |n: usize| {
            let d = json!({"leafIndex": 1, "depositNo": "18446744073709551615", "kemScheme": 1,
                "kemCt": hx(&[0; 1600]), "sealedNote": hx(&[0; 133]), "creatorMemo": hx(&[0; 82])});
            json!({"token": token(), "creator": false, "opening": false, "readsAgreed": false, "deliveryCount": n,
                "firstDelivery": 0, "deliveries": vec![d; n], "leaves": [], "deposits": [], "versions": [], "kept": []})
            .to_string()
        };
        let call = |b: &str| {
            a.spend
                .pool_call("poolScan", b.as_bytes(), &PqzPoolHandles::default())
        };
        assert!(scan(POOL_SCAN_MAX).len() * 2 <= CMD_MAX);
        for n in [POOL_SCAN_MAX, POOL_SCAN_MAX + 1] {
            assert_eq!(
                call(&scan(n)).err(),
                Some(Error::Argument),
                "reads that did not agree, {n}"
            );
        }
        let at = |n: usize| {
            let b = json!({"token": token(), "depositNo": 7}).to_string();
            format!("{b}{}", " ".repeat(n - b.len()))
        };
        let none = PqzPoolHandles::default();
        assert!(pqz_pool_call("poolLabel", at(CMD_MAX).as_bytes(), &none).is_ok());
        assert_eq!(
            pqz_pool_call("poolLabel", at(CMD_MAX + 1).as_bytes(), &none).err(),
            Some(Error::Argument)
        );
    }

    /// The control of `pool_commands_at_set_without_pool_answer_pqz_set_mismatch`: at a pool set no command answers it.
    #[test]
    fn pool_set_commands_are_reached() {
        assert!(PoolSet::from_name(pqz_ffi::stmt::SET).is_some());
        for c in PQZ_POOL_COMMANDS.iter().filter(|c| c.doors & FREE != 0) {
            let r = pqz_pool_call(c.name, b"{}", &PqzPoolHandles::default());
            assert_eq!(r.err(), Some(Error::Argument), "{}", c.name);
        }
    }
}

/// Controller call 8: `n2816-kmax65536` has no pool; every command of the list says so, whatever its fields, no key used.
#[cfg(feature = "pqz-set-n2816-kmax65536")]
#[test]
fn pool_commands_at_set_without_pool_answer_pqz_set_mismatch() {
    let none = PqzPoolHandles::default();
    let spend = wallet().pqz_pool_spend([7; 32]);
    let mut n = 0;
    for c in PQZ_POOL_COMMANDS {
        for door in doors_of(c.doors) {
            let before = dispatched();
            for body in [&b"{}"[..], b"{\"seed\":1}", b"no JSON"] {
                let r: Result<String> = match (door, &spend) {
                    (FREE, _) if c.name == "poolViewKeyImport" => {
                        pqz_pool_view_import(wallet(), &[], body).map(|(_, j)| j)
                    }
                    (FREE, _) => pqz_pool_call(c.name, body, &none),
                    (SPEND, Ok(s)) => s.pool_call(c.name, body, &none),
                    // no handle of this build: its refusal is the constructor's
                    (_, Err(e)) => Err(*e),
                    _ => continue,
                };
                assert_eq!(r.err(), Some(Error::PqzSetMismatch), "{} on {door}", c.name);
            }
            assert_eq!(dispatched(), before, "{}", c.name);
            n += 1;
        }
    }
    assert!(n > PQZ_POOL_COMMANDS.len(), "{n}");
    // the control: a name that is no command stays `Argument`
    assert_eq!(
        pqz_pool_call("poolNothing", b"{}", &none).err(),
        Some(Error::Argument)
    );
}

/// `PqzPoolToken::read` is the commands' reader: each field required, an unknown one refused. A set without a pool is no token's:
/// a whole one of it is `PqzSetMismatch`, and so is one that lacks a field read after `set`.
#[test]
fn a_token_is_read_whole_and_with_nothing_beside_it() {
    use scaas_ua::facade::pqz_pool::PqzPoolToken;
    let t = serde_json::json!({"chainUid": format!("0x{}", "11".repeat(32)), "token": format!("0x{}", "22".repeat(20)),
        "set": pqz_ffi::stmt::SET, "hashMatrix": 1, "poolPsid": format!("0x{}", "33".repeat(32))});
    let pool = !cfg!(feature = "pqz-set-n2816-kmax65536");
    let code = |v: &serde_json::Value| PqzPoolToken::read(v).err();
    match pool {
        true => {
            let read = PqzPoolToken::read(&t).unwrap();
            assert_eq!((read.token, read.pool_psid), ([0x22; 20], [0x33; 32]));
        }
        false => assert_eq!(code(&t), Some(Error::PqzSetMismatch)),
    }
    for k in t.as_object().unwrap().keys() {
        let mut less = t.clone();
        less.as_object_mut().unwrap().remove(k);
        let want = match pool || !["hashMatrix", "poolPsid"].contains(&k.as_str()) {
            true => Error::Argument,
            false => Error::PqzSetMismatch,
        };
        assert_eq!(code(&less), Some(want), "{k}");
    }
    let mut more = t.clone();
    more["extra"] = 1.into();
    assert_eq!(code(&more), Some(Error::Argument));
    let mut other = t;
    other["set"] = "n1-kmax1".into();
    assert_eq!(code(&other), Some(Error::PqzSetMismatch));
}
