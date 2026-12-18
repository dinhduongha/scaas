// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test-only (feature `vectors`; zether-pool L3 Task 25, controller call 25d): the door of the rows a product build cannot
//! read, for the wrappers' test-only builds. Each command is one `vectors_*` hook of this crate behind named `0x` hex
//! fields: the derivation rows' secrets, the seal and open rows at their fixed randomness and KEM seeds, the box and
//! record keys, and one entry row per file proved under the test string. Never in a product build: every wrapper
//! refuses to build or load `vectors` in its shipped form. UNAUDITED.
#![allow(clippy::indexing_slicing)]

use super::{hx, of, u64v, F};
use crate::facade::zether::ZetherKey;
use crate::facade::zether_pool::keys::PoolKeys;
use crate::facade::zether_pool::typed::{self, PoolDomain};
use crate::wallet::{
    vectors_box_key_aad, vectors_creator_memo_open, vectors_creator_memo_seal,
    vectors_delivery_aad, vectors_delivery_key, vectors_deposit_hidden_row, vectors_open_with,
    vectors_pool_fs, vectors_ragequit_row, vectors_record_key_aad, vectors_seal_to,
    vectors_view_key_parse, vectors_withdraw_row, Error, KemKeyPair, Result, RowProver, Wallet,
    ZetherPoolSpend,
};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};
use std::sync::OnceLock;

fn test_keys() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(PoolKeys::vectors_test_string)
}

fn spend_of(s: Option<&ZetherPoolSpend>) -> Result<&ZetherPoolSpend> {
    s.ok_or(Error::Argument)
}

fn salt16(f: &F<'_>, k: &str) -> Result<[u8; 16]> {
    f.arr::<16>(k)
}

/// The test door: `cmd` on the named fields of `json`; `wallet` and `spend` where the command reads one.
pub fn vectors_pool_call(
    wallet: Option<&Wallet>,
    spend: Option<&ZetherPoolSpend>,
    cmd: &str,
    json: &[u8],
) -> Result<String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| Error::Argument)?;
    let f = of(&v, ALL)?;
    let out = match cmd {
        "unlock" => {
            crate::facade::vectors_unlock(crate::facade::TestOnly);
            json!({})
        }
        "fs" => {
            let z = f.opt("injectedFirstZero").and_then(Value::as_bool);
            json!({"out": hx(&vectors_pool_fs(&f.hex("s")?, &f.hex("info")?, z.unwrap_or(false))?)})
        }
        "seed" => json!({"bip39Seed": hx(&wallet.ok_or(Error::Argument)?.vectors_seed()?[..])}),
        "chain" => {
            let c = spend_of(spend)?.vectors_chain()?;
            json!({"poolSeed": hx(&c.pool_seed), "fvkSeed": hx(&c.fvk_seed), "ivkSeed": hx(&c.ivk_seed),
                "ask": hx(&c.ask), "nk": hx(&c.nk), "ak": hx(&c.ak), "o": hx(&c.o), "d0": hx(&c.d0)})
        }
        "ivkSeedV" => {
            json!({"ivkSeedV": hx(&spend_of(spend)?.vectors_ivk_seed_v(f.u64("version")?)?)})
        }
        "diversifier" => {
            json!({"d": hx(&spend_of(spend)?.vectors_diversifier(f.u64("version")?, f.u32("k")?)?)})
        }
        "rho" => {
            let r = spend_of(spend)?.vectors_rho(
                f.u8("source")?,
                f.u64("nonce")?,
                &salt16(&f, "salt")?,
                &f.word("owner")?,
            )?;
            json!({"rho": hx(&r)})
        }
        "rhoChange" => {
            let o2 = f.opt("owner2").map(|_| f.word("owner2")).transpose()?;
            json!({"rho": hx(&spend_of(spend)?.vectors_rho_change(&f.word("nf")?, o2.as_ref())?)})
        }
        "creatorMemoKey" => {
            json!({"key": hx(&spend_of(spend)?.vectors_creator_memo_key(&f.word("leaf")?)?)})
        }
        "paymentKemRoot" => {
            let w = wallet.ok_or(Error::Argument)?;
            let (ua, family) = (f.word("ua")?, f.u8("family")?);
            let mut seeds = Vec::new();
            for v in f.list("versions", 64)? {
                let k = w.payment_kem_key(ua, family, u64v(v)?)?;
                seeds.push(hx(&k.vectors_seed()?[..]));
            }
            json!({"root": hx(&w.vectors_payment_kem_root(ua, family)?), "seeds": seeds})
        }
        "boxKeyAad" => {
            let (k, a) = match spend {
                Some(s) => s.vectors_box_key_aad()?,
                None => vectors_box_key_aad(
                    &f.hex("branchSeed")?,
                    &f.word("ua")?,
                    &f.word("chainUid")?,
                    &f.arr("token")?,
                    f.u8("tier")?,
                    f.u8("scope")?,
                    f.u64("version")?,
                )?,
            };
            json!({"key": hx(&k), "aad": hx(&a)})
        }
        "recordKeyAad" => {
            let (k, a) = match spend {
                Some(s) => s.vectors_record_key_aad(f.u8("type")?, f.bool("uaScope")?)?,
                None => vectors_record_key_aad(
                    f.v("label")?.as_str() == Some("SCAAS-ZAP-RECORD-V1"),
                    &f.hex("branchSeed")?,
                    &f.word("ua")?,
                    &f.word("chainUid")?,
                    &f.arr("token")?,
                    f.u8("tier")?,
                    f.u8("scope")?,
                    f.u64("version")?,
                    f.u8("type")?,
                    f.u8("recordScope")?,
                )?,
            };
            json!({"key": hx(&k), "aad": hx(&a)})
        }
        "sealTo" => {
            let kp = KemKeyPair::vectors_ephemeral(&f.arr::<96>("kemSeed")?)?;
            let n = f.obj("note", &["v", "label", "rho", "passed", "k"])?;
            let (c, t) = (f.word("chainUid")?, f.arr::<20>("token")?);
            let (ct, sn, leaf) = vectors_seal_to(
                &kp.kem_pk(),
                &f.word("m")?,
                &f.word("e")?,
                &c,
                &t,
                n.u64("v")?,
                &n.word("label")?,
                &n.word("rho")?,
                n.u64("passed")? == 1,
                n.u32("k")?,
                &f.word("owner")?,
            )?;
            json!({"kemPkHash": hx(&crate::keccak256(&kp.kem_pk())), "kemCt": hx(&ct), "sealedNote": hx(&sn),
                "leaf": hx(&leaf), "aad": hx(&vectors_delivery_aad(&c, &t, &leaf))})
        }
        "deliveryKey" => {
            let (c, t, a) = (
                f.word("chainUid")?,
                f.arr::<20>("token")?,
                f.word("anchor")?,
            );
            json!({"key": hx(&vectors_delivery_key(&f.word("kemSecret")?, &c, &t, &a)?),
                "aad": hx(&vectors_delivery_aad(&c, &t, &a))})
        }
        "openWith" => {
            let (v, label, rho, passed, k) = vectors_open_with(
                &f.arr::<96>("kemSeed")?,
                &f.hex("kemCt")?,
                &f.hex("sealedNote")?,
                &f.word("chainUid")?,
                &f.arr("token")?,
                &f.word("leaf")?,
                &f.word("owner")?,
            )?;
            json!({"v": v.to_string(), "label": hx(&label), "rho": hx(&rho), "passed": u8::from(passed), "k": k})
        }
        "sealDelivery" => {
            let req = crate::facade::zether_pool::wire::request_check(
                f.v("request")?,
                &spend_of(spend)?.chain_uid(),
                &spend_of(spend)?.token(),
            )?;
            let n = f.obj("note", &["v", "label", "rho", "passed", "k"])?;
            let d = spend_of(spend)?.vectors_seal_delivery(
                &req,
                n.u64("v")?,
                &n.word("label")?,
                &n.word("rho")?,
                n.u64("passed")? == 1,
                &f.word("m")?,
                &f.word("e")?,
                f.bool("creator")?,
            )?;
            json!({"leaf": hx(&d.leaf), "kemCt": hx(&d.delivery.kem_ct), "sealedNote": hx(&d.delivery.sealed_note),
                "creatorMemo": hx(&d.delivery.creator_memo)})
        }
        "creatorMemoSeal" => {
            let m = vectors_creator_memo_seal(
                &f.word("fvkSeed")?,
                &f.word("chainUid")?,
                &f.arr("token")?,
                &f.word("leaf")?,
                &f.word("owner")?,
                f.u64("passed")? == 1,
            )?;
            json!({"memo": hx(&m)})
        }
        "creatorMemoOpen" => {
            let (a, passed) = vectors_creator_memo_open(
                &f.word("fvkSeed")?,
                &f.word("chainUid")?,
                &f.arr("token")?,
                &f.word("leaf")?,
                &f.hex("memo")?,
            )?;
            json!({"owner": hx(&a), "passed": u8::from(passed)})
        }
        "viewKeyParse" => {
            vectors_view_key_parse(&f.hex("bytes")?)?;
            json!({})
        }
        "depositHiddenRow" => deposit_row(&f)?,
        "withdrawRow" => withdraw_row(f.v("row")?)?,
        "ragequitRow" => ragequit_row(f.v("row")?)?,
        _ => return Err(Error::Argument),
    };
    Ok(out.to_string())
}

/// Every field name a test-door command reads (one list: the door is test-only, each command reads its own).
const ALL: &[&str] = &[
    "s",
    "info",
    "injectedFirstZero",
    "version",
    "k",
    "source",
    "nonce",
    "salt",
    "owner",
    "nf",
    "owner2",
    "leaf",
    "ua",
    "family",
    "versions",
    "branchSeed",
    "chainUid",
    "token",
    "tier",
    "scope",
    "type",
    "recordScope",
    "label",
    "uaScope",
    "kemSeed",
    "m",
    "e",
    "note",
    "passed",
    "kemSecret",
    "anchor",
    "kemCt",
    "sealedNote",
    "fvkSeed",
    "memo",
    "bytes",
    "row",
    "delivery",
    "request",
    "creator",
    "seed",
    "x",
    "chainId",
    "contract",
    "circuitId",
    "public",
    "proof",
    "fields",
];

/// `entries.json`'s row from its fixture: the transfer at the generator's ChaCha20 seed, the deposit proof at its seed.
fn deposit_row(f: &F<'_>) -> Result<Value> {
    let r = f.v("row")?;
    let seed = u64v(&r["seed"])?;
    let x: [u8; 32] = super::arrv(&r["x"])?;
    let zk = ZetherKey::vectors_from_secret(&x)?;
    let mut rng = ChaCha20Rng::seed_from_u64(0x7d18_0000 + seed);
    let s = u8::try_from(f.u64("seed")?).map_err(|_| Error::Argument)?;
    let o = vectors_deposit_hidden_row(
        &zk,
        test_keys(),
        r,
        f.v("delivery")?,
        &mut rng,
        Some([s; 32]),
    )?;
    let d = &o.deposit;
    Ok(
        json!({"D": hx(&o.statement_digest), "statement": hx(&o.transfer), "memo": hx(&o.memo),
        "transferProof": hx(&o.transfer_proof), "label": hx(&o.label), "leaf": hx(&o.leaf),
        "entryRef": hx(&o.entry_ref), "depositor": o.fields["depositor"], "depositProof": hx(&d.proof),
        "cCp": hx(&d.ccp), "proofLeaf": hx(&d.leaf),
        "sigma": {"a1": hx(&d.a1), "a2": hx(&d.a2), "zV": hx(&d.z_v), "zS": hx(&d.z_s), "zR0": hx(&d.z_r0),
            "zR1": hx(&d.z_r1), "pok": hx(&d.pok)}}),
    )
}

/// A withdraw file's row from its fixture at the row's seed, in the entry file's form (the PoKs by their bytes).
fn withdraw_row(r: &Value) -> Result<Value> {
    let seed = u8::try_from(u64v(&r["seed"])?).map_err(|_| Error::Argument)?;
    let row = vectors_withdraw_row(test_keys(), r, RowProver::Seeded([seed; 32]))?;
    let (o, st) = (&row.out, &row.statement);
    let mut w = json!({"chainUid": hx(&st.domain.chain_uid), "root": hx(&o.root), "aspRoot": hx(&o.asp_root),
        "nullifier": hx(&o.nf), "changeLeaf": hx(&o.change_leaf), "recipient": hx(&st.recipient),
        "relayer": hx(&st.relayer), "fee": st.fee, "validUntilBlock": st.valid_until});
    if row.circuit_id & 8 != 0 {
        w["wMemo"] = hx(&o.wmemo);
    } else {
        w["leg"] = st.leg.into();
        w["amount"] = r["amount"].clone();
    }
    let mut e = json!({"circuitId": row.circuit_id, "w": w, "deliveryHash": hx(&st.delivery_hash),
        "digest": hx(&o.digest), "ctx": hx(&o.ctx), "proof": hx(&o.proof)});
    if o.link.is_some() || o.credit.is_some() {
        e["keyEpoch"] = st.key_epoch.into();
    }
    if let Some(l) = &o.link {
        e["link"] = json!({"cA": hx(&l.c_a), "dA": hx(&l.d_a), "cCp": hx(&l.ccp), "a1": hx(&l.a1),
            "a2": hx(&l.a2), "a3": hx(&l.a3), "zL": hx(&l.z_l), "zT": hx(&l.z_t), "zR0": hx(&l.z_r0),
            "zR1": hx(&l.z_r1), "pok": hx(&l.pok)});
    }
    if let Some(c) = &o.credit {
        e["credit"] = json!({"cW": hx(&c.c_w), "dW": hx(&c.d_w), "cWa": hx(&c.c_wa), "dWa": hx(&c.d_wa),
            "cCpW": hx(&c.ccp_w)});
        e["sigma"] = json!({"a1": hx(&c.a[0]), "a2": hx(&c.a[1]), "a3": hx(&c.a[2]), "a4": hx(&c.a[3]),
            "a5": hx(&c.a[4]), "zW": hx(&c.z_w), "zS": hx(&c.z_s), "zT": hx(&c.z_t), "zR0": hx(&c.z_r0),
            "zR1": hx(&c.z_r1), "pok": hx(&c.pok)});
    }
    Ok(e)
}

/// A ragequit file's row from its fixture: the circuit, the public words, the entry's fields and its digest.
fn ragequit_row(r: &Value) -> Result<Value> {
    let x = vectors_ragequit_row(test_keys(), r)?;
    let d = PoolDomain {
        contract: super::arrv(&r["token"])?,
        chain_id: u64v(&r["chainId"])?,
        chain_uid: super::arrv(&r["chainUid"])?,
    };
    let st = typed::ragequit(&d, &x.fields)?
        .statement
        .ok_or(Error::Argument)?;
    let words: Vec<Value> = x.public.chunks(32).map(hx).collect();
    Ok(
        json!({"circuitId": x.circuit_id, "public": words, "fields": x.fields, "digest": hx(&st.digest()?)}),
    )
}
