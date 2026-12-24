// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test-only (feature `vectors`; pqz-pool L3 Tasks 22 and 23): the door of the rows a product build cannot read, for the
//! wrappers' test-only builds. A command takes a row of `pqz-pool/<set>/{seeds,delivery}.json` as the file holds it (an
//! element is eight decimal strings) and answers what the row names: a derivation line, the key chain, the payment KEM's
//! root and seeds, a seal at the row's fixed `m` and `e`, an open, a creator memo's open; the key-use counters; and
//! whether a single key's signature verifies over a digest given.
//! Never in a product build: every wrapper refuses to build or load `vectors` in its shipped form. UNAUDITED.
#![allow(clippy::indexing_slicing)]

use super::*;
use crate::facade::pqz_pool::delivery::PqzPoolNote;

/// An element of a row: eight decimal strings.
fn w8(v: &Value) -> Result<Elem> {
    let w: Vec<u64> = listv(v, 8)?
        .iter()
        .map(|x| u64v(x))
        .collect::<Result<_>>()?;
    w.try_into().map_err(|_| Error::Argument)
}

fn w8_json(e: &Elem) -> Value {
    e.iter().copied().map(n).collect()
}

fn u32v(v: &Value) -> Result<u32> {
    u32::try_from(u64v(v)?).map_err(|_| Error::Argument)
}

fn opt_num(v: &Value) -> Result<u64> {
    if v.is_null() {
        Ok(0)
    } else {
        u64v(v)
    }
}

fn spent(x: &Value) -> Result<Spent> {
    Ok(Spent {
        chain_uid: arrv(&x["chainUid"])?,
        token: arrv(&x["token"])?,
        nf: w8(&x["nf"])?,
        salt: arrv(&x["salt"])?,
    })
}

fn memo_id(x: &Value) -> Result<MemoId> {
    let salt = arrv(&x["salt"])?;
    Ok(if x["nf"].is_null() {
        MemoId::Deposit(salt)
    } else {
        MemoId::Passed {
            nf: w8(&x["nf"])?,
            salt,
        }
    })
}

/// The table line a row of `seeds.json` names, from its inputs at their widths.
fn line_of(r: &Value, ua: &Word) -> Result<Line> {
    let x = &r["inputs"];
    Ok(match text(&r["line"])? {
        "ask" => Line::Ask,
        "fvkSeed" => Line::FvkSeed,
        "ivkSeed" => Line::IvkSeed,
        "nk" => Line::Nk,
        "ivkSeedV" => Line::IvkSeedV {
            version: u64v(&x["version"])?,
        },
        "d0" => Line::D0,
        "dk" => Line::Dk {
            version: u64v(&x["version"])?,
            k: u32v(&x["k"])?,
        },
        "rho" => Line::Rho {
            chain_uid: arrv(&x["chainUid"])?,
            token: arrv(&x["token"])?,
            salt: arrv(&x["salt"])?,
        },
        "rhoChange" => Line::RhoChange(spent(x)?),
        "rhoW" => Line::RhoW(spent(x)?),
        "rhoL" => Line::RhoL(spent(x)?),
        "seedOut" => Line::SeedOut {
            ragequit: x["label"] == "SCAAS-PQZ-POOL-RQ-OUT-V1",
            spent: spent(x)?,
            recipient: arrv(&x["recipient"])?,
            pk_r_hash: arrv(&x["pkRHash"])?,
            kv_r: u64v(&x["kvR"])?,
            pk_a_hash: arrv(&x["pkAHash"])?,
            kv_a: u64v(&x["kvA"])?,
            step_b: if x["auditorUa"].is_null() {
                None
            } else {
                Some(StepBKeys {
                    auditor: arrv(&x["auditorUa"])?,
                    open_r_hash: arrv(&x["openRHash"])?,
                    open_a_hash: arrv(&x["openAHash"])?,
                })
            },
        },
        "linkSeed" => Line::LinkSeed {
            spent: spent(x)?,
            pk_a_hash: arrv(&x["pkAHash"])?,
        },
        "wMemoPad" => Line::WMemoPad(spent(x)?),
        "boxKey" => Line::BoxKey {
            branch: match text(&x["branch"])? {
                "poolSeed" => Branch::Pool,
                "fvkSeed" => Branch::Fvk,
                "ivkSeed" => Branch::Ivk,
                "ivkSeedV" => Branch::IvkV(opt_num(&x["version"])?),
                _ => return Err(Error::Argument),
            },
            ua: *ua,
        },
        "creatorMemoKey" => Line::CreatorMemoKey {
            chain_uid: arrv(&x["chainUid"])?,
            token: arrv(&x["token"])?,
            id: memo_id(x)?,
        },
        _ => return Err(Error::Argument),
    })
}

fn set_of(f: &F<'_>) -> Result<PoolSet> {
    PoolSet::from_name(text(f.v("set")?)?).ok_or(Error::PqzSetMismatch)
}

fn delivery_at(r: &Value) -> Result<PqzPoolDeliveryAt> {
    let opt = |k: &str| r.get(k).map(w8).transpose();
    Ok(PqzPoolDeliveryAt {
        chain_uid: arrv(&r["chainUid"])?,
        token: arrv(&r["token"])?,
        deposit_no: u64v(&r["depositNo"])?,
        kem_version: u64v(&r["kemVersion"])?,
        kem_ct: hexv(&r["kemCt"])?,
        sealed_note: hexv(&r["sealedNote"])?,
        commitment: opt("commitment")?,
        leaf: opt("leaf")?,
    })
}

/// The test door: `cmd` on the named fields of `json`; `wallet` and `spend` where the command reads one.
pub fn vectors_pqz_pool_call(
    wallet: Option<&Wallet>,
    spend: Option<&PqzPoolSpend>,
    cmd: &str,
    json: &[u8],
) -> Result<String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| Error::Argument)?;
    let f = of(
        &v,
        &[
            "set",
            "ua",
            "row",
            "matrix",
            "ask",
            "nk",
            "d",
            "versions",
            "token",
            "domain",
            "denomination",
            "kind",
            "keyData",
            "message",
            "signature",
        ],
    )?;
    let wallet = || wallet.ok_or(Error::Argument);
    let spend = || spend.ok_or(Error::Argument);
    let out = match cmd {
        "unlock" => {
            crate::facade::vectors_unlock(crate::facade::TestOnly);
            json!({})
        }
        // the counters a refusal before the key leaves where they were (RFP-0009)
        "counters" => {
            json!({"kemUses": vectors_pqz_pool_kem_uses(), "proves": vectors_pqz_pool_proves(),
            "views": vectors_pqz_pool_views(), "dispatched": vectors_pqz_pool_dispatched()})
        }
        "line" => {
            let (ua, seed) = (f.word("ua")?, wallet()?.vectors_seed()?);
            let out =
                vectors_pqz_pool_derive(set_of(&f)?, &seed, &ua, &line_of(f.v("row")?, &ua)?)?;
            json!({"out": match out {
                Out::W(w) => w8_json(&w),
                Out::Bytes(b) => hx(&b),
            }})
        }
        "chain" => {
            let m = match text(f.v("matrix")?)? {
                "mds" => PoolMatrix::Mds,
                "p2" => PoolMatrix::P2,
                _ => return Err(Error::Argument),
            };
            let (ak, o, a) = vectors_pqz_pool_chain(
                set_of(&f)?,
                m,
                &w8(f.v("ask")?)?,
                &w8(f.v("nk")?)?,
                &w8(f.v("d")?)?,
            )?;
            json!({"ak": w8_json(&ak), "o": w8_json(&o), "a": w8_json(&a)})
        }
        "paymentKem" => {
            let (w, ua) = (wallet()?, f.word("ua")?);
            let mut seeds = Vec::new();
            for v in f.list("versions", 64)? {
                seeds.push(hx(&w.payment_kem_key(ua, 2, u64v(v)?)?.vectors_seed()?[..]));
            }
            json!({"root": hx(&w.vectors_payment_kem_root(ua, 2)?), "seeds": seeds})
        }
        "seal" => {
            let (r, (set, matrix)) = (
                f.v("row")?,
                (super::super::wire::pool_set()?, PoolMatrix::Mds),
            );
            let x = &r["note"];
            let d = spend()?.vectors_seal(
                &request(&r["request"])?,
                &PqzPoolToken {
                    chain_uid: arrv(&r["chainUid"])?,
                    token: arrv(&r["token"])?,
                    set,
                    matrix,
                    pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
                },
                &PqzPoolNote {
                    v: u64v(&x["v"])?,
                    beta: u64v(&x["beta"])? == 1,
                    rho: w8(&x["rho"])?,
                    deposit_no: u64v(&x["depositNo"])?,
                    seed_leg: arrv(&x["seedLeg"])?,
                },
                &w8(&r[text(&r["anchor"])?])?,
                &memo_id(&r["memoId"])?,
                &arrv(&r["m"])?,
                &arrv(&r["e"])?,
            )?;
            json!({"kemCt": hx(&d.kem_ct), "sealedNote": hx(&d.sealed_note), "creatorMemo": hx(&d.creator_memo)})
        }
        "open" => {
            let o = spend()?.vectors_open_delivery(&delivery_at(f.v("row")?)?)?;
            json!({"v": n(o.v), "beta": u8::from(o.beta), "depositNo": n(o.deposit_no), "k": o.k})
        }
        "memoOpen" => {
            let r = f.v("row")?;
            let (a, beta) = spend()?.vectors_memo_open(
                &arrv(&r["chainUid"])?,
                &arrv(&r["token"])?,
                &memo_id(&r["memoId"])?,
                &hexv(&r["creatorMemo"])?,
            )?;
            json!({"a": w8_json(&a), "beta": u8::from(beta)})
        }
        "bodies" => bodies(&f, spend()?)?,
        // a single key's signature over a digest built elsewhere (ua-dart's, Task 23b's signing path)
        "verify" => json!({"ok": crate::verify::verify(
            f.u16("kind")?,
            &f.hex("keyData")?,
            &f.word("message")?,
            &f.hex("signature")?,
            false,
            false,
        )}),
        _ => return Err(Error::Argument),
    };
    Ok(out.to_string())
}

/// One proving and one reading command's bodies on a token of `entries.json`: a public deposit of its row's denomination by
/// this handle (the product's call), landed as deposit 7 at leaf 3 of five, then `{withdraw, recover}`, the fields of
/// `poolWithdraw` of 400 and of `poolRecover` over that history.
fn bodies(f: &F<'_>, h: &PqzPoolSpend) -> Result<Value> {
    const NO: u32 = 7;
    let (t, v) = (token(f)?, f.u64("denomination")?);
    let (tj, dj) = (f.v("token")?, f.v("domain")?);
    let none = PqzPoolHandles::default();
    let ask = |r: String| serde_json::from_str::<Value>(&r).map_err(|_| Error::Argument);
    let terms = |x: Value| -> Value {
        let mut x = x;
        x["denomination"] = n(v);
        x["batch"] = "0".into();
        x["nonce"] = "1".into();
        x["validUntilBlock"] = 900.into();
        x
    };
    let body = terms(json!({"token": tj, "domain": dj,
        "modes": {"creator": false, "namedAsp": false, "readsAgreed": true}, "lines": [],
        "shown": terms(json!({"token": dj["contract"], "chainId": dj["chainId"], "chainUid": dj["chainUid"],
            "depositor": hx(&h.ua()), "creator": false}))}));
    let made = h.pool_call("poolDepositPublic", body.to_string().as_bytes(), &none);
    let made = ask(made?)?;
    let made = &made["deposit"];
    let mut p = [0; 8];
    for (k, half) in ["w0", "w1"].into_iter().zip(p.chunks_mut(4)) {
        for (w, b) in half
            .iter_mut()
            .zip(arrv::<32>(&made["precommitment"][k])?.as_chunks::<8>().0)
        {
            *w = u64::from_be_bytes(*b);
        }
    }
    let (set, m) = instance(&t)?;
    let label = Trees::new(set, m, &t.chain_uid, &t.token).label(NO);
    let q = pqz_ffi::pool::hash::constants(set, m).q;
    let pi = super::super::tree::pool_dom(q, &t.chain_uid, &t.token);
    let leaf = super::super::derive::note_leaf(set, m, &pi, v, false, &label, &p)?;
    let leaves: Vec<Value> = [[1; 8], [2; 8], [3; 8], leaf, [5; 8]]
        .iter()
        .map(ex)
        .collect();
    let run = json!({"token": tj, "pages": [leaves], "follow": {"index": 3}});
    let run = ask(pqz_pool_call(
        "poolLeafTree",
        run.to_string().as_bytes(),
        &none,
    )?)?;
    let own = json!({"depositNo": NO, "salt": made["salt"], "denomination": n(v)});
    Ok(json!({
        "withdraw": {"recipient": hx(&[0xEE; 32]), "amount": 400, "args": {"token": tj, "domain": dj,
            "rules": {"creator": false, "association": false, "auditorLink": false, "withdrawForm": 2, "auditor": false,
                "opening": false, "keyScope": 1, "readsAgreed": true},
            "note": {"path": run["path"], "roots": [run["root"]], "leafCount": 5, "opening": {"publicDeposit": own}},
            "sender": {"relayer": hx(&[0xAB; 20]), "feeRecipient": hx(&[0xFE; 32]), "validUntilBlock": 900},
            "fee": 11, "feeL": 0}},
        "recover": {"token": tj, "creator": false, "opening": false, "readsAgreed": true, "nextIndex": 5,
            "depositCount": 8, "leafPage": {"first": 0, "leaves": leaves}, "leaves": [],
            "deposits": [{"depositNo": NO, "commitment": ex(&p), "leafIndex": 3, "source": 2}], "own": [own],
            "spends": [], "deliveries": [], "firstDelivery": 0, "deliveryCount": 0, "carries": [], "entries": []}
    }))
}
