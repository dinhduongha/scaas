// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 1 (ua-rs spec PQP-0090; PQP-0126 "Every build computes all six"): the seed derivations and the key
//! chain against `smartcontracts/vectors/pqz-pool/<set>/seeds.json` (clientkeys `scripts/pqz-pool-vectors.mjs seeds`), at
//! the three pool sets in every build. `pool_hash_all_sets` reads every pool set's hash rows through `pqz-ffi` in every
//! cell, `n2816-kmax65536` included (no feature `vectors`: the pool hash is public). The derivations hand out secrets, so
//! every other test needs feature `vectors`; the step-1 credit is re-encrypted at the build's own set only (its PQZ
//! parameters). UNAUDITED.
use pqz_ffi::pool::hash::{self as h, PoolMatrix, PoolSet};
use serde_json::Value;

#[cfg(not(target_arch = "wasm32"))]
fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
/// In wasm32 (Task 24's Node run, tests/fndsa/wasm): the file compiled into the harness.
#[cfg(target_arch = "wasm32")]
fn load(f: &str) -> Value {
    serde_json::from_str(crate::vector(f)).unwrap()
}
fn num(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => v.as_u64().unwrap(),
    }
}
fn elem(v: &Value) -> [u64; 8] {
    let w: Vec<u64> = v.as_array().unwrap().iter().map(num).collect();
    w.try_into().unwrap()
}
fn dom(v: &Value) -> [u64; 6] {
    let w: Vec<u64> = v.as_array().unwrap().iter().map(num).collect();
    w.try_into().unwrap()
}
const MATRICES: [(PoolMatrix, &str); 2] = [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")];

/// The pool hash of the three pool sets through `ua-rs`'s `pqz-ffi`, in every build (CI's four set cells, the
/// `n2816-kmax65536` one included): every compression, tagged compression and sponge row of each set's `hash-*.json`.
#[test]
fn pool_hash_all_sets() {
    let mut n = 0;
    for set in PoolSet::ALL {
        for (m, name) in MATRICES {
            let k = load(&format!("pqz-pool/{}/hash-{name}.json", set.name()));
            assert_eq!(
                num(&k["q"]),
                h::constants(set, m).q,
                "{} {name}: q",
                set.name()
            );
            let mut out = [0u64; 8];
            for r in k["compress"].as_array().unwrap() {
                h::compress(set, m, &elem(&r["left"]), &elem(&r["right"]), &mut out).unwrap();
                assert_eq!(out, elem(&r["output"]), "{} {name} compress", set.name());
                n += 1;
            }
            for r in k["tcompress"].as_array().unwrap() {
                let (t, d) = (num(&r["tag"]), dom(&r["dom"]));
                h::tcompress(set, m, t, &d, &elem(&r["x"]), &elem(&r["y"]), &mut out).unwrap();
                assert_eq!(
                    out,
                    elem(&r["output"]),
                    "{} {name} tcompress {t}",
                    set.name()
                );
                n += 1;
            }
            for r in k["sponge"].as_array().unwrap() {
                let msg: Vec<u64> = r["input"].as_array().unwrap().iter().map(num).collect();
                let (t, d) = (num(&r["tag"]), dom(&r["dom"]));
                h::sponge(set, m, t, &d, &msg, &mut out).unwrap();
                assert_eq!(out, elem(&r["output"]), "{} {name} sponge {t}", set.name());
                n += 1;
            }
        }
    }
    // 4 compressions, 7 tagged compressions, 7 sponges per instance; six instances
    assert_eq!(n, 6 * (4 + 7 + 7));
}

#[cfg(feature = "vectors")]
pub(crate) mod v {
    use super::*;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_at, vectors_pqz_pool_branch, vectors_pqz_pool_chain,
        vectors_pqz_pool_derive, vectors_pqz_pool_raw, vectors_pqz_pool_seed,
        vectors_pqz_pool_w_blocks, Branch, Line, MemoId, Out, Spent, StepBKeys,
    };
    use scaas_ua::wallet::Wallet;
    use sha3::{Digest, Keccak256};

    fn bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }
    fn arr<const N: usize>(v: &Value) -> [u8; N] {
        bytes(v).try_into().unwrap()
    }
    fn wallet() -> Wallet {
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let k = load("ua/keys.json");
        let m = k["mnemonics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "pq_kat")
            .unwrap();
        Wallet::from_mnemonic(
            m["words"].as_str().unwrap(),
            m["passphrase"].as_str().unwrap(),
        )
        .unwrap()
    }
    fn bip39() -> [u8; 64] {
        *wallet().vectors_seed().unwrap()
    }
    fn rows(set: PoolSet) -> Value {
        let v = load(&format!("pqz-pool/{}/seeds.json", set.name()));
        assert_eq!(v["set"], set.name());
        assert_eq!(v["mnemonic"], "pq_kat");
        v
    }
    fn branch_of(name: &str, version: u64) -> Branch {
        match name {
            "poolSeed" => Branch::Pool,
            "fvkSeed" => Branch::Fvk,
            "ivkSeed" => Branch::Ivk,
            "ivkSeedV" => Branch::IvkV(version),
            b => panic!("no branch {b}"),
        }
    }
    fn spent(x: &Value) -> Spent {
        Spent {
            chain_uid: arr(&x["chainUid"]),
            token: arr(&x["token"]),
            nf: elem(&x["nf"]),
            salt: arr(&x["salt"]),
        }
    }
    /// The table line a row names, from its inputs at their widths (`ua`: the row's UA, the box key's input).
    fn line_of(r: &Value, ua: &[u8; 32]) -> Line {
        let x = &r["inputs"];
        let version = || num(&x["version"]);
        match r["line"].as_str().unwrap() {
            "ask" => Line::Ask,
            "fvkSeed" => Line::FvkSeed,
            "ivkSeed" => Line::IvkSeed,
            "nk" => Line::Nk,
            "ivkSeedV" => Line::IvkSeedV { version: version() },
            "d0" => Line::D0,
            "dk" => Line::Dk {
                version: version(),
                k: num(&x["k"]) as u32,
            },
            "rho" => Line::Rho {
                chain_uid: arr(&x["chainUid"]),
                token: arr(&x["token"]),
                salt: arr(&x["salt"]),
            },
            "rhoChange" => Line::RhoChange(spent(x)),
            "rhoW" => Line::RhoW(spent(x)),
            "rhoL" => Line::RhoL(spent(x)),
            "seedOut" => Line::SeedOut {
                ragequit: x["label"] == "SCAAS-PQZ-POOL-RQ-OUT-V1",
                spent: spent(x),
                recipient: arr(&x["recipient"]),
                pk_r_hash: arr(&x["pkRHash"]),
                kv_r: num(&x["kvR"]),
                pk_a_hash: arr(&x["pkAHash"]),
                kv_a: num(&x["kvA"]),
                step_b: x.get("auditorUa").map(|_| StepBKeys {
                    auditor: arr(&x["auditorUa"]),
                    open_r_hash: arr(&x["openRHash"]),
                    open_a_hash: arr(&x["openAHash"]),
                }),
            },
            "linkSeed" => Line::LinkSeed {
                spent: spent(x),
                pk_a_hash: arr(&x["pkAHash"]),
            },
            "wMemoPad" => Line::WMemoPad(spent(x)),
            "boxKey" => {
                let b = x["branch"].as_str().unwrap();
                Line::BoxKey {
                    branch: branch_of(b, x.get("version").map_or(0, num)),
                    ua: *ua,
                }
            }
            "creatorMemoKey" => Line::CreatorMemoKey {
                chain_uid: arr(&x["chainUid"]),
                token: arr(&x["token"]),
                id: if x.get("nf").is_some() {
                    MemoId::Passed {
                        nf: elem(&x["nf"]),
                        salt: arr(&x["salt"]),
                    }
                } else {
                    MemoId::Deposit(arr(&x["salt"]))
                },
            },
            l => panic!("no line {l}"),
        }
    }
    /// The row's output as the API returns it.
    fn out_of(r: &Value) -> Out {
        match &r["out"] {
            Value::Array(_) => Out::W(elem(&r["out"])),
            v => Out::Bytes(bytes(v)),
        }
    }
    fn ua_of(u: &Value) -> [u8; 32] {
        arr(&u["ua"])
    }
    fn w(o: Out) -> [u64; 8] {
        match o {
            Out::W(w) => w,
            Out::Bytes(_) => panic!("not an element"),
        }
    }
    fn b(o: Out) -> Vec<u8> {
        match o {
            Out::Bytes(b) => b,
            Out::W(_) => panic!("not bytes"),
        }
    }

    /// Every row of seeds.json at the three pool sets, recomputed: `poolSeed`, every table line, the addresses and the
    /// chain per hash instance, the family-2 KEM root and per-version seeds, the sampler row, the chain over notes.json's
    /// secrets and the step-1 recovery rows (the credit re-encrypted at the build's own set). The count asserted.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    pub(crate) fn seeds_rows() {
        let seed = bip39();
        let wal = wallet();
        let own = PoolSet::from_name(pqz_ffi::stmt::SET);
        let mut n = 0;
        for set in PoolSet::ALL {
            let v = rows(set);
            assert_eq!(num(&v["q"]), h::constants(set, PoolMatrix::Mds).q);
            for u in v["ua"].as_array().unwrap() {
                let ua = ua_of(u);
                assert_eq!(
                    vectors_pqz_pool_seed(&seed, &ua).unwrap(),
                    arr(&u["poolSeed"])
                );
                for r in u["lines"].as_array().unwrap() {
                    let got = vectors_pqz_pool_derive(set, &seed, &ua, &line_of(r, &ua)).unwrap();
                    assert_eq!(got, out_of(r), "{} {}", set.name(), r["line"]);
                    n += 1;
                }
                let ad = &u["addresses"];
                let d0 = w(vectors_pqz_pool_derive(set, &seed, &ua, &Line::D0).unwrap());
                assert_eq!(d0, elem(&ad["d0"]));
                let ask = w(vectors_pqz_pool_derive(set, &seed, &ua, &Line::Ask).unwrap());
                let nk = w(vectors_pqz_pool_derive(set, &seed, &ua, &Line::Nk).unwrap());
                for ver in ad["versions"].as_array().unwrap() {
                    let vv = num(&ver["version"]);
                    let ivk_v = vectors_pqz_pool_branch(&seed, &ua, Branch::IvkV(vv)).unwrap();
                    assert_eq!(ivk_v, bytes(&ver["ivkSeedV"]));
                    for (i, d) in ver["d"].as_array().unwrap().iter().enumerate() {
                        let k = i as u32 + 1;
                        let got =
                            vectors_pqz_pool_derive(set, &seed, &ua, &Line::Dk { version: vv, k });
                        assert_eq!(w(got.unwrap()), elem(d), "{} v{vv} d_{k}", set.name());
                        n += 1;
                    }
                }
                for inst in ad["instances"].as_array().unwrap() {
                    let (m, _) = MATRICES
                        .into_iter()
                        .find(|(_, s)| inst["matrix"] == *s)
                        .unwrap();
                    let (ak, o, a0) = vectors_pqz_pool_chain(set, m, &ask, &nk, &d0).unwrap();
                    assert_eq!(
                        (ak, o, a0),
                        (elem(&inst["ak"]), elem(&inst["o"]), elem(&inst["a0"]))
                    );
                    for (ver, va) in ad["versions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .zip(inst["a"].as_array().unwrap())
                    {
                        for (d, a) in ver["d"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .zip(va["a"].as_array().unwrap())
                        {
                            let (_, _, ak_addr) =
                                vectors_pqz_pool_chain(set, m, &ask, &nk, &elem(d)).unwrap();
                            assert_eq!(ak_addr, elem(a), "{} a_k", set.name());
                            n += 1;
                        }
                    }
                }
                // ZAP-0054's family-2 root and per-version seed, from wallet/kem.rs
                let kem = &u["kem"];
                assert_eq!(num(&kem["family"]), 2);
                assert_eq!(
                    wal.vectors_payment_kem_root(ua, 2).unwrap(),
                    arr(&kem["root"])
                );
                for kv in kem["versions"].as_array().unwrap() {
                    let k = wal.payment_kem_key(ua, 2, num(&kv["version"])).unwrap();
                    assert_eq!(&k.vectors_seed().unwrap()[..], &bytes(&kv["seed"])[..]);
                    n += 1;
                }
            }
            for r in v["sampler"].as_array().unwrap() {
                let blocks: Vec<[u8; 64]> =
                    r["blocks"].as_array().unwrap().iter().map(arr).collect();
                assert_eq!(
                    vectors_pqz_pool_w_blocks(set, &blocks).unwrap(),
                    elem(&r["out"])
                );
                n += 1;
            }
            n += chain_notes(set, &v);
            n += step1_rows(set, &v, &seed, own == Some(set));
        }
        // per set: 2 UAs x (24 lines (key-refresh Task 2: three step-B seed_out rows) + 2 versions x 2 d_k + 2 instances
        // x 4 a_k + 2 KEM seeds), the sampler, 2 chain rows (one per matrix), 2 step-1 rows
        assert_eq!(n, 3 * (2 * (24 + 4 + 8 + 2) + 1 + 2 + 2));
    }

    /// `chainNotes`: notes.json's own `ak`, `o`, `a_k` from its test `ask`, `nk`, `d_k` (both readers of the rows).
    fn chain_notes(set: PoolSet, v: &Value) -> usize {
        let notes = load(&format!("pqz-pool/{}/notes.json", set.name()));
        let mut n = 0;
        for (r, k) in v["chainNotes"]
            .as_array()
            .unwrap()
            .iter()
            .zip(notes["keys"].as_array().unwrap())
        {
            assert_eq!(r["matrix"], k["matrix"]);
            let (m, _) = MATRICES
                .into_iter()
                .find(|(_, s)| r["matrix"] == *s)
                .unwrap();
            for (i, d) in k["d_k"].as_array().unwrap().iter().enumerate() {
                let (ak, o, a) =
                    vectors_pqz_pool_chain(set, m, &elem(&k["ask"]), &elem(&k["nk"]), &elem(d))
                        .unwrap();
                assert_eq!(ak, elem(&k["ak"]), "chain_matches_notes: {} ak", set.name());
                assert_eq!(o, elem(&k["o"]), "chain_matches_notes: {} o", set.name());
                assert_eq!(
                    a,
                    elem(&k["a_k"][i]),
                    "chain_matches_notes: {} a_k",
                    set.name()
                );
                assert_eq!(
                    (ak, o, a),
                    (elem(&r["ak"]), elem(&r["o"]), elem(&r["a_k"][i]))
                );
            }
            n += 1;
        }
        n
    }

    /// keccak256(seed ‖ be64(ctr)) words masked to q - 1's bit length, kept below q (PQP-0005's expansion of pk_pool)
    fn expand(seed: &[u8], n: usize, q: u64) -> Vec<u64> {
        let mask = u64::MAX >> (q - 1).leading_zeros();
        let mut out = Vec::with_capacity(n);
        for ctr in 0u64.. {
            let hsh = Keccak256::new()
                .chain_update(seed)
                .chain_update(ctr.to_be_bytes())
                .finalize();
            for c in hsh.chunks(8) {
                let w = u64::from_be_bytes(c.try_into().unwrap()) & mask;
                if w < q && out.len() < n {
                    out.push(w);
                }
            }
            if out.len() == n {
                break;
            }
        }
        out
    }

    /// `step1Recovery`: `ρ` from the depositor's `fvkSeed` and the record's salt, `a` the owner's, `p`, `c` per hash
    /// instance, the creator memo key (a deposit for another owner); at the build's own set the credit is step1.json's
    /// bytes and the encryption of the row's digits from its seed (`seed_leg` for R_TXS, K3-0004) under the row's keys.
    fn step1_rows(set: PoolSet, v: &Value, seed: &[u8; 64], own: bool) -> usize {
        let pi_rows = load(&format!("pqz-pool/{}/derive.json", set.name()));
        let step1 = load(&format!("pqz-pool/{}/step1.json", set.name()));
        let uas = v["ua"].as_array().unwrap();
        let mut n = 0;
        for r in v["step1Recovery"].as_array().unwrap() {
            let (chain_uid, token, salt) = (
                arr::<32>(&r["chainUid"]),
                arr::<20>(&r["token"]),
                arr::<16>(&r["salt"]),
            );
            let pi = pi_rows["pi"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["chainUid"] == r["chainUid"] && p["token"] == r["token"])
                .unwrap();
            assert_eq!(dom(&pi["pi"]), dom(&r["pi"]));
            let dep = arr::<32>(&r["depositor"]);
            let rho = w(vectors_pqz_pool_derive(
                set,
                seed,
                &dep,
                &Line::Rho {
                    chain_uid,
                    token,
                    salt,
                },
            )
            .unwrap());
            assert_eq!(rho, elem(&r["rho"]), "{} rho", set.name());
            let owner = arr::<32>(&r["ownerUa"]);
            let ou = uas.iter().find(|u| ua_of(u) == owner).unwrap();
            let ask = w(vectors_pqz_pool_derive(set, seed, &owner, &Line::Ask).unwrap());
            let nk = w(vectors_pqz_pool_derive(set, seed, &owner, &Line::Nk).unwrap());
            let d = if r["owner"] == "self" {
                assert_eq!(owner, dep);
                Line::D0
            } else {
                assert_ne!(owner, dep);
                let ver = num(&ou["addresses"]["versions"][0]["version"]);
                Line::Dk { version: ver, k: 1 }
            };
            let d = w(vectors_pqz_pool_derive(set, seed, &owner, &d).unwrap());
            for c in r["commitments"].as_array().unwrap() {
                let (m, _) = MATRICES
                    .into_iter()
                    .find(|(_, s)| c["matrix"] == *s)
                    .unwrap();
                let (_, _, a) = vectors_pqz_pool_chain(set, m, &ask, &nk, &d).unwrap();
                assert_eq!(a, elem(&c["a"]));
                let (mut p, mut cm) = ([0u64; 8], [0u64; 8]);
                h::tcompress(set, m, 7, &dom(&r["pi"]), &a, &rho, &mut p).unwrap();
                let mut beta = [0u64; 8];
                beta[0] = num(&r["beta"]);
                h::tcompress(set, m, 11, &dom(&r["pi"]), &p, &beta, &mut cm).unwrap();
                assert_eq!(
                    (p, cm),
                    (elem(&c["p"]), elem(&c["commitment"])),
                    "{} commitment",
                    set.name()
                );
            }
            if r["owner"] == "other" {
                let k = Line::CreatorMemoKey {
                    chain_uid,
                    token,
                    id: MemoId::Deposit(salt),
                };
                let got = b(vectors_pqz_pool_derive(set, seed, &dep, &k).unwrap());
                assert_eq!(got, bytes(&r["creatorMemoKey"]));
            }
            let value = num(&r["value"]);
            let digits: Vec<u64> = (0..16).map(|i| (value >> (4 * i)) & 15).collect();
            let want: Vec<u64> = r["digits"].as_array().unwrap().iter().map(num).collect();
            assert_eq!(digits, want);
            if own {
                credit(set, r, &step1);
            }
            n += 1;
        }
        n
    }

    /// The credit at the build's own set: step1.json's bytes at the row's offset; `Enc` of the digits from the row's seed
    /// gives `u` and the sink leg's `v` byte for byte (PQP-0091's re-encryption).
    fn credit(set: PoolSet, r: &Value, step1: &Value) {
        use pqz_ffi::pqzl::{enc, keygen, N, PK_BYTES};
        let c = &r["credit"];
        let s1 = step1["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["class"] == c["step1"]["class"])
            .unwrap();
        let st = bytes(&s1["stmt"]);
        let (u, vt) = (bytes(&c["u"]), bytes(&c["vT"]));
        let off = num(&c["step1"]["offset"]) as usize;
        assert_eq!(
            &st[off..off + u.len() + vt.len()],
            &[u.clone(), vt.clone()].concat()[..]
        );
        let q = h::constants(set, PoolMatrix::Mds).q;
        let pk_pool: Vec<u8> = expand(&bytes(&r["sink"]["seed"]), N, q)
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        assert_eq!(
            Keccak256::digest(&pk_pool)[..],
            bytes(&r["sink"]["keyKeccak"])[..]
        );
        let pk_pool: [u8; PK_BYTES] = pk_pool.try_into().unwrap();
        let seed_enc = arr::<32>(&r["seedEnc"]);
        let seed = if c["step1"]["class"] == "R_TXS" {
            let leg = pqz_ffi::opening::leg_seed(&seed_enc, &arr(&r["sink"]["toUA"]), &pk_pool);
            assert_eq!(leg, arr::<32>(&r["seedLeg"]));
            leg
        } else {
            seed_enc
        };
        let keys: Vec<_> = r["keygen"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| keygen(&arr(k)).unwrap().pk.clone())
            .collect();
        let pks: Vec<&[u8; PK_BYTES]> = std::iter::once(&pk_pool)
            .chain(keys.iter().map(|k| &**k))
            .collect();
        let msgs: Vec<[u8; 16]> = r["values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| std::array::from_fn(|i| ((num(x) >> (4 * i)) & 15) as u8))
            .collect();
        let e = enc(&pks, &msgs, &seed).unwrap();
        assert_eq!(&e.u[..], &u[..], "{} credit u", set.name());
        assert_eq!(&e.vs[0][..], &vt[..], "{} credit v_t", set.name());
    }

    /// Each table line recomputed over each other branch differs from its row; over its own branch (the control) equals it.
    #[test]
    fn branch_of_every_row() {
        let seed = bip39();
        for set in PoolSet::ALL {
            for u in rows(set)["ua"].as_array().unwrap() {
                let ua = ua_of(u);
                for r in u["lines"].as_array().unwrap() {
                    let line = line_of(r, &ua);
                    let ver = r["inputs"].get("version").map_or(1, num);
                    let own = branch_of(r["branch"].as_str().unwrap(), ver);
                    let at = |b: Branch| {
                        let s = vectors_pqz_pool_branch(&seed, &ua, b).unwrap();
                        vectors_pqz_pool_at(set, &s, &line).unwrap()
                    };
                    assert_eq!(
                        at(own),
                        out_of(r),
                        "branch_of_every_row: control {}",
                        r["line"]
                    );
                    let others: Vec<Branch> =
                        [Branch::Pool, Branch::Fvk, Branch::Ivk, Branch::IvkV(ver)]
                            .into_iter()
                            .filter(|b| *b != own)
                            .collect();
                    assert!(others.len() >= 2);
                    for b in others {
                        assert_ne!(
                            at(b),
                            out_of(r),
                            "branch_of_every_row: {} over {b:?}",
                            r["line"]
                        );
                    }
                    // the API's own branch: the derivation from poolSeed is the control's
                    let got = vectors_pqz_pool_derive(set, &seed, &ua, &line).unwrap();
                    assert_eq!(
                        got,
                        out_of(r),
                        "branch_of_every_row: {} is not on {own:?}",
                        r["line"]
                    );
                }
            }
        }
    }

    /// P-26: a masked word equal to q is discarded, that word alone: the block's other words are kept, in order, then the
    /// next block's first. The row's blocks hit it at each set (its word masked is q: the positive control of the row).
    #[test]
    fn w_rejects_words_at_q() {
        for set in PoolSet::ALL {
            let q = h::constants(set, PoolMatrix::Mds).q;
            for r in rows(set)["sampler"].as_array().unwrap() {
                let blocks: Vec<[u8; 64]> =
                    r["blocks"].as_array().unwrap().iter().map(arr).collect();
                let mask = u64::MAX >> q.leading_zeros();
                assert_eq!(num(&r["logQ"]), u64::from(64 - q.leading_zeros()));
                let words = |b: &[u8; 64]| -> Vec<u64> {
                    b.chunks(8)
                        .map(|c| u64::from_be_bytes(c.try_into().unwrap()) & mask)
                        .collect()
                };
                let (b0, b1) = (words(&blocks[0]), words(&blocks[1]));
                let hit = num(&r["hit"]["word"]) as usize;
                assert_eq!(b0[hit], q, "the row hits q at {}", set.name());
                assert!(b0
                    .iter()
                    .chain(&b1)
                    .enumerate()
                    .all(|(i, &x)| i == hit || x < q));
                let mut want: Vec<u64> = b0
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != hit)
                    .map(|(_, &x)| x)
                    .collect();
                want.push(b1[0]);
                let got = vectors_pqz_pool_w_blocks(set, &blocks).unwrap();
                assert_eq!(got.to_vec(), want, "w_rejects_words_at_q: {}", set.name());
                assert_eq!(got, elem(&r["out"]));
                assert!(
                    vectors_pqz_pool_w_blocks(set, &blocks[..1]).is_err(),
                    "one block holds 7 words"
                );
            }
        }
    }

    /// Every output of UA 1, recomputed: `poolSeed`, every line, `d_k` and `a_k`, the KEM root and seeds.
    fn outputs(set: PoolSet, seed: &[u8; 64], u: &Value) -> Vec<Vec<u8>> {
        let ua = ua_of(u);
        let wal = wallet();
        let mut out = vec![vectors_pqz_pool_seed(seed, &ua).unwrap().to_vec()];
        let ser = |o: Out| match o {
            Out::W(w) => w.iter().flat_map(|x| x.to_be_bytes()).collect(),
            Out::Bytes(b) => b,
        };
        for r in u["lines"].as_array().unwrap() {
            out.push(ser(vectors_pqz_pool_derive(
                set,
                seed,
                &ua,
                &line_of(r, &ua),
            )
            .unwrap()));
        }
        let ask = w(vectors_pqz_pool_derive(set, seed, &ua, &Line::Ask).unwrap());
        let nk = w(vectors_pqz_pool_derive(set, seed, &ua, &Line::Nk).unwrap());
        for ver in u["addresses"]["versions"].as_array().unwrap() {
            for k in 1..=2 {
                let d = w(vectors_pqz_pool_derive(
                    set,
                    seed,
                    &ua,
                    &Line::Dk {
                        version: num(&ver["version"]),
                        k,
                    },
                )
                .unwrap());
                for (m, _) in MATRICES {
                    let (ak, o, a) = vectors_pqz_pool_chain(set, m, &ask, &nk, &d).unwrap();
                    out.extend([ak, o, a].map(|x| ser(Out::W(x))));
                }
            }
        }
        out.push(wal.vectors_payment_kem_root(ua, 2).unwrap().to_vec());
        for kv in u["kem"]["versions"].as_array().unwrap() {
            let k = wal.payment_kem_key(ua, 2, num(&kv["version"])).unwrap();
            out.push(k.vectors_seed().unwrap().to_vec());
        }
        out
    }

    /// Two UAs of one mnemonic share no derived value (ZAP-0053's rule: `ua` in `poolSeed`'s info).
    #[test]
    fn two_uas_share_nothing() {
        let seed = bip39();
        for set in PoolSet::ALL {
            let v = rows(set);
            let uas = v["ua"].as_array().unwrap();
            assert_eq!(uas.len(), 2);
            let (a, b) = (outputs(set, &seed, &uas[0]), outputs(set, &seed, &uas[1]));
            for x in &a {
                assert!(
                    !b.contains(x),
                    "two_uas_share_nothing: a value of UA 1 is UA 2's ({})",
                    set.name()
                );
            }
            // the rows: no output string of UA 1 is one of UA 2's
            let strs = |u: &Value| -> Vec<String> {
                u["lines"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r["out"].to_string())
                    .collect()
            };
            let (sa, sb) = (strs(&uas[0]), strs(&uas[1]));
            assert!(sa.iter().all(|x| !sb.contains(x)));
        }
    }

    /// One `k` under two payment KEM versions gives two addresses (`d_k` from `ivkSeed_v`), and `k = 1, 2` two more;
    /// each equals its row.
    #[test]
    fn one_k_two_versions_two_addresses() {
        let seed = bip39();
        for set in PoolSet::ALL {
            for u in rows(set)["ua"].as_array().unwrap() {
                let ua = ua_of(u);
                let ask = w(vectors_pqz_pool_derive(set, &seed, &ua, &Line::Ask).unwrap());
                let nk = w(vectors_pqz_pool_derive(set, &seed, &ua, &Line::Nk).unwrap());
                let vers = u["addresses"]["versions"].as_array().unwrap();
                assert_eq!(vers.len(), 2);
                for (mi, (m, _)) in MATRICES.into_iter().enumerate() {
                    let addr = |vi: usize, k: u32| {
                        let version = num(&vers[vi]["version"]);
                        let d =
                            w(
                                vectors_pqz_pool_derive(set, &seed, &ua, &Line::Dk { version, k })
                                    .unwrap(),
                            );
                        vectors_pqz_pool_chain(set, m, &ask, &nk, &d).unwrap().2
                    };
                    assert_ne!(
                        addr(0, 1),
                        addr(1, 1),
                        "one_k_two_versions_two_addresses: {} k = 1",
                        set.name()
                    );
                    assert_ne!(
                        addr(0, 1),
                        addr(0, 2),
                        "one_k_two_versions_two_addresses: {} k = 1, 2",
                        set.name()
                    );
                    let inst = &u["addresses"]["instances"][mi];
                    for vi in 0..2 {
                        for k in 1..=2u32 {
                            assert_eq!(addr(vi, k), elem(&inst["a"][vi]["a"][k as usize - 1]));
                        }
                    }
                }
            }
        }
    }

    /// The chain from notes.json's test secrets gives its `ak`, `o`, `a_k` (PQP-0011's key chain, both matrices).
    #[test]
    fn chain_matches_notes() {
        for set in PoolSet::ALL {
            assert_eq!(chain_notes(set, &rows(set)), 2);
        }
    }

    /// PQP-0090's widths: `nf` as 8 × `u64be` (64 B), `salt` 16 B, `token` 20 B. The change `ρ′` over `fvkSeed` from an
    /// `info` built at the stated widths equals the row (the control); `token` left-padded to 32 B, `nf` as 8 × 32-byte
    /// words and `salt` padded to 32 B each differ.
    #[test]
    fn widths_as_stated() {
        let seed = bip39();
        for set in PoolSet::ALL {
            let u = &rows(set)["ua"][0];
            let ua = ua_of(u);
            let r = u["lines"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["line"] == "rhoChange")
                .unwrap();
            let x = &r["inputs"];
            let (chain_uid, token, salt) =
                (bytes(&x["chainUid"]), bytes(&x["token"]), bytes(&x["salt"]));
            assert_eq!((chain_uid.len(), token.len(), salt.len()), (32, 20, 16));
            let nf = elem(&x["nf"]);
            let fvk = vectors_pqz_pool_branch(&seed, &ua, Branch::Fvk).unwrap();
            let info = |tok: &[u8], nfb: &[u8], s: &[u8]| {
                [
                    b"SCAAS-PQZ-POOL-CHANGE-V1".as_slice(),
                    &chain_uid,
                    tok,
                    nfb,
                    s,
                ]
                .concat()
            };
            let nf64: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
            assert_eq!(nf64.len(), 64);
            let at = |i: Vec<u8>| vectors_pqz_pool_raw(set, &fvk, &i, None).unwrap();
            assert_eq!(
                at(info(&token, &nf64, &salt)),
                out_of(r),
                "widths_as_stated: control"
            );
            let tok32 = [vec![0u8; 12], token.clone()].concat();
            assert_ne!(
                at(info(&tok32, &nf64, &salt)),
                out_of(r),
                "widths_as_stated: token padded to 32 B"
            );
            let nf256: Vec<u8> = nf
                .iter()
                .flat_map(|w| [[0u8; 24].as_slice(), &w.to_be_bytes()].concat())
                .collect();
            assert_ne!(
                at(info(&token, &nf256, &salt)),
                out_of(r),
                "widths_as_stated: nf as 32-byte words"
            );
            let salt32 = [vec![0u8; 16], salt.clone()].concat();
            assert_ne!(
                at(info(&token, &nf64, &salt32)),
                out_of(r),
                "widths_as_stated: salt padded to 32 B"
            );
            // the typed line builds the stated widths
            let line = line_of(r, &ua);
            assert_eq!(vectors_pqz_pool_at(set, &fvk, &line).unwrap(), out_of(r));
        }
    }
}
