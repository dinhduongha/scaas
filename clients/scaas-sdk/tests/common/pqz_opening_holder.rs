// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The holder of a token with the sealed opening, over the suite's own token; its credits are laid with `scaas-ua`'s test-only
//! encryptions (feature `test-hooks`).
use super::*;

/// The code of the blob of a payment of `amount` from `from` at `counter` to `to`, encrypted and sealed to `(pk, kem)`.
fn opening_blob(
    amount: u64,
    (from, counter): (&W, u64),
    to: &W,
    (pk, kem): (&[u8], &[u8]),
) -> Vec<u8> {
    use scaas_ua::facade::pqz_ffi::{opening as op, pqzl::keygen};
    let key: Box<[u8; scaas_ua::facade::pqz_ffi::stmt::PK_BYTES]> =
        pk.to_vec().into_boxed_slice().try_into().unwrap();
    let theirs = keygen(&[0x46; 32]).unwrap();
    let digits = std::array::from_fn(|i| ((amount >> (4 * i)) & 15) as u8);
    let s = op::enc_split(&theirs.pk, [2; 16], to, &key, digits, None, &[0x77; 32]);
    let s = s.unwrap().unwrap();
    let (u, v) = (op::pack(&s.leg.u[..]), op::pack(&s.leg.vs[0]));
    let credit = op::Credit {
        chain_uid: &unhex(&uid()).try_into().unwrap(),
        token: &a20(TOKEN),
        u: &s.leg.u,
        to: op::Party {
            ua: to,
            key_version: 0,
            pk: &key,
            kem_pk: kem,
            v: &s.leg.vs[0],
            opening: &[],
        },
        auditor: None,
    };
    let sealed = op::seal(op::Role::Recipient, &credit, &credit.to, &s.seed_leg).unwrap();
    [
        &[0u8][..],
        &[0x5a; 16],
        &u,
        &v,
        to,
        // the sender's own part, which its receiver reads no byte of
        &u,
        &v,
        &sealed,
        &[0x0e; 32],
        &be(0)[24..],
        from,
        &counter.to_be_bytes(),
        &[1, 1],
    ]
    .concat()
}

/// The holders of index 0 and 1 on a token with the opening, its key the token's own or the shared one.
struct Opened {
    s: Arc<Sdk>,
    seed: String,
    c: Fake,
    a: W,
    b: W,
    store: Arc<MemoryStore>,
}

impl Opened {
    /// The pending slot `index` of the second holder holds `word`, the last one there.
    fn pend(&self, index: u64, word: &W) {
        let base = map(&be(0), &map(&self.b, &add(&root(), 8)));
        put(&self.c, TOKEN, &map(&be(index), &add(&base, 4)), word);
        put(&self.c, TOKEN, &base, &be(index + 1));
    }
    /// A payment of `amount` from the first holder as its `index`th credit, `good` or sealed to another key than the holder's.
    fn pays(&self, own: bool, index: u64, amount: u64, good: bool) {
        let words = scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "").unwrap();
        let k = opening_key(&words, 1 + 2 * u32::from(!good), own);
        let mine = opening_key(&words, 1, own);
        let code = opening_blob(
            amount,
            (&self.a, index),
            &self.b,
            (&mine.pk(), &k.open_kem_pk()),
        );
        let at = [0xc0 + index as u8; 20];
        let pkp = scaas_ua::facade::pqz_pack::PKP as u16;
        let mut word = [0u8; 32];
        word[..20].copy_from_slice(&at);
        word[20..22].copy_from_slice(&16u16.to_be_bytes());
        word[22..24].copy_from_slice(&(16 + pkp).to_be_bytes());
        word[31] = 1;
        self.c.lock().unwrap().code.insert(hx(&at), hx(&code));
        self.pend(index, &word);
    }
    async fn balance(&self) -> Result<(String, u64), &'static str> {
        let r = self
            .s
            .confidential()
            .pqz_balance(req(&self.seed, 1, 0))
            .await;
        r.map(|b| (b.amount, b.p)).map_err(|e| e.code())
    }
}

/// [`debit_setup`] of such a token: the second holder has a shield of 100 and a payment of 57 pending, no debit yet.
async fn opened(own: bool) -> Opened {
    opened_over(own, debit_chain(true, None).await).await
}

async fn opened_over(own: bool, (c, pr): (Fake, ChainProfile)) -> Opened {
    let (s, seed, c, a, b, store) = debit_on(c, pr, true).await;
    opening_token(&c, own);
    let words = scaas_ua::wallet::Wallet::from_mnemonic(PQ_KAT, "").unwrap();
    for (i, ua) in [a, b].iter().enumerate() {
        let k = opening_key(&words, i as u32, own);
        opening_record(&c, own, ua, (&k.pk(), &k.open_kem_pk()), 0x90 + 2 * i as u8);
    }
    one_shield(&c, &b, 100);
    let o = Opened {
        s,
        seed,
        c,
        a,
        b,
        store,
    };
    o.pays(own, 1, 57, true);
    o
}

/// CTR-PQZ-0037, CTR-PQZ-0040, PQP-0142: on a token with the opening, of its own key and of the shared one, the holder reads its balance and pays,
/// burns and refreshes under the key of that scope: the split relation, the payee's sealed opening and the payer's own part in the
/// job, a proof that verifies, the holder's signature. No payment to several (CTR-PQZ-0037), told before a word of the account is read.
#[tokio::test(flavor = "multi_thread")]
async fn an_opening_tokens_holder_reads_and_debits() {
    use scaas_sdk::confidential::PqzUnshield;
    use scaas_ua::facade::pqz_ffi::{pqzl::verify_fast, stmt};
    for own in [false, true] {
        let o = opened(own).await;
        assert_eq!(o.balance().await, Ok(("157".into(), 2)), "own {own}");
        let over = code(debit(&o.s, &o.seed, &o.a, 1, "158").await);
        assert_eq!(over, "Argument", "over the balance");
        let burn = |amount: &str, to: [u8; 32]| PqzUnshield {
            accept_token_key_exposure: None,
            signer: signer(&o.seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            recipient: hx(&to),
            amount: amount.into(),
            valid_until_block: 1000,
            envelope: env(),
        };
        let mut to = [0u8; 32];
        to[31] = 7;
        for n in 0..3u8 {
            let cf = o.s.confidential();
            let p = match n {
                0 => debit(&o.s, &o.seed, &o.a, 1, "100").await,
                1 => cf.prepare_pqz_unshield(burn("7", to)).await,
                _ => cf.prepare_pqz_unshield(burn("0", [0; 32])).await,
            };
            let p = p.unwrap_or_else(|e| panic!("own {own}, {n}: {e:?}"));
            assert!(p.review().iter().all(|f| f.name != "exposure.tokenKey"));
            let (m, d) = auth_of(&p);
            o.c.lock().unwrap().verdict_bodies.clear();
            let (_, op) = relay(&o.s, &o.c, &o.store, p).await;
            pqz_auth_ok(&op, &d);
            assert_eq!(m["psid"], hx(&stmt::PQZL_SPLIT_ID), "own {own}, {n}");
            let asked = o.c.lock().unwrap().verdict_bodies.last().cloned().unwrap();
            let asked: Value = serde_json::from_str(&asked).unwrap();
            let of = |k: &str| unhex(asked[k].as_str().unwrap());
            let id = [1, 2, 2][usize::from(n)];
            assert!(
                verify_fast(id, &of("statement"), &of("proof")).unwrap(),
                "own {own}, {n}"
            );
            let a = &op["args"]["args"];
            let len = |x: &Value| unhex(x.as_str().unwrap()).len();
            if n == 0 {
                assert_eq!(len(&a["uFrom"]), stmt::PK_BYTES);
                assert!(
                    len(&a["openingTo"]["mlkemCt"]) > 1000,
                    "the payee's opening"
                );
                assert_eq!(len(&a["openingAuditor"]["mlkemCt"]), 0, "no auditor here");
            }
        }
        o.c.lock().unwrap().requests.clear();
        let several = scaas_sdk::confidential::PqzTransferMulti {
            signer: signer(&o.seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            legs: vec![scaas_sdk::confidential::PqzLeg {
                to_ua: hx(&o.a),
                amount: "1".into(),
            }],
            decoys: 0,
            decoy_fee: "0".into(),
            valid_until_block: 1000,
            envelope: env(),
            rebuilds: None,
            accept_token_key_exposure: None,
            second_auditor: None,
        };
        let several = o.s.confidential().prepare_pqz_transfer_multi(several).await;
        assert_eq!(code(several), "PqzOpeningUnsupported");
        let account = map(&be(0), &map(&o.b, &add(&root(), 8)));
        let asked = o.c.lock().unwrap().requests.clone();
        assert!(
            !asked.iter().any(|r| r.contains(&hx(&account)[2..])),
            "its account"
        );
    }
}

/// CLI-SDK-0009: a debit of a token with the opening has rows of its own. Where the chain has those of a token without one alone there is no
/// figure, neither for a transfer nor for a burn, and no transaction of the holder's own is quoted; it is prepared all the same. Control: its own row.
#[tokio::test(flavor = "multi_thread")]
async fn an_opening_debit_is_priced_by_its_own_row() {
    use scaas_sdk::confidential::PqzUnshield;
    for (has, want) in [(false, "GasUnquoted"), (true, "Ok")] {
        let (c, mut pr) = debit_chain(true, None).await;
        if has {
            let of = |b: &&mut scaas_sdk::GasBase| b.variant.as_deref() == Some("path=offchain");
            for b in pr.gas.base.iter_mut().filter(of) {
                b.variant = Some("path=offchain,opening=1".into());
            }
        }
        let o = opened_over(false, (c, pr)).await;
        let burn = PqzUnshield {
            accept_token_key_exposure: None,
            signer: signer(&o.seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            key_version: 0,
            recipient: hx(&{
                let mut to = [0u8; 32];
                to[31] = 7;
                to
            }),
            amount: "7".into(),
            valid_until_block: 1000,
            envelope: env(),
        };
        let all = [
            debit(&o.s, &o.seed, &o.a, 1, "100").await,
            o.s.confidential().prepare_pqz_unshield(burn).await,
        ];
        for p in all {
            let p = p.unwrap();
            let payer = KeyRef::Native {
                seed: o.seed.clone(),
                network: "evm".into(),
                index: 0,
            };
            let own = scaas_sdk::op::SubmitPath::SelfRelay { payer };
            let q = o.s.op().quote(p.clone(), own).await;
            assert_eq!(code(q), want, "{}", p.entry());
        }
    }
}

/// The rows of the SDK's reference table a debit here reads, as the chain's own.
fn compiled_rows() -> scaas_sdk::GasRows {
    let mut g = scaas_sdk::GasRows::default();
    for f in ["PqzToken", "Transaction", "UARegistry"] {
        let p = format!("{}/gas/reference/{f}.json", env!("CARGO_MANIFEST_DIR"));
        let of: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        let rows = |k: &str| of.get(k).cloned().unwrap_or(serde_json::json!([]));
        let t = serde_json::json!({"format": "scaas.gas-table", "v": 2, "name": f, "family": "evm",
            "base": rows("base"), "verify": rows("verify")});
        let rows = scaas_sdk::GasTable::parse(&t.to_string()).unwrap().rows;
        g.base.extend(rows.base);
        g.verify.extend(rows.verify);
    }
    g
}

/// The review of the gas rows, P2-1: over the measured rows a transfer on an `OFFCHAIN` token takes the row of its token, with the sealed
/// opening or without, inline and compact: in its quote, and in its fit, where a block with room for the one alone refuses the other. Without
/// its own row it has no figure, though the other's is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_transfers_measured_row_is_its_tokens() {
    for opening in [false, true] {
        let variant = match opening {
            true => "path=offchain,opening=1",
            false => "path=offchain",
        };
        for (op, entry) in [
            (1, "mtxConfidentialTransferSingle"),
            (11, "mtxConfidentialTransferSingleCompact"),
        ] {
            let own = |b: &scaas_sdk::GasBase| {
                b.entry == entry && b.kind == "pqz" && b.variant.as_deref() == Some(variant)
            };
            let all = compiled_rows();
            let mine = all.base.iter().filter(|b| own(b)).map(|b| b.gas);
            let row = mine.min().unwrap();
            for (has, block, want) in [
                (true, 200_000_000, "Ok"),
                (false, 200_000_000, "GasUnquoted"),
                (
                    true,
                    40_000_000,
                    if opening { "GasAboveTxCap" } else { "Ok" },
                ),
            ] {
                let (c, mut pr) = debit_chain(true, None).await;
                c.lock().unwrap().block_gas_limit = block;
                pr.gas = compiled_rows();
                pr.gas.base.retain(|b| has || !own(b));
                let (s, seed, to) = match opening {
                    true => {
                        let o = opened_over(false, (c, pr)).await;
                        (o.s, o.seed, o.a)
                    }
                    false => {
                        let (s, seed, _, a, _, _) = debit_on(c, pr, true).await;
                        (s, seed, a)
                    }
                };
                let what = format!("{entry} {variant}, its row {has}, block {block}");
                let p = match debit(&s, &seed, &to, op, "100").await {
                    Ok(p) => p,
                    Err(e) => {
                        assert_eq!(e.code(), want, "{what}");
                        continue;
                    }
                };
                let payer = KeyRef::Native {
                    seed: seed.clone(),
                    network: "evm".into(),
                    index: 0,
                };
                let path = scaas_sdk::op::SubmitPath::SelfRelay { payer };
                let q = s.op().quote(p, path).await;
                if let Ok(q) = &q {
                    let g = q.gas.unwrap();
                    // the margin is half of the whole, the calldata and the two checks are under 15 M
                    let fits = g >= row * 3 / 2 && g < (row + 15_000_000) * 3 / 2;
                    assert!(fits, "{what}: {g} by {row}");
                }
                assert_eq!(code(q), want, "{what}");
            }
        }
    }
}

/// ARCH-POS-0013, K3-0007, CTR-PQZ-0041: a credit that fails the holder's check ends the sum before it and is listed as not opened; a debit takes what
/// stands before it. The holder's roll-over marks it for good, named in the review, only where a strict majority of three nodes said
/// what it is; the signed counters are the account's. A row in flight stops holding a debit once `rollSeq` moved.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_credit_ends_the_sum_until_the_holder_marks_it() {
    use scaas_sdk::confidential::PqzOwnerRollOver;
    for own in [false, true] {
        let (c, mut pr) = debit_chain(true, None).await;
        let one = pr.rpc.clone();
        let mut more = one.clone();
        for _ in 0..2 {
            more.push(endpoint(&serve(c.clone()).await));
        }
        pr.rpc = more;
        let o = opened_over(own, (c, pr)).await;
        o.pays(own, 2, 40, false);
        o.pays(own, 3, 30, true);
        assert_eq!(o.balance().await, Ok(("157".into(), 2)), "own {own}");
        assert_eq!(code(debit(&o.s, &o.seed, &o.a, 1, "157").await), "Ok");
        assert_eq!(code(debit(&o.s, &o.seed, &o.a, 1, "158").await), "Argument");
        let list = PqzReceivedRequest {
            signer: signer(&o.seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            key_version: 0,
            handled: 0,
            payers: 0,
            accept_token_key_exposure: None,
        };
        let list = o.s.confidential().pqz_received(list).await.unwrap();
        let of = |x: &scaas_sdk::confidential::PqzReceived| (x.amount.clone(), x.unread);
        let some = |n: &str| (Some(n.to_owned()), None);
        let failed = (None, Some(PqzUnread::NotOpened));
        let got: Vec<_> = list.credits.iter().map(of).collect();
        assert_eq!(got, [some("100"), some("57"), failed, some("30")]);

        let roll = |n: u64| PqzOwnerRollOver {
            signer: signer(&o.seed, 1),
            chain: "local".into(),
            token: TOKEN.into(),
            key_version: 0,
            n,
            valid_until_block: 1000,
        };
        let cf = o.s.confidential();
        assert_eq!(
            code(cf.prepare_pqz_owner_roll_over(roll(5)).await),
            "Argument"
        );
        let p = cf.prepare_pqz_owner_roll_over(roll(2)).await.unwrap();
        assert_eq!(p.entry(), "mtxRollOverSigned");
        let said = |k: &str| {
            p.review()
                .iter()
                .find(|f| f.name == k)
                .unwrap()
                .value
                .clone()
        };
        assert!(
            said("marked").starts_with("2 (each fails"),
            "{}",
            said("marked")
        );
        let of = ["rollSeq", "rolled", "n"].map(said);
        assert_eq!(of, ["0", "0", "2"]);
    }
    // one node: nothing is marked on its word
    let o = opened(false).await;
    o.pays(false, 2, 40, false);
    let roll = |n: u64| PqzOwnerRollOver {
        signer: signer(&o.seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        key_version: 0,
        n,
        valid_until_block: 1000,
    };
    let cf = o.s.confidential();
    let got = code(cf.prepare_pqz_owner_roll_over(roll(1)).await);
    assert_eq!(got, "PolicyRefused");
    one_shield(&o.c, &o.b, 100);
    let got = code(cf.prepare_pqz_owner_roll_over(roll(0)).await);
    assert_eq!(got, "Argument", "nothing to roll or mark");
    let p = cf.prepare_pqz_owner_roll_over(roll(1)).await.unwrap();
    // in flight it holds the account; past its counter it does not
    let path = scaas_sdk::op::SubmitPath::Gateway;
    let q = o.s.op().quote(p.clone(), path).await.unwrap();
    o.s.op().submit(p, q).await.unwrap();
    let other = PqzOwnerRollOver {
        valid_until_block: 999,
        ..roll(1)
    };
    let held = async || code(cf.prepare_pqz_owner_roll_over(other.clone()).await);
    assert_eq!(held().await, "LaneCommitted");
    let again = code(cf.prepare_pqz_owner_roll_over(roll(1)).await);
    assert_eq!(again, "Ok", "its own retry, the same message");
    let base = map(&be(0), &map(&o.b, &add(&root(), 8)));
    let mut counters = [0u8; 32];
    counters[23] = 1;
    put(&o.c, TOKEN, &add(&base, 2), &counters);
    assert_eq!(held().await, "Ok");
}

/// CTR-PQZ-0037, CTR-PQZ-0038: the split relation goes with the opening and with nothing else. A token without it that names that relation, and
/// one with it that names the plain one, are none of the factory's: nothing is proven for either.
#[tokio::test(flavor = "multi_thread")]
async fn the_relation_goes_with_the_opening() {
    let (s, seed, c, a, _, _) = debit_setup(false).await;
    let split = scaas_ua::facade::pqz::PQZL_SPLIT_ID;
    let plain = w(&row("A v1")["request"]["psid"]);
    let both = |s: Arc<Sdk>, seed: String| async move {
        let debit = code(debit(&s, &seed, &a, 1, "100").await);
        (
            debit,
            code(s.confidential().pqz_balance(req(&seed, 1, 0)).await),
        )
    };
    let no = ("PqzSetMismatch", "PqzSetMismatch");
    put(&c, TOKEN, &add(&root(), 2), &split);
    assert_eq!(both(s.clone(), seed.clone()).await, no, "no opening");
    for own in [false, true] {
        let o = opened(own).await;
        assert_eq!(both(o.s.clone(), o.seed.clone()).await, ("Ok", "Ok"));
        put(&o.c, TOKEN, &add(&root(), 2), &plain);
        assert_eq!(both(o.s.clone(), o.seed.clone()).await, no, "own {own}");
    }
}
