// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! CLI-SDK-0009's Change of 2026-12-27: the two figures a quote holds to the two caps and the gas limit it asks, through `quote`,
//! `submit` and the signed re-quote. The sides themselves are `gas.rs`'s tests, the landing `tests/pqz_pool_landing.rs`'s.
use super::*;

const REGULAR_CAP: u64 = 1 << 24;

/// Every entry's row of `regular` and `state` gas, and the transaction's two rows as the reference table has them.
fn rows(regular: u64, state: u64) -> crate::GasRows {
    let mut r = gas_rows(regular + state);
    for b in r.base.iter_mut().filter(|b| b.entry != gas::TX_ENTRY) {
        b.regular = Some(regular);
    }
    let mut standard = gas::tx_row();
    standard.entry = gas::TX_STANDARD.into();
    standard.per_byte.as_mut().unwrap().gas = 16;
    r.base.push(standard);
    r
}

async fn at(
    (regular, state): (u64, u64),
    edit: impl FnOnce(&mut ChainProfile, &mut Limits),
) -> (T, Arc<Prepared>, SubmitPath) {
    let t = setup(0, |p, l| {
        p.gas = rows(regular, state);
        l.max_cost = "1000000000000000000000".into();
        edit(p, l);
    })
    .await;
    let p = prepare(&t, cancel(&t, "token", TOKEN, "5", "0")).await;
    let path = SubmitPath::SelfRelay { payer: payer(&t) };
    (t, p, path)
}

fn unsigned_len(p: &Prepared) -> u64 {
    submit::unsigned(p).unwrap().calldata.len() as u64
}

/// The chain's own count: `(regular, whole)` of `n` calldata bytes with the execution's `(regular, state)`.
fn chain_count(n: u64, (regular, state): (u64, u64)) -> (u64, u64) {
    let r = 21_000 + (64 * n).max(16 * n + regular);
    (r, r + state)
}

/// Nothing signed, written or sent, and the payer's next nonce where it was.
async fn untouched(t: &T, p: &Arc<Prepared>) {
    assert_eq!(signs(t), 0, "nothing signed");
    assert!(state::rows(&t.sdk).await.unwrap().is_empty());
    let c = t.chain.lock().unwrap();
    assert!(c.sent.is_empty(), "nothing sent");
    drop(c);
    assert!(
        t.sdk.sent_nonces.lock().unwrap().is_empty(),
        "the payer's nonce"
    );
    Op::known(&t.sdk, p).expect("still submittable");
}

/// Tests 3, 7 and 8: each figure at its cap quotes and lands, one gas under it is `GasAboveTxCap`; the limit is at or above the whole
/// figure and at most the total cap.
#[tokio::test(flavor = "multi_thread")]
async fn a_figure_at_its_cap_lands_and_one_above_is_refused() {
    for execution in [(1_000, 700_000), (3_000_000, 5_000_000)] {
        let (_t, p, _) = at(execution, |_, _| {}).await;
        // the tests' signer adds 128 bytes, which its row does not count: the cap at the signed figure
        let n = unsigned_len(&p);
        let (regular, whole) = chain_count(n + 128, execution);
        type Edit = fn(&mut ChainProfile, &mut Limits, u64);
        let caps: [(&str, u64, Edit); 3] = [
            ("tx_gas_cap", regular, |p, _, c| p.tx_gas_cap = Some(c)),
            ("max_regular_gas", regular, |_, l, c| {
                l.max_regular_gas = Some(c)
            }),
            ("max_gas", whole, |_, l, c| l.max_gas = Some(c)),
        ];
        for (name, cap, edit) in caps {
            let (t, p, path) = at(execution, |p, l| edit(p, l, cap)).await;
            let q = t.sdk.op().quote(p.clone(), path).await.expect(name);
            assert_eq!(q.regular_gas, chain_count(n, execution).0);
            let total = t.sdk.limits.max_gas.unwrap_or(30_000_000);
            assert!(q.gas_limit >= chain_count(n, execution).1 && q.gas_limit <= total);
            let op = t.sdk.op().submit(p, q).await.expect(name);
            let row = state::row(&t.sdk, &op).await.unwrap();
            assert!(row.gas_limit.unwrap() >= whole && row.gas_limit.unwrap() <= total);
            sent_txs(&t, 1).await;
        }
        let (quoted, whole) = chain_count(n, execution);
        let caps = caps.map(|(name, _, edit)| (name, edit));
        for ((name, edit), cap) in caps.into_iter().zip([quoted, quoted, whole]) {
            let (t, p, path) = at(execution, |p, l| edit(p, l, cap - 1)).await;
            let got = code(t.sdk.op().quote(p.clone(), path).await);
            assert_eq!(got, "GasAboveTxCap", "{name}");
            untouched(&t, &p).await;
            let (t, p, path) = at(execution, |p, l| edit(p, l, cap)).await;
            t.sdk.op().quote(p, path).await.expect("the control");
        }
        // the block's
        let (t, p, path) = at(execution, |_, _| {}).await;
        for (block, want) in [(whole - 1, "GasAboveTxCap"), (whole, "Ok")] {
            t.chain.lock().unwrap().block_gas_limit = block;
            let got = code(t.sdk.op().quote(p.clone(), path.clone()).await);
            assert_eq!(got, want, "a block of {block}");
        }
        untouched(&t, &p).await;
    }
}

/// Test 4: a signature longer than the quote counted, enough to lift the larger side over the cap, is `GasAboveTxCap` with nothing
/// written; at the cap it is sent. The floor's byte costs 64 where the floor is the larger side, the standard side's 16.
#[tokio::test(flavor = "multi_thread")]
async fn a_longer_signature_over_the_cap_is_refused_before_it_is_written() {
    for (execution, grown) in [
        ((1_000, 700_000), 64 * 128),
        ((3_000_000, 700_000), 16 * 128),
    ] {
        for (under, want) in [(1, "GasAboveTxCap"), (0, "Ok")] {
            let (_t, p, _) = at(execution, |_, _| {}).await;
            let quoted = chain_count(unsigned_len(&p), execution).0;
            let cap = quoted + grown - under;
            let (t, p, path) = at(execution, |p, _| p.tx_gas_cap = Some(cap)).await;
            let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
            assert_eq!(q.regular_gas, quoted);
            let got = t.sdk.op().submit(p.clone(), q).await;
            assert_eq!(code(got), want, "{execution:?}");
            if want == "Ok" {
                sent_txs(&t, 1).await;
                continue;
            }
            assert!(state::rows(&t.sdk).await.unwrap().is_empty());
            assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing sent");
            Op::known(&t.sdk, &p).expect("put back");
        }
    }
}

/// Test 5: an app's figure has no split: with its calldata at the floor beside it, it is held whole to the regular cap, without its
/// half; and a signed re-quote reads its true figure from `gas`, not from the limit the total cap cut.
#[tokio::test(flavor = "multi_thread")]
async fn an_apps_figure_is_held_whole() {
    const APP: u64 = 9_000_001;
    let app = |cap: u64, total: u64| async move {
        at((0, 0), |p, l| {
            p.gas = gas::with_tx(crate::GasRows::default());
            p.tx_gas_cap = Some(cap);
            l.max_gas = Some(total);
        })
        .await
    };
    let (_t, p, _) = app(REGULAR_CAP, 1 << 26).await;
    let whole = APP + 21_000 + 64 * unsigned_len(&p);
    for (cap, total, want) in [
        (whole - 1, 1 << 26, "GasAboveTxCap"),
        (REGULAR_CAP, whole - 1, "GasAboveTxCap"),
        (whole, whole, "Ok"),
    ] {
        let (t, p, path) = app(cap, total).await;
        let got = t.sdk.op().quote_with_gas(p.clone(), path, APP).await;
        assert_eq!(got.as_ref().map_or_else(|e| e.code(), |_| "Ok"), want);
        untouched(&t, &p).await;
        if let Ok(q) = got {
            assert_eq!((q.regular_gas, q.gas_limit), (whole, whole), "cut");
            assert_eq!(q.gas, Some(gas::with_margin(whole)), "uncut");
        }
    }
    let grown = whole + 64 * 128;
    let (t, p, path) = app(REGULAR_CAP, grown + 5).await;
    let op = t.sdk.op();
    let q = op.quote_with_gas(p.clone(), path, APP).await.unwrap();
    assert_eq!(q.gas_limit, grown + 5, "cut by the total cap");
    let n = usize::try_from(unsigned_len(&p)).unwrap();
    let signed = signed_as(&t, &q, n, n + 128).await.unwrap();
    assert_eq!(signed.regular_gas, grown);
    assert_eq!(signed.gas, Some(gas::with_margin(grown)));
    assert_eq!(signed.gas_limit, grown + 5);
}

/// `signed_quote` of `q` whose unsigned calldata was `unsigned` bytes, sent as `signed` bytes, with no figure of the row's own.
async fn signed_as(
    t: &T,
    q: &SubmitQuote,
    unsigned: usize,
    signed: usize,
) -> Result<SubmitQuote, SdkError> {
    let to = alloy::primitives::Address::ZERO;
    let data = vec![1; signed];
    super::super::quote::signed_quote(
        &t.sdk,
        "local",
        (0x0101, None, super::super::gas::Check::None),
        &[],
        unsigned,
        q,
        to,
        &data,
        None,
    )
    .await
}

/// A figure asked as it is, an estimate's or one that names no source, has no half to take off: it is held whole to the total cap.
#[tokio::test(flavor = "multi_thread")]
async fn a_figure_without_a_half_is_held_whole() {
    const ASKED: u64 = 3_000_000;
    let (t, p, path) = at((90_000, 60_000), |_, _| {}).await;
    let n = usize::try_from(unsigned_len(&p)).unwrap();
    let quoted = t.sdk.op().quote(p, path).await.unwrap();
    let estimate = gas::GasSources::both(gas::GasFrom::Estimate);
    let half = quoted.gas_from.clone();
    for (from, held) in [
        (Some(estimate), ASKED),
        (None, ASKED),
        // the control: a row's figure was asked with its half
        (half, ASKED / 3 * 2),
    ] {
        let mut q = quoted.clone();
        (q.gas, q.gas_limit, q.regular_gas) = (Some(ASKED), ASKED, 100_000);
        q.gas_from = from;
        for (block, want) in [(held, "Ok"), (held - 1, "GasAboveTxCap")] {
            t.chain.lock().unwrap().block_gas_limit = block;
            let got = code(signed_as(&t, &q, n, n).await);
            assert_eq!(got, want, "{:?} on a block of {block}", q.gas_from);
        }
    }
}

/// Test 6: a total cap between the whole figure and the figure with its half refuses nothing: the limit is the cap, the maximum cost of
/// that limit, and the transaction is sent with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_limit_over_the_total_cap_is_cut_to_it() {
    let execution = (3_000_000, 9_000_000);
    let (t, p, path) = at(execution, |_, _| {}).await;
    let whole = chain_count(unsigned_len(&p), execution).1;
    let block = whole + whole / 4;
    t.chain.lock().unwrap().block_gas_limit = block;
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    assert_eq!(q.gas_limit, block);
    assert_eq!(q.gas, Some(gas::with_margin(whole)), "the figure uncut");
    let fee: u128 = q.max_fee_per_gas.parse().unwrap();
    assert_eq!(q.max_cost, (u128::from(block) * fee).to_string());
    let op = t.sdk.op().submit(p, q).await.unwrap();
    let row = state::row(&t.sdk, &op).await.unwrap();
    assert_eq!(row.gas_limit, Some(block));
    sent_txs(&t, 1).await;

    // the record's hidden ragequit by its figures (its regular 14,158,744, its state 21,459,780): the old limit, 68,144,616, was
    // refused on a block of 60 M; the whole half fits it now
    let p = prepare(&t, cancel(&t, "token", TOKEN, "6", "0")).await;
    let n = unsigned_len(&p);
    let execution = (14_158_744 - 21_000 - 16 * n, 21_459_780);
    let (t, p, path) = at(execution, |_, _| {}).await;
    for (block, limit) in [(60_000_000, 53_427_786), (36_000_000, 36_000_000)] {
        t.chain.lock().unwrap().block_gas_limit = block;
        let q = t.sdk.op().quote(p.clone(), path.clone()).await.unwrap();
        assert_eq!((q.regular_gas, q.gas_limit), (14_158_744, limit));
    }
}

/// `FeeAboveCap` is of the limit as asked: the cost of the cut limit passes where the uncut one would not.
#[tokio::test(flavor = "multi_thread")]
async fn the_cost_is_of_the_cut_limit() {
    let execution = (3_000_000, 9_000_000);
    let (t, p, path) = at(execution, |_, _| {}).await;
    let whole = chain_count(unsigned_len(&p), execution).1;
    let q = t.sdk.op().quote(p, path).await.unwrap();
    let fee: u128 = q.max_fee_per_gas.parse().unwrap();
    let cost = u128::from(whole) * fee;
    for (under, want) in [(0, "Ok"), (1, "FeeAboveCap")] {
        let (t, p, path) = at(execution, |_, l| {
            l.max_gas = Some(whole);
            l.max_cost = (cost - under).to_string();
        })
        .await;
        assert_eq!(code(t.sdk.op().quote(p.clone(), path).await), want);
        untouched(&t, &p).await;
    }
}

/// What the person confirmed is what is signed where the signature is as long as counted: another table since the quote changes
/// nothing, a limit cut at the quote stays cut on a larger block, and a longer signature adds its own bytes alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_quote_is_the_confirmed_one_and_the_signatures_bytes() {
    let execution = (3_000_000, 9_000_000);
    let (t, p, path) = at(execution, |_, _| {}).await;
    let n = usize::try_from(unsigned_len(&p)).unwrap();
    let whole = chain_count(n as u64, execution).1;
    t.chain.lock().unwrap().block_gas_limit = whole + 10_000;
    let q = t.sdk.op().quote(p.clone(), path).await.unwrap();
    assert_eq!(q.gas_limit, whole + 10_000);
    // the same quote at an SDK whose table is five times dearer, on a larger block
    let (dear, _, _) = at((5 * execution.0, 5_000_000), |_, _| {}).await;
    assert_eq!(signed_as(&dear, &q, n, n).await.unwrap(), q);
    let more = signed_as(&dear, &q, n, n + 128).await.unwrap();
    assert_eq!(more.regular_gas, q.regular_gas + 16 * 128);
    assert_eq!(more.gas, Some(gas::with_margin(whole + 16 * 128)));
    assert_eq!(more.gas_limit, more.gas.unwrap(), "that larger block's");
    // a shorter one lowers nothing
    assert_eq!(signed_as(&t, &q, n, n - 1).await.unwrap(), q);
}

/// Owner 2026-11-19, ruling 5, and ruling (a) of 2026-12-27: the figure of `mtxExecute`'s inner call is the app's, all of it regular
/// inside the standard side, with no half when it is held to a cap. One too low is the simulation's to refuse: `SimRefused`, nothing
/// broadcast.
#[tokio::test(flavor = "multi_thread")]
async fn an_inner_figure_too_low_ends_at_the_simulation() {
    const INNER: u64 = 400_000;
    for low in [true, false] {
        let execution = (90_000, 60_000);
        let (t, _, path) = at(execution, |_, _| {}).await;
        let mut d = cancel(&t, "account", OTHER, "5", "0");
        d.name = "Execute";
        d.opaque = true;
        let o = d.message.as_object_mut().unwrap();
        o.remove("lane");
        o.insert("target".into(), json!(TOKEN));
        o.insert("value".into(), json!("0"));
        o.insert("data".into(), json!("0x01020304"));
        let p = prepare(&t, d).await;
        assert_eq!(p.entry(), "mtxExecute");
        let op = t.sdk.op();
        let quoted = op.quote(p.clone(), path.clone()).await;
        assert_eq!(code(quoted), "GasUnquoted", "never without the figure");
        let q = op.quote_with_gas(p.clone(), path, INNER).await.unwrap();
        let (regular, state) = execution;
        let (regular, whole) = chain_count(unsigned_len(&p), (regular + INNER, state));
        assert_eq!(
            (q.regular_gas, q.gas),
            (regular, Some(gas::with_margin(whole)))
        );
        // the inner call takes ten times what the app said, or what it said
        let sub = t.sdk.subscribe();
        t.chain.lock().unwrap().gas = if low { 10 * INNER } else { whole };
        let id = op.submit(p, q).await.unwrap();
        if low {
            let detail = InFlight::SimRefused;
            assert_eq!(event(&sub, &id).await, OpState::InFlight { detail });
            let why = op.refusal(id).await.unwrap().unwrap();
            assert!(why.contains("above the signed gas limit"), "{why}");
            assert!(t.chain.lock().unwrap().sent.is_empty(), "nothing broadcast");
        } else {
            sent_txs(&t, 1).await;
        }
    }
}

/// Task 34a, ZAP-0077: the Zether pool's withdraw on both legs, hidden-amount withdraw and both ragequits hold the same figure: at the
/// caps quoted, one gas over either `GasAboveTxCap`, and the limit the whole figure and its half, cut to the total cap.
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn the_zether_pools_entries_hold_the_figure() {
    use crate::confidential::pool_gas::{PoolEntry, PoolFacts};
    let f = PoolFacts {
        association: 1,
        creator: false,
        proof_system: 0,
        compact: false,
        next_index: 1,
        deposit_count: 1,
    };
    let withdraw = |zether| PoolEntry::Withdraw {
        zether,
        delivery: false,
        link: false,
    };
    let entries = [
        withdraw(false),
        withdraw(true),
        PoolEntry::WithdrawHidden {
            delivery: false,
            link: false,
            second: false,
        },
        PoolEntry::Ragequit { hidden: false },
        PoolEntry::Ragequit { hidden: true },
    ];
    // bound by the floor, and by the standard side
    for execution in [(1_000, 700_000), (3_000_000, 5_000_000)] {
        for e in entries {
            let quoted = async |cap: Option<u64>, block: u64| {
                let (t, _, path) = at(execution, |p, _| {
                    p.gas.base.retain(|b| b.entry.starts_with(gas::TX_ENTRY));
                    let (g, r) = (execution.0 + execution.1, execution.0);
                    let named = e.variants(&f).unwrap();
                    let of: Vec<_> = named.iter().map(|v| (v.as_str(), g, r)).collect();
                    p.gas.base.extend(
                        variant_rows(&of)
                            .base
                            .into_iter()
                            .filter(|b| b.entry != gas::TX_ENTRY),
                    );
                    p.tx_gas_cap = cap;
                })
                .await;
                t.chain.lock().unwrap().block_gas_limit = block;
                let p = prepare_variant(&t, e, &f).await;
                let q = t.sdk.op().quote(p.clone(), path).await;
                untouched(&t, &p).await;
                (q, unsigned_len(&p))
            };
            let (q, n) = quoted(None, 60_000_000).await;
            let (regular, whole) = chain_count(n, execution);
            let q = q.unwrap();
            let want = (regular, gas::with_margin(whole));
            assert_eq!((q.regular_gas, q.gas_limit), want, "{e:?}");
            let (q, _) = quoted(Some(regular), whole).await;
            assert_eq!(q.unwrap().gas_limit, whole, "{e:?}: cut, never below");
            for (cap, block) in [(regular - 1, 60_000_000), (regular, whole - 1)] {
                let (q, _) = quoted(Some(cap), block).await;
                assert_eq!(code(q), "GasAboveTxCap", "{e:?}");
            }
        }
    }
}
