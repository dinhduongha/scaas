// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The sends of a reviewed registration (ZAP-0077, CLI-SDK-0030's Changes of 2026-12-13; Zether pool L4 Task 10, slices B to
//! D): what leaves the device before a write's confirmation, the refusal check, the fee sources, and what a write's state is
//! told from. A fake registry answers by the signature check it would make. UNAUDITED.
use super::*;
use crate::op::{InFlight, OpState};
use crate::vault::Unlock;
use crate::L1Fee;

const MLDSA65: u16 = 0x0131;
const P256: u16 = 0x0101;
const ORACLE: &str = "0x420000000000000000000000000000000000000f";

fn select(sig: &str) -> String {
    keccak_hex(sig.as_bytes())[..10].to_string()
}

fn reverted(data: &str) -> Value {
    json!({"error": {"code": 3, "message": "execution reverted", "data": data}})
}

/// The signatures `w` carries, without their `0x`.
fn signatures_of(w: &RegistryWrite) -> Vec<String> {
    let r = w.review();
    let sigs = r
        .iter()
        .filter(|f| f.name == "args.pop" || f.name.ends_with("sig.signature"));
    sigs.map(|f| f.value.trim_start_matches("0x").to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// PQP-0126, ZAP-0087: the registration sent is what makes version 1 known to the wallet, in both pools' lists.
#[cfg(all(feature = "zether-anon", feature = "pqz"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_registration_sent_makes_version_1_known() {
    use crate::confidential::pool_shelf::{open_set, Scope, Shelf};
    use crate::confidential::pool_store::Zether;
    use crate::confidential::pqz_pool::records::Pqz;
    use crate::confidential::receive::{list, Receives};
    async fn kept<F: Receives>(t: &T, ua: [u8; 32]) -> F::List {
        let set = open_set(&t.sdk, &t.seed).unwrap();
        let pair = ([0; 32], [0; 20]);
        let at = Shelf::<F>::of(&t.sdk, &t.seed, &set, &Scope::Ua { ua }).unwrap();
        let h = F::handle(&set, &ua, &pair).unwrap();
        list::<F>(&at, &h, &pair).await.unwrap()
    }
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let (_, ws) = ready(&t, ED25519, Default::default()).await;
    let ua = crate::op::unhex(&ws[0].ua()).unwrap().try_into().unwrap();
    let q = acc.quote_registry_write(ws[0].clone()).await.unwrap();
    let known = async || {
        let z = kept::<Zether>(&t, ua).await.known_here(true).is_ok();
        (z, kept::<Pqz>(&t, ua).await.made_here)
    };
    assert_eq!(known().await, (false, false), "not before it is sent");
    let op = acc.submit_registry_write(ws[0].clone(), q.unwrap()).await;
    op.unwrap();
    assert_eq!(known().await, (true, true));
}

/// The registry's signature check: a call of a write that takes a signature reverts as the contract does without the UA's,
/// unless it is one of the signed writes themselves; `refuse` a revert of a check the contract makes before that one.
#[derive(Clone, Default)]
struct Registry {
    /// each signed write's calldata, and whether it is a `setPaymentKemKey`
    signed: Arc<Mutex<Vec<(String, bool)>>>,
    refuse: Arc<Mutex<Option<String>>>,
}

impl Registry {
    fn on(t: &T) -> Registry {
        let me = Registry::default();
        let r = me.clone();
        t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |_, q| {
            if !matches!(q["method"].as_str()?, "eth_call" | "eth_estimateGas") {
                return None;
            }
            let data = q["params"][0]["input"].as_str()?;
            let signed = r.signed.lock().unwrap();
            let (_, record) = signed.iter().find(|(s, _)| s[..10] == data[..10])?;
            if let Some(e) = &*r.refuse.lock().unwrap() {
                return Some(reverted(e));
            }
            if signed.iter().any(|(s, _)| s == data) {
                return None;
            }
            // `setPaymentKemKey` names its UA first; a registration's refusal carries nothing
            Some(reverted(&match record {
                true => format!("{}{}", select("UAUnauthorized(bytes32)"), &data[10..74]),
                false => select("UAPoP()"),
            }))
        }));
        me
    }
    fn takes(&self, ws: &[Arc<RegistryWrite>]) {
        let signed = ws.iter().filter(|w| !signatures_of(w).is_empty());
        let mut s = self.signed.lock().unwrap();
        s.extend(signed.map(|w| (w.calldata(), w.entry() == "setPaymentKemKey")));
    }
}

/// A reviewed and signed registration of `kind` on `t`, the registry checking its signatures.
async fn ready(t: &T, kind: u16, kem: PaymentKemAttrs) -> (Registry, Vec<Arc<RegistryWrite>>) {
    let r = Registry::on(t);
    let acc = t.sdk.account();
    let v = acc.review_register(t.req(kind, kem)).await.unwrap();
    let ws = acc.prepare_register(v).await.unwrap();
    r.takes(&ws);
    (r, ws)
}

async fn sent(t: &T, n: usize) -> String {
    for _ in 0..1_200 {
        if let Some(x) = t.chain.lock().unwrap().sent.get(n) {
            return x.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("nothing sent")
}

/// Requests from the `from`-th on that carry one of `sigs`.
fn leaks(t: &T, from: usize, sigs: &[String]) -> usize {
    let c = t.chain.lock().unwrap();
    let r = c.requests.iter().skip(from);
    r.filter(|q| sigs.iter().any(|s| q.contains(s.as_str())))
        .count()
}

/// (4): no request made for a write before its confirmation carries a signature byte, whether it is confirmed, dropped or
/// refused; after it the sender's simulation and broadcast carry them, at the confirmed gas limit.
#[tokio::test(flavor = "multi_thread")]
async fn no_signature_leaves_before_the_confirmation() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let (r, ws) = ready(&t, ED25519, Default::default()).await;
    let sigs = signatures_of(&ws[0]);
    assert_eq!(sigs.len(), 3);
    // dropped after its quote, and refused at one
    acc.quote_registry_write(ws[0].clone()).await.unwrap();
    *r.refuse.lock().unwrap() = Some(select("UAAlreadyRegistered(bytes32)"));
    let e = acc.quote_registry_write(ws[0].clone()).await.unwrap_err();
    assert_eq!(e.code(), "Revert");
    *r.refuse.lock().unwrap() = None;
    let q = acc.quote_registry_write(ws[0].clone()).await.unwrap();
    let q = q.unwrap();
    assert_eq!(
        leaks(&t, 0, &sigs),
        0,
        "a signature before the confirmation"
    );
    assert!(t.chain.lock().unwrap().sent.is_empty());
    let from = t.requests();
    let (limit, op) = (q.gas_limit, acc.submit_registry_write(ws[0].clone(), q));
    op.await.unwrap();
    let raw = sent(&t, 0).await;
    assert!(sigs.iter().all(|s| raw.contains(s.as_str())));
    assert!(
        leaks(&t, from, &sigs) >= 2,
        "the simulation and the broadcast"
    );
    let gas = format!("{limit:x}");
    assert!(raw.contains(&gas), "at the confirmed limit");
}

/// Each placeholder is fresh random bytes: none repeated between two fields, nor between two quotes of one write; its length
/// the signer's own, the same at the review and at every quote, whatever the signature is.
#[test]
fn placeholders_are_fresh_random_bytes() {
    let args = |sig: &str| {
        json!({"pop": sig, "attrs": {"paymentKems": [
            {"family": 1, "sig": {"keyData": "0x", "signature": sig, "members": []}},
            {"family": 2, "sig": {"keyData": "0x", "signature": sig, "members": []}}]}})
    };
    let fields = |v: &Value| -> Vec<Vec<u8>> {
        let at = |p: &str| unhex(v.pointer(p).unwrap().as_str().unwrap()).unwrap();
        let e = "/attrs/paymentKems";
        vec![
            at("/pop"),
            at(&format!("{e}/0/sig/signature")),
            at(&format!("{e}/1/sig/signature")),
        ]
    };
    // P-256: 64 bytes, not the table's padded 128; ML-DSA-65; a passkey's assertion at the signer's cap, for a shorter one
    for (kind, len, sig) in [
        (P256, 64, 64),
        (MLDSA65, 3_309, 3_309),
        (0x0100, 1_248, 608),
    ] {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2 {
            let a = args(&hex(&vec![7; sig]));
            let v = placeheld(&a, &blanks("register", &a, kind).unwrap()).unwrap();
            for f in fields(&v) {
                assert_eq!(f.len(), len, "{kind:#06x}");
                assert!(f.iter().any(|b| *b != f[0]), "{kind:#06x}: not random");
                assert!(seen.insert(f), "{kind:#06x}: a placeholder repeated");
            }
        }
    }
    // a write that needs no signature keeps its call
    let fill = json!({"ua": "0x", "version": 0, "sig": {"keyData": "0x", "signature": "0x", "members": []}});
    let at = blanks("setKemKey", &fill, ED25519).unwrap();
    assert_eq!(unsigned_call("setKemKey", &fill, &at).unwrap(), None);
}

/// The unsigned call passes by the registration's own signature revert alone, the figure the gas table's; any other revert is
/// the write's refusal, nothing sent. With no table row: `GasUnquoted`, never an estimate of the unsigned call.
#[tokio::test(flavor = "multi_thread")]
async fn register_unsigned_call_is_a_refusal_check() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let (r, ws) = ready(&t, ED25519, Default::default()).await;
    // the estimate would be another figure
    t.chain.lock().unwrap().gas = 77_000_000;
    let q = acc.quote_registry_write(ws[0].clone()).await;
    let plan = ws[0].registration_gas().unwrap();
    let q = q.expect("the table's figure").unwrap();
    assert_eq!(Some(q.gas_limit), plan.steps[0].gas, "the table's figure");
    for (what, data) in [
        ("a family unlisted since", select("PaymentKemFamily(uint8)")),
        ("registered since", select("UAAlreadyRegistered(bytes32)")),
        ("no data", "0x".to_string()),
        ("a longer one", format!("{}00", select("UAPoP()"))),
    ] {
        *r.refuse.lock().unwrap() = Some(data);
        let e = acc.quote_registry_write(ws[0].clone()).await.unwrap_err();
        assert_eq!(e.code(), "Revert", "{what}");
    }
    assert!(t.chain.lock().unwrap().sent.is_empty());
}

/// `setPaymentKemKey` goes to the generation that holds the UA, and its `UAUnauthorized(ua)` passes only there and only for
/// that UA: another generation refuses a UA it does not hold with the same error.
#[tokio::test(flavor = "multi_thread")]
async fn set_payment_kem_key_goes_to_the_holder() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    t.answers("isRegistered(bytes32)", word(1));
    let zether = PaymentKemAttrs {
        zether_pool: true,
        pqz_pool: false,
    };
    let (r, ws) = ready(&t, ED25519, zether).await;
    assert_eq!(ws[0].entry(), "setPaymentKemKey");
    assert!(acc
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .is_some());
    // another UA's refusal
    *r.refuse.lock().unwrap() = Some(format!(
        "{}{}",
        select("UAUnauthorized(bytes32)"),
        "11".repeat(32)
    ));
    let e = acc.quote_registry_write(ws[0].clone()).await.unwrap_err();
    assert_eq!(e.code(), "Revert", "another UA's refusal");
    *r.refuse.lock().unwrap() = None;
    // the bound registry is generation 2 now, and its generation 1 holds the UA: the same error from the bound one says
    // nothing of the signature; the write built for the holder goes there and its refusal passes
    const FIRST: &str = "5ca00000000000000000000000000000000000f1";
    t.answers("generation()", word(2));
    t.answers("predecessor()", format!("0x{FIRST:0>64}"));
    let held = format!("0x{FIRST:0>64}{ED25519:064x}{:064x}", 0);
    t.answers("holderOf(bytes32)", held);
    // each generation answers for its own records: the holder's
    let record = |scheme: u64| {
        let view = select("paymentKemAt(bytes32,uint8,uint64)");
        let to = format!("0x{FIRST}");
        let mut c = t.chain.lock().unwrap();
        c.answers.retain(|(a, d, _)| (a, d) != (&to, &view));
        c.answers.push((to, view, payment_record(scheme)));
    };
    record(1);
    let v = acc.review_register(t.req(ED25519, zether)).await.unwrap();
    assert!(v.writes().is_empty(), "published at the holder");
    record(0);
    let e = acc.quote_registry_write(ws[0].clone()).await;
    let e = e.expect_err("a target other than the holder");
    assert_eq!(e.code(), "Revert");
    let v = acc.review_register(t.req(ED25519, zether)).await.unwrap();
    let there = acc.prepare_register(v).await.unwrap();
    assert_eq!(format!("{:#x}", there[0].to), format!("0x{FIRST}"));
    let q = acc.quote_registry_write(there[0].clone()).await.unwrap();
    assert!(q.is_some(), "at the holder");
}

/// (3): a cache part stored since the review is found by the write's own landed read at its quote: nothing to send, the next
/// write quoted; not stored, it is quoted at the larger of its estimate and the table's figure.
#[tokio::test(flavor = "multi_thread")]
async fn a_part_stored_meanwhile_is_landed() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let cached = |a: u64, b: u64| {
        let w = |n: u64| format!("{n:064x}");
        t.answers(
            "expandedKeyOf(bytes32)",
            format!("0x{}{}{}", w(a), w(b), w(0)),
        );
    };
    cached(0xc1, 0);
    let (_r, ws) = ready(&t, MLDSA65, PaymentKemAttrs::NONE).await;
    let entries: Vec<_> = ws.iter().map(|w| w.entry()).collect();
    assert_eq!(entries, ["cacheExpandedKey", "register"]);
    assert!(acc
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .is_some());
    // stored at the head alone is not landed: a reorganisation may take it away
    {
        let mut c = t.chain.lock().unwrap();
        let all = [0xc1u64, 0xc2, 0].map(|n| format!("{n:064x}")).concat();
        let view = select("expandedKeyOf(bytes32)");
        let head = (REGISTRY.to_string(), view, format!("0x{all}"));
        c.head_answers.push(head);
        c.finalized = 0x18; // the head 0x20
    }
    assert!(
        acc.quote_registry_write(ws[0].clone())
            .await
            .unwrap()
            .is_some(),
        "stored at the head alone"
    );
    {
        let mut c = t.chain.lock().unwrap();
        c.head_answers.clear();
        c.finalized = 0x20;
    }
    cached(0xc1, 0xc2);
    assert!(
        acc.quote_registry_write(ws[0].clone())
            .await
            .unwrap()
            .is_none(),
        "stored meanwhile"
    );
    assert!(acc
        .quote_registry_write(ws[1].clone())
        .await
        .unwrap()
        .is_some());
    assert!(t.chain.lock().unwrap().sent.is_empty());
}

/// op-geth's `FlzCompressLen` (`core/types/rollup_cost.go`): the FastLZ size the chain charges by.
fn flz(ib: &[u8]) -> u64 {
    let u24 = |i: usize| u32::from(ib[i]) | u32::from(ib[i + 1]) << 8 | u32::from(ib[i + 2]) << 16;
    let hash = |v: u32| (v.wrapping_mul(2_654_435_769) >> 19 & 0x1fff) as usize;
    let mut ht = vec![0usize; 8_192];
    let mut n = 0u64;
    let literals = |n: &mut u64, r: usize| {
        *n += 0x21 * (r as u64 / 0x20);
        if !r.is_multiple_of(0x20) {
            *n += r as u64 % 0x20 + 1;
        }
    };
    let (mut a, limit) = (0usize, ib.len().saturating_sub(13));
    let mut ip = 2;
    while ip < limit {
        let r;
        loop {
            let s = u24(ip);
            let h = hash(s);
            let q = std::mem::replace(&mut ht[h], ip);
            let d = ip - q;
            let end = ip >= limit;
            if end {
                r = q;
                break;
            }
            ip += 1;
            if d <= 0x1fff && s == u24(q) {
                r = q;
                break;
            }
        }
        if ip >= limit {
            break;
        }
        ip -= 1;
        if ip > a {
            literals(&mut n, ip - a);
        }
        let mut l = 0;
        while ip + 3 + l < ib.len() && ib[r + 3 + l] == ib[ip + 3 + l] {
            l += 1;
        }
        let m = l.max(1) as u64 - 1;
        n += 3 * (m / 262) + if m % 262 >= 6 { 3 } else { 2 };
        ip += l;
        for _ in 0..2 {
            ht[hash(u24(ip))] = ip;
            ip += 1;
        }
        a = ip;
    }
    literals(&mut n, ib.len() - a);
    n
}

/// Fjord's cost of a transaction that compresses to `n` bytes, in wei here: `max(100, −42.5856 + 0.8365 n)` × 10⁶.
fn fjord(n: u64) -> u64 {
    (836_500 * n).saturating_sub(42_585_600).max(100_000_000)
}

/// The gas price oracle of an `OpStack` chain: on Fjord or not.
fn oracle(t: &T, on: bool) {
    let inner = {
        let c = t.chain.lock().unwrap();
        c.on_rpc.clone().unwrap()
    };
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |c, q| {
        let p = &q["params"][0];
        let to = p["to"].as_str().unwrap_or_default().to_ascii_lowercase();
        if q["method"] != "eth_call" || to != ORACLE {
            return inner(c, q);
        }
        let data = unhex(p["input"].as_str()?).unwrap();
        let sel = hex(&data[..4]);
        let word_at = |i: usize| {
            u64::from_be_bytes(data[4 + 32 * i + 24..4 + 32 * i + 32].try_into().unwrap())
        };
        let ok = |n: u64| Some(json!({"result": word(n)}));
        if sel == select("isFjord()") {
            return if on { ok(1) } else { Some(reverted("0x")) };
        }
        if sel == select("getL1FeeUpperBound(uint256)") {
            // the oracle's own: the unsigned size, 68 for the signature, FastLZ's worst case as its comment gives it
            let n = word_at(0) + 68;
            return ok(fjord(n + n / 255 + 16));
        }
        // `getL1Fee(bytes)`: compressed on Fjord, else 4 a zero byte and 16 another
        let n = word_at(1) as usize;
        let b = &data[68..68 + n];
        ok(if on {
            fjord(flz(b) + 68)
        } else {
            flat(b) + 68 * 16
        })
    }));
}

fn flat(b: &[u8]) -> u64 {
    b.iter().map(|x| if *x == 0 { 4 } else { 16 }).sum()
}

fn asked(t: &T, from: usize, sig: &str) -> usize {
    let c = t.chain.lock().unwrap();
    let s = select(sig);
    c.requests
        .iter()
        .skip(from)
        .filter(|q| q.contains(&s))
        .count()
}

/// (9): on `OpStack` the L1 fee of a write is a bound from its length: at or above the chain's fee of the signed transaction,
/// with its own signature, all zero bytes or random ones in its place, or every byte of it random, and no byte of the write
/// asked about; the oracle's bound at the plain length is not one. An oracle not on Fjord: the fee of `0xff` bytes alone.
#[tokio::test(flavor = "multi_thread")]
async fn the_l1_fee_bound_holds_for_any_signature_bytes() {
    for on in [true, false] {
        let t = setup_on(BIG, Limits::default(), Some(L1Fee::OpStack)).await;
        let acc = t.sdk.account();
        // every part of the key's cache stored: the registration alone
        let part = |n: u64| format!("{n:064x}");
        let all = format!("0x{}{}{}", part(0xc1), part(0xc2), part(0xc3));
        t.answers("expandedKeyOf(bytes32)", all);
        let r = Registry::on(&t);
        oracle(&t, on);
        let v = acc
            .review_register(t.req(MLDSA65, PaymentKemAttrs::NONE))
            .await
            .unwrap();
        let last = v.writes().pop().unwrap();
        let ws = acc.prepare_register(v).await.unwrap();
        r.takes(&ws);
        let w = ws.last().unwrap().clone();
        let from = t.requests();
        let q = acc.quote_registry_write(w.clone()).await.unwrap().unwrap();
        let gas_cost = u128::from(q.gas_limit) * q.max_fee_per_gas.parse::<u128>().unwrap();
        let fee = (q.max_cost.parse::<u128>().unwrap() - gas_cost) as u64;
        assert_eq!(last.max_cost, q.max_cost, "the review's cost");
        assert_eq!(
            asked(&t, from, "getL1FeeUpperBound(uint256)"),
            usize::from(on)
        );
        assert_eq!(asked(&t, from, "getL1Fee(bytes)"), usize::from(!on));
        if !on {
            // a run of `ff` and nothing of the write
            let c = t.chain.lock().unwrap();
            let s = select("getL1Fee(bytes)");
            let q = c.requests.iter().rfind(|q| q.contains(&s)).unwrap();
            let body = q.split(&s).nth(1).unwrap().split('"').next().unwrap();
            assert!(body[128..].trim_end_matches('0').bytes().all(|b| b == b'f'));
        }
        acc.submit_registry_write(w.clone(), q).await.unwrap();
        let raw = sent(&t, 0).await;
        let sig = signatures_of(&w).remove(0);
        let mut b = vec![0u8; sig.len() / 2];
        let zeros = raw.replace(&sig, &"00".repeat(b.len()));
        getrandom::getrandom(&mut b).unwrap();
        let random = raw.replace(&sig, hex(&b).trim_start_matches("0x"));
        let mut any = unhex(&raw).unwrap();
        getrandom::getrandom(&mut any).unwrap();
        let any = hex(&any);
        let cost = |tx: &str| {
            let tx = unhex(tx).unwrap();
            if on {
                fjord(flz(&tx))
            } else {
                flat(&tx)
            }
        };
        for (what, tx) in [
            ("its own", &raw),
            ("zeros", &zeros),
            ("random", &random),
            ("every byte random", &any),
        ] {
            assert!(fee >= cost(tx), "{on} {what}: {fee} < {}", cost(tx));
        }
        assert!(
            cost(&zeros) < cost(&raw),
            "the signature is what does not compress"
        );
    }
}

/// The fee requests of a registration are its chain profile's cell of CLI-SDK-0030's table and no other: none on `Linea`, the
/// L1 component on `InEstimate` unless the write's figure is its own estimate, the bound on `OpStack`.
#[tokio::test(flavor = "multi_thread")]
async fn fee_requests_are_the_tables() {
    let l1 = "gasEstimateL1Component(address,bool,bytes)";
    for (l1_fee, component, linea) in [
        (None, 0, 0),
        (Some(L1Fee::Linea), 0, 0),
        (Some(L1Fee::InEstimate), 1, 0),
    ] {
        let t = setup_on(BIG, Limits::default(), l1_fee).await;
        let acc = t.sdk.account();
        let r = Registry::on(&t);
        let inner = t.chain.lock().unwrap().on_rpc.clone().unwrap();
        t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |c, q| {
            let d = q["params"][0]["input"].as_str().unwrap_or_default();
            if d.starts_with(&select(l1)) {
                let out = format!("{}{:064x}{:064x}", word(50_000), 1, 1);
                return Some(json!({"result": out}));
            }
            inner(c, q)
        }));
        let v = acc
            .review_register(t.req(ED25519, PaymentKemAttrs::NONE))
            .await
            .unwrap();
        let ws = acc.prepare_register(v).await.unwrap();
        r.takes(&ws);
        let from = t.requests();
        let sigs = signatures_of(&ws[0]);
        acc.quote_registry_write(ws[0].clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(asked(&t, from, l1), component, "{l1_fee:?}");
        if component == 1 {
            // a placeholder is of one request alone: the refusal check's PoP is not the fee request's
            let c = t.chain.lock().unwrap();
            let r = c.requests.iter().skip(from);
            let call = &ws[0].calldata()[..10];
            let checked = r
                .clone()
                .find(|q| q.contains(call) && !q.contains(&select(l1)));
            let at = ws[0].calldata().find(&sigs[0]).unwrap();
            let checked = checked.unwrap().split(call).nth(1).unwrap();
            let pop = &checked[at - 10..at - 10 + sigs[0].len()];
            assert!(pop.bytes().any(|b| b != b'0'));
            assert_eq!(r.filter(|q| q.contains(pop)).count(), 1, "one used twice");
        }
        assert_eq!(
            leaks(&t, 0, &sigs),
            0,
            "{l1_fee:?}: a signature in a fee request"
        );
        let c = t.chain.lock().unwrap();
        let n = c
            .requests
            .iter()
            .filter(|q| q.contains("linea_estimateGas"));
        assert_eq!(n.count(), linea, "{l1_fee:?}");
    }
}

/// A write whose sender's simulation is refused after the confirmation is kept, not sent, by its operation's id; the user's
/// `resend` sends it. The later writes and their kept signatures are untouched.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_simulation_keeps_what_follows() {
    let whole = setup(BIG, Limits::default()).await;
    let one = whole
        .sdk
        .account()
        .review_register(whole.req(ED25519, Default::default()))
        .await
        .unwrap();
    let above = one.writes()[0].gas.gas.unwrap() - 1;
    let limits = Limits {
        max_gas: Some(above),
        ..Limits::default()
    };
    let t = setup(BIG, limits).await;
    let acc = t.sdk.account();
    let (r, ws) = ready(&t, ED25519, Default::default()).await;
    assert_eq!(ws.len(), 3);
    let q = acc
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .unwrap();
    // refused by a check past the signature's: the signed call too
    *r.refuse.lock().unwrap() = Some(select("PaymentKemFamily(uint8)"));
    let op = acc.submit_registry_write(ws[0].clone(), q.clone()).await;
    let op = op.unwrap();
    let refused = OpState::InFlight {
        detail: InFlight::SimRefused,
    };
    for _ in 0..1_200 {
        if t.sdk.op().state(op.clone()).await.unwrap() == refused {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(t.sdk.op().state(op.clone()).await.unwrap(), refused);
    assert!(t.chain.lock().unwrap().sent.is_empty());
    *r.refuse.lock().unwrap() = None;
    // a new review takes the kept entries as they are: the PoP alone to make
    let v = acc
        .review_register(t.req(ED25519, Default::default()))
        .await;
    let n: Vec<u32> = v.unwrap().writes().iter().map(|w| w.signatures).collect();
    assert_eq!(n, [1, 0, 0]);
    t.sdk.op().resend(op, q).await.unwrap();
    sent(&t, 0).await;
    assert_eq!(t.chain.lock().unwrap().sent.len(), 1, "no later write sent");
}

/// (4) of the fee sources' Change: a write is `Landed` by its record, whoever sent it; `Reverted` only with the record absent at
/// a final block at or after the failed receipt's; `Consumed` with it absent, whatever the block.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_landed_by_another_sender_is_landed() {
    for (what, late, there) in [
        ("absent at the receipt's block", false, false),
        ("landed by another sender", false, true),
        ("landed between the two reads", true, true),
        ("absent, finality moving on", true, false),
    ] {
        let t = setup(BIG, Limits::default()).await;
        let acc = t.sdk.account();
        let (_r, ws) = ready(&t, ED25519, PaymentKemAttrs::NONE).await;
        let q = acc.quote_registry_write(ws[0].clone()).await.unwrap();
        let op = acc.submit_registry_write(ws[0].clone(), q.unwrap()).await;
        let op = op.unwrap();
        let raw = sent(&t, 0).await;
        {
            let mut c = t.chain.lock().unwrap();
            c.receipts.insert(keccak_hex(&unhex(&raw).unwrap()), false);
            let inner = c.on_rpc.clone().unwrap();
            let first = std::sync::atomic::AtomicBool::new(late);
            let is = select("isRegistered(bytes32)");
            c.on_rpc = Some(Arc::new(move |c, q| {
                let d = q["params"][0]["input"].as_str().unwrap_or_default();
                if q["method"] == "eth_call" && d.starts_with(&is) {
                    // the first read's final block is before the receipt's
                    if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        c.finalized += 1;
                        c.head += 1;
                        return Some(json!({"result": word(0)}));
                    }
                    return Some(json!({"result": word(u64::from(there))}));
                }
                inner(c, q)
            }));
        }
        let s = t.sdk.op().state(op).await.unwrap();
        match there {
            true => assert!(matches!(s, OpState::Landed { .. }), "{what}: {s:?}"),
            false => assert!(matches!(s, OpState::Reverted { .. }), "{what}: {s:?}"),
        }
    }
}

/// (1), (5): with a cache part pending the proof goes in `storePqzPop`; once the registration landed, a new review gives that
/// write with the proof kept, byte for byte, never a second one, and refuses when none is kept; what is kept is named by the
/// chain's uid and the UA. With every part stored the registration carries its proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_cache_part_puts_the_proof_in_store_pqz_pop() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let cached = |b: u64| {
        let w = |n: u64| format!("{n:064x}");
        t.answers(
            "expandedKeyOf(bytes32)",
            format!("0x{}{}{}", w(1), w(b), w(0)),
        );
    };
    let req = || {
        let mut r = t.req(MLDSA65, PaymentKemAttrs::NONE);
        r.attrs.pqz_key = true;
        r
    };
    let entries = |v: &UnsignedRegistration| -> Vec<(String, u32)> {
        let w = v.writes().into_iter();
        w.map(|w| (w.entry, w.signatures)).collect()
    };
    let e = |s: &str, n| (s.to_string(), n);
    cached(0);
    let v = acc.review_register(req()).await.unwrap();
    let beside = acc.review_register(req()).await.unwrap();
    let split = [
        e("cacheExpandedKey", 0),
        e("register", 1),
        e("storePqzPop", 0),
    ];
    assert_eq!(entries(&v), split, "the proof with a cache part pending");
    let ws = acc.prepare_register(v).await.unwrap();
    assert_eq!(row(&ws[1].review(), "args.pqzPop"), "0x");
    let proof = row(&ws[2].review(), "args.pqzPop").to_string();
    // the registration may be on its way: until it lands a new review registers under the same proof, whatever the split
    let v = acc.review_register(req()).await.unwrap();
    assert_eq!(entries(&v), split);
    let w = acc.prepare_register(v).await.unwrap();
    assert!(row(&w[2].review(), "args.pqzPop") == proof, "a second one");
    let commit = |w: &RegistryWrite| row(&w.review(), "args.attrs.pqzPopHash").to_string();
    assert_eq!(commit(&w[1]), commit(&ws[1]));
    cached(2);
    let v = acc.review_register(req()).await.unwrap();
    assert_eq!(entries(&v), [e("register", 1)]);
    let w = acc.prepare_register(v).await.unwrap();
    assert!(row(&w[0].review(), "args.pqzPop") == proof, "a second one");
    cached(0);
    // the proof is of the chat KEM key too: with one, another proof, and neither takes the other's place
    let mut with_kem = req();
    with_kem.attrs.kem = true;
    let v = acc.review_register(with_kem).await.unwrap();
    let w = acc.prepare_register(v).await.unwrap();
    let other = w.iter().find(|w| w.entry() == "storePqzPop").unwrap();
    assert!(row(&other.review(), "args.pqzPop") != proof);
    // a value reviewed before any was kept has its own: signed, it takes no other's place
    let w = acc.prepare_register(beside).await.unwrap();
    let second = row(&w[2].review(), "args.pqzPop").to_string();
    assert!(second != proof);
    // registered since: the registry holds the hash of that proof and not the proof
    t.answers("isRegistered(bytes32)", word(1));
    t.answers(
        "pqzPopOf(bytes32,uint64)",
        format!("0x{:064x}{:064x}", 0x20, 0),
    );
    let committed = |proof: &str| {
        let hash = keccak_hex(&unhex(proof).unwrap());
        let key = format!("0x{:064x}{}{:064x}", 1, &hash[2..], 0);
        t.answers("pqzKeyAt(bytes32,uint64)", key);
    };
    committed(&second);
    let v = acc.review_register(req()).await.unwrap();
    let left = acc.prepare_register(v).await.unwrap();
    let it = row(&left[0].review(), "args.pqzPop").to_string();
    assert!(it == second, "the proof of another registration");
    committed(&proof);
    let v = acc.review_register(req()).await.unwrap();
    assert_eq!(entries(&v), [e("storePqzPop", 0)]);
    let left = acc.prepare_register(v).await.unwrap();
    let again = row(&left[0].review(), "args.pqzPop").to_string();
    assert!(again == proof, "a second proof sent");
    let ua: [u8; 32] = unhex(&ws[0].ua()).unwrap().try_into().unwrap();
    let name = kept_key(&t.sdk, "local", &ua).unwrap();
    let uid = fake_chain::uid_of(&t.chain.lock().unwrap().genesis);
    assert_eq!(
        name,
        format!("{}:{}", uid.to_lowercase(), hex(&ua)),
        "kept by the UA alone"
    );
    crate::op::state::keep_registration(&t.sdk, &name, |k| k.proofs.clear())
        .await
        .unwrap();
    let none = acc.review_register(req()).await.unwrap_err();
    assert_eq!(none.code(), "RegistrationPopInvalid");
    t.answers("isRegistered(bytes32)", word(0));
    cached(2);
    let v = acc.review_register(req()).await.unwrap();
    assert_eq!(entries(&v), [e("register", 1)]);
    let one = acc.prepare_register(v).await.unwrap();
    assert!(row(&one[0].review(), "args.pqzPop").len() > 2);
}

/// Spec §7 "One PQZ key, one UA": with one kind's UA registered with its PQZ key, another kind at the same account and index is
/// refused with that key, by a name that says whose it is, no proof made and nothing kept or sent, in the one transaction and in
/// the split, whichever generation holds the owner. It registers without the key, at another index, where the key has no owner (a
/// registry with no proof verifier) and where the owner is itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_pqz_key_of_another_ua_is_not_registered_again() {
    const MLDSA44: u16 = 0x0130;
    const G1: &str = "0x5ca00000000000000000000000000000000000b1";
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let wallet = scaas_ua::wallet::Wallet::from_mnemonic(WORDS, "").unwrap();
    let ua = |kind| wallet.ua_key(kind, 0, 0).unwrap().ua().unwrap();
    let (holder, own) = (ua(MLDSA44), ua(MLDSA65));
    let hash = |index| {
        let pk = wallet.pqz_key(0, index).unwrap().pk();
        scaas_ua::key_hash_of(0x0142, &pk).unwrap().unwrap()
    };
    // `registry`'s own record of the key of index 0
    let owned = |registry: &str, by: [u8; 32]| {
        let data = format!("{}{}", select("keyOwner(bytes32)"), &hex(&hash(0))[2..]);
        let mut c = t.chain.lock().unwrap();
        c.answers
            .retain(|(to, d, _)| !(to == registry && *d == data));
        c.answers.push((registry.into(), data, hex(&by)));
    };
    let cached = |parts: u64| {
        let w = |n: u64| format!("{n:064x}");
        let out = format!("0x{}{}{}", w(1), w(parts), w(0));
        t.answers("expandedKeyOf(bytes32)", out);
    };
    let req = |pqz_key, at| {
        let mut r = t.req(MLDSA65, PaymentKemAttrs::NONE);
        r.attrs.pqz_key = pqz_key;
        if let KeyRef::Ua { index, .. } = &mut r.key {
            *index = at;
        }
        r
    };
    let proofs = || t.sdk.proofs.load(std::sync::atomic::Ordering::SeqCst);
    // the bound registry a generation 2 over G1
    t.answers("generation()", word(2));
    t.answers("predecessor()", format!("0x{:0>64}", &G1[2..]));
    // (cache parts stored, the writes, the generation that holds the owner)
    for (parts, steps, at) in [(2, 1, REGISTRY), (0, 3, G1)] {
        cached(parts);
        let before = proofs();
        owned(at, holder);
        let e = acc.review_register(req(true, 0)).await.unwrap_err();
        assert!(
            matches!(&e, SdkError::RegistrationPqzKeyInUse(by) if *by == hex(&holder)),
            "{at}: {e:?}"
        );
        assert_eq!(e.code(), "RegistrationPqzKeyInUse");
        assert_eq!(proofs(), before, "a proof made for a key of another UA");
        for r in [req(false, 0), req(true, 1)] {
            acc.review_register(r).await.expect("the way out");
        }
        for by in [own, [0; 32]] {
            owned(at, by);
            let v = acc.review_register(req(true, 0)).await.unwrap();
            assert_eq!(v.writes().len(), steps);
        }
        assert_eq!(proofs(), before + 3);
    }
    assert!(t.sdk.registry_writes.lock().unwrap().is_empty());
    assert!(t.chain.lock().unwrap().sent.is_empty());
}

/// (4): the payer's nonce spent by another transaction is `Consumed` with the record absent and `Landed` with it there; a
/// record only a later endpoint of the list reports lands nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_decides_only_on_a_decisive_read() {
    for there in [false, true] {
        let t = setup(BIG, Limits::default()).await;
        let acc = t.sdk.account();
        let (_r, ws) = ready(&t, ED25519, PaymentKemAttrs::NONE).await;
        let q = acc.quote_registry_write(ws[0].clone()).await.unwrap();
        let op = acc.submit_registry_write(ws[0].clone(), q.unwrap()).await;
        let op = op.unwrap();
        sent(&t, 0).await;
        t.chain.lock().unwrap().tx_count = 5;
        t.answers("isRegistered(bytes32)", word(u64::from(there)));
        let s = t.sdk.op().state(op).await.unwrap();
        match there {
            true => assert!(matches!(s, OpState::Landed { .. }), "{s:?}"),
            false => assert!(matches!(s, OpState::Consumed { .. }), "{s:?}"),
        }
    }
    let second = fake();
    let is = select("isRegistered(bytes32)");
    let answer = (REGISTRY.to_string(), is, word(1));
    second.lock().unwrap().answers.push(answer);
    let url = serve(second).await;
    let t = setup_rpcs(BIG, Limits::default(), None, vec![url]).await;
    let acc = t.sdk.account();
    let (_r, ws) = ready(&t, ED25519, PaymentKemAttrs::NONE).await;
    let q = acc.quote_registry_write(ws[0].clone()).await.unwrap();
    let op = acc.submit_registry_write(ws[0].clone(), q.unwrap()).await;
    let op = op.unwrap();
    sent(&t, 0).await;
    // the first endpoint answers no word: the second one is asked
    t.answers("isRegistered(bytes32)", "0x".into());
    let s = t.sdk.op().state(op.clone()).await.unwrap();
    assert!(
        matches!(s, OpState::InFlight { .. }),
        "a later endpoint's record: {s:?}"
    );
    t.answers("isRegistered(bytes32)", word(1));
    let s = t.sdk.op().state(op).await.unwrap();
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
}

/// The `InEstimate` cell: a cache part whose own estimate is above the table's figure is quoted at the estimate, which holds
/// the L1 part already, so none is asked or added; at the table's figure it is asked and added.
#[tokio::test(flavor = "multi_thread")]
async fn an_estimate_holds_its_l1_part_already() {
    let l1 = "gasEstimateL1Component(address,bool,bytes)";
    let part = |t: &T| {
        let w = |n: u64| format!("{n:064x}");
        t.answers(
            "expandedKeyOf(bytes32)",
            format!("0x{}{}{}", w(1), w(0), w(0)),
        );
    };
    let plain = setup(BIG, Limits::default()).await;
    part(&plain);
    let (_r, ws) = ready(&plain, MLDSA65, PaymentKemAttrs::NONE).await;
    let q = plain
        .sdk
        .account()
        .quote_registry_write(ws[0].clone())
        .await;
    let table = q.unwrap().unwrap().gas_limit;
    for (estimate, asks) in [(table - 1, 1), (table + 1, 0)] {
        let t = setup_on(BIG, Limits::default(), Some(L1Fee::InEstimate)).await;
        let node = format!("0x{:0>40}", "c8");
        let out = format!("{}{:064x}{:064x}", word(50_000), 1, 1);
        t.chain
            .lock()
            .unwrap()
            .answers
            .push((node, select(l1), out));
        part(&t);
        let (_r, ws) = ready(&t, MLDSA65, PaymentKemAttrs::NONE).await;
        assert_eq!(ws[0].entry(), "cacheExpandedKey");
        t.chain.lock().unwrap().gas = estimate;
        let from = t.requests();
        let q = t.sdk.account().quote_registry_write(ws[0].clone()).await;
        let q = q.unwrap().unwrap();
        assert_eq!(asked(&t, from, l1), asks, "{estimate}");
        if asks == 0 {
            assert_eq!(q.gas_limit, estimate, "the estimate alone");
        } else {
            assert!(q.gas_limit > table);
        }
    }
}

/// ZAP-0077: every byte signed is the reviewed one outside the signatures' own fields, the PQZ key's hedged proof and its hash
/// among them, whether the registration carries the proof or `storePqzPop` does; nothing is read from the chain.
#[tokio::test(flavor = "multi_thread")]
async fn prepare_register_signs_the_reviewed_bytes() {
    for parts in [1, 0] {
        let t = setup(BIG, Limits::default()).await;
        let acc = t.sdk.account();
        let w = |n: u64| format!("{n:064x}");
        let cache = format!("0x{}{}{}", w(1), w(parts), w(0));
        t.answers("expandedKeyOf(bytes32)", cache);
        let mut req = t.req(MLDSA65, Default::default());
        req.attrs.pqz_key = true;
        let v = acc.review_register(req).await.unwrap();
        let reviewed = v.writes();
        let asked = t.requests();
        let signed = acc.prepare_register(v).await.unwrap();
        assert_eq!(t.requests(), asked, "the signing read the chain");
        assert_eq!(signed.len(), reviewed.len());
        let rest = |r: &[ReviewField]| -> Vec<(String, String)> {
            let own = |n: &str| {
                n == "args.pop" || n.ends_with("sig.signature") || n.starts_with("kemPkHash.family")
            };
            let r = r.iter().filter(|f| !own(&f.name));
            r.map(|f| (f.name.clone(), f.value.clone())).collect()
        };
        let mut proofs = 0;
        for (r, s) in reviewed.iter().zip(&signed) {
            let (want, got) = (rest(&r.review), rest(&s.review()));
            assert!(want == got, "{}: not the reviewed bytes", r.entry);
            let proof = |(n, x): &&(String, String)| n == "args.pqzPop" && x.len() > 2;
            proofs += got.iter().filter(proof).count();
        }
        assert_eq!(proofs, 1, "{parts}");
    }
}

/// ZAP-0077: a registered UA's KEM key committed by hash and not stored is among what it misses, whoever registered it: its
/// `setKemKey`, no signature. Stored already, or never committed: nothing.
#[tokio::test(flavor = "multi_thread")]
async fn review_register_lists_a_missing_kem_fill() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    t.answers("isRegistered(bytes32)", word(1));
    let w = |n: u64| format!("{n:064x}");
    // `registrationOf`: the attributes at their offset, the commit their fourth word
    let committed = |h: u64| {
        let head = [u64::from(MLDSA65), 0xa0, 0xa0, 0, 0, 0, 0, 0, h]
            .map(w)
            .concat();
        t.answers("registrationOf(bytes32)", format!("0x{head}"));
    };
    let stored = |scheme: u64| {
        let kem = [0x40, 0xc0, scheme, 0x60, 0, 0, 0].map(w).concat();
        let kem = format!("0x{kem}");
        t.answers("kemKeyAt(bytes32,uint64)", kem);
    };
    let review = || {
        let mut r = t.req(MLDSA65, PaymentKemAttrs::NONE);
        r.attrs.kem = true;
        acc.review_register(r)
    };
    committed(7);
    stored(0);
    let v = review().await.unwrap();
    let ws = v.writes();
    assert_eq!(ws.len(), 1, "the missing fill");
    assert_eq!((ws[0].entry.as_str(), ws[0].signatures), ("setKemKey", 0));
    let made = acc.prepare_register(v).await.unwrap();
    let payer = t.req(MLDSA65, PaymentKemAttrs::NONE).payer;
    let key = t.req(MLDSA65, PaymentKemAttrs::NONE).key;
    let repair = acc.prepare_kem_repair(key, "local".into(), payer).await;
    assert_eq!(made[0].calldata(), repair.unwrap().unwrap().calldata());
    stored(1);
    assert!(review().await.unwrap().writes().is_empty(), "stored");
    stored(0);
    committed(0);
    assert!(review().await.unwrap().writes().is_empty(), "no commit");
}

/// ZAP-0077: a write with no gas table row is `GasUnquoted` at the review, nothing signed or estimated; with the table each
/// write has its figure and its cost, a P-256 key's higher on a chain without P256VERIFY: each holds that key's check.
#[tokio::test(flavor = "multi_thread")]
async fn review_register_quotes_every_write() {
    let bare = |c: &mut SdkConfig| c.chain_profiles[0].gas_opt_in.clear();
    let t = setup_with(BIG, Limits::default(), None, vec![], bare).await;
    let req = t.req(ED25519, Default::default());
    let e = t.sdk.account().review_register(req).await.unwrap_err();
    assert_eq!(e.code(), "GasUnquoted");
    let estimated = |r: &String| r.contains("eth_estimateGas");
    assert!(!t.chain.lock().unwrap().requests.iter().any(estimated));
    let t = setup(BIG, Limits::default()).await;
    let req = t.req(ED25519, Default::default());
    let v = t.sdk.account().review_register(req).await.unwrap();
    for w in v.writes() {
        assert!(w.gas.gas.is_some_and(|g| g > 0) && w.max_cost != "0");
    }
    let quoted = async |has: bool| {
        let t = setup(BIG, Limits::default()).await;
        if !has {
            let at = fake_chain::P256VERIFY.to_owned();
            let mut c = t.chain.lock().unwrap();
            c.answers.push((at, "0x".into(), "0x".into()));
        }
        let req = t.req(P256, Default::default());
        let v = t.sdk.account().review_register(req).await.unwrap();
        let gas = v.writes().iter().map(|w| w.gas.gas.unwrap()).collect();
        gas
    };
    let (has, none): (Vec<u64>, Vec<u64>) = (quoted(true).await, quoted(false).await);
    assert!(!has.is_empty() && has.len() == none.len());
    assert!(has.iter().zip(&none).all(|(h, n)| *n > h + 240_000));
}

/// (3), (4): after a restart nothing is sent on its own: neither a write whose simulation was refused nor one never confirmed;
/// the registration goes on from the kept signatures, each write quoted and confirmed again.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_sends_no_later_write() {
    let whole = setup(BIG, Limits::default()).await;
    let req = whole.req(ED25519, Default::default());
    let one = whole.sdk.account().review_register(req).await.unwrap();
    let limits = Limits {
        max_gas: Some(one.writes()[0].gas.gas.unwrap() - 1),
        ..Limits::default()
    };
    let t = setup(BIG, limits).await;
    let acc = t.sdk.account();
    let (r, ws) = ready(&t, ED25519, Default::default()).await;
    let q = acc.quote_registry_write(ws[0].clone()).await.unwrap();
    let first = acc.submit_registry_write(ws[0].clone(), q.unwrap()).await;
    first.unwrap();
    sent(&t, 0).await;
    t.answers("isRegistered(bytes32)", word(1));
    let q = acc.quote_registry_write(ws[1].clone()).await.unwrap();
    *r.refuse.lock().unwrap() = Some(select("PaymentKemFamily(uint8)"));
    let op = acc.submit_registry_write(ws[1].clone(), q.unwrap()).await;
    let op = op.unwrap();
    let refused = OpState::InFlight {
        detail: InFlight::SimRefused,
    };
    for _ in 0..1_200 {
        if t.sdk.op().state(op.clone()).await.unwrap() == refused {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(t.sdk.op().state(op).await.unwrap(), refused);
    *r.refuse.lock().unwrap() = None;
    // the restart
    let sdk = Sdk::open(t.cfg.clone()).await.unwrap();
    let pass = Unlock::Passphrase(sec(PASS));
    sdk.vault().unlock(t.seed.clone(), pass).await.unwrap();
    sdk.op().resume().await.unwrap();
    let n = || t.chain.lock().unwrap().sent.len();
    assert_eq!(n(), 1, "a later write sent after the restart");
    let acc = sdk.account();
    let v = acc
        .review_register(t.req(ED25519, Default::default()))
        .await;
    let v = v.unwrap();
    let left: Vec<_> = v.writes().iter().map(|w| w.signatures).collect();
    assert_eq!(left, [0, 0], "the kept entries");
    let left = acc.prepare_register(v).await.unwrap();
    let same: Vec<_> = left.iter().map(|w| w.calldata()).collect();
    assert_eq!(same, [ws[1].calldata(), ws[2].calldata()]);
    // the control: confirmed again, it is sent
    let q = acc.quote_registry_write(left[1].clone()).await.unwrap();
    let last = acc.submit_registry_write(left[1].clone(), q.unwrap()).await;
    last.unwrap();
    sent(&t, 1).await;
    assert_eq!(n(), 2);
}

/// Another SDK over `t`'s store and chain, its chain profile changed by `edit`, its seed open.
async fn reopened(t: &T, edit: impl FnOnce(&mut SdkConfig)) -> Arc<Sdk> {
    let mut cfg = t.cfg.clone();
    edit(&mut cfg);
    let sdk = Sdk::open(cfg).await.unwrap();
    let pass = Unlock::Passphrase(sec(PASS));
    sdk.vault().unlock(t.seed.clone(), pass).await.unwrap();
    sdk
}

fn named(url: String) -> EndpointConfig {
    EndpointConfig {
        url,
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }
}

/// Under the strict majority option the expected refusal is an agreed revert (by its data; the endpoints' texts differ), and so
/// is any other. Under failover a later endpoint's expected refusal passes too, another of its reverts is no quote.
#[tokio::test(flavor = "multi_thread")]
async fn a_placeholder_refusal_is_agreed() {
    let t = setup(BIG, Limits::default()).await;
    let (r, ws) = ready(&t, ED25519, PaymentKemAttrs::NONE).await;
    let inner = t.chain.lock().unwrap().on_rpc.clone().unwrap();
    let n = std::sync::atomic::AtomicUsize::new(0);
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |c, q| {
        let mut a = inner(c, q)?;
        if a.get("error").is_some() {
            let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            a["error"]["message"] = json!(format!("execution reverted: node {i}"));
        }
        Some(a)
    }));
    let more = [serve(t.chain.clone()).await, serve(t.chain.clone()).await];
    let strict = reopened(&t, |c| {
        let p = &mut c.chain_profiles[0];
        p.rpc.extend(more.map(named));
        p.rpc_policy = scaas_rpc::Policy::StrictMajority;
    })
    .await;
    let acc = strict.account();
    let v = acc.review_register(t.req(ED25519, PaymentKemAttrs::NONE));
    let ws2 = acc.prepare_register(v.await.unwrap()).await.unwrap();
    assert_eq!(ws2[0].calldata(), ws[0].calldata());
    assert!(acc
        .quote_registry_write(ws2[0].clone())
        .await
        .unwrap()
        .is_some());
    *r.refuse.lock().unwrap() = Some(select("UAAlreadyRegistered(bytes32)"));
    let e = acc.quote_registry_write(ws2[0].clone()).await.unwrap_err();
    assert_eq!(e.code(), "Revert");
    *r.refuse.lock().unwrap() = None;
    // failover: the first endpoint simulates nothing
    let down = fake();
    down.lock().unwrap().sim_down = true;
    let first = serve(down).await;
    let sdk = reopened(&t, |c| c.chain_profiles[0].rpc.insert(0, named(first))).await;
    let acc = sdk.account();
    let v = acc.review_register(t.req(ED25519, PaymentKemAttrs::NONE));
    let ws3 = acc.prepare_register(v.await.unwrap()).await.unwrap();
    assert!(acc
        .quote_registry_write(ws3[0].clone())
        .await
        .unwrap()
        .is_some());
    *r.refuse.lock().unwrap() = Some(select("UAAlreadyRegistered(bytes32)"));
    let e = acc.quote_registry_write(ws3[0].clone()).await.unwrap_err();
    assert_eq!(e.code(), "EndpointAllFailed");
}

/// Every write of a review is held to both caps at its quote and at its submit, one without the plan of its registration too:
/// a cache part estimated above the block share is not quoted, nor sent with a quote handed back above it.
#[tokio::test(flavor = "multi_thread")]
async fn every_write_of_a_review_is_held_to_both_caps() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    let part = |n: u64| format!("{n:064x}");
    let one = format!("0x{}{}{}", part(0xc1), part(0), part(0));
    t.answers("expandedKeyOf(bytes32)", one);
    let (_r, ws) = ready(&t, MLDSA65, PaymentKemAttrs::NONE).await;
    assert_eq!(ws[0].entry(), "cacheExpandedKey");
    assert!(ws[0].registration_gas().is_none());
    let mut q = acc
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .unwrap();
    // the same figures over a block they are 70 % of: under both of its transaction's own bounds, above the share
    t.chain.lock().unwrap().block_gas_limit = q.gas_limit / 70 * 100;
    let e = acc.quote_registry_write(ws[0].clone()).await;
    let e = e.expect_err("the share at the quote");
    assert_eq!(e.code(), "GasAboveBlockShare");
    t.chain.lock().unwrap().block_gas_limit = BIG;
    q.gas_limit = BIG / 100 * 70;
    let e = acc.submit_registry_write(ws[0].clone(), q.clone()).await;
    let e = e.expect_err("the share at the submit");
    assert_eq!(e.code(), "GasAboveBlockShare");
    t.chain.lock().unwrap().gas = BIG / 100 * 70;
    // its regular part is above the transaction cap first
    let e = acc.quote_registry_write(ws[0].clone()).await.unwrap_err();
    assert_eq!(e.code(), "GasAboveTxCap");
    assert!(t.chain.lock().unwrap().sent.is_empty());
}

/// The submit holds a write's cost with the L1 data fee in it, as its quote did: an L1 fee risen above the cap since is
/// refused, nothing signed; the write stays, and goes at the first fee.
#[tokio::test(flavor = "multi_thread")]
async fn the_submit_holds_the_l1_fee() {
    let t = setup_on(BIG, Limits::default(), Some(L1Fee::OpStack)).await;
    let acc = t.sdk.account();
    let r = Registry::on(&t);
    let inner = t.chain.lock().unwrap().on_rpc.clone().unwrap();
    let fee = Arc::new(Mutex::new(1_000u128));
    let now = fee.clone();
    t.chain.lock().unwrap().on_rpc = Some(Arc::new(move |c, q| {
        let p = &q["params"][0];
        let to = p["to"].as_str().unwrap_or_default().to_ascii_lowercase();
        if q["method"] != "eth_call" || to != ORACLE {
            return inner(c, q);
        }
        let fjord = p["input"].as_str()?.starts_with(&select("isFjord()"));
        let n = if fjord { 1 } else { *now.lock().unwrap() };
        Some(json!({"result": format!("0x{n:064x}")}))
    }));
    let v = acc.review_register(t.req(ED25519, PaymentKemAttrs::NONE));
    let ws = acc.prepare_register(v.await.unwrap()).await.unwrap();
    r.takes(&ws);
    let q = acc
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .unwrap();
    *fee.lock().unwrap() = u128::MAX;
    let e = acc.submit_registry_write(ws[0].clone(), q.clone()).await;
    assert_eq!(e.unwrap_err().code(), "FeeAboveCap");
    assert!(t.chain.lock().unwrap().sent.is_empty());
    *fee.lock().unwrap() = 1_000;
    acc.submit_registry_write(ws[0].clone(), q).await.unwrap();
    sent(&t, 0).await;
}

/// A chat KEM key's rotation carries the UA's signature: no request before its confirmation does; its unsigned call passes by
/// `UAUnauthorized(ua)` alone and its figure is its kind's row.
#[tokio::test(flavor = "multi_thread")]
async fn a_kem_rotation_keeps_its_signature() {
    let t = setup(BIG, Limits::default()).await;
    let acc = t.sdk.account();
    t.answers("isRegistered(bytes32)", word(1));
    let none = [0x40u64, 0xc0, 0, 0x60, 0, 0, 0].map(|n| format!("{n:064x}"));
    t.answers("kemKeyAt(bytes32,uint64)", format!("0x{}", none.concat()));
    let req = t.req(MLDSA65, PaymentKemAttrs::NONE);
    let w = acc
        .prepare_set_kem_key(req.key, "local".into(), 1, req.payer)
        .await
        .unwrap()
        .unwrap();
    let sigs = signatures_of(&w);
    assert_eq!(sigs.len(), 1);
    let r = Registry::on(&t);
    let me = (w.calldata(), true);
    r.signed.lock().unwrap().push(me);
    t.chain.lock().unwrap().gas = 77_000_000;
    let q = acc.quote_registry_write(w.clone()).await.unwrap().unwrap();
    let row = [("setKemKey".to_string(), "kem-0x0131".to_string())];
    assert_eq!(w.shape.rows, row);
    assert!(q.gas_limit < 77_000_000, "the table's figure");
    assert_eq!(leaks(&t, 0, &sigs), 0);
    *r.refuse.lock().unwrap() = Some(select("UAKemVersion(bytes32,uint64)"));
    let e = acc.quote_registry_write(w.clone()).await.unwrap_err();
    assert_eq!(e.code(), "Revert");
    *r.refuse.lock().unwrap() = None;
    let from = t.requests();
    t.chain.lock().unwrap().gas = q.gas_limit;
    acc.submit_registry_write(w, q).await.unwrap();
    sent(&t, 0).await;
    assert!(leaks(&t, from, &sigs) >= 2, "after the confirmation");
}
