// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! CLI-SDK-0041: an `msig` signs the DEX's forms a token verifies (a `UATradeOrder`, a `LiquidityOrder` of SCaaS inputs, their
//! cancels), on one device or several; the forms the DEX itself checks are refused by name with no member asked. The token's own
//! answer to such a signature is `smartcontracts/evm/test/ua/UAMsigOrders.t.sol`.
use super::*;
use crate::dex::*;
use crate::op::Source;

const DEX: &str = "0x5ca00000000000000000000000000000000000b4";
const FACTORY: &str = "0x5ca000000000000000000000000000000000f0f0";
const RECEIVE: &str = "0x5ca00000000000000000000000000000000000b3";
const OUTSIDE: &str = "0x5ca00000000000000000000000000000000000b5";
const NOW: u64 = 1_800_000_000;

/// A 2-of-3 `msig` over fndsa512 #0, #1 and a secure-element key that counts what it signs, on a chain with a listed DEX whose
/// factory catalogues [`TOKEN`] and [`RECEIVE`], not [`OUTSIDE`].
struct Group {
    t: T,
    se: Arc<Se>,
    kd: Vec<u8>,
    ua: String,
    /// the slots of fndsa512 #0, #1 and of the secure element, in this order
    slots: [MsigSlot; 3],
}

async fn group() -> Group {
    let se = Arc::new(Se::default());
    let t = setup_auth(REGISTRY, None, Some(se.clone()), true).await;
    {
        let mut c = t.chain.lock().unwrap();
        c.timestamp = NOW;
        for (at, name) in [(TOKEN, "SCaaS MetaToken"), (DEX, "SCaaS Dex")] {
            c.domains
                .insert(at.into(), (name.into(), fake_chain::uid()));
        }
        let word = |a: &str| format!("{:0>64}", a.trim_start_matches("0x"));
        c.answers
            .push((DEX.into(), sel("factory()"), format!("0x{}", word(FACTORY))));
        for (at, known) in [(TOKEN, 1), (RECEIVE, 1), (OUTSIDE, 0)] {
            let call = format!("{}{}", sel("versionOf(address)"), word(at));
            c.answers
                .push((FACTORY.into(), call, format!("0x{}{}", w(known), w(known))));
        }
        for sig in ["minNonce(bytes32,uint256)", "mtxNonce(bytes32,uint256)"] {
            c.answers
                .push((TOKEN.into(), sel(sig), format!("0x{}", w(5))));
        }
    }
    let policy = crate::platform::KeyPolicy {
        biometry_current_set: true,
        invalidated_by_enrollment: true,
    };
    let key = crate::account::CreateSeKey {
        seed: t.seed.clone(),
        name: "element".into(),
        policy,
    };
    let element = t.sdk.account().create_se_key(key).await.unwrap();
    let se_kd = se_key().verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec();
    let wallet = Wallet::from_mnemonic(REPO, "").unwrap();
    let ids = [
        (
            FNDSA512,
            wallet.ua_key(FNDSA512, 0, 0).unwrap().ua().unwrap(),
        ),
        (
            FNDSA512,
            wallet.ua_key(FNDSA512, 0, 1).unwrap().ua().unwrap(),
        ),
        (0x0101, scaas_ua::derive_ua(0x0101, &se_kd, false).unwrap()),
    ];
    let of = ids.map(|(kind, id)| MsigMemberArgs {
        kind,
        id: hex(&id),
        weight: 1,
    });
    let s = msig_structure(of.to_vec(), 2).unwrap();
    let at = |i: usize| s.members.iter().position(|m| m.id == of[i].id).unwrap() as u16;
    let slots = [
        member(&t, at(0), FNDSA512, 0),
        member(&t, at(1), FNDSA512, 1),
        MsigSlot::Member {
            index: at(2),
            key: element,
        },
    ];
    let kd = s.typed().unwrap().key_data();
    record(&t, REGISTRY, &kd, &kd, 0, 0b111, 0b111);
    Group {
        se,
        ua: s.ua().unwrap(),
        kd,
        slots,
        t,
    }
}

impl Group {
    fn by(&self, slots: &[&MsigSlot]) -> KeyRef {
        KeyRef::Msig {
            ua: self.ua.clone(),
            slots: slots.iter().map(|s| (*s).clone()).collect(),
        }
    }
    /// The registry's accepted slots, by their place in [`Group::slots`].
    fn accept(&self, which: &[usize]) {
        let bits = which.iter().map(|i| 1 << self.slots[*i].index()).sum();
        record(&self.t, REGISTRY, &self.kd, &self.kd, 0, 0b111, bits);
    }
    fn trade(&self, signer: KeyRef) -> TradeOrder {
        TradeOrder {
            signer,
            chain: "local".into(),
            sell_token: TOKEN.into(),
            dex: DEX.into(),
            receive_token: RECEIVE.into(),
            amount: "1000".into(),
            receive_amount: "2000".into(),
            min_fill: "250".into(),
            fee: "3000".into(),
            relayer: hex(&[0; 20]),
            destination: None,
            flags: 0,
            batch: "7".into(),
            nonce: Some("5".into()),
            valid_until: NOW + 300,
        }
    }
    fn liquidity(&self, signer: KeyRef) -> LiquidityOrder {
        let of = |token: &str, amount: &str| LiquidityToken {
            token: token.into(),
            amount: amount.into(),
        };
        LiquidityOrder {
            signer,
            chain: "local".into(),
            dex: DEX.into(),
            inputs: vec![of(TOKEN, "1000")],
            outputs: vec![of(RECEIVE, "0")],
            position_manager: None,
            position_reader: None,
            position_in: "0".into(),
            position_pool: None,
            tick_lower: 0,
            tick_upper: 0,
            min_liquidity: "0".into(),
            recipient: None,
            fee: "3000".into(),
            relayer: hex(&[0; 20]),
            flags: 0,
            batch: "1".into(),
            nonce: "1".into(),
            valid_until: NOW + 300,
            extra_tokens: vec![],
            partial: false,
        }
    }
    fn lane(&self, signer: KeyRef) -> CancelAll {
        CancelAll {
            signer,
            chain: "local".into(),
            sell_token: TOKEN.into(),
            dex: DEX.into(),
            batch: "7".into(),
            min_nonce: Some("6".into()),
        }
    }
    /// What the gateway was sent, and what the secure element signed.
    fn left(&self) -> (usize, usize) {
        let n = self.se.n.load(Ordering::SeqCst);
        (self.t.chain.lock().unwrap().bodies.len(), n)
    }
    /// The members of `auth`, a `UASig` with nothing beside them, verified as the registry would over `digest`.
    fn verified(&self, auth: &Value, purpose: &str, digest: &str) -> bool {
        assert_eq!(
            (&auth["keyData"], &auth["signature"]),
            (&json!("0x"), &json!("0x"))
        );
        let sigs = auth["members"].as_array().unwrap();
        let sigs: Vec<_> = sigs
            .iter()
            .map(|m| member_of(&m.to_string()).unwrap())
            .collect();
        let fnd = members(&[]);
        let se_kd = se_key().verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec();
        let se_id = scaas_ua::derive_ua(0x0101, &se_kd, false).unwrap();
        let lookup = |id: [u8; 32]| match id == se_id {
            true => Some((0x0101, se_kd.clone())),
            false => fnd(id),
        };
        check_authorization_current(
            &self.kd,
            &id32(&self.ua).unwrap(),
            &scaas_ua::purpose_tag(purpose).unwrap(),
            &id32(digest).unwrap(),
            &[],
            &sigs,
            &domain(),
            &lookup,
            &|_, _| None,
            Some(&all),
        )
        .is_ok()
    }
    fn signed(&self, i: usize, member: String) -> MsigSlot {
        MsigSlot::Signed {
            index: self.slots[i].index(),
            member,
        }
    }
}

/// The tokens a review marks as listed or not, each by the name it has in the order.
fn marked(p: &PreparedOrder) -> Vec<(String, String)> {
    let marks = p.review().into_iter();
    let marks = marks.filter(|f| f.source == Source::Derived && f.name != "dex");
    marks.map(|f| (f.name, f.value)).collect()
}

fn named((name, token): (&str, &str)) -> (String, String) {
    (name.into(), token.into())
}

/// Clauses (3) to (5): each form prepared, a member's part signed on its own device with nothing sent, the submitting device's
/// set verified over the order's digest under `trade`; a trade order's `auth` is what the venue is posted.
#[tokio::test(flavor = "multi_thread")]
async fn msig_signs_an_order_on_two_devices() {
    let g = group().await;
    let dex = g.t.sdk.dex();
    let [a, b, _] = &g.slots;
    let away = dex.prepare_trade_order(g.trade(g.by(&[b]))).await.unwrap();
    let before = g.left();
    let part = dex.member_sign_order(away.clone()).await.unwrap();
    assert_eq!(g.left(), before, "a member's call sends nothing");
    let b_away = g.signed(1, part);
    let p = dex
        .prepare_trade_order(g.trade(g.by(&[a, &b_away])))
        .await
        .unwrap();
    assert_eq!(p.id(), away.id(), "both devices prepared one order");
    let from = p.review().into_iter().find(|f| f.name == "from").unwrap();
    assert_eq!(from.value, g.ua);
    assert_eq!(
        marked(&p),
        [("sellToken", TOKEN), ("receiveToken", RECEIVE)].map(named)
    );
    assert_eq!(dex.place(p.clone()).await.unwrap(), p.id());
    let sent = g.t.chain.lock().unwrap().bodies.last().cloned().unwrap();
    let sent: Value = serde_json::from_str(&sent).unwrap();
    assert!(sent.get("signature").is_none());
    assert_eq!(sent["auth"]["members"].as_array().unwrap().len(), 2);
    assert!(g.verified(&sent["auth"], "trade", &p.id()));
    assert!(
        !g.verified(&sent["auth"], "metatx", &p.id()),
        "another purpose"
    );
    // the part of another order is not combined into this one
    let other = TradeOrder {
        nonce: Some("6".into()),
        ..g.trade(g.by(&[a, &b_away]))
    };
    let other = dex.prepare_trade_order(other).await.unwrap();
    assert_eq!(code(dex.sign_order(other).await), "PreparedStale");
    // a member's call takes one local slot of an `msig`
    for signer in [g.by(&[a, b]), g.by(&[&b_away]), ua_ref(&g.t, FNDSA512, 0)] {
        let p = dex.prepare_trade_order(g.trade(signer)).await.unwrap();
        assert_eq!(code(dex.member_sign_order(p).await), "Argument");
    }
    // a liquidity order the same way, handed to the planner signed
    let away = dex
        .prepare_liquidity_order(g.liquidity(g.by(&[b])))
        .await
        .unwrap();
    let b_away = g.signed(1, dex.member_sign_order(away).await.unwrap());
    let p = g.liquidity(g.by(&[a, &b_away]));
    let p = dex.prepare_liquidity_order(p).await.unwrap();
    let tokens = [("inputs[0].token", TOKEN), ("outputs[0].token", RECEIVE)];
    assert_eq!(marked(&p), tokens.map(named));
    let s = dex.sign_order(p.clone()).await.unwrap();
    let auth: Value = serde_json::from_str(&s.signature).unwrap();
    assert!(g.verified(&auth, "trade", &p.id()));
}

/// Clause (6): the lane's cancel by the slots, one of them on another device, and one order's as an operation.
#[tokio::test(flavor = "multi_thread")]
async fn msig_cancels_what_it_signed() {
    let g = group().await;
    let dex = g.t.sdk.dex();
    let [a, b, _] = &g.slots;
    let before = g.left();
    let part = dex
        .member_sign_cancel_all(g.lane(g.by(&[b])))
        .await
        .unwrap();
    // the floor is not read for a member: it signs the number it was shown
    let unread = CancelAll {
        min_nonce: None,
        ..g.lane(g.by(&[b]))
    };
    assert_eq!(code(dex.member_sign_cancel_all(unread).await), "Argument");
    assert_eq!(g.left(), before, "a member's call sends nothing");
    let id = dex
        .cancel_all(g.lane(g.by(&[a, &g.signed(1, part)])))
        .await
        .unwrap();
    let sent = g.t.chain.lock().unwrap().bodies.last().cloned().unwrap();
    let sent: Value = serde_json::from_str(&sent).unwrap();
    assert_eq!(
        (&sent["from"], &sent["minNonce"]),
        (&json!(g.ua), &json!("6"))
    );
    let td = crate::op::addr20(TOKEN).unwrap();
    let m = json!({"from": g.ua, "batch": "7", "minNonce": "6"});
    let uid = id32(&fake_chain::uid()).unwrap();
    let domain = crate::op::domain_name("token").unwrap();
    let name = "UAInvalidateNonces";
    let td = scaas_ua::wallet::scaas_typed_data(name, Some(domain), &td, CHAIN_ID, &uid, &m);
    let td = td.unwrap();
    assert_eq!(hex(&td.digest().unwrap()), id);
    assert!(g.verified(&sent["auth"], "trade", &id), "the lane's cancel");
    let p = dex
        .prepare_trade_order(g.trade(g.by(&[a, b])))
        .await
        .unwrap();
    let order = dex.sign_order(p).await.unwrap().order;
    let cancel = |slots: &[&MsigSlot]| CancelOrder {
        signer: g.by(slots),
        chain: "local".into(),
        sell_token: TOKEN.into(),
        order: terms(&order),
    };
    let away = dex.prepare_cancel_order(cancel(&[b])).await.unwrap();
    let op = g.t.sdk.op();
    let part = g.signed(1, op.member_sign(away.clone()).await.unwrap());
    let p = dex.prepare_cancel_order(cancel(&[a, &part])).await.unwrap();
    assert_eq!((p.id(), p.entry()), (away.id(), "mtxCancelOrder".into()));
    let (auth, _) = crate::op::submit::signature(&g.t.sdk, &p).await.unwrap();
    assert_eq!(auth["members"].as_array().unwrap().len(), 2);
    assert!(g.verified(&auth, "trade", &p.id()), "one order's cancel");
}

/// CLI-SDK-0041 (4), delta review E-1: a member signs no order whose nonce its own device read, for another floor would make it a
/// second valid order of the same terms. Controls: the order named is signed; the submitting device's nonce may be read.
#[tokio::test(flavor = "multi_thread")]
async fn msig_member_signs_no_nonce_its_device_read() {
    let g = group().await;
    let [a, b, _] = &g.slots;
    let dex = g.t.sdk.dex();
    let unread = |by| TradeOrder {
        nonce: None,
        ..g.trade(by)
    };
    let named = dex.prepare_trade_order(g.trade(g.by(&[b]))).await.unwrap();
    let read = dex.prepare_trade_order(unread(g.by(&[b]))).await.unwrap();
    assert_eq!(read.id(), named.id(), "the same order");
    let refused = dex.member_sign_order(read).await;
    assert_eq!(code(refused), "Argument", "a nonce read, not named");
    let b_away = g.signed(1, dex.member_sign_order(named).await.unwrap());
    let own = dex.prepare_trade_order(unread(g.by(&[a, &b_away]))).await;
    assert_eq!(code(dex.sign_order(own.unwrap()).await), "Ok");
}

/// An order as signed, as its cancel names it.
fn terms(order: &str) -> OrderTerms {
    let o: Value = serde_json::from_str(order).unwrap();
    let s = |k: &str| o[k].as_str().unwrap().to_string();
    OrderTerms {
        from: s("from"),
        receive_token: s("receiveToken"),
        amount: s("amount"),
        receive_amount: s("receiveAmount"),
        min_fill: s("minFill"),
        fee: s("fee"),
        relayer: s("relayer"),
        dex: s("dex"),
        destination: s("destination"),
        flags: 0,
        batch: s("batch"),
        nonce: s("nonce"),
        valid_until: s("validUntil"),
    }
}

/// Clause (2): each form that the DEX itself checks is `MsigDexFormRefused`, no member asked and nothing sent; the same request in
/// the token's form is the control.
#[tokio::test(flavor = "multi_thread")]
async fn msig_forms_the_dex_checks_are_refused() {
    let g = group().await;
    let dex = g.t.sdk.dex();
    let [_, b, se] = &g.slots;
    let by = || g.by(&[se, b]);
    let before = g.left();
    let mut o = g.trade(by());
    o.sell_token = OUTSIDE.into();
    assert_eq!(code(dex.prepare_trade_order(o).await), "MsigDexFormRefused");
    let mut c = g.lane(by());
    c.sell_token = OUTSIDE.into();
    assert_eq!(code(dex.cancel_all(c).await), "MsigDexFormRefused");
    let mut c = g.lane(g.by(&[se]));
    c.sell_token = OUTSIDE.into();
    assert_eq!(
        code(dex.member_sign_cancel_all(c).await),
        "MsigDexFormRefused"
    );
    let p = dex
        .prepare_trade_order(g.trade(g.by(&[se, b])))
        .await
        .unwrap();
    let sent = p.review();
    let of = |k: &str| sent.iter().find(|f| f.name == k).unwrap().value.clone();
    let cancel = |from: String| CancelOrder {
        signer: by(),
        chain: "local".into(),
        sell_token: OUTSIDE.into(),
        order: OrderTerms {
            from,
            receive_token: of("receiveToken"),
            amount: of("amount"),
            receive_amount: of("receiveAmount"),
            min_fill: of("minFill"),
            fee: of("fee"),
            relayer: of("relayer"),
            dex: of("dex"),
            destination: hex(&[0; 20]),
            flags: 0,
            batch: of("batch"),
            nonce: of("nonce"),
            valid_until: of("validUntil"),
        },
    };
    let r = dex.prepare_cancel_order(cancel(hex(&[7; 20]))).await;
    assert_eq!(code(r), "MsigDexFormRefused");
    let mut l = g.liquidity(by());
    l.inputs.push(LiquidityToken {
        token: OUTSIDE.into(),
        amount: "1".into(),
    });
    assert_eq!(
        code(dex.prepare_liquidity_order(l).await),
        "MsigDexFormRefused"
    );
    let mut l = g.liquidity(by());
    l.position_manager = Some("0x5ca00000000000000000000000000000000000c1".into());
    l.position_in = "9".into();
    assert_eq!(
        code(dex.prepare_liquidity_order(l).await),
        "MsigDexFormRefused"
    );
    assert_eq!(g.left(), before, "no member asked, nothing sent");
    assert_eq!(
        code(dex.prepare_liquidity_order(g.liquidity(by())).await),
        "Ok"
    );
    assert_eq!(code(dex.cancel_all(g.lane(by())).await), "Ok");
    assert_eq!(g.left(), (before.0 + 1, before.1 + 1));
}

/// Clause (4): the check comes before any member, by the head's clock when it signs; an order past its window is `PolicyRefused`
/// with no member asked, whatever its slots.
#[tokio::test(flavor = "multi_thread")]
async fn msig_order_past_its_window_asks_no_member() {
    let g = group().await;
    let dex = g.t.sdk.dex();
    let [a, _, se] = &g.slots;
    let trade = dex
        .prepare_trade_order(g.trade(g.by(&[se, a])))
        .await
        .unwrap();
    let pool = dex
        .prepare_liquidity_order(g.liquidity(g.by(&[se, a])))
        .await
        .unwrap();
    let part = dex.prepare_trade_order(g.trade(g.by(&[se]))).await.unwrap();
    let asked = async || {
        let mut codes = vec![];
        for p in [&trade, &pool] {
            codes.push(code(dex.sign_order(p.clone()).await));
        }
        codes.push(code(dex.member_sign_order(part.clone()).await));
        codes
    };
    let before = g.left();
    assert_eq!(asked().await, ["Ok"; 3], "the control");
    assert_eq!(g.left(), (before.0, before.1 + 3));
    g.t.chain.lock().unwrap().timestamp = NOW + 301;
    let before = g.left();
    assert_eq!(asked().await, ["PolicyRefused"; 3]);
    assert_eq!(code(dex.place(trade.clone()).await), "PolicyRefused");
    g.accept(&[0, 1]);
    assert_eq!(
        asked().await,
        ["PolicyRefused"; 3],
        "before the slots are read"
    );
    assert_eq!(g.left(), before, "no member asked, nothing sent");
}

/// Clauses (3) and (4): an `msig` below its accepted weight prepares nothing; a slot not accepted signs nothing; a set below the
/// threshold gives no signature and sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn msig_order_needs_an_active_minimal_set() {
    let g = group().await;
    let dex = g.t.sdk.dex();
    let [a, b, se] = &g.slots;
    let of = async |slots: &[&MsigSlot]| dex.prepare_trade_order(g.trade(g.by(slots))).await;
    let before = g.left();
    let one = of(&[se]).await.unwrap();
    assert_eq!(code(dex.sign_order(one.clone()).await), "UAPoP");
    assert_eq!(code(dex.place(one.clone()).await), "UAPoP");
    assert_eq!(code(dex.cancel_all(g.lane(g.by(&[se]))).await), "UAPoP");
    let more = of(&[se, a, b]).await.unwrap();
    assert_eq!(code(dex.place(more).await), "UAPoP", "a slot to spare");
    g.accept(&[0, 1]);
    let p = of(&[a, se]).await.unwrap();
    assert_eq!(code(dex.place(p).await), "MsigSlotInactive");
    assert_eq!(code(dex.member_sign_order(one).await), "MsigSlotInactive");
    g.accept(&[0]);
    assert_eq!(code(of(&[a, b]).await), "MsigSlotInactive");
    let l = g.liquidity(g.by(&[a, b]));
    assert_eq!(
        code(dex.prepare_liquidity_order(l).await),
        "MsigSlotInactive"
    );
    let c = dex.cancel_all(g.lane(g.by(&[a, b]))).await;
    assert_eq!(code(c), "MsigSlotInactive");
    assert_eq!(g.left(), before, "no member asked, nothing sent");
    g.accept(&[0, 1]);
    let p = of(&[a, b]).await.unwrap();
    assert_eq!(code(dex.place(p).await), "Ok", "the control");
}
