// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A payment from a balance with a second auditor C (SAU-0080 rows 10, 13, 24 and 25; SAU-0077), on the fake nodes of
//! `zether_tax_tests.rs`: shown, built, landed in C's own mappings as `ZetherSecondAuditorLib` stores it, then read by C and by the
//! payee. C is the account `LISTED`, of no part in the token. UNAUDITED.
use super::super::super::zether_second::TransferForm;
use super::super::super::zether_second_read::open_second as read_with;
use super::super::super::*;
use super::super::w32;
use super::sent::asked;
use super::*;
use scaas_rpc::Class;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_second::check_second_auditor;
use std::sync::atomic::Ordering::SeqCst;

const TRANSFER: &str = "mtxConfidentialTransferSecondAuditor";
const TAXED: &str = "mtxConfidentialPayWithTaxSecondAuditor";
/// The chain's limits of the fake node.
const FITS: u64 = 9_000_000;

fn rows() -> Vec<GasBase> {
    let mut out = vec![];
    for legs in 1..=3 {
        for copy in ["audited", "no-copy"] {
            for how in ["inline", "commit"] {
                let v = Some(format!("legs-{legs}.{copy}.{how}"));
                out.push(row(TRANSFER, "zether", v, FITS, Some(4_000_000)));
            }
        }
    }
    for (legs, wide) in [(2, 0), (3, 0), (3, 1)] {
        for env in 0..3 {
            let v = fit_form(legs, wide, env);
            out.push(row(TAXED, "zether", v, FITS, Some(4_000_000)));
        }
    }
    out
}

fn vectors(file: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/zether/{file}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The slot of `label` in the token's own layout, as the contract's tests write it (`state.json`, `layout`): C's words are laid out by it,
/// not by this library's table.
fn laid(label: &str) -> W {
    static LAYOUT: std::sync::LazyLock<Value> =
        std::sync::LazyLock::new(|| vectors("state")["layout"].take());
    let labels = LAYOUT["labels"].as_array().unwrap();
    let i = labels.iter().position(|l| l == label).unwrap();
    let (root, n) = (&LAYOUT["root"], &LAYOUT["slots"][i]);
    add(&w32(root.as_str().unwrap()).unwrap(), dec(n).unwrap().to())
}

/// A world whose chain has the forms' rows, and C with a registry record.
async fn world() -> T {
    let t = T::over(1, Class::Named, Policy::Failover, rows()).await;
    t.all(|c| register(c, LISTED));
    t
}

fn named(a: u32) -> Option<ZetherSecondAuditor> {
    Some(ZetherSecondAuditor {
        ua: hex(&ua(a)),
        pay_id: None,
        confirm: None,
    })
}

fn transfer(t: &T, to: &[(u32, u64)]) -> ZetherTransferMulti {
    let p = t.pay("");
    ZetherTransferMulti {
        seed: p.seed,
        account: BUYER,
        chain: p.chain,
        token: p.token,
        batch: p.batch,
        recipients: to
            .iter()
            .map(|(a, n)| ZetherLeg {
                to_ua: hex(&ua(*a)),
                amount: n.to_string(),
            })
            .collect(),
        decoys: 0,
        decoy_fee: "0".into(),
        ua_signer_gas: 0,
        valid_until_block: 1_000,
        envelope: p.envelope,
        table_bits: Some(18),
        bound_bits: Some(18),
        auditor: None,
        auditor_of: None,
        auditor_check: 0,
        rebuilds: None,
        second_auditor: named(LISTED),
    }
}

async fn shown(t: &T, r: &ZetherTransferMulti) -> Result<ZetherSecondReview, SdkError> {
    let c = t.s.confidential();
    c.zether_transfer_second_auditor_review(r.clone(), false)
        .await
}

async fn sent(t: &T, r: &ZetherTransferMulti) -> Result<Arc<Prepared>, SdkError> {
    let c = t.s.confidential();
    c.prepare_zether_transfer_multi(r.clone()).await
}

fn confirmed(mut r: ZetherTransferMulti, v: &ZetherSecondReview) -> ZetherTransferMulti {
    r.second_auditor.as_mut().unwrap().confirm = Some(v.confirm.clone());
    r
}

/// The transfer shown, then built as it was shown.
async fn built(t: &T, r: &ZetherTransferMulti) -> Result<Arc<Prepared>, SdkError> {
    let v = shown(t, r).await?;
    sent(t, &confirmed(r.clone(), &v)).await
}

/// The row `p` is priced by, its calldata as long as the fit took it for.
fn priced(p: &Prepared, legs: usize) -> String {
    let form = TransferForm {
        legs,
        audited: x(&p.t.message["auditorUA"]).iter().any(|b| *b != 0),
        inline: x(&p.t.message["args"]["sealedMemo"]).is_empty(),
        paid: false,
        decoy_fee: false,
    };
    assert_eq!(form.calldata(), unsigned_len(p), "{}", form.variant());
    assert_eq!(p.t.gas_variants.get().unwrap(), &[form.variant()]);
    form.variant()
}

fn line<'a>(v: &'a [ReviewField], k: &str) -> &'a str {
    let f = v.iter().find(|f| f.name == k);
    &f.unwrap_or_else(|| panic!("no {k}")).value
}

/// Nothing signed and nothing proved, by the SDK's own counters.
fn idle(t: &T) {
    let of = [&t.s.signs, &t.s.proofs].map(|n| n.load(SeqCst));
    assert_eq!(of, [0, 0], "signs, proofs");
}

/// The `op` of the one job `c` was given, waited for: the send runs after `submit` returns.
async fn posted(c: &Fake) -> Value {
    for _ in 0..600 {
        if let Some(b) = c.lock().unwrap().bodies.first() {
            let b: Value = serde_json::from_str(b).unwrap();
            return b["op"].clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no job")
}

fn x(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

/// A point of a message, encoded.
pub(in crate::confidential) fn point(v: &Value) -> Vec<u8> {
    ["x0", "x1", "y0", "y1"].map(|k| x(&v[k])).concat()
}

/// Whether `d`, as the SDK hands it over, proves to someone else that C's copy `[C, D]` on `token` holds `amount`. `by`: C's UA.
pub(in crate::confidential) fn opens(
    d: &ZetherSecondAuditorDisclosure,
    token: &str,
    by: &W,
    copy: &[Vec<u8>; 2],
    amount: u64,
) -> bool {
    use zether_prover::curve::{decode_point, Bls12381};
    use zether_prover::schnorr::{verify_second_opening, SecondEntry};
    let [c_aud2, d_aud] = copy
        .each_ref()
        .map(|p| decode_point::<Bls12381>(p).unwrap());
    let e = SecondEntry::<Bls12381> {
        chain_id: CHAIN_ID,
        chain_uid: w32(&d.place.chain_uid).unwrap(),
        token: addr(token),
        entry_ref: w32(&d.place.entry_ref).unwrap(),
        index: d.index,
        c_aud2,
        d_aud,
        second_auditor: *by,
    };
    verify_second_opening(&e, amount, &unhex(&d.opening).unwrap()).is_ok()
}

/// `entrySecondAuditorMeta`, from the low bit: index(64) | stateCopy(1) | pool(1) | legs(8) | form(8) | landedBlock(64).
pub(in crate::confidential) fn meta_word(
    index: u64,
    copy: bool,
    pool: bool,
    legs: u8,
    form: u8,
    block: u64,
) -> W {
    use alloy::primitives::U256;
    let at = |n: u64, s: usize| U256::from(n) << s;
    let w = at(index, 0)
        | at(copy.into(), 64)
        | at(pool.into(), 65)
        | at(legs.into(), 66)
        | at(form.into(), 74)
        | at(block, 82);
    w.to_be_bytes()
}

/// `r` at the end of `c`'s list with its two words; its position.
fn name_second(c: &Fake, r: &W, by: &W, copy: bool, legs: usize, form: u8) -> u64 {
    let list = map_slot(by, &laid("secondAuditorEntries[U].length"));
    let n = u64::from(get(c, TOKEN, &list)[31]);
    put(c, TOKEN, &list, &be(n + 1));
    put(c, TOKEN, &add(&scaas_ua::keccak256(&list), n), r);
    put(c, TOKEN, &map_slot(r, &laid("entrySecondAuditor[V]")), by);
    let meta = meta_word(n, copy, false, legs as u8, form, 77);
    let at = laid("entrySecondAuditorMeta[V]");
    put(c, TOKEN, &map_slot(r, &at), &meta);
    n
}

/// Writes what the token stores for `p`, the buyer's payment to `receivers` with a second auditor, and the credits.
fn land_second(c: &Fake, p: &Prepared, receivers: &[u32]) -> W {
    let (m, extra) = (&p.t.message, &p.t.extra);
    let a = &m["args"];
    let taxed = p.entry() == TAXED;
    if taxed {
        land(c, p, receivers);
    }
    let n = dec(&a["sendCounter"]).unwrap().to::<u64>();
    let (uid, token, from) = (w32(&uid()).unwrap(), addr(TOKEN), ua(BUYER));
    let r = zether_prover::schnorr::entry_ref(CHAIN_ID, &uid, &token, &from, n);
    let legs: Vec<&Value> = match taxed {
        true => ["net", "tax", "relayFee"][..receivers.len()]
            .iter()
            .map(|k| &a[*k])
            .collect(),
        false => a["legs"].as_array().unwrap().iter().collect(),
    };
    let mut record = x(&a["salt"]);
    record.push(if taxed { 3 } else { 2 });
    for (j, l) in legs.iter().enumerate() {
        for p in [&l["yTo"], &l["cOut"], &a["dOut"], &l["cAud"], &l["dAud"]] {
            record.extend(point(p));
        }
        match (&extra["cAud2"], taxed) {
            (Value::Array(all), false) => record.extend(point(&all[j])),
            (one, true) if j == 0 => record.extend(point(one)),
            _ => {}
        }
    }
    let copy = x(&m["auditorUA"]).iter().any(|b| *b != 0);
    let by = w32(m["secondAuditorUA"].as_str().unwrap()).unwrap();
    name_second(c, &r, &by, copy, legs.len(), if taxed { 3 } else { 1 });
    let origin = map_slot(&r, &add(&ROOT, 18));
    let at = |l| map_slot(&r, &laid(l));
    let memo = [x(&a["salt"]), x(&a["sealedMemo"])].concat();
    let ptr = {
        let mut p = [0xe7; 20];
        p[12..].copy_from_slice(&n.to_be_bytes());
        p
    };
    if !taxed {
        record_origin(c, &r, n, &from);
        put(
            c,
            TOKEN,
            &at("entrySecondAuditorPayId[V]"),
            &w32(m["payId"].as_str().unwrap()).unwrap(),
        );
        for a in receivers {
            credited(c, *a, &r);
        }
        if m["recordMode"].to_string().contains('1') {
            put_bytes(c, &at("secondAuditorRecords[V]"), &record);
            return r;
        }
        put(c, TOKEN, &at("secondAuditorPtrs[V]"), &pad(&ptr));
    } else {
        // the built writer's words, moved: the origin alone stays, the class, the flags, the envelopes and `payId` are C's record's
        let (first, pay_id) = (get(c, TOKEN, &origin), get(c, TOKEN, &add(&origin, 2)));
        let mut tax = [0; 32];
        tax[10..].copy_from_slice(&first[10..]);
        let of = at("secondAuditorTaxRecords[V].envelopes");
        put(c, TOKEN, &of, &tax);
        put(c, TOKEN, &add(&of, 1), &pay_id);
        put(c, TOKEN, &add(&origin, 2), &[0; 32]);
        record_origin(c, &r, n, &from);
        let ptr = versioned(&ptr, receivers.len() == 3);
        put(c, TOKEN, &at("secondAuditorPtrs[V]"), &ptr);
        for built in ["entryPtrs[V]", "memos[V]"] {
            put(c, TOKEN, &at(built), &[0; 32]);
        }
        // the token's built view answers this entry no more, the one of the second auditor's does
        let old = hex(&taxedEntryCall { entryRef: r.into() }.abi_encode());
        let mut c = c.lock().unwrap();
        let i = c.answers.iter().position(|(_, d, _)| *d == old).unwrap();
        let sel = scaas_ua::keccak256(b"secondAuditorTaxedEntry(bytes32)");
        c.answers[i].1 = hex(&[&sel[..4], &r].concat());
    }
    put_bytes(c, &at("secondAuditorMemos[V]"), &memo);
    let code = [&[0u8][..], &record].concat();
    c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
    r
}

/// Another token of the same factory.
pub(in crate::confidential) const OTHER: &str = "0x5ca00000000000000000000000000000000000c7";

/// The factory's words of `token` and of [`OTHER`], for `twin`.
pub(in crate::confidential) fn records(token: &str) -> [String; 2] {
    [token, OTHER].map(|t| hex(&crate::confidential::words::rec_slot(&addr(t))))
}

/// The addresses whose storage the requests `all` read, sorted: every one of them, and of every code, at the one block.
pub(in crate::confidential) fn one_read(all: &[Value]) -> Vec<String> {
    let of = |m: &str, i: usize| -> Vec<String> {
        let some = all.iter().filter(|r| r["method"] == m);
        some.map(|r| r["params"][i].to_string().to_ascii_lowercase())
            .collect()
    };
    let mut blocks = [of("eth_getStorageAt", 2), of("eth_getCode", 1)].concat();
    blocks.sort();
    blocks.dedup();
    assert_eq!(blocks.len(), 1, "one block: {blocks:?}");
    let mut from = of("eth_getStorageAt", 0);
    from.sort();
    from.dedup();
    from.iter()
        .map(|a| a.trim_matches('"').to_owned())
        .collect()
}

fn list_q(a: u32, from: u64) -> ZetherSecondAuditorListRequest {
    ZetherSecondAuditorListRequest {
        chain: "local".into(),
        token: TOKEN.into(),
        ua: hex(&ua(a)),
        from,
    }
}

fn read_q(t: &T, a: u32, r: &W) -> ZetherSecondAuditorReadRequest {
    ZetherSecondAuditorReadRequest {
        seed: t.seed.clone(),
        account: a,
        chain: "local".into(),
        token: TOKEN.into(),
        entry_ref: hex(r),
        table_bits: Some(18),
        bound_bits: Some(18),
    }
}

fn credits_q(t: &T, a: u32) -> ZetherTaxCreditsRequest {
    ZetherTaxCreditsRequest {
        seed: t.seed.clone(),
        account: a,
        chain: "local".into(),
        token: TOKEN.into(),
        handled: 0,
        table_bits: Some(18),
        bound_bits: Some(18),
    }
}

/// Row 24: every statement owed to the payer, each alone, before anything is proved; the payment is the one shown; the SDK names nobody by
/// itself. Row 13: the figure is of the form's own row and the calldata's own length. Then C and the payee read what landed.
#[tokio::test(flavor = "multi_thread")]
async fn second_transfer_shown_built_and_read() {
    let t = world().await;
    let mut r = transfer(&t, &[(SELLER, 120)]);
    r.auditor = Some(ZetherAuditorChoice::Include);
    let id = hex(&[0x5a; 32]);
    r.second_auditor.as_mut().unwrap().pay_id = Some(id.clone());
    let v = shown(&t, &r).await.unwrap();
    idle(&t);
    for (k, want) in [
        ("secondAuditor.ua", &*hex(&ua(LISTED))),
        ("secondAuditor.payId", &id),
        ("payment.from", &hex(&ua(BUYER))),
    ] {
        assert_eq!(line(&v.fields, k), want, "{k}");
    }
    for (k, says) in [
        ("secondAuditor.key", "from the registry"),
        ("secondAuditor.key", "it has no version"),
        ("secondAuditor.public", "in public"),
        ("secondAuditor.reads", "the amount"),
        ("secondAuditor.group", "no decryption of its own"),
    ] {
        assert!(line(&v.fields, k).contains(says), "{k}: {says}");
    }
    assert!(!v.fields.iter().any(|f| f.name == "secondAuditor.cost"));
    // CLI-SDK-0002: a log line holds neither the amount nor the word it can be guessed from
    assert_eq!(format!("{v:?}"), "ZetherSecondReview");

    // the word is of this payment alone
    assert_eq!(code(sent(&t, &r).await), "ConfirmationMissing", "no word");
    let ok = confirmed(r.clone(), &v);
    let mut other = ok.clone();
    other.recipients[0].amount = "121".into();
    assert_eq!(code(sent(&t, &other).await), "ConfirmationMissing");
    let mut other = ok.clone();
    other.second_auditor.as_mut().unwrap().pay_id = None;
    assert_eq!(code(sent(&t, &other).await), "ConfirmationMissing");
    let mut other = ok.clone();
    other.valid_until_block += 1;
    assert_eq!(code(sent(&t, &other).await), "ConfirmationMissing");
    assert_eq!(line(&v.fields, "payment.validUntilBlock"), "1000");
    assert_eq!(line(&v.fields, "payment.decoyFee"), "0");
    idle(&t);

    let p = sent(&t, &ok).await.unwrap();
    assert_eq!(p.entry(), TRANSFER);
    assert_eq!(p.t.message["secondAuditorUA"], hex(&ua(LISTED)));
    assert_eq!(p.t.message["payId"], id);
    assert_eq!(priced(&p, 1), "legs-1.audited.inline");
    // control: without C the built form, and nothing says a second auditor
    let mut plain = r.clone();
    plain.second_auditor = None;
    let plain = sent(&t, &plain).await.unwrap();
    assert_eq!(plain.entry(), "mtxConfidentialTransfer");
    assert!(!plain
        .review()
        .iter()
        .any(|f| f.name.contains("econdAuditor")));
    // the relayed job names C and carries the copies nobody signs: the node builds its calldata from these fields alone
    let q =
        t.s.op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    t.s.op().submit(p.clone(), q).await.unwrap();
    let job = posted(&t.nodes[0]).await;
    assert_eq!(job["entry"], TRANSFER);
    assert_eq!(job["args"]["secondAuditorUA"], hex(&ua(LISTED)));
    assert_eq!(job["args"]["cAud2"], p.t.extra["cAud2"]);
    assert_eq!(job["args"]["cAud2"].as_array().unwrap().len(), 1);

    let c = &t.nodes[0];
    let of = land_second(c, &p, &[SELLER]);
    let cf = t.s.confidential();
    let got = cf
        .zether_second_auditor_list(list_q(LISTED, 0))
        .await
        .unwrap();
    assert_eq!((got.next, got.complete, got.refused.len()), (1, true, 0));
    let e = &got.entries[0];
    assert_eq!((&e.entry_ref, e.landed_block), (&hex(&of), 77));
    assert_eq!(e.form, ZetherSecondAuditorForm::Transfer);
    assert!(e.state_copy);

    let got = cf.zether_second_auditor_read(read_q(&t, LISTED, &of)).await;
    let got = got.unwrap();
    let paid = |a: u32, n: &str| ZetherAuditLeg {
        to: ZetherAuditPaid::Account { ua: hex(&ua(a)) },
        amount: Some(n.into()),
    };
    assert_eq!(got.legs, [paid(SELLER, "120")]);
    // the amount as a whole word: an entry's reference is random hex, which may hold its digits
    let tells = |t: String| {
        t.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| w == "120")
    };
    assert!(tells(serde_json::to_string(&got).unwrap()), "the control");
    assert_eq!(got.pay_id, id);
    assert_eq!(got.payer.unwrap().ua, hex(&ua(BUYER)));
    assert_eq!((&*got.place.token, got.place.of_the_read), (TOKEN, false));
    assert_eq!(got.place.chain_uid, uid());

    // the member's check: the payee, and no amount in the answer
    let q = ZetherSecondAuditorCheckRequest {
        y: hex(&who(LISTED).1),
        chain: "local".into(),
        token: TOKEN.into(),
        entry_ref: hex(&of),
    };
    let checked = cf.zether_second_auditor_check(q).await.unwrap();
    assert_eq!(checked.payees, [hex(&ua(SELLER))]);
    assert!(!tells(serde_json::to_string(&checked).unwrap()));

    let d = |index| ZetherSecondAuditorDisclosureRequest {
        entry: read_q(&t, LISTED, &of),
        index,
    };
    let open = cf.zether_second_auditor_disclose(d(0)).await.unwrap();
    assert_eq!((&*open.amount, open.kind, open.index), ("120", 4, 0));
    // what it hands over is what a third party verifies, of this amount alone
    let copy = [
        &p.t.extra["cAud2"][0],
        &p.t.message["args"]["legs"][0]["dAud"],
    ]
    .map(point);
    let holds = |n| opens(&open, TOKEN, &ua(LISTED), &copy, n);
    assert_eq!([120, 121].map(holds), [true, false]);
    let none = cf.zether_second_auditor_disclose(d(1)).await;
    assert_eq!(code(none), "Argument", "no such leg");

    // the token's own auditor beside it: its copy, out of the same record
    let own = ZetherAuditReadRequest {
        seed: t.seed.clone(),
        account: AUDITOR,
        chain: "local".into(),
        token: TOKEN.into(),
        from_ua: hex(&ua(BUYER)),
        send_counter: dec(&p.t.message["args"]["sendCounter"]).unwrap().to(),
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    let own = cf.zether_audit_read(own).await.unwrap();
    assert_eq!(own.legs, [paid(SELLER, "120")]);

    // the payee: which C the payment names, before it delivers
    let got = cf.zether_received(credits_q(&t, SELLER)).await.unwrap();
    assert_eq!(got.credits[0].amount.as_deref(), Some("120"));
    let c2 = got.credits[0].second_auditor.as_ref().unwrap();
    assert_eq!(
        (&c2.ua, &c2.pay_id, c2.state_copy),
        (&hex(&ua(LISTED)), &id, true)
    );
}

/// Row 25: each refusal by its own name before anything is signed or proved, beside its control.
#[tokio::test(flavor = "multi_thread")]
async fn second_transfer_refused_first() {
    let t = world().await;
    let r = transfer(&t, &[(SELLER, 120)]);
    shown(&t, &r).await.unwrap();
    let with = |a: u32| {
        let mut r = r.clone();
        r.second_auditor = named(a);
        r
    };
    let mut zero = r.clone();
    zero.second_auditor.as_mut().unwrap().ua = hex(&[0; 32]);
    let mut unknown = r.clone();
    unknown.second_auditor.as_mut().unwrap().ua = hex(&[7; 32]);
    for (what, r, want) in [
        ("nobody", &zero, "SecondAuditorRequired"),
        ("no key", &unknown, "SecondAuditorKeyMissing"),
        ("the payer", &with(BUYER), "SecondAuditorAsParty"),
        ("a payee", &with(SELLER), "SecondAuditorAsParty"),
        (
            "the token's auditor",
            &with(AUDITOR),
            "SecondAuditorAsParty",
        ),
    ] {
        assert_eq!(code(shown(&t, r).await), want, "{what}");
        let mut r = r.clone();
        r.second_auditor.as_mut().unwrap().confirm = Some(hex(&[1; 32]));
        assert_eq!(code(sent(&t, &r).await), want, "{what}, built");
    }
    // a token whose payer may leave its auditor out: that auditor is no party then, and its key is the shared one
    t.all(|c| set_auditor(c, 2, AUDITOR, false));
    let mut out = with(AUDITOR);
    out.auditor = Some(ZetherAuditorChoice::Omit);
    let v = shown(&t, &out).await.unwrap();
    assert!(line(&v.fields, "secondAuditor.key").contains("shared"));
    out.auditor = Some(ZetherAuditorChoice::Include);
    assert_eq!(code(shown(&t, &out).await), "SecondAuditorAsParty");
    t.all(|c| set_auditor(c, 1, AUDITOR, false));

    // the two limits of the chain, one gas apart
    let at = |n: u64| block(&t, n);
    let f = {
        at(1_000_000);
        limits(shown(&t, &r).await.unwrap_err())
    };
    assert!(f.total_gas > FITS && f.fits.is_empty());
    at(f.total_gas - 1);
    assert_eq!(code(shown(&t, &r).await), "TX_EXCEEDS_CHAIN_LIMIT");
    at(f.total_gas);
    shown(&t, &r).await.unwrap();
    // a form this chain has no row of
    let bare = T::one().await;
    bare.all(|c| register(c, LISTED));
    let q = transfer(&bare, &[(SELLER, 120)]);
    assert_eq!(code(shown(&bare, &q).await), "GasUnquoted");
    let mut plain = q.clone();
    plain.second_auditor = None;
    idle(&t);
    idle(&bare);
    sent(&bare, &plain).await.unwrap();
}

/// SAU-0061 over the reference table's measured rows: a transfer of more payees than one transaction holds is refused by name at its review,
/// nothing signed or proved, under EIP-7825's cap and under a block smaller than its regular and state gas; the largest that fits is
/// shown. With the token's auditor beside C, and without.
#[tokio::test(flavor = "multi_thread")]
async fn second_transfer_refused_where_its_measured_row_does_not_fit() {
    let mut t = T::over(1, Class::Named, Policy::Failover, vec![]).await;
    let table = crate::GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    t.chain_profile.gas = table.rows;
    let t = t.peer().await;
    let payees: Vec<_> = (40..56).map(|a| (a, 1)).collect();
    t.all(|c| {
        register(c, LISTED);
        payees.iter().for_each(|(a, _)| register(c, *a));
    });
    let mut all = vec![];
    for (mode, fee) in [(1, false), (1, true), (0, false), (0, true)] {
        t.all(|c| set_auditor(c, mode, AUDITOR, false));
        for limit in [200_000_000, 60_000_000] {
            block(&t, limit);
            let mut most = 0;
            for n in 1..=payees.len() {
                let mut r = transfer(&t, &payees[..n]);
                if fee && n > 1 {
                    r.decoy_fee = "1".into();
                }
                let Err(e) = shown(&t, &r).await else {
                    most = n;
                    continue;
                };
                assert_eq!(e.code(), "TX_EXCEEDS_CHAIN_LIMIT", "{n}");
                let f = limits(e);
                let over = (f.regular_gas > 1 << 24, f.total_gas > limit);
                assert!(over.0 || over.1, "{n}: {f:?}");
                assert!(over.0 || limit == 60_000_000, "{n}: {f:?}");
            }
            all.push(most);
        }
    }
    // both auditors, then C alone: under 2^24 and in 60 M, without a fee to the payees and with one
    assert_eq!(all, [13, 12, 13, 11, 14, 13, 13, 13]);
    idle(&t);
}

/// CLI-SDK-0009's Change of 2026-12-31 for a transfer with a second auditor: the quote is its own form's row, the token's auditor named or not,
/// never the direct transfer's; and a `decoyFee` paid to every leg is in the figure or, where the row has none of it, refused by name before
/// the proof.
#[tokio::test(flavor = "multi_thread")]
async fn second_transfer_quoted_by_its_own_form() {
    let on = |base| async {
        let t = T::over(1, Class::Named, Policy::Failover, base).await;
        t.all(|c| register(c, LISTED));
        t
    };
    let v = |copy| Some(format!("legs-2.{copy}.inline"));
    let own = |copy, gas| row(TRANSFER, "zether", v(copy), gas, Some(4_000_000));
    let mut base = vec![own("audited", FITS), own("no-copy", FITS + 1_000_000)];
    // the direct transfer's audited row, dearer and of another entry
    let other = Some("audited".into());
    base.push(row(TRANSFER, "zether", other, 9 * FITS, Some(4_000_000)));
    let t = on(base.clone()).await;
    let mut r = transfer(&t, &[(SELLER, 120), (TAX, 30)]);
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let quoted = |p: Arc<Prepared>| {
        let payer = payer.clone();
        let op = t.s.op();
        async move { op.quote(p, SubmitPath::SelfRelay { payer }).await.unwrap() }
    };
    let with = quoted(built(&t, &r).await.unwrap()).await;
    t.all(|c| set_auditor(c, 0, AUDITOR, false));
    let without = quoted(built(&t, &r).await.unwrap()).await;
    let of = |q: &crate::op::SubmitQuote| q.gas.unwrap();
    assert!((FITS..2 * FITS).contains(&of(&with)), "{with:?}");
    assert!(of(&without) > of(&with), "{without:?}");

    // every leg paid a fee: the row has no figure of it
    r.decoy_fee = "1".into();
    assert_eq!(code(shown(&t, &r).await), "GasCountUnknown");
    for b in &mut base {
        b.per_item_also = Some(crate::GasPerItem {
            item: crate::config::PAID_LEGS.into(),
            gas: 200_000,
            regular: Some(10_000),
            measured_max: Some(3),
        });
    }
    let paid = on(base).await;
    paid.all(|c| set_auditor(c, 0, AUDITOR, false));
    let mut r = transfer(&paid, &[(SELLER, 120), (TAX, 30)]);
    block(&paid, 1_000_000);
    let free = limits(shown(&paid, &r).await.unwrap_err()).total_gas;
    r.decoy_fee = "1".into();
    let all = limits(shown(&paid, &r).await.unwrap_err()).total_gas;
    assert_eq!(all, free + 3 * 200_000, "two legs and the pool");
    idle(&paid);
}

/// Row 24, several payees: C reads every leg, decoys too, and the payer is told so.
#[tokio::test(flavor = "multi_thread")]
async fn second_transfer_every_leg() {
    let t = world().await;
    let r = transfer(&t, &[(SELLER, 120), (TAX, 30)]);
    let v = shown(&t, &r).await.unwrap();
    assert!(line(&v.fields, "secondAuditor.reads").contains("EVERY payee"));
    assert!(line(&v.fields, "secondAuditor.payId").contains("none"));
    let p = built(&t, &r).await.unwrap();
    assert!(unhex(p.t.message["payId"].as_str().unwrap())
        .unwrap()
        .iter()
        .all(|b| *b == 0));
    assert_eq!(priced(&p, 2), "legs-2.audited.inline");
    // every other column of the form: three legs, the record in a contract of its own, no copy for the token's auditor
    let cf = t.s.confidential();
    let mut c3 = r.clone();
    c3.decoys = 1;
    let v = cf.zether_transfer_second_auditor_review(c3.clone(), true);
    let c3 = confirmed(c3, &v.await.unwrap());
    // the registry's list of keys is what decoys are drawn from: C is none (SAU-0004)
    let listed = |all: &[u32]| {
        let kind = be(u64::from(ZETHER_KIND));
        t.all(|c| {
            all.iter().for_each(|a| register(c, *a));
            put(c, REGISTRY, &map_slot(&kind, &be(4)), &be(all.len() as u64));
            for (i, a) in all.iter().enumerate() {
                let at = map_slot(&be(i as u64), &map_slot(&kind, &be(5)));
                put(c, REGISTRY, &at, &ua(*a));
            }
        });
    };
    listed(&[LISTED]);
    let none = cf.prepare_zether_transfer_compact(c3.clone()).await;
    assert_eq!(code(none), "Argument", "nobody to draw but C");
    listed(&[LISTED, AUDITOR, RELAYER]);
    let c3 = cf.prepare_zether_transfer_compact(c3).await.unwrap();
    assert_eq!(priced(&c3, 3), "legs-3.audited.commit");
    t.all(|c| set_auditor(c, 0, AUDITOR, false));
    let bare = built(&t, &r).await.unwrap();
    assert_eq!(priced(&bare, 2), "legs-2.no-copy.inline");
    t.all(|c| set_auditor(c, 1, AUDITOR, false));

    let of = land_second(&t.nodes[0], &p, &[SELLER, TAX]);
    let got = cf.zether_second_auditor_read(read_q(&t, LISTED, &of)).await;
    let mut legs: Vec<_> = got.unwrap().legs;
    legs.sort_by_key(|l| l.amount.clone());
    let amounts: Vec<_> = legs.iter().map(|l| l.amount.as_deref()).collect();
    assert_eq!(amounts, [Some("120"), Some("30")]);
}

/// The taxed payment: shown with C beside the seller's side, landed in its own tax record, read by C (the net alone), by the seller and by
/// the payer that lists it again.
#[tokio::test(flavor = "multi_thread")]
async fn second_tax_shown_built_and_read() {
    let t = world().await;
    let c = &t.nodes[0];
    for a in [SELLER, TAX] {
        publish(c, a, &[1], a);
    }
    let mut r = t.pay("a");
    r.second_auditor = Some(hex(&ua(LISTED)));
    r.reference = ZetherTaxReference {
        pay_no: Some(hex(&[9; 32])),
        seal: ZetherTaxSeal::PayeeAndTaxAccount,
        without: false,
    };
    let v = t.review(&r).await.unwrap();
    assert_eq!(line(&v.fields, "secondAuditor.ua"), hex(&ua(LISTED)));
    for (k, says) in [
        ("secondAuditor.key", "from the registry"),
        ("secondAuditor.public", "in public"),
        ("secondAuditor.reads", "the net amount"),
        ("secondAuditor.reads", "it has no copy"),
        ("secondAuditor.group", "no decryption of its own"),
    ] {
        assert!(line(&v.fields, k).contains(says), "{k}: {says}");
    }
    assert_eq!(format!("{v:?}"), "ZetherTaxReview");
    let mut other = r.clone();
    other.second_auditor = None;
    assert_eq!(code(t.prepare(&other, &v.confirm).await), CHANGED);
    idle(&t);
    let p = t.prepare(&r, &v.confirm).await.unwrap();
    assert_eq!(p.entry(), TAXED);
    let form = TaxForm {
        entry: TAXED,
        bounds: [2, 0],
        fee_leg: false,
        fee_rate: false,
        envelopes: 2,
        ..form()
    };
    assert_eq!(form.calldata(), unsigned_len(&p));
    assert_eq!(p.t.gas_variants.get().unwrap(), &[form.variant()]);
    // a gateway's job names C and carries the copy nobody signs
    let (o, path) = (t.s.op(), SubmitPath::Gateway);
    let q = o.quote(p.clone(), path).await.unwrap();
    o.submit(p.clone(), q).await.unwrap();
    let job = posted(c).await;
    assert_eq!(job["entry"], TAXED);
    for (k, of) in [("secondAuditorUA", &p.t.message), ("cAud2", &p.t.extra)] {
        assert_eq!(job["args"][k], of[k], "{k}");
        assert!(!of[k].is_null(), "{k}");
    }

    let of = land_second(c, &p, &[SELLER, TAX]);
    let cf = t.s.confidential();
    let got = cf.zether_second_auditor_read(read_q(&t, LISTED, &of)).await;
    let got = got.unwrap();
    let legs: Vec<_> = got.legs.iter().map(|l| l.amount.as_deref()).collect();
    assert_eq!(legs, [Some("500")], "the net alone");
    assert_eq!(got.pay_id, arg(&p, "args.payId"));

    let got = cf.zether_tax_credits(credits_q(&t, SELLER)).await.unwrap();
    assert!(got.refused.is_empty());
    let k = &got.credits[0];
    assert_eq!((&*k.amount, k.tax_class), ("500", 1));
    assert_eq!(k.second_auditor.as_ref().unwrap().ua, hex(&ua(LISTED)));
    assert_eq!(k.reference.as_ref().unwrap().pay_no, hex(&[9; 32]));
    // its landing by the versions beside its own pointer
    assert_eq!(k.landing.terms.id, 1);

    let q = ZetherTaxSentRequest {
        seed: t.seed.clone(),
        account: BUYER,
        chain: "local".into(),
        token: TOKEN.into(),
        from: 0,
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    let counters = add(&account(BUYER), 4);
    let mut w = get(c, TOKEN, &counters);
    let n = dec(&p.t.message["args"]["sendCounter"])
        .unwrap()
        .to::<u64>();
    w[..8].copy_from_slice(&(n + 1).to_be_bytes());
    put(c, TOKEN, &counters, &w);
    let got = cf.zether_tax_sent(q).await.unwrap();
    assert!(got.refused.is_empty());
    let s = &got.payments[0];
    assert_eq!((&*s.net, &*s.tax, &*s.entry_ref), ("500", "50", &*hex(&of)));
    assert_eq!(s.second_auditor.as_deref(), Some(&*hex(&ua(LISTED))));
}

/// SAU-0070, the hidden fee beside the chain's limit: it fits and nothing is proposed; it does not and the public one does: refused with
/// both figures, and built only as the payment asked for next; neither fits: the limit's own refusal. Nothing signed or proved before.
#[tokio::test(flavor = "multi_thread")]
async fn second_tax_hidden_fee_unfit() {
    let mut rows = rows();
    rows.retain(|r| r.entry != TAXED);
    let of = |legs, wide, gas| {
        row(
            TAXED,
            "zether",
            fit_form(legs, wide, 0),
            gas,
            Some(4_000_000),
        )
    };
    rows.extend([of(2, 0, 10_000_000), of(3, 1, 14_000_000)]);
    let t = T::over(1, Class::Named, Policy::Failover, rows).await;
    t.all(|c| register(c, LISTED));
    let mut r = t.pay("a");
    r.second_auditor = Some(hex(&ua(LISTED)));
    r.hidden_fee = fee(RELAYER, "5");
    let unfit = |e: SdkError| match e {
        SdkError::HiddenFeeUnfit(f) => *f,
        e => panic!("{e:?}"),
    };
    block(&t, 12_500_000);
    let f = unfit(t.review(&r).await.unwrap_err());
    assert_eq!(f.hidden.block_gas_limit, 12_500_000);
    assert!(f.hidden.total_gas > 12_500_000 && f.public_total_gas <= 12_500_000);
    // each limit one gas apart
    block(&t, f.hidden.total_gas);
    let v = t.review(&r).await.unwrap();
    assert!(!v.fields.iter().any(|f| f.name == "warning.fee"), "hidden");
    block(&t, f.hidden.total_gas - 1);
    unfit(t.review(&r).await.unwrap_err());
    block(&t, f.public_total_gas);
    unfit(t.review(&r).await.unwrap_err());
    block(&t, f.public_total_gas - 1);
    let neither = limits(t.review(&r).await.unwrap_err());
    assert_eq!(neither.total_gas, f.hidden.total_gas);
    idle(&t);
    // the second request, the caller's own: a public fee, which the review says is visible, with its amount and its payee
    block(&t, f.public_total_gas);
    let mut public = r.clone();
    public.hidden_fee = None;
    public.envelope.fee = "5".into();
    public.envelope.fee_recipient = Some(hex(&ua(RELAYER)));
    let v = t.review(&public).await.unwrap();
    let said = line(&v.fields, "warning.fee");
    assert!(said.contains("PUBLIC") && said.contains("5 to"), "{said}");
    assert!(said.contains(&hex(&ua(RELAYER))));
    idle(&t);
}

/// SAU-0004 on the taxed payment: the parties C may not be, each by the one name, and none of them signed for.
#[tokio::test(flavor = "multi_thread")]
async fn second_tax_refused_first() {
    let t = world().await;
    let mut r = t.pay("a");
    r.hidden_fee = fee(RELAYER, "5");
    for a in [BUYER, SELLER, TAX, RELAYER, AUDITOR] {
        r.second_auditor = Some(hex(&ua(a)));
        assert_eq!(code(t.review(&r).await), "SecondAuditorAsParty", "{a}");
    }
    r.second_auditor = Some(hex(&[0; 32]));
    assert_eq!(code(t.review(&r).await), "SecondAuditorRequired");
    r.second_auditor = Some(hex(&[7; 32]));
    assert_eq!(code(t.review(&r).await), "SecondAuditorKeyMissing");
    r.second_auditor = Some(hex(&ua(LISTED)));
    t.review(&r).await.unwrap();
    idle(&t);
}

/// SAU-0042: one position is one payment, whatever reference two of them carry; a position whose reference stands elsewhere, or in
/// another's list, is told and never counted. Paged by the caller.
#[tokio::test(flavor = "multi_thread")]
async fn second_list_counts_each_reference_once() {
    let t = world().await;
    let c = &t.nodes[0];
    let refs: Vec<W> = (1..=66).map(|i| [i; 32]).collect();
    for r in &refs {
        name_second(c, r, &ua(LISTED), true, 1, 1);
        // the same reference of the payer's on each
        put(c, TOKEN, &map_slot(r, &add(&ROOT, 28)), &[0x5a; 32]);
    }
    let cf = t.s.confidential();
    let get_ = |from| cf.zether_second_auditor_list(list_q(LISTED, from));
    let one = get_(0).await.unwrap();
    assert_eq!((one.entries.len(), one.next, one.complete), (64, 64, false));
    let two = get_(one.next).await.unwrap();
    assert_eq!((two.entries.len(), two.next, two.complete), (2, 66, true));
    let all = one.entries.iter().chain(&two.entries);
    let got: Vec<_> = all.map(|e| e.entry_ref.clone()).collect();
    assert_eq!(got, refs.iter().map(|r| hex(r)).collect::<Vec<_>>());
    // the first payment's reference again at the second position, and a third one that names another
    let list = scaas_ua::keccak256(&map_slot(&ua(LISTED), &add(&ROOT, 29)));
    put(c, TOKEN, &add(&list, 1), &refs[0]);
    put(
        c,
        TOKEN,
        &map_slot(&refs[2], &add(&ROOT, 26)),
        &ua(RELAYER2),
    );
    let one = get_(0).await.unwrap();
    assert_eq!((one.entries.len(), one.refused), (62, vec![1, 2]));
    assert_eq!(code(get_(67).await), "Argument");
    assert_eq!(get_(66).await.unwrap().entries.len(), 0, "the end");
}

/// SAU-0038: the records `smartcontracts/vectors` pins for a payment from a balance with C, each at the token's own layout, on the chain
/// and the token they are of. C's key there is no account of a seed, so it is the check without a key that reads them.
#[tokio::test(flavor = "multi_thread")]
async fn second_check_of_the_pinned_records() {
    let t = world().await;
    let c = &t.nodes[0];
    let mut chain_profile = t.chain_profile.clone();
    chain_profile.gateways.clear();
    let url = chain_profile.rpc[0].url.clone();
    let mut sdk = None;
    let ua_of = |y: &Value| scaas_ua::derive_ua(ZETHER_KIND, &x(y), false).unwrap();
    let mut seen = 0;
    for (file, taxed) in [("aud2_transfer", false), ("aud2_tax", true)] {
        for v in vectors(file)["rows"].as_array().unwrap() {
            let what = format!("{file}: {}", v["id"]);
            let (h, r) = (&v["header"], w32(v["entryRef"].as_str().unwrap()).unwrap());
            let (by, legs) = (ua_of(&v["ySecondAuditor"]), v["legs"].as_array().unwrap());
            assert_eq!(v["secondAuditorUA"], hex(&by), "{what}");
            let on = v["auditorOn"].as_bool().unwrap();
            name_second(c, &r, &by, on, legs.len(), if taxed { 3 } else { 1 });
            let counter = dec(&h["sendCounter"]).unwrap().to::<u64>();
            record_origin(c, &r, counter, &ua_of(&v["yFrom"]));
            // every word of the entry, over the row before
            let at = |l| map_slot(&r, &laid(l));
            let (record, memo) = (x(&v["record"]), x(&v["memo"]));
            let inline = !taxed && v["recordMode"] == "BUNDLE";
            let id = if taxed {
                &v["words"]["payId"]
            } else {
                &v["payId"]
            };
            let id = w32(id.as_str().unwrap()).unwrap();
            let (records, memos) = (at("secondAuditorRecords[V]"), at("secondAuditorMemos[V]"));
            let (ptr, tax) = (
                at("secondAuditorPtrs[V]"),
                at("secondAuditorTaxRecords[V].envelopes"),
            );
            let own = at("entrySecondAuditorPayId[V]");
            for slot in [records, memos, ptr, tax, add(&tax, 1), own] {
                put(c, TOKEN, &slot, &[0; 32]);
            }
            if inline {
                put_bytes(c, &records, &record);
            } else {
                put(c, TOKEN, &ptr, &pad(&[0xe7; 20]));
                let code = hex(&[&[0u8][..], &record].concat());
                c.lock().unwrap().code.insert(hex(&[0xe7; 20]), code);
                put_bytes(c, &memos, &memo);
            }
            if taxed {
                let mut w = [0; 32];
                w[11] = dec(&v["taxClass"]).unwrap().to();
                w[10] = u8::from(legs.len() == 3) | u8::from(on) << 1;
                if !v["envelopes"].as_array().unwrap().is_empty() {
                    w[10] |= 12;
                    w[12..].copy_from_slice(&[0xe1; 20]);
                }
                put(c, TOKEN, &tax, &w);
                put(c, TOKEN, &add(&tax, 1), &id);
            } else {
                put(c, TOKEN, &own, &id);
            }
            // the same on the chain and the token of the vectors
            let there = h["token"].as_str().unwrap();
            let records =
                [TOKEN, there].map(|t| hex(&crate::confidential::words::rec_slot(&addr(t))));
            twin(c, TOKEN, there, (FACTORY, records));
            let word = h["chainUid"].as_str().unwrap();
            let named = c.lock().unwrap().code[TOKEN].replace(&uid()[2..], &word[2..]);
            c.lock().unwrap().code.insert(there.into(), named);
            if sdk.is_none() {
                // a frozen word, which no genesis derives: the chain is known by its checkpoint
                c.lock().unwrap().no_block_0 = true;
                chain_profile.chain_uid = word.into();
                let config = SdkConfig {
                    chain_profiles: vec![chain_profile.clone()],
                    store: MemoryStore::new(),
                    authenticator: None,
                    rp_id: None,
                    runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
                    limits: crate::Limits::default(),
                    clock: None,
                    gas_tables: vec![],
                };
                let at = fake_chain::checkpoints(&[&url]);
                sdk = Some(Sdk::open_with_checkpoints(config, at).await.unwrap());
            }
            let q = ZetherSecondAuditorCheckRequest {
                y: v["ySecondAuditor"].as_str().unwrap().into(),
                chain: "local".into(),
                token: there.into(),
                entry_ref: hex(&r),
            };
            let cf = sdk.as_ref().unwrap().confidential();
            let got = cf.zether_second_auditor_check(q.clone()).await;
            let got = got.unwrap_or_else(|e| panic!("{what}: {e:?}"));
            let to: Vec<_> = legs.iter().map(|l| hex(&ua_of(&l["yTo"]))).collect();
            assert_eq!(got.payees, to[..if taxed { 1 } else { to.len() }], "{what}");
            let payer = got.payer.unwrap();
            assert_eq!(
                (payer.ua, payer.send_counter),
                (hex(&ua_of(&v["yFrom"])), counter)
            );
            assert_eq!(
                (got.pay_id, got.place.landed_block),
                (hex(&id), 77),
                "{what}"
            );
            assert_eq!((&*got.place.token, got.place.of_the_read), (there, false));
            // the word of the reference's payer one off: no entry of C's
            let from = add(&at("entryRecords[V].envelopes"), 1);
            put(c, there, &from, &add(&ua_of(&v["yFrom"]), 1));
            let none = cf.zether_second_auditor_check(q).await;
            assert_eq!(code(none), "Argument", "{what}");
            seen += 1;
        }
    }
    assert_eq!(seen, 20);
}

#[cfg(feature = "vectors")]
use scaas_ua::facade::zether::vectors_key_uses as key_uses;
/// How often this thread's Zether keys were used: 0 without the test feature that counts it.
#[cfg(not(feature = "vectors"))]
fn key_uses() -> usize {
    0
}

/// Row 10, SAU-0040: what C's reader refuses it refuses before its key, and it asks the same of a node whoever asks and whatever comes of
/// it, and nothing after.
#[tokio::test(flavor = "multi_thread")]
async fn second_read_refuses_before_the_key() {
    let t = world().await;
    let c = &t.nodes[0];
    let p = built(&t, &transfer(&t, &[(SELLER, 120)])).await.unwrap();
    let of = land_second(c, &p, &[SELLER]);
    let uses = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let read = |q: ZetherSecondAuditorReadRequest| {
        let (s, uses) = (t.s.clone(), uses.clone());
        async move {
            read_with(&s, &q, move |k: &ZetherKey, w: &[u8]| {
                // the check that takes no key refuses the same words
                let free = check_second_auditor(&k.y(), w).err();
                let before = key_uses();
                let got = k.read_second_auditor(w);
                uses.fetch_add(key_uses() - before, SeqCst);
                assert_eq!(got.as_ref().err(), free.as_ref());
                got
            })
            .await
        }
    };
    // whether the key's scalar was used since the last call; a build without `vectors` does not count it
    let used = || uses.swap(0, SeqCst) != 0;
    let counted = cfg!(feature = "vectors");
    let q = read_q(&t, LISTED, &of);
    read(q.clone()).await.unwrap();
    asked(c);
    read(q.clone()).await.unwrap();
    let good = asked(c);
    assert_eq!(used(), counted, "the control: the count sees the key");
    // another account of the same seed: the same requests, and a refusal
    assert_eq!(code(read(read_q(&t, RELAYER2, &of)).await), "Argument");
    assert_eq!(asked(c), good, "who asks shows to no node");
    assert!(!used(), "another's key");
    // the amount above the caller's bound is an outcome, and asks nothing more
    let mut low = q.clone();
    low.bound_bits = Some(6);
    let got = read(low).await.unwrap();
    assert_eq!(got.legs[0].amount, None);
    assert_eq!(asked(c), good, "what opens shows to no node");
    assert_eq!(used(), counted);

    let at = |l| map_slot(&of, &laid(l));
    let list = laid("secondAuditorEntries[U].length");
    let list = scaas_ua::keccak256(&map_slot(&ua(LISTED), &list));
    for (what, slot) in [
        ("no second auditor", at("entrySecondAuditor[V]")),
        ("its meta word", at("entrySecondAuditorMeta[V]")),
        ("the origin", at("entryRecords[V].envelopes")),
        ("the payer", add(&at("entryRecords[V].envelopes"), 1)),
        ("not in the list", list),
    ] {
        let was = get(c, TOKEN, &slot);
        // the origin of the account's first payment: its counter is 0, so another one
        let mut other = [0; 32];
        other[9] = u8::from(was == other);
        put(c, TOKEN, &slot, &other);
        assert_eq!(code(read(q.clone()).await), "Argument", "{what}");
        assert!(!used(), "{what}: before the key");
        put(c, TOKEN, &slot, &was);
        read(q.clone()).await.unwrap();
        assert_eq!(used(), counted, "{what}: the control");
    }
    assert_eq!(code(read(read_q(&t, LISTED, &[8; 32])).await), "Argument");
    assert!(!used(), "no such entry");
    // a table there is none of is the caller's own fault, before anything is asked
    asked(c);
    let mut bad = q.clone();
    bad.table_bits = Some(99);
    assert_eq!(code(read(bad).await), "Argument");
    assert!(asked(c).is_empty());
}

/// SAU-0077 on a payment from a balance: the same words on another token are another reference, refused before the key; a chain that is
/// not the chain profile's is refused before any word of the entry is asked.
#[tokio::test(flavor = "multi_thread")]
async fn second_read_of_its_own_place() {
    let t = world().await;
    let c = &t.nodes[0];
    let p = built(&t, &transfer(&t, &[(SELLER, 120)])).await.unwrap();
    let of = land_second(c, &p, &[SELLER]);
    let cf = t.s.confidential();
    let q = read_q(&t, LISTED, &of);
    cf.zether_second_auditor_read(q.clone()).await.unwrap();
    // one read of one block, of the token and its factory's record of it alone
    asked(c);
    cf.zether_second_auditor_read(q.clone()).await.unwrap();
    let of_read: Vec<Value> = asked(c)
        .into_iter()
        .map(|(m, p)| json!({"method": m, "params": p}))
        .collect();
    let mut want = vec![FACTORY.to_owned(), TOKEN.to_owned()];
    want.sort();
    assert_eq!(one_read(&of_read), want, "no word from a third address");
    fake_chain::twin(c, TOKEN, OTHER, (FACTORY, records(TOKEN)));
    let mut there = q.clone();
    there.token = OTHER.into();
    let got = cf.zether_second_auditor_read(there).await;
    assert_eq!(code(got), "Argument", "its reference is of the first token");

    // a node of the chain whose token names another chain in its own code
    let was = c.lock().unwrap().code[TOKEN].clone();
    let other = was.replace(&uid()[2..], &"77".repeat(32));
    assert_ne!(was, other);
    let code_of = |text: String| c.lock().unwrap().code.insert(TOKEN.into(), text);
    code_of(other);
    let got = cf.zether_second_auditor_read(q.clone()).await;
    assert_eq!(code(got), "ChainProfileMismatch", "the token's own chain");
    code_of(was);
    cf.zether_second_auditor_read(q).await.unwrap();

    let far = T::over(1, Class::Named, Policy::Failover, vec![]).await;
    let c = &far.nodes[0];
    let _ = fake_chain::elsewhere(c);
    asked(c);
    let got = far.s.confidential();
    let got = got
        .zether_second_auditor_read(read_q(&far, LISTED, &of))
        .await;
    assert!(got.is_err());
    assert!(
        !asked(c)
            .iter()
            .any(|(m, _)| m == "eth_getStorageAt" || m == "eth_getCode"),
        "nothing of a token is asked of another chain's node"
    );
}

/// SAU-0070: a payment the token refused for its second auditor is built again on its own nonce, after a new read and a new review, and
/// nothing is sent in between; another reference is another payment.
#[tokio::test(flavor = "multi_thread")]
async fn second_transfer_built_again() {
    let t = world().await;
    let mut r = transfer(&t, &[(SELLER, 120)]);
    let p = built(&t, &r).await.unwrap();
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let op = t.s.op();
    let path = SubmitPath::SelfRelay { payer };
    let q = op.quote(p.clone(), path).await.unwrap();
    let first = op.submit(p.clone(), q).await.unwrap();
    state::when(&t.s, &first, |r| r.state == "sent").await;
    let sends = || t.nodes[0].lock().unwrap().sent.len();
    let before = sends();
    r.valid_until_block += 1;
    r.rebuilds = Some(first.clone());
    assert_eq!(code(built(&t, &r).await), "LaneCommitted", "in flight");
    for why in [
        "SecondAuditorKeyMissing(bytes32)",
        "SecondAuditorAsParty(bytes32)",
    ] {
        t.refused(&first, why).await;
        let again = built(&t, &r).await.unwrap();
        assert_eq!(again.t.message["nonce"], p.t.message["nonce"], "{why}");
        assert_ne!(again.id(), p.id());
    }
    let mut other = r.clone();
    other.second_auditor.as_mut().unwrap().pay_id = Some(hex(&[1; 32]));
    assert_eq!(
        code(built(&t, &other).await),
        "LaneCommitted",
        "another reference"
    );
    // the key gone meanwhile: the new read says so
    let mut gone = r.clone();
    gone.second_auditor = named(LISTED);
    let at = map_slot(&ua(LISTED), &be(0));
    let was = get(&t.nodes[0], REGISTRY, &at);
    put(&t.nodes[0], REGISTRY, &at, &[0; 32]);
    assert_eq!(code(shown(&t, &gone).await), "SecondAuditorKeyMissing");
    put(&t.nodes[0], REGISTRY, &at, &was);
    assert_eq!(sends(), before, "nothing sent in between");
}

/// SAU-0070: an unshield has no form with a second auditor and says so, with nothing read.
#[tokio::test(flavor = "multi_thread")]
async fn second_auditor_of_an_unshield_is_unsupported() {
    let t = world().await;
    let p = t.pay("");
    let of = |second_auditor| ZetherUnshield {
        seed: p.seed.clone(),
        account: BUYER,
        chain: p.chain.clone(),
        token: p.token.clone(),
        batch: p.batch.clone(),
        recipient: hex(&ua(BUYER)),
        amount: "5".into(),
        valid_until_block: 1_000,
        envelope: p.envelope.clone(),
        table_bits: Some(18),
        bound_bits: Some(18),
        second_auditor,
    };
    let cf = t.s.confidential();
    asked(&t.nodes[0]);
    let got = cf.prepare_zether_unshield(of(Some(hex(&ua(LISTED))))).await;
    assert_eq!(code(got), "SecondAuditorFormUnsupported");
    assert!(asked(&t.nodes[0]).is_empty(), "nothing read");
    cf.prepare_zether_unshield(of(None)).await.unwrap();
}
