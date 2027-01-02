// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from the pool over the scripted pool of the scan's tests, whose token also answers its tax views: step A and the
//! taxed step B proved, what each is held to, and what is asked in between. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::VERIFIER;
use super::super::withdraw::field as word_field;
use super::super::world::*;
use super::*;
use crate::confidential::pool_shelf::testing::sec;
use crate::confidential::PqzTaxPay;
use crate::op::tests::committed::{configure, Shelf};
use crate::tax::terms::{
    confFeeFloorsCall, confMinAmtCall, confTaxClassesCall, shieldScaleCall, taxAccountOfCall,
    ConfTaxClass, TaxTerms,
};
use crate::{GasBase, GasRows};
use alloy::primitives::{Address, B256, U256};
use alloy::sol_types::{SolCall, SolValue};
use scaas_ua::facade::pqz_ffi::stmt::pool::PQZH_POOL_TAX_ID_MDS;
use scaas_ua::facade::pqz_pool::PqzPoolSpendWords;
use std::sync::atomic::Ordering::SeqCst;

alloy::sol! {
    function kindOf(bytes32 ua) external view returns (uint16);
    function poolTaxPsid() external view returns (bytes32);
}

const LANE: [u8; 20] = [0xaa; 20];
/// The seller's tax account, and the token's administrator.
const TAX: W = [0x7a; 32];
const ADMIN: W = [0xad; 32];
/// The note, a payment's net and its tax of 10 %.
const V: u64 = 1_000;
const NET: u64 = 100;
const DUE: u64 = 10;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

fn row(kind: &str, regular: u64, state: u64) -> GasBase {
    GasBase {
        variant: None,
        entry: ENTRY.into(),
        kind: kind.into(),
        fresh: true,
        gas: regular + state,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        per_item_also: None,
        regular: Some(regular),
    }
}

/// The reference table's rows, the taxed step B's among them; `form`: at that gas in their place.
fn rows(form: Option<(u64, u64)>) -> GasRows {
    let mut g = two_steps();
    let Some(form) = form else {
        return g;
    };
    g.base.retain(|b| b.entry != ENTRY);
    g.base.push(row("pqz.000", form.0, form.1));
    g.base.push(row("pqz.001", form.0, form.1));
    g.base.push(row("pqz.epoch", 5_000, 100_000));
    g
}

struct Paying {
    w: World,
    note: (PqzAnonNoteId, u32),
}

impl Paying {
    /// A payee's note of [`V`] on a token with one class of exactly 10 %, every account's key at version 1.
    async fn new(form: Option<(u64, u64)>) -> Paying {
        let mut w = World::payee(false).await;
        w.keyed(1);
        // the tax account's key is not the seller's
        let ptr = Address::repeat_byte(0x4c);
        let pk = wallet(OWNER).pqz_key_version(0, 0, 1).unwrap().pk();
        let held = hex(&[&[0u8][..], &pk].concat());
        w.node.c.lock().unwrap().code.insert(low(ptr), held);
        w.node.s.lock().unwrap().keyed_apart = vec![(TAX, ptr)];
        w.sim.paid(V, false, (1, 5));
        w.land();
        // the entry's calldata and its state are above the fake's 30 M (CLI-SDK-0009): the block of `zether_tax_tests`
        w.node.c.lock().unwrap().block_gas_limit = 60_000_000;
        w.over_at(&[], rows(form)).await;
        let p = Paying {
            note: named(one(&w.scan().await)),
            w,
        };
        p.class(100_000, 100_000);
        p.answer(
            TOKEN,
            confMinAmtCall {},
            (0u64, 0u64, 0u64, 0u16).abi_encode(),
        );
        let floors = (0u32, 0u64, 0u32, 0u64, 0u64, 0u16).abi_encode();
        p.answer(TOKEN, confFeeFloorsCall {}, floors);
        p.answer(TOKEN, shieldScaleCall {}, U256::from(1).abi_encode());
        for seller in [OTHER, TAX] {
            let c = taxAccountOfCall {
                seller: B256::from(seller),
            };
            p.answer(TOKEN, c, B256::from(TAX).abi_encode());
            let c = kindOfCall {
                ua: B256::from(seller),
            };
            p.answer(REG, c, 0x0142u32.abi_encode());
        }
        use super::super::pages::abi::{adminCall, pqzVerifyConfigCall, PqzVerifyConfig};
        p.answer(TOKEN, adminCall {}, B256::from(ADMIN).abi_encode());
        let c = pqzVerifyConfigCall::abi_encode_returns(&PqzVerifyConfig::default());
        p.answer(TOKEN, pqzVerifyConfigCall {}, c);
        p
    }

    fn answer<C: SolCall>(&self, to: Address, call: C, ret: Vec<u8>) {
        let (to, data) = (low(to), hex(&call.abi_encode()));
        let mut c = self.w.node.c.lock().unwrap();
        c.answers.retain(|(t, d, _)| !(*t == to && *d == data));
        c.answers.push((to, data, hex(&ret)));
    }

    /// Class 1 takes from `lo` to `hi` ppm.
    fn class(&self, lo: u32, hi: u32) {
        let none = TaxTerms {
            mode: 0,
            taxRateLo: 0,
            taxFloor: 0,
            taxRateHi: 0,
            taxCap: 0,
        };
        let v = vec![ConfTaxClass {
            taxClass: 1,
            terms: TaxTerms {
                mode: if lo == hi { 1 } else { 2 },
                taxRateLo: lo,
                taxRateHi: hi,
                ..none.clone()
            },
            pending: none,
            eta: 0,
            retiresAt: 0,
            version: 1,
        }];
        self.answer(TOKEN, confTaxClassesCall {}, v.abi_encode());
    }

    fn ask(&self) -> PqzAnonTaxPay {
        PqzAnonTaxPay {
            scan: self.w.r.clone(),
            note: self.note.0,
            position: self.note.1,
            payment: "order-7".into(),
            terms: terms(NET, DUE),
            by: PqzAnonCarrier::Own {
                account: hex(&LANE),
                linked: true,
                fee_b: Some("0".into()),
                fee_l: None,
            },
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: 100,
            after_blocks: 100,
            read_with: vec![],
            read_agreed: false,
            paid_confirmed: vec![],
            least_deposits: None,
            second_auditor: None,
        }
    }

    async fn review(&self, r: PqzAnonTaxPay) -> Result<Arc<PqzAnonTaxReview>, SdkError> {
        self.w.sdk.confidential().pqz_anon_tax_review(r).await
    }

    async fn pay(&self, r: Arc<PqzAnonTaxReview>, one: bool) -> Result<Arc<Prepared>, SdkError> {
        self.w.sdk.confidential().pqz_anon_tax_pay(r, one).await
    }

    fn proofs(&self) -> u32 {
        self.w.sdk.proofs.load(SeqCst)
    }

    /// What `submit` writes beside `p`'s row: the payment's record.
    async fn keep(&self, p: &Prepared) {
        let paying = p.t.paying.get().unwrap();
        let was = state::kept_tax(&self.w.sdk, &paying.name).await.unwrap();
        let (was, v) = (was.map(|v| v.to_string()), paying.record.as_ref().unwrap());
        let done = state::keep_tax(&self.w.sdk, &paying.name, was.as_deref(), v);
        done.await.unwrap();
    }

    /// The step A `p` sent and written as the contract writes it, and read by a scan; its nullifier.
    async fn land(&mut self, p: &Prepared) -> String {
        let named = p.t.extra.get("a").map(|a| {
            let of = |k: &str| word_field(a, k).unwrap().try_into().unwrap();
            (of("secondAuditorUA"), of("payId"))
        });
        self.land_as(p, named, None).await
    }

    /// The same as a node gives it that names `named` as its second auditor and its reference, and another `salt`.
    async fn land_as(
        &mut self,
        p: &Prepared,
        named: Option<(W, W)>,
        other: Option<[u8; 16]>,
    ) -> String {
        if p.t.paying.get().is_some() {
            self.keep(p).await;
        }
        let row = p.t.pqz_pool.get().unwrap();
        let Ends::FirstSpend {
            key, salt, change, ..
        } = row.ends.clone()
        else {
            panic!("a first spend")
        };
        let elem = |b: &[u8]| -> [u64; 8] {
            std::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
        };
        let m = &p.t.message;
        let change_index = self.w.sim.hist.push_leaf(elem(&change));
        self.w.sim.spends.push(PqzPoolSpendWords {
            key,
            kind: 3,
            change_index,
            w: 0,
            fee: row.fee,
            fee_b: 0,
            fee_l: 0,
            salt: other.unwrap_or(salt),
            v_memo: [0; 2],
            cw: elem(&word_field(m, "cw").unwrap()),
            w_memo: word_field(m, "wMemo").unwrap().try_into().unwrap(),
            hidden: false,
            paid: None,
        });
        if let Some(named) = named {
            self.w.second.insert(key, named);
        }
        self.w.land();
        self.w.scan().await;
        hex(&word_field(m, "nullifier").unwrap())
    }

    fn on(&self, nullifier: &str) -> PqzAnonTaxContinue {
        PqzAnonTaxContinue {
            scan: self.w.r.clone(),
            nullifier: nullifier.into(),
            payment: "order-7".into(),
            payee: hex(&OTHER),
            by: None,
            valid_blocks: 100,
            terms: None,
            untaxed: false,
            read_with: vec![],
            read_agreed: false,
        }
    }

    async fn next(&self, r: PqzAnonTaxContinue) -> Result<PqzAnonTaxNext, SdkError> {
        self.w.sdk.confidential().pqz_anon_tax_continue(r).await
    }

    /// Reviewed, confirmed, proved and landed.
    async fn stepped(form: Option<(u64, u64)>) -> (Paying, String) {
        let mut p = Paying::new(form).await;
        let r = p.review(p.ask()).await.unwrap();
        let a = p.pay(r, true).await.unwrap();
        let nf = p.land(&a).await;
        (p, nf)
    }
}

/// The measured rows fit.
const FITS: Option<(u64, u64)> = None;

fn terms(net: u64, tax: u64) -> PqzAnonTaxTerms {
    PqzAnonTaxTerms {
        pay: PqzTaxPay::Amounts {
            payee: hex(&OTHER),
            net: net.to_string(),
            tax: tax.to_string(),
            class: 1,
        },
        hidden_fee: None,
        quote: None,
        reference: PqzTaxReference {
            pay_no: None,
            seal: PqzTaxSeal::HandedOver,
            without: true,
        },
    }
}

fn shown(r: &[ReviewField], n: &str) -> Option<String> {
    r.iter().find(|f| f.name == n).map(|f| f.value.clone())
}

fn ready(n: PqzAnonTaxNext) -> Arc<Prepared> {
    match n {
        PqzAnonTaxNext::Owed(PqzAnonOwed::Ready { prepared }) => prepared,
        n => panic!("{n:?}"),
    }
}

fn anew(n: PqzAnonTaxNext) -> Arc<PqzAnonTaxReview> {
    match n {
        PqzAnonTaxNext::Confirm(r) => r,
        n => panic!("{n:?}"),
    }
}

/// How often the node was asked for `C`.
fn asked<C: SolCall>(w: &World) -> usize {
    let sel = hex(&C::SELECTOR);
    let all = traced(&w.node);
    all.iter().filter(|r| r.to_string().contains(&sel)).count()
}

/// PPX-0060, PPX-0013: everything is shown before the first proof, one confirmation makes step A, and after it lands the taxed step B
/// is built from what was kept: with no question, and with no read that names a party.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_one_confirmation() {
    let mut p = Paying::new(FITS).await;
    let r = p.review(p.ask()).await.unwrap();
    assert_eq!(p.proofs(), 0, "nothing proved before the confirmation");
    let f = r.fields();
    for (n, v) in [
        ("payment.payee", hex(&OTHER)),
        ("payment.taxAccount", hex(&TAX)),
        ("payment.net", NET.to_string()),
        ("payment.tax", DUE.to_string()),
        ("payment.total", (NET + DUE).to_string()),
        ("note.value", V.to_string()),
        ("note.change", (V - NET - DUE).to_string()),
        ("transactions", "2".into()),
    ] {
        assert_eq!(shown(&f, n), Some(v), "{n}");
    }
    assert!(shown(&f, "own-account").is_some());
    // one deposit could have paid: that is confirmed on its own, and the review still serves
    assert!(r.one_deposit());
    assert!(shown(&f, "warning.deposit").is_some());
    let no = p.pay(r.clone(), false).await;
    assert_eq!((code(no), p.proofs()), ("ConfirmationMissing", 0));
    let a = p.pay(r.clone(), true).await.unwrap();
    assert_eq!((a.entry(), p.proofs()), ("mtxPoolWithdrawStepA".into(), 1));
    assert_eq!(code(p.pay(r, true).await), "Argument", "one use");
    let row = a.t.pqz_pool.get().unwrap();
    assert_eq!((row.class, row.owes), (Class::FirstSpend, (true, false)));
    let nf = p.land(&a).await;
    traced(&p.w.node);
    let b = ready(p.next(p.on(&nf)).await.unwrap());
    assert_eq!(asked::<taxAccountOfCall>(&p.w), 0, "no read names a party");
    assert_eq!((b.entry(), p.proofs()), (ENTRY.into(), 2));
    let key = nullifier_key(&unhex(&nf).unwrap());
    let row = b.t.pqz_pool.get().unwrap();
    assert_eq!(row.ends, Ends::Continuation { key, event: 6 });
    let text = |k: &str| b.t.message[k].to_string().replace('"', "");
    assert_eq!(text("taxAccount"), hex(&TAX));
    assert_eq!(
        (text("relayer"), text("taxClass")),
        (hex(&LANE), "1".into())
    );
    // landed: nothing is owed
    p.land_taxed(&b, &nf);
    p.w.scan().await;
    let n = p.next(p.on(&nf)).await.unwrap();
    let landed = matches!(n, PqzAnonTaxNext::Owed(PqzAnonOwed::Landed));
    assert!(landed, "{n:?}");
}

impl Paying {
    /// The taxed step B `b` of `nf` written as the contract writes it.
    fn land_taxed(&mut self, b: &Prepared, nf: &str) {
        let (m, out) = (&b.t.message, &b.t.extra["out"]);
        let bytes = |v: &Value| unhex(v.as_str().unwrap()).unwrap();
        let n = |k: &str| m[k].to_string().replace('"', "").parse::<u64>().unwrap();
        let mut terms = vec![];
        for (k, wide) in [
            ("taxRateLo", false),
            ("taxFloor", true),
            ("taxRateHi", false),
            ("taxCap", true),
            ("minAmt", true),
            ("feeRateLo", false),
            ("feeFloor", true),
        ] {
            terms.extend(&n(k).to_be_bytes()[if wide { 0 } else { 4 }..]);
        }
        let [net, tax] = ["vNet", "vTax"].map(|k| bytes(&out[k]));
        let code = super::super::written::taxed_blob(
            &super::super::pages::El::from_slice(&unhex(nf).unwrap()),
            (bytes(&m["salt"]).try_into().unwrap(), &bytes(&out["uPay"])),
            [(&[&net], OTHER), (&[&tax], TAX)],
            (
                bytes(&m["payId"]).try_into().unwrap(),
                terms.try_into().unwrap(),
            ),
            &[1, 1],
        );
        let key = nullifier_key(&unhex(nf).unwrap());
        let blob = payout_ptr(&key);
        use crate::confidential::pqz_received::abi::{taxedBlobCall, TaxedBlobView};
        let record = TaxedBlobView {
            part: 1,
            pool: true,
            taxClass: 1,
            ..Default::default()
        };
        self.answer(TOKEN, taxedBlobCall { blob }, record.abi_encode());
        let mut c = self.w.node.c.lock().unwrap();
        c.code.insert(low(blob), hex(&code));
        drop(c);
        self.w.spends.push((key, 6));
        self.w.land();
    }
}

/// PPX-0044, PPX-0062: the payer reads its own payment from the log and the blob alone, a wallet restored from its words too; the
/// record and the blob are asked for the same whoever reads.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_read_trace_payer_equals_nonpayer() {
    let (mut p, nf) = Paying::stepped(FITS).await;
    let b = ready(p.next(p.on(&nf)).await.unwrap());
    p.land_taxed(&b, &nf);
    for words in [None, Some(PAYEE)] {
        let n = match words {
            None => p.w.scan().await,
            Some(w) => p.w.restored(w).await,
        };
        let s = &one(&n).spends[0];
        let t = s.tax.as_ref().unwrap();
        assert_eq!(
            (t.payee.clone(), t.tax_account.clone()),
            (hex(&OTHER), hex(&TAX))
        );
        assert_eq!((&t.fee_payee, t.tax_class), (&None, 1));
        let a = &t.amounts;
        let of = |s: &str| s.parse::<u64>().unwrap();
        assert_eq!((of(&a.net), of(&a.tax)), (NET, DUE));
        assert!(s.owes.is_none(), "{:?}", s.owes);
    }
    let blob = payout_ptr(&nullifier_key(&unhex(&nf).unwrap()));
    let about = |w: &World| {
        let all = traced(&w.node);
        let of = low(blob)[2..].to_owned();
        let named = all.into_iter().filter(|r| r.to_string().contains(&of));
        named.collect::<Vec<_>>()
    };
    about(&p.w);
    p.w.restored(PAYEE).await;
    let mine = about(&p.w);
    p.w.restored(OWNER).await;
    assert!(mine.len() >= 2, "its record and its code: {mine:?}");
    assert_eq!(mine, about(&p.w));
}

/// PPX-0062: an event this release does not know stops the scan by name, never as an empty page.
#[tokio::test(flavor = "multi_thread")]
async fn pool_scan_stops_at_an_unknown_spend_event() {
    let (mut p, nf) = Paying::stepped(FITS).await;
    p.w.scan().await;
    p.w.spends.push((nullifier_key(&unhex(&nf).unwrap()), 11));
    p.w.land();
    assert_eq!(code(p.w.try_scan().await), "PoolReleaseUnsupported");
}

/// PPX-0050: the count is of the deposits a spend made now could have come from, the two singletons and the unknown each in words of
/// its own; a taxed step B counts step A's, not today's.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_feasible_set_warning() {
    let mut p = Paying::new(FITS).await;
    // the class takes 10 % of at least this: a spend that is a payment gave up `NET + DUE`
    let least = (NET, 0u64, 0u64, 0u16).abi_encode();
    p.answer(TOKEN, confMinAmtCall {}, least);
    let warned = |r: &PqzAnonTaxReview| shown(&r.fields(), "warning.deposit");
    let r = p.review(p.ask()).await.unwrap();
    assert!(warned(&r).unwrap().starts_with("one feasible deposit"));
    // a deposit too small to have paid is none of them, one that could have is
    p.w.sim.paid(NET, false, (1, 6));
    p.w.land();
    p.w.scan().await;
    assert!(p.review(p.ask()).await.unwrap().one_deposit());
    p.w.sim.paid(V, false, (1, 7));
    p.w.land();
    p.w.scan().await;
    let r = p.review(p.ask()).await.unwrap();
    assert_eq!((r.one_deposit(), warned(&r)), (false, None));
    assert_eq!(shown(&r.fields(), "deposits.feasible"), Some("2".into()));
    assert_eq!(shown(&r.fields(), "deposits.auditor"), None, "no auditor");
    let enough = PqzAnonTaxPay {
        least_deposits: Some(2),
        ..p.ask()
    };
    let enough = p.review(enough).await.unwrap().fields();
    assert_eq!(shown(&enough, "deposits.feasible"), None);
    let a = p.pay(r, false).await.unwrap();
    let nf = p.land(&a).await;
    // two more since: they paid nothing of it
    for k in [8, 9] {
        p.w.sim.paid(V, false, (1, k));
    }
    p.w.land();
    p.w.scan().await;
    let next = PqzAnonTaxContinue {
        terms: Some(terms(NET, DUE)),
        ..p.on(&nf)
    };
    // nothing changed, though it was given again
    ready(p.next(next).await.unwrap());
}

/// PPX-0060, PPX-0046: a taxed step B over the chain's limit, or of no known figure, refuses before step A, with nothing proved. The
/// control is the first test's.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_operation_fit_before_step_a() {
    let p = Paying::new(Some((17_000_000, 22_300_000))).await;
    let e = p.review(p.ask()).await.unwrap_err();
    let SdkError::TxExceedsChainLimit(f) = e else {
        panic!("{e:?}")
    };
    assert_eq!((f.regular_cap, f.fits), (Some(1 << 24), vec![]));
    let mut w = p;
    let mut bare = two_steps();
    bare.base.retain(|b| b.entry != ENTRY);
    w.w.over_at(&[], bare).await;
    assert_eq!(code(w.review(w.ask()).await), "GasUnquoted");
    assert_eq!(w.proofs(), 0);
}

/// PPX-0060: nothing lets the amount go to the seller untaxed but the person's own word, given to the payment's own call.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_never_untaxed_silently() {
    // known as a taxed one by its step A's row
    let (p, _, nf) = submitted().await;
    let by = PqzAnonOwedBy::Own {
        account: hex(&LANE),
        linked: true,
        fee_recipient: None,
    };
    let c = p.w.sdk.confidential();
    let plain = c.pqz_anon_withdraw_owed(p.w.r.clone(), nf.clone(), by.clone(), 100);
    assert_eq!(code(plain.await), "ConfirmationMissing");
    assert_eq!(p.proofs(), 1);
    let r = PqzAnonTaxContinue {
        untaxed: true,
        by: Some(by),
        ..p.on(&nf)
    };
    let b = ready(p.next(r).await.unwrap());
    assert_eq!((b.entry(), p.proofs()), ("mtxPoolWithdrawStepB".into(), 2));
}

/// PPX-0060: the plain call says that it may pay a seller without tax where this wallet has no record of the step A; its own row of a
/// plain one says that there is nothing to say, and one of a taxed one refuses the call.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_plain_step_b_of_an_unknown_origin_says_so() {
    let unknown = Paying::stepped(FITS).await;
    let (plain, _, nf) = submitted_as(false).await;
    for ((p, nf), want) in [(unknown, true), ((plain, nf), false)] {
        let by = PqzAnonOwedBy::Own {
            account: hex(&LANE),
            linked: true,
            fee_recipient: None,
        };
        let c = p.w.sdk.confidential();
        let owed = c.pqz_anon_withdraw_owed(p.w.r.clone(), nf, by, 100).await;
        let PqzAnonOwed::Ready { prepared } = owed.unwrap() else {
            panic!("to be sent")
        };
        assert_eq!(prepared.entry(), "mtxPoolWithdrawStepB");
        let said = shown(&prepared.review(), "warning.origin_unknown");
        assert_eq!(said.is_some(), want, "no record: {want}");
        assert!(said.is_none_or(|v| v.contains("without tax")));
    }
    // the third case, a row that says taxed: `pool_tax_never_untaxed_silently`
}

/// PPX-0060: another split after step A is shown before it is proved; one that is not the amount step A holds is refused.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_resplit_prompt() {
    let mut p = Paying::new(FITS).await;
    p.class(0, 200_000);
    let a = p.pay(p.review(p.ask()).await.unwrap(), true).await.unwrap();
    let nf = p.land(&a).await;
    let with = |net, tax| PqzAnonTaxContinue {
        terms: Some(terms(net, tax)),
        ..p.on(&nf)
    };
    let more = p.next(with(NET, DUE + 1)).await;
    assert!(more.is_err() && p.proofs() == 1, "{more:?}");
    let r = anew(p.next(with(NET + 5, DUE - 5)).await.unwrap());
    assert_eq!(p.proofs(), 1, "shown first");
    assert_eq!(shown(&r.fields(), "payment.tax"), Some("5".into()));
    let b = p.pay(r, true).await.unwrap();
    assert_eq!((b.entry(), p.proofs()), (ENTRY.into(), 2));
    p.keep(&b).await;
    // the control: what was confirmed asks nothing
    ready(p.next(p.on(&nf)).await.unwrap());
}

/// PPX-0030: a raise of the least amount announced and not in force is shown with its value and its time. The controls: none, and one
/// in force by the read. A record written before it was kept opens and knows of none.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_announced_raise_of_the_least_amount_is_shown() {
    let p = Paying::new(FITS).await;
    let now = p.w.node.c.lock().unwrap().timestamp;
    for (pending, eta, want) in [(0, 0, false), (50u64, now + 1_000, true), (50, now, false)] {
        let min = (0u64, pending, eta, 1u16).abi_encode();
        p.answer(TOKEN, confMinAmtCall {}, min);
        let r = PqzAnonTaxPay {
            payment: format!("until {want} {eta}"),
            ..p.ask()
        };
        let f = p.review(r).await.unwrap().fields();
        let seen = |n: &str| shown(&f, n);
        let of = |v: u64| want.then(|| v.to_string());
        assert_eq!(seen("payment.minAmtAnnounced"), of(pending), "at {eta}");
        assert_eq!(seen("payment.minAmtChangesAt"), of(eta), "at {eta}");
    }
    let mut ask = p.ask();
    ask.payment = "older".into();
    let r = p.review(ask).await.unwrap();
    let held = r.ready.lock().unwrap();
    let Some(Ready::StepA(a)) = held.as_ref() else {
        panic!("a step A")
    };
    let mut old = serde_json::to_value(&a.bound.record.read).unwrap();
    assert!(old
        .as_object_mut()
        .unwrap()
        .remove("min_announced")
        .is_some());
    let old: Read = serde_json::from_value(old).unwrap();
    assert_eq!(old.min_announced, None);
}

/// PPX-0030: the hidden fee is shown as an amount and as a share of the whole amount paid, rounded up.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_hidden_fee_is_shown_as_a_share() {
    let p = Paying::new(FITS).await;
    let r = p.review(p.ask()).await.unwrap();
    assert_eq!(shown(&r.fields(), "payment.hiddenFeePpm"), Some("0".into()));
    let held = r.ready.lock().unwrap();
    let Some(Ready::StepA(a)) = held.as_ref() else {
        panic!("a step A")
    };
    // no fee stands beside the own account: the values as a relayer's payment has them
    let mut s = a.prepared.shown().clone();
    (s.hidden_fee, s.total) = (3, NET + DUE + 3);
    let f = fields(&s, &a.step.terms, &a.bound.record.read, &[], FEW).unwrap();
    assert_eq!(shown(&f, "payment.hiddenFee"), Some("3".into()));
    let ppm = shown(&f, "payment.hiddenFeePpm");
    assert_eq!(ppm, Some("26549".into()), "3 of 113");
}

/// PPX-0050: a step B shown again counts against the caller's own threshold, given at the review; none: 10.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_step_b_shown_again_keeps_the_threshold() {
    for (least, want) in [(None, Some("2".to_owned())), (Some(2), None)] {
        let mut p = Paying::new(FITS).await;
        p.class(0, 200_000);
        p.w.sim.paid(V, false, (1, 7));
        p.w.land();
        p.w.scan().await;
        let mut ask = p.ask();
        ask.least_deposits = least;
        let r = p.review(ask).await.unwrap();
        assert_eq!(shown(&r.fields(), "deposits.feasible"), want, "{least:?}");
        let a = p.pay(r, false).await.unwrap();
        let nf = p.land(&a).await;
        let other = PqzAnonTaxContinue {
            terms: Some(terms(NET + 5, DUE - 5)),
            ..p.on(&nf)
        };
        let r = anew(p.next(other).await.unwrap());
        assert_eq!(shown(&r.fields(), "deposits.feasible"), want, "{least:?}");
    }
}

/// PPX-0013: a seller's key the scan saw replaced makes the kept read serve no more: nothing is rebuilt before the person saw the new
/// one, and then the payment is shown again.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_key_replaced_between_steps() {
    let (p, nf) = Paying::stepped(FITS).await;
    p.w.keyed(2);
    p.w.later();
    p.w.scan().await;
    assert_eq!(code(p.next(p.on(&nf)).await), "TaxReadUnconfirmed");
    assert_eq!(p.proofs(), 1);
    let c = p.w.sdk.confidential();
    let (scan, id, to) = (p.w.r.clone(), "order-7".to_owned(), hex(&OTHER));
    let read = c.pqz_anon_tax_reread(scan.clone(), id.clone(), to.clone(), None);
    let read = read.await.unwrap();
    assert!(!read.changes.is_empty());
    let waits = p.next(p.on(&nf)).await;
    assert_eq!(code(waits), "TaxReadUnconfirmed", "until it is confirmed");
    let seen = c.pqz_anon_tax_confirm(scan, id, to, read.confirm);
    seen.await.unwrap();
    let r = anew(p.next(p.on(&nf)).await.unwrap());
    let b = p.pay(r, true).await.unwrap();
    assert_eq!(
        b.t.message["payeeKeyVersion"].to_string().replace('"', ""),
        "2"
    );
}

/// PQP-0093: whoever sends it from the person's own account pays no fee, public or hidden; and what a withdraw refuses is refused.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_refused_before_a_proof() {
    let p = Paying::new(FITS).await;
    let of = |edit: &dyn Fn(&mut PqzAnonTaxPay)| {
        let mut r = p.ask();
        edit(&mut r);
        r
    };
    let own = |linked: bool, fee_b: Option<&str>| PqzAnonCarrier::Own {
        account: hex(&LANE),
        linked,
        fee_b: fee_b.map(str::to_owned),
        fee_l: None,
    };
    let fee = Some(PqzHiddenFee {
        payee: hex(&ADMIN),
        amount: "3".into(),
    });
    for (what, r, e) in [
        (
            "not shown",
            of(&|r| r.by = own(false, None)),
            "ConfirmationMissing",
        ),
        (
            "a public fee",
            of(&|r| r.by = own(true, Some("3"))),
            "Argument",
        ),
        (
            "a hidden fee",
            of(&|r| r.terms.hidden_fee = fee.clone()),
            "Argument",
        ),
        ("no fee named", of(&|r| r.by = own(true, None)), "Argument"),
        ("no block after", of(&|r| r.after_blocks = 0), "Argument"),
        ("no payment id", of(&|r| r.payment.clear()), "Argument"),
        (
            "above the note",
            of(&|r| r.terms = terms(910, 91)),
            "Argument",
        ),
    ] {
        assert_eq!(code(p.review(r).await), e, "{what}");
    }
    let off = p.review(of(&|r| r.terms = terms(NET, DUE - 1))).await;
    assert!(matches!(off, Err(SdkError::Tax(_))), "outside the class");
    // the control: the request each of them changes in one place
    p.review(of(&|r| r.by = own(true, Some("0"))))
        .await
        .unwrap();
    assert_eq!(p.proofs(), 0);
}

/// PPX-0013, PPX-0060: the app closed between the steps: the taxed step B is built from the sealed record, with no question and no read
/// that names a party. The control has no record, and says so instead of asking about the seller.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_restart_between_steps() {
    let (mut p, nf) = Paying::stepped(FITS).await;
    p.w.over_at(&[], rows(FITS)).await;
    traced(&p.w.node);
    let b = ready(p.next(p.on(&nf)).await.unwrap());
    assert_eq!((b.entry(), p.proofs()), (ENTRY.into(), 1));
    let other = PqzAnonTaxContinue {
        payment: "order-8".into(),
        ..p.on(&nf)
    };
    assert_eq!(code(p.next(other).await), "TaxReadUnconfirmed");
    assert_eq!(asked::<taxAccountOfCall>(&p.w), 0);
}

/// PPX-0060: what the confirmation says of the ways out after step A: that only the taxed form finishes the payment, and that the
/// token's administrator can revoke its verifier. The control says neither.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_warns_of_the_ways_out_before_step_a() {
    use super::super::pages::abi::{pqzVerifyConfigCall, PqzVerifyConfig};
    let mut p = Paying::new(FITS).await;
    let said = async |p: &Paying| {
        let f = p.review(p.ask()).await.unwrap().fields();
        [tax::ONLY_TAXED_FITS, tax::VERIFIER_REVOCABLE].map(|l| shown(&f, l.0).is_some())
    };
    assert_eq!(said(&p).await, [false, false]);
    for (fixed_, want) in [(false, true), (true, false)] {
        let c = PqzVerifyConfig {
            pqzVerifyMode: 1,
            fixed_,
            ..Default::default()
        };
        let c = pqzVerifyConfigCall::abi_encode_returns(&c);
        p.answer(TOKEN, pqzVerifyConfigCall {}, c);
        assert_eq!(said(&p).await, [false, want], "fixed: {fixed_}");
    }
    let mut g = rows(FITS);
    let of = g.base.iter_mut();
    for b in of.filter(|b| b.entry == "mtxPoolWithdrawStepB") {
        b.regular = Some(17_000_000);
        b.gas = b.gas.max(17_000_000);
    }
    p.w.over_at(&[], g).await;
    assert_eq!(said(&p).await, [true, false]);
    assert_eq!(p.proofs(), 0);
}

/// PPX-0050: two payments built with the defaults to one seller differ in no public field but the commitments, the ciphertexts, the
/// nullifier, the salt and `payId`; the reference is on, sealed to nobody.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_defaults() {
    let mut built = vec![];
    for _ in 0..2 {
        let mut p = Paying::new(FITS).await;
        let mut ask = p.ask();
        ask.terms.reference = PqzTaxReference::default();
        let a = p.pay(p.review(ask).await.unwrap(), true).await.unwrap();
        let nf = p.land(&a).await;
        let b = ready(p.next(p.on(&nf)).await.unwrap());
        built.push((a.t.message.clone(), b.t.message.clone()));
    }
    let differ = |a: &Value, b: &Value| -> Vec<String> {
        let (a, b) = (a.as_object().unwrap(), b.as_object().unwrap());
        assert!(a.keys().eq(b.keys()));
        a.keys().filter(|k| a[*k] != b[*k]).cloned().collect()
    };
    let (x, y) = (&built[0], &built[1]);
    let own_a = ["nullifier", "changeLeaf", "vMemo", "salt", "cw", "wMemo"];
    let own_b = ["nullifier", "salt", "payId", "openingsHash"];
    for (name, a, b, own) in [
        ("step A", &x.0, &y.0, &own_a[..]),
        ("step B", &x.1, &y.1, &own_b[..]),
    ] {
        let d = differ(a, b);
        let other: Vec<_> = d.iter().filter(|k| !own.contains(&k.as_str())).collect();
        assert!(other.is_empty(), "{name}: {other:?}");
        assert!(d.iter().any(|k| k == "salt"), "{name}: two payments");
    }
    assert_ne!(x.1["payId"], y.1["payId"]);
}

/// PPX-0002, PPX-0050: nothing in step A tells that its payout is taxed: beside the plain withdraw of the same note, amount, sender and
/// last block, its fields are the same but the commitments, the salt and the recipient, which each names for itself.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_step_a_same_as_untaxed() {
    let p = Paying::new(FITS).await;
    let taxed = p.pay(p.review(p.ask()).await.unwrap(), true).await.unwrap();
    let ask = p.ask();
    let plain = PqzAnonWithdraw {
        scan: ask.scan,
        note: ask.note,
        position: ask.position,
        payout: PqzAnonPayout::Hidden {
            request: payout_request(),
        },
        amount: (NET + DUE).to_string(),
        by: ask.by,
        payee: None,
        confirmed: None,
        change: None,
        valid_blocks: ask.valid_blocks,
        second_auditor: None,
    };
    let plain = p.w.sdk.confidential().pqz_anon_withdraw(plain).await;
    let plain = plain.unwrap();
    assert_eq!(taxed.entry(), plain.entry());
    let of = |p: &Prepared| p.t.message.as_object().unwrap().clone();
    let (a, b) = (of(&taxed), of(&plain));
    assert!(a.keys().eq(b.keys()));
    let to: Value = serde_json::from_str(&payout_request()).unwrap();
    assert_eq!(
        (&a["recipient"], &b["recipient"]),
        (&json!(hex(&OTHER)), &to["recipient"])
    );
    let own = ["changeLeaf", "salt", "cw", "wMemo", "recipient"];
    for (k, v) in &a {
        assert!(
            v == &b[k] || own.contains(&k.as_str()),
            "{k}: {v} beside {}",
            b[k]
        );
    }
    assert_ne!(a["salt"], b["salt"]);
    let class = |p: &Prepared| {
        let r = p.t.pqz_pool.get().unwrap();
        (r.class, r.owes, r.fee)
    };
    assert_eq!(class(&taxed), class(&plain));
}

/// PPX-0013 on this route: a read that lacks one item is refused whole, with nothing kept, encrypted or proved; the control has it all.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_read_partial_refused() {
    let account = taxAccountOfCall {
        seller: B256::from(OTHER),
    };
    let own = |t: Address, c: Vec<u8>| (low(t), hex(&c));
    for (to, data) in [
        own(TOKEN, confTaxClassesCall {}.abi_encode()),
        own(TOKEN, confFeeFloorsCall {}.abi_encode()),
        own(TOKEN, account.abi_encode()),
    ] {
        let p = Paying::new(FITS).await;
        {
            let mut c = p.w.node.c.lock().unwrap();
            for a in c.answers.iter_mut() {
                if a.0 == to && a.1 == data {
                    a.2 = "0x".into();
                }
            }
        }
        assert_eq!(code(p.review(p.ask()).await), "TAX_READ_UNVERIFIED");
        let c = p.w.sdk.confidential();
        let (scan, id) = (p.w.r.clone(), "order-7".to_owned());
        let kept = c.pqz_anon_tax_reread(scan, id, hex(&OTHER), None).await;
        assert!(kept.is_err(), "nothing was kept");
        assert_eq!(p.proofs(), 0);
    }
    let p = Paying::new(FITS).await;
    p.review(p.ask()).await.unwrap();
}

impl Paying {
    /// Two more nodes with this one's state, and the wallet over the three by a strict majority.
    async fn three(&mut self) -> [Node; 2] {
        let more = [self.w.second().await, self.w.second().await];
        let answers = self.w.node.c.lock().unwrap().answers.clone();
        for n in &more {
            n.c.lock().unwrap().answers = answers.clone();
        }
        let own = self.w.node.url.clone();
        let urls = [&own[..], &more[0].url, &more[1].url];
        self.open(
            &urls,
            scaas_rpc::Class::Named,
            scaas_rpc::Policy::StrictMajority,
        )
        .await;
        more
    }

    async fn open(&mut self, urls: &[&str], class: scaas_rpc::Class, policy: scaas_rpc::Policy) {
        let store = self.w.store.clone();
        self.w.sdk = sdk_over(store, urls, &[class], policy, rows(FITS), vec![]).await;
        let pass = crate::vault::Unlock::Passphrase(sec(PASS));
        let v = self.w.sdk.vault();
        v.unlock(self.w.r.seed.clone(), pass).await.unwrap();
    }
}

/// The tax account `account` for the seller, on `n` alone.
fn names(n: &Node, account: W) {
    let c = taxAccountOfCall {
        seller: B256::from(OTHER),
    };
    let data = hex(&c.abi_encode());
    let mut c = n.c.lock().unwrap();
    for a in c.answers.iter_mut().filter(|a| a.1 == data) {
        a.2 = hex(&B256::from(account).abi_encode());
    }
}

/// PPX-0013 on this route: a node that names another tax account, its keys genuine, is outvoted; two that differ leave no majority, and
/// nothing is built.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_assignment_false_genuine_keys() {
    let mut p = Paying::new(FITS).await;
    let more = p.three().await;
    names(&more[0], OTHER);
    let f = p.review(p.ask()).await.unwrap().fields();
    assert_eq!(shown(&f, "payment.taxAccount"), Some(hex(&TAX)));
    names(&more[1], ADMIN);
    let again = PqzAnonTaxPay {
        payment: "order-8".into(),
        ..p.ask()
    };
    assert_eq!(code(p.review(again).await), "TAX_READ_UNVERIFIED");
    assert_eq!(p.proofs(), 0);
}

/// PPX-0013 on this route: one discovered node does not serve the read; nor does one node of the user's own where the agreement is asked
/// for, which an envelope to an `msig` needs. The control is that node alone, the agreement not asked.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_key_reads_discovered_node() {
    use scaas_rpc::{Class, Policy};
    let mut p = Paying::new(FITS).await;
    let agreed = PqzAnonTaxPay {
        read_agreed: true,
        ..p.ask()
    };
    assert_eq!(code(p.review(agreed).await), "TAX_READ_UNVERIFIED");
    let url = p.w.node.url.clone();
    p.open(&[&url], Class::Discovered, Policy::Failover).await;
    assert_eq!(code(p.review(p.ask()).await), "TAX_READ_UNVERIFIED");
    p.open(&[&url], Class::Named, Policy::Failover).await;
    p.review(p.ask()).await.unwrap();
}

/// PTX-0015 on this route: nothing of the invoice is in either transaction but the seller, the class and `payId`; one whose signature is
/// missing waits for the person.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_invoice_nothing_onchain() {
    use crate::tax::invoice::{
        InvoiceChoice, InvoiceReference, IssuedInvoice, TaxChoice, TaxInvoice,
    };
    let mut p = Paying::new(FITS).await;
    let (salt, no) = ([0x5a; 32], [0x9a; 32]);
    let invoice = TaxInvoice {
        chain_uid: hex(&token().chain_uid),
        token: low(TOKEN),
        to: hex(&OTHER),
        payer: None,
        amount: Some(NET.to_string()),
        tax_rate_ppm: Some(100_000),
        tax_amount: None,
        valid_until: Some(p.w.sdk.now() + 600),
        reference: Some(InvoiceReference {
            salt: hex(&salt),
            pay_no: hex(&no),
        }),
    };
    let ask = |seen: bool| {
        let mut r = p.ask();
        r.terms.reference = PqzTaxReference::default();
        r.terms.pay = PqzTaxPay::Invoice {
            invoice: IssuedInvoice {
                invoice: invoice.clone(),
                signed: None,
            },
            choice: InvoiceChoice {
                price: None,
                pay: Some(TaxChoice::Class { id: 1 }),
                unsigned_confirmed: seen,
            },
        };
        r
    };
    assert_eq!(code(p.review(ask(false)).await), "InvoiceUnsigned");
    let r = p.review(ask(true)).await.unwrap();
    let f = r.fields();
    assert_eq!(shown(&f, "invoice"), Some("NOT SIGNED".into()));
    assert_eq!(shown(&f, "payment.tax"), Some(DUE.to_string()));
    let a = p.pay(r, true).await.unwrap();
    let nf = p.land(&a).await;
    let b = ready(p.next(p.on(&nf)).await.unwrap());
    for t in [&a, &b] {
        let wire = format!("{}{}", t.t.message, t.t.extra);
        for w in [salt, no] {
            assert!(!wire.contains(&hex(&w)[2..]), "{}", t.entry());
        }
    }
    assert_ne!(b.t.message["payId"], json!(hex(&[0; 32])));
}

/// A row is looked up by its name: no warning of the builder takes another's, nor `warning.paid`, which names the operations.
#[test]
fn pool_tax_warnings_have_names_of_their_own() {
    use PqzPoolTaxWarning::*;
    let all = [
        FeeAboveQuote,
        FeeAboveFloor,
        PaidPayId,
        BundleDiffers,
        CreatorRecognizes,
    ];
    let names: std::collections::BTreeSet<_> = all.map(|w| warning(w).0).into();
    assert_eq!(names.len(), 5);
    assert!(!names.contains("warning.paid"), "{names:?}");
}

/// OPL-0010, 2c on this route: of two attempts over one note the one that landed is what paid; the other, ended by it, spent nothing and
/// is not named. The control is a row on a nonce of its own: nobody can say that it did not pay.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_paid_names_the_landed_attempt_alone() {
    use crate::op::{quote::payer_address, ConfirmPayerLink, SubmitPath};
    let mut p = Paying::new(FITS).await;
    // the own account's quote holds the calldata at the floor, with its margin, to the cap: not what is asked here
    let room = |c: &mut crate::ChainProfile| c.tx_gas_cap = Some(1 << 27);
    p.w.over_edited(&[], rows(FITS), room).await;
    p.w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
    let payer = native(&p.w.r.seed, 0);
    let account = payer_address(&p.w.sdk, &payer).unwrap().to_string();
    let ask = || PqzAnonTaxPay {
        by: PqzAnonCarrier::Own {
            account: account.clone(),
            linked: true,
            fee_b: Some("0".into()),
            fee_l: None,
        },
        ..p.ask()
    };
    let a = p.pay(p.review(ask()).await.unwrap(), true).await.unwrap();
    let op = p.w.sdk.op();
    let q = op.quote(a.clone(), SubmitPath::SelfRelay { payer });
    let q = q.await.unwrap();
    let link = ConfirmPayerLink {
        payer: account.clone(),
    };
    let id = op.submit_linked(a, q, link).await.unwrap();
    state::when(&p.w.sdk, &id, |r| r.state == "sent").await;
    let mut landed = state::row(&p.w.sdk, &id).await.unwrap();
    landed.state = "landed".into();
    landed.landed = Some((1, hex(&[1; 32])));
    state::force(&p.w.sdk, &landed).await.unwrap();
    let mut other = landed.clone();
    (other.op, other.state, other.landed) = ("another".into(), "consumed".into(), None);
    for (pool, want) in [
        (true, vec![id.clone()]),
        (false, vec![id, other.op.clone()]),
    ] {
        if !pool {
            (other.pqz_pool, other.nonce) = (None, "77".into());
        }
        state::force(&p.w.sdk, &other).await.unwrap();
        let Err(SdkError::PayIdPaid(mut named)) = p.review(ask()).await else {
            panic!("refused until the person saw it")
        };
        named.sort_unstable();
        let mut want = want;
        want.sort_unstable();
        assert_eq!(named, want, "a pool attempt: {pool}");
    }
}

/// The name `order-7`'s operations go by.
async fn payment_name(p: &Paying) -> String {
    let seed = p.w.sdk.open_seed(&p.w.r.seed).unwrap();
    let ua = word32(&p.w.r.ua).unwrap();
    let of = ("local", &TOKEN.into_array());
    let kept = place(&p.w.sdk, (&seed, ua), ("order-7", &OTHER), of).await;
    kept.unwrap().0.name
}

/// A payment of `name` that left from a balance, its nonce above the ones the token has seen.
fn from_balance(name: &str, state: &str, until: u64) -> state::Row {
    let r = json!({"op": "balance", "chain": "local", "entry": "mtxConfidentialPayWithTax", "struct": "PqzTaxAuth", "kind": "pqz",
        "contract": low(TOKEN), "from": hex(&OWNER_UA), "batch": "0", "nonce": "77", "valid_until": until,
        "digest": hex(&[0xd7; 32]), "message": {"args": {"validUntilBlock": LATER.to_string()}}, "op_json": null, "calldata": "0x", "path": "gateway", "from_block": 0, "state": state,
        "detail": "", "relayer_bound": false, "payment": name});
    serde_json::from_value(r).unwrap()
}

/// A block's time no test reaches.
const LATER: u64 = 1 << 40;

/// OPL-0010, 2b and 2c: an attempt of the payment from a balance that may land refuses the review, as does one whose nonce is spent
/// with no landing seen. The controls bind nothing: one the look finds expired, and one from the pool whose note another call spent.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_review_sees_the_attempts_from_a_balance() {
    let p = Paying::new(FITS).await;
    let name = payment_name(&p).await;
    for (state, until, want) in [
        ("sent", LATER, "LaneCommitted"),
        ("consumed", LATER, "PaymentNonceSpent"),
        ("sent", 1, "ok"),
    ] {
        let row = from_balance(&name, state, until);
        state::force(&p.w.sdk, &row).await.unwrap();
        assert_eq!(code(p.review(p.ask()).await), want, "{state} until {until}");
        assert_eq!(p.proofs(), 0);
    }
    let ended = state::row(&p.w.sdk, "balance").await.unwrap();
    assert_eq!(ended.state, "expired", "written as ended");
    let a = p.pay(p.review(p.ask()).await.unwrap(), true).await.unwrap();
    let mut other = from_balance(&name, "consumed", LATER);
    (other.op, other.pqz_pool) = ("pool".into(), a.t.pqz_pool.get().cloned());
    state::force(&p.w.sdk, &other).await.unwrap();
    assert_eq!(code(p.review(p.ask()).await), "ok", "a note is no nonce");
}

/// OPL-0010, 3: a payment sent from a balance between the review and the submit of step A makes that step A stale: nothing of it is
/// written. The control is the same row of no payment.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_step_a_is_stale_after_a_payment_from_a_balance() {
    let p = Paying::new(FITS).await;
    let r = p.review(p.ask()).await.unwrap();
    let name = payment_name(&p).await;
    let mut row = from_balance(&name, "sent", LATER);
    state::force(&p.w.sdk, &row).await.unwrap();
    let a = p.pay(r, true).await.unwrap();
    let mut own = from_balance(&name, "signed", LATER);
    (own.op, own.pqz_pool) = ("pool".into(), a.t.pqz_pool.get().cloned());
    let paying = a.t.paying.get();
    let put = state::put_new(&p.w.sdk, &own, None, paying).await;
    assert_eq!(code(put), "PreparedStale");
    assert!(state::row(&p.w.sdk, "pool").await.is_err());
    row.payment = None;
    state::force(&p.w.sdk, &row).await.unwrap();
    let put = state::put_new(&p.w.sdk, &own, None, paying).await;
    assert_eq!(code(put), "ok");
}

/// OPL-0010, 2b after step A: the seller's step B, taxed or not, waits while a payment from a balance may still land. The control is
/// the same one expired.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_step_b_waits_for_a_payment_from_a_balance() {
    let (p, nf) = Paying::stepped(FITS).await;
    let name = payment_name(&p).await;
    for (until, want) in [(LATER, "LaneCommitted"), (1, "ok")] {
        let row = from_balance(&name, "sent", until);
        state::force(&p.w.sdk, &row).await.unwrap();
        for untaxed in [false, true] {
            let by = untaxed.then(|| PqzAnonOwedBy::Own {
                account: hex(&LANE),
                linked: true,
                fee_recipient: None,
            });
            let r = PqzAnonTaxContinue {
                untaxed,
                by,
                ..p.on(&nf)
            };
            let before = p.proofs();
            assert_eq!(code(p.next(r).await), want, "untaxed: {untaxed}");
            assert_eq!(p.proofs() > before, want == "ok", "untaxed: {untaxed}");
        }
    }
}

/// OPL-0010, 2c after step A: a payment from a balance that landed, or whose nonce is spent, does not hold the seller's step B, for the
/// amount would be stranded: it is named before the person confirms, and the taxed one is asked again. The control is an expired one.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_step_b_names_a_payment_from_a_balance() {
    let (p, nf) = Paying::stepped(FITS).await;
    let name = payment_name(&p).await;
    let says = "this payment may already have been paid from a balance (balance): pay the seller now as well, or leave the amount in step A";
    for (state, warned) in [("consumed", true), ("landed", true), ("expired", false)] {
        let row = from_balance(&name, state, LATER);
        state::force(&p.w.sdk, &row).await.unwrap();
        let before = p.proofs();
        let taxed = p.next(p.on(&nf)).await.unwrap();
        assert_eq!(
            matches!(taxed, PqzAnonTaxNext::Confirm(_)),
            warned,
            "taxed, {state}"
        );
        if warned {
            let r = anew(taxed);
            assert_eq!(
                shown(&r.fields(), "warning.paid").as_deref(),
                Some(says),
                "{state}"
            );
            assert_eq!(p.proofs(), before, "nothing before the confirmation");
            assert_eq!(code(p.pay(r, true).await), "ok", "not stranded, {state}");
        }
        let own = PqzAnonOwedBy::Own {
            account: hex(&LANE),
            linked: true,
            fee_recipient: None,
        };
        let r = PqzAnonTaxContinue {
            untaxed: true,
            by: Some(own),
            ..p.on(&nf)
        };
        let b = ready(p.next(r).await.unwrap());
        let said = shown(&b.review(), "warning.paid");
        assert_eq!(said.as_deref(), warned.then_some(says), "untaxed, {state}");
    }
}

/// PQP-0093 on this route: the confirmed relayer is given no second step B while the first can land, whatever it answered; another's
/// attempt, a link and an expired one do not hold it, and the person's own account is held by none.
#[test]
fn pool_tax_confirmed_relayer_held_until_its_attempt_expired() {
    use super::super::ops::End;
    use super::super::relay::{Job, Tried};
    let of = |tx, door: &str, job, end| Tried {
        tx,
        door: Some(door.into()),
        job,
        end,
        until: Some(85),
    };
    let by = |door: Option<&str>| By {
        relayer: LANE,
        fee_recipient: [7; 32],
        door: door.map(str::to_owned),
        margin: 0,
    };
    for job in [Job::Held, Job::Refused, Job::Dead] {
        let t = [of(Tx::StepB, "a", job, End::Live)];
        let r = by(Some("a")).again(&t);
        assert!(matches!(r, Err(SdkError::NoFreeRelayer(Some(86)))));
        assert!(by(Some("b")).again(&t).is_ok() && by(None).again(&t).is_ok());
    }
    for t in [
        of(Tx::Link, "a", Job::Held, End::Live),
        of(Tx::StepB, "a", Job::Held, End::Expired),
    ] {
        assert!(by(Some("a")).again(&[t]).is_ok());
    }
}

/// [`Paying::stepped`], its step A sent from the own account by `submit`: the payment, that row and the nullifier.
async fn submitted() -> (Paying, String, String) {
    submitted_as(true).await
}

/// The same; not `taxed`: a plain withdraw of the same amount.
async fn submitted_as(taxed: bool) -> (Paying, String, String) {
    let (mut p, id, a) = submitted_to(taxed, None).await;
    let nf = p.land(&a).await;
    (p, id, nf)
}

/// Its step A sent and not landed yet, with the second auditor and, where it is untaxed, the reference `second`.
async fn submitted_to(taxed: bool, second: Option<(W, W)>) -> (Paying, String, Arc<Prepared>) {
    use super::super::paid_second::tests::with_second;
    use crate::confidential::pqz_second::PqzSecondAuditor;
    use crate::op::{quote::payer_address, ConfirmPayerLink, SubmitPath};
    let mut p = Paying::new(FITS).await;
    let room = |c: &mut crate::ChainProfile| c.tx_gas_cap = Some(1 << 27);
    let gas = with_second(rows(FITS), 5_000_000);
    if second.is_some() {
        p.w.with_second(gas.clone()).await;
    }
    p.w.over_edited(&[], gas, room).await;
    p.w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
    let payer = native(&p.w.r.seed, 0);
    let account = payer_address(&p.w.sdk, &payer).unwrap().to_string();
    let mut ask = p.ask();
    ask.by = PqzAnonCarrier::Own {
        account: account.clone(),
        linked: true,
        fee_b: Some("0".into()),
        fee_l: None,
    };
    let ua = second.map(|(ua, _)| hex(&ua));
    let a = match taxed {
        true => {
            let c = ua.clone().map(|ua| B256::from(word32(&ua).unwrap()));
            if let Some(ua) = c {
                p.answer(REG, kindOfCall { ua }, 0x0142u32.abi_encode());
            }
            ask.second_auditor = ua;
            p.pay(p.review(ask).await.unwrap(), true).await.unwrap()
        }
        false => {
            // whom the scripted record pays
            let mut to: Value = serde_json::from_str(&payout_request()).unwrap();
            to["recipient"] = hex(&OTHER).into();
            let mut r = PqzAnonWithdraw {
                scan: p.w.r.clone(),
                note: p.note.0,
                position: p.note.1,
                payout: PqzAnonPayout::Hidden {
                    request: to.to_string(),
                },
                amount: (NET + DUE).to_string(),
                by: ask.by,
                payee: None,
                confirmed: None,
                change: None,
                valid_blocks: 100,
                second_auditor: second.map(|(ua, id)| PqzSecondAuditor {
                    ua: hex(&ua),
                    pay_id: Some(hex(&id)),
                    confirm: None,
                }),
            };
            if r.second_auditor.is_some() {
                let word = p.w.told_of(&r).await.unwrap().confirm;
                if let Some(s) = &mut r.second_auditor {
                    s.confirm = Some(word);
                }
            }
            p.w.sdk.confidential().pqz_anon_withdraw(r).await.unwrap()
        }
    };
    let op = p.w.sdk.op();
    let q = op.quote(a.clone(), SubmitPath::SelfRelay { payer });
    let q = q.await.unwrap();
    let link = ConfirmPayerLink { payer: account };
    let id = op.submit_linked(a.clone(), q, link).await.unwrap();
    state::when(&p.w.sdk, &id, |r| r.state == "sent").await;
    (p, id, a)
}

/// CLI-SDK-0009: the taxed step B is quoted over its form's rows, the ones its fit was held to, and a `resend` by an own account keeps that
/// figure, whatever its caller's quote is of.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_step_b_is_quoted_over_its_forms_rows() {
    use crate::op::{quote::payer_address, ConfirmPayerLink, SubmitPath, SubmitQuote};
    let (p, _, nf) = submitted().await;
    let anyone = PqzAnonOwedBy::Anyone {
        linked: true,
        fee_recipient: None,
    };
    let next = PqzAnonTaxContinue {
        by: Some(anyone),
        ..p.on(&nf)
    };
    // another sender than the confirmed one is shown first
    let r = anew(p.next(next).await.unwrap());
    let b = p.pay(r, true).await.unwrap();
    let n = crate::op::submit::unsigned(&b).unwrap().calldata.len() as u64;
    let (c, ..) = evm(&p.w.sdk, "local").unwrap();
    // the form without an opening, a hidden fee or an auditor's copy, as the reference table has it
    let form = c
        .gas
        .base
        .iter()
        .find(|b| b.key() == (ENTRY, "pqz.000", true));
    let form = form.unwrap();
    let execution = form.regular.unwrap();
    assert_eq!((form.gas, execution), (30_952_000, 8_726_000));
    let tx = crate::op::gas::tx_gas(&c.gas, &[], &[]).unwrap();
    // the native reference's own bytes, which every row was measured with
    let regular = tx.regular(n + 96, execution);
    let payer = native(&p.w.r.seed, 0);
    let op = p.w.sdk.op();
    let account = payer_address(&p.w.sdk, &payer).unwrap().to_string();
    let q = op.quote(b.clone(), SubmitPath::SelfRelay { payer });
    let q = q.await.unwrap();
    assert_eq!(q.regular_gas, regular);
    let whole = regular + form.gas - execution;
    assert_eq!(q.gas, Some(whole + whole / 2));
    let link = || ConfirmPayerLink {
        payer: account.clone(),
    };
    let id = op.submit_linked(b, q.clone(), link()).await.unwrap();
    state::when(&p.w.sdk, &id, |r| r.state == "sent").await;
    // as a gateway's, which an own account takes over
    let mut row = state::row(&p.w.sdk, &id).await.unwrap();
    (row.path, row.gas_limit) = ("gateway".into(), None);
    state::force(&p.w.sdk, &row).await.unwrap();
    let low = SubmitQuote {
        gas_limit: 1_000_000,
        regular_gas: 500_000,
        gas: Some(1_000_000),
        tx_nonce: q.tx_nonce + 1,
        ..q.clone()
    };
    let r = op.resend_linked(id.clone(), low, link(), None);
    r.await.unwrap();
    let row = state::row(&p.w.sdk, &id).await.unwrap();
    assert_eq!(row.path, "self");
    // the row's own bytes as they are sent: no signature stands beside a step B's, which the quote left 96 bytes for
    let own = tx.regular(n, execution) + form.gas - execution;
    assert_eq!(row.gas_limit, Some(own + own / 2));
}

/// The same in the call itself: a step B row of the confirmed relayer that can still land ends it before a proof; with the row expired
/// it is built.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_step_b_not_given_twice_to_one_relayer() {
    let (p, id, nf) = submitted().await;
    let b = ready(p.next(p.on(&nf)).await.unwrap());
    // the confirmed sender as a gateway's relayer, and its step B sent there
    {
        let seed = p.w.sdk.open_seed(&p.w.r.seed).unwrap();
        let ua = word32(&p.w.r.ua).unwrap();
        let of = ("local", &TOKEN.into_array());
        let kept = place(&p.w.sdk, (&seed, ua), ("order-7", &OTHER), of).await;
        let (mut slot, kept) = kept.unwrap();
        let mut kept = kept.unwrap();
        kept.pool.as_mut().unwrap().steps[0].by.door = Some("https://relayer".into());
        slot.keep(&p.w.sdk, &kept).await.unwrap();
    }
    let mut row = state::row(&p.w.sdk, &id).await.unwrap();
    let mut pool = b.t.pqz_pool.get().unwrap().clone();
    pool.group = row.pqz_pool.as_ref().unwrap().group.clone();
    let until = pool.until.unwrap();
    (row.op, row.entry, row.pqz_pool) = ("b".into(), ENTRY.into(), Some(pool));
    (row.door, row.state) = (Some("https://relayer".into()), "sent".into());
    state::force(&p.w.sdk, &row).await.unwrap();
    let before = p.proofs();
    let r = p.next(p.on(&nf)).await;
    assert!(
        matches!(r, Err(SdkError::NoFreeRelayer(Some(n))) if n == until + 1),
        "{r:?}"
    );
    assert_eq!(p.proofs(), before);
    row.state = "expired".into();
    state::force(&p.w.sdk, &row).await.unwrap();
    ready(p.next(p.on(&nf)).await.unwrap());
}

impl Paying {
    /// [`Paying::new`] on an `OFFCHAIN` token of its own key, its verifier reached by a store, over the rows `form`.
    async fn offchain(form: Option<(u64, u64)>) -> (Paying, Arc<Shelf>) {
        let mut p = Paying::new(FITS).await;
        p.w.offchain(VERIFIER);
        p.w.hash_carry(true);
        let id = B256::from(PQZH_POOL_TAX_ID_MDS);
        p.answer(TOKEN, poolTaxPsidCall {}, id.abi_encode());
        let mut g = rows(form);
        // every form's row for a token whose proof no precompile checks, at the figure of one whose is
        let mut more = vec![];
        for mut b in g.base.iter().filter(|b| b.kind.starts_with("pqz")).cloned() {
            let off = crate::op::gas::OFFCHAIN;
            b.variant = match b.variant {
                None if b.entry == ENTRY => Some(off.into()),
                Some(v) if v.contains("path=precompile") => Some(v.replace("path=precompile", off)),
                _ => continue,
            };
            more.push(b);
        }
        for b in more {
            let had = |x: &GasBase| x.key() == b.key() && x.variant == b.variant;
            if !g.base.iter().any(had) {
                g.base.push(b);
            }
        }
        let room = |c: &mut crate::ChainProfile| {
            if form.is_none() {
                c.tx_gas_cap = Some(1 << 27);
            }
        };
        p.w.over_edited(&[], g, room).await;
        if form.is_none() {
            p.w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
        }
        let shelf = Shelf::over(p.w.store.clone(), Some(token().pool_psid));
        configure(&p.w.sdk, &shelf);
        p.w.later();
        p.note = named(one(&p.w.scan().await));
        (p, shelf)
    }

    /// `p` submitted by the own account and waiting for its verdict; its operation.
    async fn commits(&self, p: &Arc<Prepared>) -> String {
        use crate::op::{quote::payer_address, ConfirmPayerLink, SubmitPath};
        let payer = native(&self.w.r.seed, 0);
        let account = payer_address(&self.w.sdk, &payer).unwrap().to_string();
        let op = self.w.sdk.op();
        let q = op
            .quote(p.clone(), SubmitPath::SelfRelay { payer })
            .await
            .unwrap();
        let link = ConfirmPayerLink { payer: account };
        op.submit_linked(p.clone(), q, link).await.unwrap()
    }
}

/// VS-0003, PQP-0143 point 4: on an `OFFCHAIN` token the step A and the taxed step B of a payment each wait for a verdict, asked by the
/// account that sends it, else by the seller and never by the payer as such; the step B's is of the taxed payout's own proof system.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_taxed_payment_is_asked_by_its_party() {
    for own in [true, false] {
        let (mut p, shelf) = Paying::offchain(FITS).await;
        let account = own_account(&p.w.sdk, &p.w.r.seed).0.unwrap();
        let subject = format!("0x{:0>64}", account[2..].to_ascii_lowercase());
        let mut ask = p.ask();
        ask.by = PqzAnonCarrier::Own {
            account: account.clone(),
            linked: true,
            fee_b: Some("0".into()),
            fee_l: None,
        };
        let sent = |p: &Paying| p.w.node.c.lock().unwrap().sent.len();
        let a = p.pay(p.review(ask).await.unwrap(), true).await.unwrap();
        let id = p.commits(&a).await;
        assert_eq!(sent(&p), 0, "step A sent without a verdict");
        let put = shelf.put.lock().unwrap().clone();
        assert_eq!(put.len(), 1);
        let r = &put[0].0["request"];
        assert_eq!(
            (&r["subject"], &r["op"]["entry"]),
            (&json!(subject), &json!("mtxPoolWithdrawStepA"))
        );
        shelf.answers.store(true, SeqCst);
        assert_eq!(p.w.sdk.op().resume().await.unwrap(), 1);
        state::when(&p.w.sdk, &id, |r| r.state == "sent").await;
        let nf = p.land(&a).await;

        shelf.answers.store(false, SeqCst);
        let mut next = p.on(&nf);
        next.by = Some(match own {
            true => PqzAnonOwedBy::Own {
                account: account.clone(),
                linked: true,
                fee_recipient: None,
            },
            false => PqzAnonOwedBy::Anyone {
                linked: true,
                fee_recipient: None,
            },
        });
        let next = p.next(next).await.unwrap();
        let b = match own {
            // the account the payment was confirmed with
            true => ready(next),
            false => p.pay(anew(next), true).await.unwrap(),
        };
        let asks = if own { "relayer" } else { "recipient" };
        super::super::learns::said(&b, asks, "args.b.payId", "amounts");
        let n = sent(&p);
        let id = p.commits(&b).await;
        assert_eq!(sent(&p), n, "step B left");
        let op = p.w.sdk.op();
        let put = shelf.put.lock().unwrap().clone();
        if own {
            // its statement rebuilt from the records, the readers of the tax's legs among them
            let why = op.refusal(id.clone()).await.unwrap();
            assert_eq!(put.len(), 2, "{why:?}");
            let r = &put[1].0["request"];
            pqz_made::made("lean", r);
            let asked = (&r["subject"], &r["op"]["entry"]);
            assert_eq!(asked, (&json!(subject), &json!(ENTRY)));
            // its verdict is of the taxed payout's own proof system
            let st = unhex(r["statement"].as_str().unwrap()).unwrap();
            let shelf = Shelf::over(p.w.store.clone(), Some(st[32..64].try_into().unwrap()));
            *shelf.put.lock().unwrap() = put;
            configure(&p.w.sdk, &shelf);
            shelf.answers.store(true, SeqCst);
            assert_eq!(p.w.sdk.op().resume().await.unwrap(), 1);
            state::when(&p.w.sdk, &id, |r| r.state == "sent").await;
            let row = state::row(&p.w.sdk, &id).await.unwrap();
            pqz_made::posted(&row.op_json, Some(&row.calldata));
            pqz_made::carried(&row.op_json, true);
            continue;
        }
        // the seller is elsewhere: anyone may send it, so the row waits for its signature
        assert_eq!(put.len(), 1);
        assert_eq!(
            op.refusal(id.clone()).await.unwrap().as_deref(),
            Some("RequestAuthDue")
        );
        let row = state::row(&p.w.sdk, &id).await.unwrap();
        assert_eq!(
            row.verdict.unwrap()["request"]["subject"],
            json!(hex(&OTHER))
        );
        let h =
            p.w.sdk
                .confidential()
                .pqz_anon_payout_handoff(id.clone())
                .await
                .unwrap();
        assert_eq!(h.entry, ENTRY);
        let of = unhex(&h.statement).unwrap();
        assert_eq!(of[32..64], PQZH_POOL_TAX_ID_MDS);
    }
}

/// PPX-0060 with a verifier: the fit of the taxed step B counts the verdict's bytes and check, before step A is proved.
#[tokio::test(flavor = "multi_thread")]
async fn the_taxed_fit_counts_the_verdict() {
    let over = Some((17_000_000, 22_300_000));
    let need = |e| match e {
        SdkError::TxExceedsChainLimit(f) => f.regular_gas,
        e => panic!("{e:?}"),
    };
    let plain = Paying::new(over).await;
    let plain = need(plain.review(plain.ask()).await.unwrap_err());
    let (p, shelf) = Paying::offchain(over).await;
    let with = need(p.review(p.ask()).await.unwrap_err());
    // the 96 bytes of an EOA's signature at 16 gas each: the standard side is the larger one at this execution (CLI-SDK-0009); its
    // recovery is in the row
    assert_eq!(with - plain, 96 * 16);
    assert_eq!((p.proofs(), shelf.put.lock().unwrap().len()), (0, 0));
}

/// SAU-0028, SAU-0039, SAU-0070: with a second auditor the one review says everything of it, both steps are its forms', and its refusals come
/// before anything is proved.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_with_a_second_auditor() {
    use super::super::paid_second::tests::{with_second, SECOND};
    let mut p = Paying::new(FITS).await;
    let of = |p: &Paying, ua: [u8; 32]| PqzAnonTaxPay {
        second_auditor: Some(hex(&ua)),
        ..p.ask()
    };
    let gas = with_second(rows(FITS), 5_000_000);
    p.w.with_second(rows(FITS)).await;
    const NO_KEY: W = [0x5e; 32];
    for ua in [SECOND, NO_KEY].map(B256::from) {
        p.answer(REG, kindOfCall { ua }, 0x0142u32.abi_encode());
    }
    let none = (NO_KEY, Address::ZERO);
    p.w.node.s.lock().unwrap().keyed_apart.push(none);
    let bare = p.review(of(&p, SECOND)).await;
    assert_eq!(bare.err().unwrap().code(), "GasUnquoted");
    p.w.with_second(gas).await;
    for (ua, want) in [
        ([0; 32], "SecondAuditorRequired"),
        (OTHER, "SecondAuditorAsParty"),
        (TAX, "SecondAuditorAsParty"),
        (NO_KEY, "SecondAuditorKeyMissing"),
    ] {
        let r = PqzAnonTaxPay {
            payment: format!("order-{}", ua[0]),
            ..of(&p, ua)
        };
        assert_eq!(p.review(r).await.err().unwrap().code(), want);
    }
    let r = p.review(of(&p, SECOND)).await.unwrap();
    assert_eq!(p.proofs(), 0);
    let f = r.fields();
    assert_eq!(shown(&f, "secondAuditor.ua"), Some(hex(&SECOND)));
    assert_eq!(shown(&f, "secondAuditor.keyVersion"), Some("1".into()));
    for k in ["cost", "private", "after", "reference", "reads"] {
        assert!(shown(&f, &format!("secondAuditor.{k}")).is_some(), "{k}");
    }
    let a = p.pay(r, true).await.unwrap();
    assert_eq!(a.entry(), "mtxPoolWithdrawStepASecondAuditor");
    let nf = p.land(&a).await;
    let b = ready(p.next(p.on(&nf)).await.unwrap());
    assert_eq!(b.entry(), ENTRY_SECOND);
    for (p, k) in [(&a, "a"), (&b, "out")] {
        super::super::paid_second::tests::job_has(p, k);
    }
    let ends = &b.t.pqz_pool.get().unwrap().ends;
    assert!(matches!(ends, Ends::Continuation { event: 10, .. }));
    let f = b.review();
    assert_eq!(shown(&f, "secondAuditor.ua"), Some(hex(&SECOND)));
    assert_eq!(shown(&f, "secondAuditor.cost"), None);
}

/// The reference table's measured rows price the taxed payout with a second auditor; without its own it is `GasUnquoted`, whatever rows the
/// one without a second auditor has.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_with_a_second_auditor_is_quoted_by_its_measured_rows() {
    use super::super::paid_second::tests::{measured, SECOND};
    let mut p = Paying::new(FITS).await;
    for (but, want) in [(ENTRY_SECOND, Some("GasUnquoted")), ("", None)] {
        p.w.with_second(measured(but)).await;
        let ua = B256::from(SECOND);
        p.answer(REG, kindOfCall { ua }, 0x0142u32.abi_encode());
        let r = p.review(PqzAnonTaxPay {
            second_auditor: Some(hex(&SECOND)),
            ..p.ask()
        });
        let r = r.await.err().map(|e| e.code());
        assert_eq!(r, want, "without {but}");
    }
    assert_eq!(p.proofs(), 0);
}

/// SAU-0033, SAU-0039: a node whose record of this wallet's own step A names another second auditor, another reference or none is not
/// believed: its fault, before that one's key is asked for and with nothing proved; the record as it was made is the control. A taxed
/// step B is held to its step A's row, whatever salt the record has, and with no row of it left to the payment's record.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_that_names_another_second_auditor_is_not_believed() {
    use super::super::paid_second::tests::SECOND;
    const THEIRS: W = [0x5d; 32];
    const REF: W = [0x1d; 32];
    let fault = super::super::pages::node_fault().code();
    for (what, taxed, row, named, salt) in [
        ("as made", false, true, Some((SECOND, REF)), None),
        ("another", false, true, Some((THEIRS, REF)), None),
        (
            "another reference",
            false,
            true,
            Some((SECOND, [3; 32])),
            None,
        ),
        ("none", false, true, None, None),
        (
            "another under another salt",
            false,
            true,
            Some((THEIRS, REF)),
            Some([7; 16]),
        ),
        ("as made", true, true, Some((SECOND, [0; 32])), None),
        ("another", true, true, Some((THEIRS, [0; 32])), None),
        (
            "another under another salt",
            true,
            true,
            Some((THEIRS, [0; 32])),
            Some([7; 16]),
        ),
        ("as made", true, false, Some((SECOND, [0; 32])), None),
        ("another", true, false, Some((THEIRS, [0; 32])), None),
        ("another reference", true, false, Some((SECOND, REF)), None),
    ] {
        let id = if taxed { [0; 32] } else { REF };
        let (mut p, op, a) = submitted_to(taxed, Some((SECOND, id))).await;
        let pk = wallet(OWNER).pqz_key_version(0, 2, 1).unwrap().pk();
        p.w.keyed_own(THEIRS, 0x5d, &pk);
        let ua = B256::from(THEIRS);
        p.answer(REG, kindOfCall { ua }, 0x0142u32.abi_encode());
        if !row {
            // none that says it is of this note, or of this payment
            let mut r = state::row(&p.w.sdk, &op).await.unwrap();
            (r.pqz_pool, r.payment) = (None, None);
            state::force(&p.w.sdk, &r).await.unwrap();
        }
        let nf = p.land_as(&a, named, salt).await;
        traced(&p.w.node);
        let made = p.proofs();
        let got = match taxed {
            true => {
                let next = PqzAnonTaxContinue {
                    // given again, a changed second auditor would only be shown
                    terms: row.then(|| terms(NET, DUE)),
                    ..p.on(&nf)
                };
                p.next(next).await.map(|_| ())
            }
            false => {
                let by = PqzAnonOwedBy::Anyone {
                    linked: true,
                    fee_recipient: None,
                };
                let c = p.w.sdk.confidential();
                let o = c.pqz_anon_withdraw_owed(p.w.r.clone(), nf, by, 100);
                o.await.map(|_| ())
            }
        };
        let of_it = hex(&THEIRS)[2..].to_owned();
        let asked = traced(&p.w.node);
        assert!(
            !asked.iter().any(|r| r.to_string().contains(&of_it)),
            "{what}, taxed {taxed}, row {row}"
        );
        match what == "as made" {
            true => assert_eq!(code(got), "ok", "{what}, taxed {taxed}, row {row}"),
            false => {
                assert_eq!(code(got), fault, "{what}, taxed {taxed}, row {row}");
                assert_eq!(p.proofs(), made, "{what}");
            }
        }
    }
}

/// SAU-0070: on a token with the taxed way out, an untaxed step A with a second auditor says when that one does not fit the chain, and is not
/// shown at all where the chain has no figure of it.
#[tokio::test(flavor = "multi_thread")]
async fn an_untaxed_step_a_with_a_second_auditor_names_the_ways_out() {
    use super::super::paid_second::tests::{with_second, SECOND};
    let mut p = Paying::new(FITS).await;
    let id = B256::from(PQZH_POOL_TAX_ID_MDS);
    p.answer(TOKEN, poolTaxPsidCall {}, id.abi_encode());
    let all = with_second(rows(FITS), 5_000_000);
    let taxed = |b: &GasBase| b.entry == ENTRY_SECOND && b.kind.starts_with("pqz.0");
    for (figure, want) in [
        (Some(5_000_000), Ok(false)),
        (Some(1 << 24), Ok(true)),
        (None, Err("GasUnquoted")),
    ] {
        let mut g = all.clone();
        g.base.retain(|b| figure.is_some() || !taxed(b));
        for b in g.base.iter_mut().filter(|b| taxed(b)) {
            (b.gas, b.regular) = (figure.unwrap(), figure);
        }
        p.w.with_second(g).await;
        let r = p.w.to_second(p.note);
        assert_eq!(r.second_auditor.as_ref().unwrap().ua, hex(&SECOND));
        let said = p.w.told_of(&r).await;
        let said = said.map(|s| shown(&s.fields, "secondAuditor.waysOut").is_some());
        assert_eq!(said.map_err(|e| e.code()), want);
    }
}
