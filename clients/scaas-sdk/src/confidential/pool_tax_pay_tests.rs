// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool-tax P13 and P14: the taxed payment call from the pool, reviewed, proven, posted to its gateway and landed on the fake
//! chain, over a token of kind 10 whose pool holds this file's own deposits alone. Every refusal beside its control; the gas
//! figures are this file's own. UNAUDITED.
use super::*;
use crate::confidential::pool_deposit::tests::{relayer, with_field, zether_account};
use crate::confidential::pool_read::tests::{
    chain_derived,
    fake_chain::{holds_what_was_sent, twin, Fake, CHAIN_ID},
    gateway_asked,
};
use crate::confidential::pool_shelf::ItemName;
use crate::confidential::pool_store::{self, names, remove};
use crate::confidential::pool_withdraw::{ZetherAnonLeg, ZetherAnonWithdraw};
use crate::confidential::words::map_slot;
use crate::confidential::zether_tax::tests::kem_holder;
use crate::confidential::{ZetherTaxPayment as BalancePayment, ZetherTaxReview, ZetherTaxSeal};
use crate::op::{ConfirmPayerLink, OpState, SubmitPath};
use crate::tax::fit::{TaxFit, TaxFitOffer};
use crate::tax::invoice::{request, InvoiceChoice, InvoiceSigned, IssuedInvoice, TaxInvoice};
use crate::wallet::Envelope;
use crate::{ChainProfile, GasBase, GasPerByte, GasRows, GasTable};
use alloy::primitives::U256;
use zether_prover::state::ROOT;

mod abi {
    pub(super) use crate::tax::terms::*;
    alloy::sol! {
        struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function paymentKemLatest(bytes32 ua, uint8 family) external view returns (uint64);
        function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
        function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
    }
}

const OFFSET: u64 = 1024;
const CHANGED: &str = "TaxReadUnconfirmed";
/// A second hidden-fee account: the wallet's Zether account 0.
const FEE2: u32 = 0;

/// [`T`] with the token's tax terms, its auditor (mode `FULL`) and the parties' keys.
struct S {
    t: T,
}

/// One change of a request.
type Edit = fn(&S, &mut ZetherAnonTaxPay);

/// `(proofs, posts, rows)`: what a refusal leaves as it was.
type Before = (u32, Vec<usize>, usize);

fn class(lo: u32, hi: u32) -> abi::TaxTerms {
    abi::TaxTerms {
        mode: 1,
        taxRateLo: lo,
        taxFloor: 0,
        taxRateHi: hi,
        taxCap: 0,
    }
}

fn of(v: &ZetherTaxReview, k: &str) -> Option<String> {
    let f = v.fields.iter().find(|f| f.name == k)?;
    Some(f.value.clone())
}

fn native(i: usize) -> String {
    format!("0x{}{}", "00".repeat(12), &relayer(i)[2..])
}

fn b32(v: &Value) -> W {
    unhex(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

impl S {
    /// `n` gateways, none of them taking the entry yet.
    async fn new(n: usize) -> S {
        let t = T::over(n).await;
        // the history's own deposits and spends are none of this pool's, its leaves are
        t.put(&pin_slot("depositLabels.length"), &be(0));
        let counters = t.get(&pin_slot("nextIndex"));
        let counters = with_field(counters, "spendCount", 0);
        let counters = with_field(counters, "deliveryCount", 0);
        t.put(&pin_slot("nextIndex"), &counters);
        let slot = rec_slot(&t.addr());
        let mut rec = get(&t.d.r.c, FACTORY, &slot);
        rec[29] = 10;
        put_word(&t.d.r.c, FACTORY, &slot, &rec);
        let s = S { t };
        s.auditor(1, AUDITOR);
        s.terms(0, class(100_000, 100_000), (0, 0));
        s.answer(abi::shieldScaleCall {}, U256::from(1).abi_encode());
        s.tax_account(TAX);
        for a in [PAYEE, TAX, FEE, FEE2] {
            s.register(a);
        }
        s
    }

    fn c(&self) -> &Fake {
        &self.t.d.r.c
    }

    fn sdk(&self) -> &Arc<Sdk> {
        &self.t.d.r.s
    }

    fn ua(&self, a: u32) -> W {
        self.t.of(a).ua
    }

    fn answer_at<C: SolCall>(&self, to: &str, call: C, ret: Vec<u8>) {
        let data = hex(&call.abi_encode());
        let mut c = self.c().lock().unwrap();
        c.answers.retain(|(t, d, _)| !(t == to && *d == data));
        c.answers.insert(0, (to.into(), data, hex(&ret)));
    }

    fn answer<C: SolCall>(&self, call: C, ret: Vec<u8>) {
        self.answer_at(&self.t.token(), call, ret);
    }

    /// The least net, class 1 and the hidden fee's floor (its rate and its amount).
    fn terms(&self, min: u64, class: abi::TaxTerms, fee: (u32, u64)) {
        let one = abi::ConfTaxClass {
            taxClass: 1,
            terms: class,
            pending: abi::TaxTerms {
                mode: 0,
                taxRateLo: 0,
                taxFloor: 0,
                taxRateHi: 0,
                taxCap: 0,
            },
            eta: 0,
            retiresAt: 0,
            version: 1,
        };
        self.answer(abi::confTaxClassesCall {}, vec![one].abi_encode());
        self.answer(abi::confMinAmtCall {}, (min, 0u64, 0u64, 1u16).abi_encode());
        let floors = (fee.0, fee.1, 0u32, 0u64, 0u64, 1u16).abi_encode();
        self.answer(abi::confFeeFloorsCall {}, floors);
    }

    fn tax_account(&self, a: u32) {
        let seller = B256::from(self.ua(PAYEE));
        let ret = B256::from(self.ua(a)).abi_encode();
        self.answer(abi::taxAccountOfCall { seller }, ret);
    }

    /// The token's auditor mode and its shared key.
    fn auditor(&self, mode: u8, a: u32) {
        let mut modes = self.t.get(&ROOT);
        (modes[31 - 21], modes[31 - 26]) = (mode, 0);
        self.t.put(&ROOT, &modes);
        let (slot, y) = (add(&ROOT, 5), &self.t.of(a).y);
        self.t.put(&slot, &be(2 * y.len() as u64 + 1));
        let data = scaas_ua::keccak256(&slot);
        for (i, w) in (0..).zip(y.as_chunks::<32>().0) {
            self.t.put(&add(&data, i), w);
        }
    }

    fn register(&self, a: u32) {
        let p = self.t.of(a);
        let ptr = [0x90 + a as u8; 20];
        let mut r = [0u8; 32];
        r[5..25].copy_from_slice(&ptr);
        (r[30], r[31]) = (0x01, 0x41);
        put_word(self.c(), REGISTRY, &map_slot(&p.ua, &be(0)), &r);
        let code = [&[0u8][..], &p.y].concat();
        let mut c = self.c().lock().unwrap();
        c.code.insert(hex(&ptr), hex(&code));
    }

    /// Account `a` published its payment KEM versions 1 to `last`; `signed`: the version whose record each is served with.
    fn kem(&self, a: u32, last: u64, signed: impl Fn(u64) -> u64) {
        let set = open_set(self.sdk(), &self.t.d.r.seed).unwrap();
        let k = set.wallet.zether_key(COIN_EVM, a, USE_CONF).unwrap();
        let (id, family) = (B256::from(k.ua()), 1);
        for version in 1..=last {
            let kem = set
                .wallet
                .payment_kem_key(k.ua(), 1, signed(version))
                .unwrap();
            let shown = KemVersionShown {
                family,
                version: signed(version),
                kem_pk_hash: kem.kem_pk_hash(),
                custody_terms: false,
            };
            let sig = k.sign_payment_kem_record(&kem, &shown).unwrap();
            let pk = kem.kem_pk();
            let key = abi::KemKey {
                scheme: pk[0],
                mlkemEk: pk[1..1569].to_vec().into(),
                x25519: B256::from_slice(&pk[1569..]),
            };
            let ret = (
                key,
                B256::from(kem.kem_pk_hash()),
                alloy::primitives::Bytes::from(sig),
            )
                .abi_encode_params();
            let ua = id;
            let call = abi::paymentKemAtCall {
                ua,
                family,
                version,
            };
            self.answer_at(REGISTRY, call, ret);
        }
        let n = U256::from(last).abi_encode();
        self.answer_at(REGISTRY, abi::paymentKemCountCall { ua: id, family }, n);
        let n = last.abi_encode();
        self.answer_at(REGISTRY, abi::paymentKemLatestCall { ua: id, family }, n);
    }

    /// The gateway `i` takes the entry at `least`, its hidden-fee account `hidden`.
    fn takes(&self, i: usize, least: u64, hidden: Option<W>) {
        self.t.d.takes(i, 2);
        let mut g = self.t.d.at(i).lock().unwrap();
        let p = &mut g.gw_info["chains"][0]["pool_tokens"][0];
        p["fee_min"]["pay_with_tax"] = json!(least.to_string());
        if let Some(ua) = hidden {
            p["hidden_fee_ua"] = json!(hex(&ua));
        }
    }

    /// A note of the wallet's own of `v`: its leaf.
    async fn note(&self, v: u64) -> u64 {
        let d = &self.t.d;
        let p = d.r.api().zether_anon_deposit_public(d.public(v)).await;
        d.land(&p.unwrap(), None)
    }

    /// Another's deposit made hidden: its record, its leaf.
    fn hidden_deposit(&self, label: u64) {
        let (t, label) = (&self.t, be(label));
        let (at, counters) = counted(t.get(&pin_slot("nextIndex")), "nextIndex");
        let mut leaves = t.leaves();
        leaves.push(be(77));
        t.put(&keyed("leaves[U]", &be(at)), &be(77));
        t.put(&pin_slot("roots[0]"), &note_root(&leaves));
        t.put(&pin_slot("nextIndex"), &counters);
        let len = pin_slot("depositLabels.length");
        let n = u64::from(t.get(&len)[31]);
        t.put(&add(&scaas_ua::keccak256(&len), n), &label);
        t.put(&len, &be(n + 1));
        t.put(&keyed("deposits[V].depositor", &label), &self.ua(TAX));
        let r = with_field([0; 32], "deposits[V].leafIndex", at);
        let r = with_field(r, "deposits[V].source", 1);
        t.put(&keyed("deposits[V].leafIndex", &label), &r);
        t.d.later();
    }

    /// 500 net and 50 tax to the seller in class 1, from the note at `at`.
    fn ask(&self, id: &str, at: u64) -> ZetherAnonTaxPay {
        self.amounts(id, at, (500, 50))
    }

    fn amounts(&self, id: &str, at: u64, (net, tax): (u64, u64)) -> ZetherAnonTaxPay {
        ZetherAnonTaxPay {
            own_account: None,
            own_link: None,
            scan: self.t.d.scan_of(&self.t.d.r.ua),
            note: ZetherAnonNoteRef::Root { root: at },
            payment: id.into(),
            pay: ZetherTaxPay::Amounts {
                payee: hex(&self.ua(PAYEE)),
                net: net.to_string(),
                tax: tax.to_string(),
                class: 1,
            },
            hidden_fee: None,
            gateway: None,
            auditor: None,
            reference: ZetherTaxReference::default(),
            payee: None,
            confirmed: None,
            valid_blocks: OFFSET,
            read_with: vec![],
            least_deposits: None,
            second_auditor: None,
        }
    }

    /// [`Self::new`] with one gateway that takes the entry and a balance of the wallet's own.
    async fn both_routes() -> S {
        let s = S::new(1).await;
        zether_account(&s.t.d, 1_000, 1);
        s.auditor(1, AUDITOR);
        s.takes(0, 0, None);
        let now = s.sdk().now();
        s.c().lock().unwrap().timestamp = now;
        s
    }

    /// The payment of [`Self::ask`] from the balance.
    fn balance(&self, id: &str) -> BalancePayment {
        BalancePayment {
            seed: self.t.d.r.seed.clone(),
            account: 0,
            chain: "local".into(),
            token: self.t.d.r.token.clone(),
            batch: "0".into(),
            payment: id.into(),
            pay: self.ask(id, 0).pay,
            hidden_fee: None,
            relayers: vec![],
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            reference: ZetherTaxReference::default(),
            valid_until_block: 1 << 40,
            envelope: Envelope {
                valid_until: self.sdk().now() + 3_600,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
            read_with: vec![],
            table_bits: Some(18),
            bound_bits: Some(18),
            second_auditor: None,
        }
    }

    async fn balance_review(&self, r: &BalancePayment) -> Result<ZetherTaxReview, SdkError> {
        let c = self.t.d.r.api();
        c.zether_tax_review(r.clone(), None).await
    }

    /// The payment `r` from the balance, shown and sent.
    async fn balance_sent(&self, r: &BalancePayment) -> String {
        let v = self.balance_review(r).await.unwrap();
        let c = self.t.d.r.api();
        let p = c.prepare_zether_tax_payment(r.clone(), v.confirm).await;
        self.t.d.send(&p.unwrap()).await
    }

    /// The payment of [`Self::ask`] by the seller's signed invoice, under the reference [`opened`].
    fn invoiced(&self) -> ZetherTaxPay {
        let invoice = TaxInvoice {
            chain_uid: self.t.d.r.uid.clone(),
            token: self.t.d.r.token.clone(),
            to: hex(&self.ua(PAYEE)),
            payer: None,
            amount: Some("500".into()),
            tax_rate_ppm: Some(100_000),
            tax_amount: None,
            reference: Some(opened()),
            valid_until: None,
        };
        ZetherTaxPay::Invoice {
            invoice: self.issued(invoice),
            choice: InvoiceChoice::default(),
        }
    }

    /// `invoice` signed by the seller's Zether key.
    fn issued(&self, invoice: TaxInvoice) -> IssuedInvoice {
        let q = request(&invoice, CHAIN_ID).unwrap();
        let set = open_set(self.sdk(), &self.t.d.r.seed).unwrap();
        let k = set.wallet.zether_key(COIN_EVM, PAYEE, USE_CONF).unwrap();
        let signed = InvoiceSigned {
            kind: 0x0141,
            key: hex(&k.y()),
            signature: hex(&k.sign_pay_request(&q, &q).unwrap()),
        };
        IssuedInvoice {
            invoice,
            signed: Some(signed),
        }
    }

    /// The final block is past the last one of everything built so far.
    fn passed(&self) {
        let mut c = self.c().lock().unwrap();
        c.head += 2 * OFFSET;
        c.finalized += 2 * OFFSET;
    }

    /// The gateway's own job of `p` says `why`, and goes on.
    fn job_says(&self, p: &Prepared, why: &str) {
        let job = json!({"intent_id": p.id(), "state": "queued", "reason": why});
        self.t.d.g.lock().unwrap().intent = Some((200, job));
    }

    /// The kept records as they are of notes of the balance's own UA: a review from a balance reads that one's shelf.
    async fn as_of_the_balance(&self) {
        use crate::confidential::{pool::spend, pool_notes, pool_store as store};
        let r = &self.t.d.r;
        let at = At::of(self.sdk(), "local", &r.token).unwrap();
        let of = |ua| spend(self.sdk(), &r.seed, ua, at.chain_uid, at.token).unwrap();
        let ((set, from), (_, to)) = (of(r.ua), of(self.ua(FEE2)));
        let shelf = at.shelf(&r.seed, &set, r.ua).unwrap();
        let all = names(&shelf).await.unwrap();
        let to_shelf = at.shelf(&r.seed, &set, self.ua(FEE2)).unwrap();
        for one in all.iter().filter(|n| n.text().unwrap().contains("tax-")) {
            let text = store::get(&shelf, one).await.unwrap().unwrap();
            let v: Value = pool_notes::open(&from, 2, &text).unwrap();
            let text = pool_notes::seal(&to, 2, &v).unwrap();
            store::put(&to_shelf, one, &text).await.unwrap();
        }
    }

    /// The record of the payment that was sent, or of the only one, is `how`; "exchanged": with that of the other payment.
    async fn lose_record(&self, how: &str) {
        let r = &self.t.d.r;
        let at = At::of(self.sdk(), "local", &r.token).unwrap();
        let set = open_set(self.sdk(), &r.seed).unwrap();
        let shelf = at.shelf(&r.seed, &set, r.ua).unwrap();
        let all = names(&shelf).await.unwrap();
        let of_tax =
            |n: &&crate::confidential::pool_store::Name| n.text().unwrap().contains("tax-");
        let rows = state::rows(self.sdk()).await.unwrap();
        let sent = rows.first().and_then(|r| r.payment.as_ref());
        let sent = sent.map_or("", |p| p.strip_prefix("zether:").unwrap());
        let own = |n: &&pool_store::Name| n.text().unwrap().contains(sent);
        let one = all.iter().filter(of_tax).find(own).unwrap();
        let text = pool_store::get(&shelf, one).await.unwrap().unwrap();
        match how {
            "deleted" => remove(&shelf, one).await.unwrap(),
            "changed" => {
                let mut form: Value = serde_json::from_str(&text).unwrap();
                let ct = form["ct"].as_str().unwrap();
                let first = if ct.starts_with('A') { "B" } else { "A" };
                form["ct"] = json!(format!("{first}{}", &ct[1..]));
                pool_store::put(&shelf, one, &form.to_string())
                    .await
                    .unwrap();
            }
            _ => {
                let two = all.iter().filter(of_tax).find(|n| !own(n)).unwrap();
                let other = pool_store::get(&shelf, two).await.unwrap().unwrap();
                pool_store::put(&shelf, one, &other).await.unwrap();
                pool_store::put(&shelf, two, &text).await.unwrap();
            }
        }
    }

    async fn review(&self, r: &ZetherAnonTaxPay) -> Result<ZetherTaxReview, SdkError> {
        self.told(r, None).await
    }

    /// The review after the gateway said `why`.
    async fn told(
        &self,
        r: &ZetherAnonTaxPay,
        why: Option<&str>,
    ) -> Result<ZetherTaxReview, SdkError> {
        let c = self.t.d.r.api();
        c.zether_anon_tax_review(r.clone(), why.map(str::to_owned))
            .await
    }

    async fn pay(&self, r: &ZetherAnonTaxPay, confirm: &str) -> Result<Arc<Prepared>, SdkError> {
        let c = self.t.d.r.api();
        c.zether_anon_tax_pay(r.clone(), confirm.into()).await
    }

    async fn both(&self, r: &ZetherAnonTaxPay) -> Result<Arc<Prepared>, SdkError> {
        let c = self.review(r).await?.confirm;
        self.pay(r, &c).await
    }

    async fn now(&self) -> Before {
        let n = self.t.d.more.len() + 1;
        let posts = |i| self.t.d.at(i).lock().unwrap().bodies.len();
        (
            self.sdk().proofs.load(std::sync::atomic::Ordering::SeqCst),
            (0..n).map(posts).collect(),
            state::rows(self.sdk()).await.unwrap().len(),
        )
    }

    /// Accounts and terms asked about since the log was forgotten: the seller's side, by its parties' ids and records, by the
    /// token's own views and by the registry's payment keys.
    fn about_seller(&self) -> usize {
        let mut what: Vec<String> = vec![
            hex(&abi::confTaxClassesCall::SELECTOR),
            hex(&abi::taxAccountOfCall::SELECTOR),
            hex(&abi::paymentKemCountCall::SELECTOR),
            hex(&abi::paymentKemLatestCall::SELECTOR),
            hex(&abi::paymentKemAtCall::SELECTOR),
        ];
        for a in [PAYEE, TAX, FEE, FEE2] {
            let ua = self.ua(a);
            what.push(hex(&ua)[2..].into());
            what.push(hex(&map_slot(&ua, &be(0))));
            what.push(hex(&map_slot(&ua, &add(&ROOT, 8))));
        }
        let c = self.c().lock().unwrap();
        let named = |r: &&String| what.iter().any(|w| r.contains(w.as_str()));
        c.requests.iter().filter(named).count()
    }

    /// The whole reads of the seller's side since the log was forgotten.
    fn reads(&self) -> usize {
        let sel = hex(&abi::confTaxClassesCall::SELECTOR);
        let c = self.c().lock().unwrap();
        c.requests.iter().filter(|r| r.contains(&sel)).count()
    }

    /// What the contract stores of `p`.
    fn written(&self, p: &Prepared) -> Written {
        let a = &p.t.extra;
        let w = &a["p"];
        // with a second auditor the envelopes and the memo are in its struct
        let own = if a["a"].is_object() { &a["a"] } else { a };
        let bytes = |v: &Value| unhex(v.as_str().unwrap()).unwrap();
        let point = |v: &Value| ["x0", "x1", "y0", "y1"].map(|k| bytes(&v[k])).concat();
        let y = |ua: W| {
            let p = self.t.who.iter().find(|p| p.ua == ua);
            p.unwrap().y.clone()
        };
        let legs = [
            ("payee", "net"),
            ("taxAccount", "tax"),
            ("feePayee", "relayFee"),
        ];
        let legs = legs.iter().filter(|(who, _)| b32(&w[who]) != [0; 32]);
        let version = |k: &str| w[k].as_str().unwrap().parse().unwrap();
        let envelopes = [
            (4, bytes(&own["envelopePayee"]), version("kemVersionPayee")),
            (8, bytes(&own["envelopeTax"]), version("kemVersionTax")),
        ];
        Written {
            nf: b32(&w["nullifier"]),
            leaf: b32(&w["changeLeaf"]),
            fee: w["fee"].as_str().unwrap().parse().unwrap(),
            wmemo: b32(&w["wMemo"]),
            legs: legs
                .map(|(who, leg)| {
                    let c = &a["credit"][leg];
                    [
                        y(b32(&w[who])),
                        point(&c["c"]),
                        point(&a["credit"]["dW"]),
                        point(&c["cA"]),
                        point(&c["dA"]),
                    ]
                })
                .collect(),
            envelopes: envelopes
                .into_iter()
                .filter(|(_, b, _)| !b.is_empty())
                .collect(),
            class: 1,
            words: ["payee", "taxAccount", "feePayee", "payId"].map(|k| b32(&w[k])),
            split: bytes(&own["splitMemo"]),
            second: None,
        }
    }

    fn land(&self, p: &Prepared) {
        self.t.write(&self.written(p));
    }

    async fn landed(&self, op: &str) -> bool {
        matches!(self.t.d.state(op).await, OpState::Landed { .. })
    }

    /// `r` refused with `want`: no proof, no post and no row since `before`.
    async fn nothing<R>(&self, r: Result<R, SdkError>, want: &str, before: &Before, what: &str) {
        assert_eq!(code(r), want, "{what}");
        assert_eq!(self.now().await, *before, "{what}: nothing proved or sent");
    }

    /// This wallet's words in another process with the chain profile edited.
    async fn over(mut self, edit: impl FnOnce(&mut ChainProfile)) -> S {
        let (s, seed) = self.t.d.r.peer(edit).await;
        (self.t.d.r.s, self.t.d.r.seed) = (s, seed);
        self
    }
}

/// ZPX §5 (L4): nothing is proven before the review's word, and a word of another payment than the one asked for, by any value a
/// person was shown, proves nothing; what was shown is what is built, for the gateway that was shown, and it lands once.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_confirmation_gate() {
    let s = S::new(1).await;
    s.auditor(2, AUDITOR);
    s.kem(PAYEE, 1, |v| v);
    s.takes(0, 5, None);
    let at = s.note(V).await;
    let r = ZetherAnonTaxPay {
        reference: ZetherTaxReference {
            seal: ZetherTaxSeal::Payee,
            ..Default::default()
        },
        ..s.ask("a", at)
    };
    let before = s.now().await;
    s.nothing(s.pay(&r, "").await, CHANGED, &before, "never reviewed")
        .await;
    let v = s.review(&r).await.unwrap();
    for (k, want) in [
        ("payment.payee", hex(&s.ua(PAYEE))),
        ("payment.net", "500".into()),
        ("payment.tax", "50".into()),
        ("payment.taxAccount", hex(&s.ua(TAX))),
        ("payment.taxClass", "1".into()),
        ("relayer", native(0)),
        ("gateway", "0".into()),
        ("fee", "5".into()),
        ("change", "445".into()),
        ("payee", "self".into()),
        ("auditor", "include".into()),
        ("auditor.ua", hex(&s.ua(AUDITOR))),
        ("envelope.payee", hex(&s.ua(PAYEE))),
        ("envelope.payee.kemVersion", "1".into()),
    ] {
        assert_eq!(of(&v, k), Some(want), "{k}");
    }
    assert!(of(&v, "self-relay").is_some() && of(&v, "reveals").is_some());
    assert!(of(&v, "auditor.link").is_none());
    // every value the person was shown: another one is not what the word is for
    let edits: [(&str, Edit); 5] = [
        ("the amounts", |s, r| {
            r.pay = s.amounts("a", 0, (400, 40)).pay;
        }),
        ("the auditor's copies", |_, r| {
            r.auditor = Some(ZetherAuditorChoice::Omit);
        }),
        ("the reference", |_, r| {
            r.reference.pay_no = Some(hex(&[9; 32]));
        }),
        ("the envelope", |_, r| {
            r.reference.seal = ZetherTaxSeal::HandedOver
        }),
        ("the gateway's fee", |s, _| s.takes(0, 6, None)),
    ];
    for (what, edit) in edits {
        let mut other = r.clone();
        edit(&s, &mut other);
        s.nothing(s.pay(&other, &v.confirm).await, CHANGED, &before, what)
            .await;
    }
    s.takes(0, 5, None);
    let to = |relayer: String| {
        let mut g = s.t.d.at(0).lock().unwrap();
        g.gw_info["chains"][0]["pool_tokens"][0]["relayer"] = json!(relayer);
    };
    to(native(6));
    s.nothing(s.pay(&r, &v.confirm).await, CHANGED, &before, "the relayer")
        .await;
    to(native(0));
    let p = s.pay(&r, &v.confirm).await.unwrap();
    assert_eq!(s.now().await, (1, vec![0], 0), "proven once, nothing sent");
    assert_eq!(p.entry(), "mtxPoolPayWithTax");
    let shown: Vec<_> = p.review();
    for f in &v.fields {
        assert!(
            shown
                .iter()
                .any(|x| (&x.name, &x.value) == (&f.name, &f.value)),
            "{}",
            f.name
        );
    }
    let w = &p.t.extra["p"];
    assert_eq!((&w["relayer"], &w["fee"]), (&json!(native(0)), &json!("5")));
    // the fit's length of the calldata is the entry's own
    let len = crate::op::submit::unsigned(&p).unwrap().calldata.len();
    let form = TaxForm {
        entry: ENTRY,
        bounds: [2, 0],
        audited: true,
        envelopes: 1,
        route: "all.lineage.no-link.no-delivery.bundle".into(),
        calldata: CALLDATA,
        ..TaxForm::default()
    };
    assert_eq!(form.calldata(), len);
    assert_eq!(p.t.gas_variants.get().unwrap(), &[form.variant()]);
    // the gateway raised its fee between the proof and the post
    s.takes(0, 6, None);
    let op = s.sdk().op();
    let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
    let before = s.now().await;
    s.nothing(
        op.submit(p.clone(), q).await,
        "SubmitPathNone",
        &before,
        "a higher fee",
    )
    .await;
    s.takes(0, 5, None);
    let id = s.t.d.send(&p).await;
    assert_eq!(s.now().await, (1, vec![1], 1));
    s.land(&p);
    assert!(s.landed(&id).await);
    assert_eq!(code(s.review(&r).await), "PaymentLanded");
    let paid = s.t.paid().await;
    assert_eq!(paid[0].detail.as_ref().unwrap().net, stated(500));
}

/// Under `CREATOR` the change may pay another owner, shown and confirmed, and the calldata the fit prices is the entry's.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_change_to_a_payee() {
    let s = S::new(1).await;
    s.takes(0, 0, None);
    let (_, h) = s.t.d.payee();
    let request = s.t.d.request(&h, 3);
    let set = |creator: u64| {
        let slot = pin_slot("ragequitMode");
        s.t.put(&slot, &with_field(s.t.get(&slot), "ragequitMode", creator));
    };
    set(1);
    let at = s.note(V).await;
    let api = s.t.d.r.api();
    let told = api.zether_anon_payee_terms("local".into(), s.t.d.r.token.clone(), request.clone());
    let r = ZetherAnonTaxPay {
        payee: Some(request),
        confirmed: Some(told.await.unwrap()),
        ..s.ask("a", at)
    };
    let v = s.review(&r).await.unwrap();
    assert_eq!(of(&v, "payee.amount"), Some("450".into()));
    let mut own = s.ask("a", at);
    own.reference = r.reference.clone();
    let before = s.now().await;
    s.nothing(
        s.pay(&own, &v.confirm).await,
        CHANGED,
        &before,
        "another owner of the change",
    )
    .await;
    let p = s.pay(&r, &v.confirm).await.unwrap();
    let len = crate::op::submit::unsigned(&p).unwrap().calldata.len();
    let form = TaxForm {
        entry: ENTRY,
        bounds: [2, 0],
        audited: true,
        route: "all.creator.no-link.delivery-memo.bundle".into(),
        calldata: CALLDATA + DELIVERY + CREATOR_MEMO,
        ..TaxForm::default()
    };
    assert_eq!(form.calldata(), len);
    assert_eq!(p.t.gas_variants.get().unwrap(), &[form.variant()]);
}

/// ZPX-0015 "The announce": a gateway without this entry's minimum is passed over whatever it takes of another; the public fee,
/// the relayer and the hidden fee's payee are of one announce, bound before the proof, and that announce is asked again at the post.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_announce_fields() {
    let s = S::new(2).await;
    s.terms(100, class(100_000, 100_000), (10_000, 2));
    let at = s.note(V).await;
    let before = s.now().await;
    let r = s.ask("a", at);
    s.nothing(s.review(&r).await, "SubmitPathNone", &before, "no gateway")
        .await;
    s.takes(1, 5, None);
    let v = s.review(&r).await.unwrap();
    assert_eq!(
        (of(&v, "gateway"), of(&v, "fee"), of(&v, "relayer")),
        (Some("1".into()), Some("5".into()), Some(native(1)))
    );
    let named = ZetherAnonTaxPay {
        gateway: Some(0),
        ..r.clone()
    };
    s.nothing(
        s.review(&named).await,
        "SubmitPathNone",
        &before,
        "its other minimums",
    )
    .await;
    // a hidden fee nobody there is named for
    let r = ZetherAnonTaxPay {
        hidden_fee: Some("7".into()),
        gateway: Some(1),
        ..s.ask("b", at)
    };
    for none in [None, Some([0; 32])] {
        s.takes(1, 5, none);
        s.nothing(s.review(&r).await, "SubmitPathNone", &before, "no account")
            .await;
    }
    // the floor's 2 and 1 % of the least net count: 3 of the 5
    let fee = Some(s.ua(FEE));
    s.takes(1, 5, fee);
    let v = s.review(&r).await.unwrap();
    assert_eq!(of(&v, "fee"), Some("2".into()));
    // its key is read where the caller names the gateway, and shown as new
    let new: Vec<_> = v.changes.iter().map(|c| c.item.clone()).collect();
    assert_eq!(new, [format!("key {}", hex(&s.ua(FEE)))]);
    assert_eq!(of(&v, "payment.hiddenFeePayee"), Some(hex(&s.ua(FEE))));
    let p = s.pay(&r, &v.confirm).await.unwrap();
    let w = &p.t.extra["p"];
    assert_eq!(
        (&w["feePayee"], &w["fee"], &w["relayer"]),
        (&json!(hex(&s.ua(FEE))), &json!("2"), &json!(native(1)))
    );
    // the gateway names another account since, or none: what is hidden counts nothing there
    let before = s.now().await;
    let op = s.sdk().op();
    for hidden in [Some(s.ua(FEE2)), None] {
        s.takes(1, 5, hidden);
        let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        s.nothing(
            op.submit(p.clone(), q).await,
            "SubmitPathNone",
            &before,
            "another account",
        )
        .await;
    }
    s.takes(1, 5, fee);
    s.t.d.send(&p).await;
    assert_eq!(s.now().await.1, [0, 1]);
    // the arithmetic: base units rounded up to a shielded one, no fee owed to a gateway without a recipient
    let door = |relayer: u8, least: u128| TaxDoor {
        gateway: 0,
        source: String::new(),
        relayer: [relayer; 32],
        least,
        hidden: None,
    };
    let at = |d: TaxDoor, floor, scale| d.at(floor, scale).map(|d| d.fee);
    assert_eq!(at(door(1, 10), 0, 3), Some(4));
    assert_eq!(at(door(1, 10), 9, 3), Some(1));
    assert_eq!(at(door(1, 10), 10, 3), Some(0));
    assert_eq!(at(door(0, 10), 10, 3), Some(0));
    assert_eq!(at(door(0, 10), 9, 3), None);
    assert_eq!(at(door(1, u128::MAX), 0, 1), None);
    assert_eq!(at(door(1, 1), 0, 0), None);
}

/// ZPX §6.2: how many deposits can have funded the payment is shown "at most", from the pages alone; what the wallet waits on is the
/// number it can be sure of, where a hidden deposit and a ragequit never help.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_effective_set_warning() {
    // the others' public deposits, one hidden, one ragequit; the number shown, whether the wallet waits
    for (others, hidden, ragequit, most, waits) in [
        (&[100][..], false, false, 1, true),
        (&[200], false, false, 2, false),
        (&[], true, false, 2, true),
        (&[200], false, true, 2, true),
        (&[200, 200], false, true, 3, false),
    ] {
        let s = S::new(1).await;
        s.terms(100, class(100_000, 100_000), (0, 0));
        s.takes(0, 0, None);
        for v in others {
            s.note(*v).await;
        }
        if hidden {
            s.hidden_deposit(0xABCD);
        }
        if ragequit {
            s.t.spent(&be(123), 2, &[0; 32], 0, 200);
        }
        let at = s.note(200).await;
        let mut r = s.amounts("a", at, (100, 10));
        r.least_deposits = Some(2);
        let v = s.review(&r).await.unwrap();
        let what = format!("{others:?} {hidden} {ragequit}");
        assert_eq!(of(&v, "payment.least"), Some("110".into()));
        let text = of(&v, "deposits").unwrap();
        assert!(
            text.starts_with(&format!("at most {most} ")),
            "{what}: {text}"
        );
        let warning = of(&v, "warning.deposits");
        assert_eq!(warning.is_some(), waits, "{what}");
        assert!(!format!("{text}{warning:?}").contains("at least"));
        assert_eq!(s.now().await, (0, vec![0], 0));
        // shown with the word: the person who waited no longer goes on, a warning is no refusal
        r.least_deposits = None;
        let v = s.review(&r).await.unwrap();
        assert_eq!(
            of(&v, "warning.deposits").is_some(),
            waits,
            "{what}: one is none"
        );
    }
}

/// ZPX §6.2, CLI-SDK-0010: the requests are the same for a note that covers the payment and one that does not; none names the note's
/// nullifier; the proof asks nothing about the seller; the next payment to the same seller reads its side anew and seals to the
/// key published since.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_read_trace() {
    let s = S::new(1).await;
    s.takes(0, 5, None);
    s.kem(PAYEE, 1, |v| v);
    let (first, second) = (s.note(V).await, s.note(V).await);
    s.t.scan(&s.t.d.scan_of(&s.t.d.r.ua)).await;
    let sealed = |id: &str, at, amounts| {
        let mut r = s.amounts(id, at, amounts);
        r.reference.seal = ZetherTaxSeal::Payee;
        r
    };
    let mut traces = vec![];
    for (id, amounts, want) in [
        ("warm", (500, 50), "Ok"),
        ("covered", (500, 50), "Ok"),
        ("short", (5_000, 500), "BALANCE_BELOW_TOTAL"),
    ] {
        forget(s.c());
        let r = s.review(&sealed(id, first, amounts)).await;
        assert_eq!(code(r), want, "{id}");
        let mut t = trace(s.c());
        t.sort_by_cached_key(Value::to_string);
        traces.push(t);
    }
    assert!(!traces[1].is_empty());
    assert_eq!(traces[1], traces[2]);
    let r = sealed("covered", first, (500, 50));
    let v = s.review(&r).await.unwrap();
    forget(s.c());
    let p = s.pay(&r, &v.confirm).await.unwrap();
    assert_eq!(s.about_seller(), 0, "the kept record's");
    let id = s.t.d.send(&p).await;
    let nf = s.written(&p).nf;
    let sent = serde_json::to_string(&log(s.c())).unwrap();
    assert!(!sent.contains(&hex(&nf)[2..]), "a view of the nullifier");
    let read = token_slots(s.c(), &s.t.token()).0;
    for l in [
        "nullifiers[V]",
        "withdrawMemos[V]",
        "poolTaxRecords[V].taxClass",
    ] {
        assert!(!read.contains(&hex(&keyed(l, &nf))), "{l}");
    }
    s.land(&p);
    assert!(s.landed(&id).await);
    // the second payment: the assignment, the auditor and the payment key read again, the newer version sealed to
    s.kem(PAYEE, 2, |v| v);
    s.tax_account(FEE);
    let r = sealed("next", second, (500, 50));
    forget(s.c());
    let v = s.review(&r).await.unwrap();
    assert_eq!(s.reads(), 1);
    assert_eq!(of(&v, "payment.taxAccount"), Some(hex(&s.ua(FEE))));
    assert_eq!(of(&v, "envelope.payee.kemVersion"), Some("2".into()));
    let p = s.pay(&r, &v.confirm).await.unwrap();
    assert_eq!(p.t.extra["p"]["kemVersionPayee"], json!("2"));
    s.land(&p);
    let paid = s.t.paid().await;
    let open = |x: &ZetherAnonTaxPayment| {
        let d = x.detail.as_ref().unwrap();
        matches!(d.payee_reference, ZetherAnonTaxReference::Opened { .. })
    };
    assert!(paid.len() == 2 && paid.iter().all(open), "{paid:?}");
    // another key at an unchanged version number whose record is not the seller's for it: nothing is sealed to it
    s.kem(PAYEE, 2, |_| 1);
    let third = s.note(V).await;
    let r = sealed("third", third, (500, 50));
    let v = s.review(&r).await.unwrap();
    let before = s.now().await;
    assert_ne!(code(s.pay(&r, &v.confirm).await), "Ok");
    assert_eq!(s.now().await.1, before.1);
}

/// The same rule from the pool: a missing payment key is looked for again by a payment with no operation, everything else of its first
/// read kept, and never beside one.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_missing_payment_key_is_read_again() {
    for built in [false, true] {
        let s = S::new(2).await;
        (0..2).for_each(|i| s.takes(i, 5, None));
        for a in [PAYEE, TAX, FEE] {
            s.kem(a, 0, |v| v);
        }
        let at = s.note(V).await;
        let mut r = s.ask("a", at);
        if built {
            s.t.d.send(&s.both(&r).await.unwrap()).await;
        }
        r.reference.seal = ZetherTaxSeal::PayeeAndTaxAccount;
        let named = |e: Result<ZetherTaxReview, SdkError>, a: u32| match e {
            Err(SdkError::PayEnvelopeNoKey { ua }) => assert_eq!(ua, hex(&s.ua(a))),
            e => panic!("{}", code(e)),
        };
        named(s.review(&r).await, PAYEE);
        let mut traces = vec![];
        for _ in 0..2 {
            forget(s.c());
            named(s.review(&r).await, PAYEE);
            assert_eq!(s.reads(), usize::from(!built), "built: {built}");
            traces.push(trace(s.c()));
        }
        assert_eq!(traces[0], traces[1]);
        forget(s.c());
        assert_eq!(code(s.pay(&r, "").await), "TaxReadUnconfirmed");
        assert_eq!(s.about_seller(), 0, "a build asked");
        // the payee's key, and beside it other words than the first read had
        s.kem(PAYEE, 1, |v| v);
        s.terms(501, class(50_000, 50_000), (0, 0));
        s.tax_account(FEE);
        forget(s.c());
        named(s.review(&r).await, if built { PAYEE } else { TAX });
        assert_eq!(s.reads(), usize::from(!built), "built: {built}");
        s.tax_account(TAX);
        s.kem(TAX, 1, |v| v);
        forget(s.c());
        let v = s.review(&r).await;
        assert_eq!(s.reads(), usize::from(!built), "built: {built}");
        if built {
            named(v, PAYEE);
            continue;
        }
        let v = v.unwrap();
        assert_eq!(of(&v, "envelope.payee.kemVersion"), Some("1".into()));
        assert_eq!(of(&v, "payment.taxAccount"), Some(hex(&s.ua(TAX))));
        assert_eq!(of(&v, "payment.taxRateLo"), Some("100000".into()));
        s.pay(&r, &v.confirm).await.unwrap();
        assert_eq!(s.reads(), 1, "found once, then kept");
    }
}

/// OPL-0007: what is asked by the prepare of a payment and by its quote is what the prepare of a payment asks that its note does not
/// cover. The review refuses such a one, so it goes by the word of the payment that was shown.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_prepare_and_quote_trace() {
    let s = S::new(1).await;
    s.takes(0, 5, None);
    let at = s.note(V).await;
    let confirm = s.review(&s.ask("a", at)).await.unwrap().confirm;
    let mut traces = vec![];
    // the first one's requests may be the session's
    for (amounts, want) in [
        ((500, 50), "Ok"),
        ((500, 50), "Ok"),
        ((5_000, 500), "BALANCE_BELOW_TOTAL"),
    ] {
        forget(s.c());
        let p = s.pay(&s.amounts("a", at, amounts), &confirm).await;
        if let Ok(p) = &p {
            let op = s.sdk().op();
            op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        }
        assert_eq!(code(p), want);
        let mut asked = trace(s.c());
        asked.sort_by_cached_key(Value::to_string);
        traces.push((asked, gateway_asked(s.c())));
    }
    assert!(!traces[1].0.is_empty());
    assert_eq!(traces[1], traces[2]);
}

/// ABS-0009: a payment from a note reads neither the token's list nor the seller's assignment, so one it could not take changes
/// nothing of it.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_reads_no_assignment() {
    let s = S::new(1).await;
    s.takes(0, 0, None);
    let at = s.note(V).await;
    let mut modes = s.t.get(&ROOT);
    modes[31 - 26] = 1;
    s.t.put(&ROOT, &modes);
    // the seller's own auditor, its group's, and the auditor's entry, whose key is no key
    let (seller, listed) = (s.ua(PAYEE), [7; 32]);
    let own = map_slot(&seller, &add(&ROOT, 21));
    let group = map_slot(&seller, &add(&ROOT, 22));
    let entry = map_slot(&listed, &add(&ROOT, 20));
    s.t.put(&own, &listed);
    s.t.put(&entry, &be(1));
    s.t.put(&add(&entry, 1), &be(3));
    forget(s.c());
    let v = s.review(&s.ask("a", at)).await;
    let read = token_slots(s.c(), &s.t.token()).0;
    for (what, slot) in [("own", own), ("group", group), ("entry", entry)] {
        assert!(!read.contains(&hex(&slot)), "{what}");
    }
    assert_eq!(code(v), "Ok");
}

/// CTR-UA-0079: as `ztax_unusable_kem_key_is_refused`, from a note.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_unusable_kem_key_is_refused() {
    for (bad, want) in [(true, "PAY_ENVELOPE_KEY_UNVERIFIED"), (false, "Ok")] {
        let s = S::new(1).await;
        s.takes(0, 0, None);
        let h = kem_holder(bad);
        let ptr = [0xa1; 20];
        let mut w = [0u8; 32];
        w[5..25].copy_from_slice(&ptr);
        (w[30], w[31]) = (0x01, 0x41);
        put_word(s.c(), REGISTRY, &map_slot(&h.ua, &be(0)), &w);
        let to = B256::from(s.ua(TAX)).abi_encode();
        s.answer(
            abi::taxAccountOfCall {
                seller: h.ua.into(),
            },
            to,
        );
        {
            let mut c = s.c().lock().unwrap();
            c.code.insert(hex(&ptr), hex(&[&[0u8][..], &h.y].concat()));
            for (q, a) in &h.views {
                c.answers.insert(0, (REGISTRY.into(), q.clone(), a.clone()));
            }
        }
        let at = s.note(V).await;
        let mut r = s.ask("a", at);
        let ZetherTaxPay::Amounts { payee, .. } = &mut r.pay else {
            panic!()
        };
        *payee = hex(&h.ua);
        r.reference.seal = ZetherTaxSeal::Payee;
        let before = s.now().await;
        assert_eq!(code(s.both(&r).await), want, "bad: {bad}");
        let after = s.now().await;
        assert_eq!((after.1, after.2), (before.1, before.2), "sent or kept");
    }
}

/// The refresh rule on this route (ZTX-0005, ZPX §6.2): a retry through another gateway asks nothing about the seller and counts the
/// first build's deposits under the present terms; a refusal that shows a value changed is one new read, shown and confirmed before
/// the next proof; a lost record is read again.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_pending_record_reused() {
    let s = S::new(4).await;
    s.terms(100, class(100_000, 100_000), (0, 0));
    s.kem(PAYEE, 1, |v| v);
    (0..4).for_each(|i| s.takes(i, 0, None));
    s.note(110).await;
    let at = s.note(200).await;
    let mut r = s.amounts("a", at, (100, 10));
    r.reference.seal = ZetherTaxSeal::Payee;
    r.least_deposits = Some(2);
    let v = s.review(&r).await.unwrap();
    assert_eq!(format!("{r:?}"), "ZetherAnonTaxPay");
    assert!(of(&v, "deposits").unwrap().starts_with("at most 2 "));
    assert!(of(&v, "warning.deposits").is_none());
    let first = s.pay(&r, &v.confirm).await.unwrap();
    s.t.d.send(&first).await;
    // since then: a deposit, a newer key, another tax account
    s.note(200).await;
    s.kem(PAYEE, 2, |v| v);
    s.tax_account(FEE);
    forget(s.c());
    // the first gateway holds an attempt: the next one is taken
    let v = s.review(&r).await.unwrap();
    assert_eq!(of(&v, "gateway"), Some("1".into()));
    assert!(of(&v, "live.0").is_some() && v.changes.is_empty());
    assert!(of(&v, "deposits").unwrap().starts_with("at most 2 "));
    assert!(of(&v, "warning.deposits").is_none());
    assert_eq!(of(&v, "payment.taxAccount"), Some(hex(&s.ua(TAX))));
    // its fee is 1 now: a deposit of 110 no longer covers the least
    s.takes(1, 1, None);
    let v = s.review(&r).await.unwrap();
    assert_eq!(of(&v, "payment.least"), Some("111".into()));
    assert!(of(&v, "deposits").unwrap().starts_with("at most 1 "));
    assert!(of(&v, "warning.deposits").is_some());
    assert_eq!(s.now().await.0, 1, "nothing proven yet");
    let p = s.pay(&r, &v.confirm).await.unwrap();
    assert_eq!(p.t.extra["p"]["kemVersionPayee"], json!("1"));
    assert_eq!(s.about_seller(), 0);
    s.t.d.send(&p).await;
    // the token refused it for its tax account
    let old = v.confirm;
    let v = s
        .told(&r, Some("TaxAccountMismatch(bytes32,bytes32)"))
        .await;
    let v = v.unwrap();
    assert_eq!(s.reads(), 1);
    let items: Vec<&str> = v.changes.iter().map(|c| c.item.as_str()).collect();
    assert!(items.contains(&"tax_account"), "{items:?}");
    assert_eq!(of(&v, "payment.taxAccount"), Some(hex(&s.ua(FEE))));
    let before = s.now().await;
    s.nothing(s.pay(&r, &old).await, CHANGED, &before, "unconfirmed")
        .await;
    let p = s.pay(&r, &v.confirm).await.unwrap();
    assert_eq!(p.t.extra["p"]["taxAccount"], json!(hex(&s.ua(FEE))));
    // a record that is lost is read again
    s.lose_record("deleted").await;
    let before = s.now().await;
    s.nothing(s.pay(&r, &v.confirm).await, CHANGED, &before, "lost")
        .await;
    forget(s.c());
    let v = s.review(&r).await.unwrap();
    assert_eq!(s.reads(), 1);
    // the last class retired: the token asks that first and names no class (review D-1)
    let p = s.pay(&r, &v.confirm).await.unwrap();
    s.t.d.send(&p).await;
    forget(s.c());
    s.told(&r, Some("ConfTaxNotConfigured()")).await.unwrap();
    assert_eq!(s.reads(), 1);
}

/// The verifier takes the auditor's key from state: its refusal of a payment's own proof is one new read, and a read that shows no
/// change ends the retries. With the auditor link the other of its two refusals says so.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_auditor_replaced() {
    for (link, why, moved) in [
        (false, "BadTaxSigma()", true),
        (true, "BadAuditorLink()", true),
        (false, "BadTaxSigma()", false),
    ] {
        let s = S::new(2).await;
        let slot = pin_slot("auditorLink");
        let word = with_field(s.t.get(&slot), "auditorLink", u64::from(link));
        s.t.put(&slot, &word);
        (0..2).for_each(|i| s.takes(i, 0, None));
        let r = s.ask("a", s.note(V).await);
        let v = s.review(&r).await.unwrap();
        assert_eq!(of(&v, "auditor.link").is_some(), link);
        let p = s.pay(&r, &v.confirm).await.unwrap();
        let op = s.t.d.send(&p).await;
        if moved {
            s.auditor(1, FEE2);
        }
        s.job_says(&p, why);
        forget(s.c());
        let before = s.now().await;
        let again = s.review(&r).await;
        assert_eq!(s.reads(), 1, "{why}");
        if !moved {
            assert!(of(&again.unwrap(), "warning.live").unwrap().contains(&op));
            s.nothing(s.both(&r).await, "LaneCommitted", &before, "it may land")
                .await;
            s.passed();
            let built = s.pay(&r, &v.confirm).await;
            s.nothing(built, "LaneCommitted", &before, "an expiry nobody wrote")
                .await;
            s.t.d.state(&op).await;
            let built = s.pay(&r, &v.confirm).await;
            s.nothing(built, "TaxRefusalStands", &before, "and no further proof")
                .await;
            s.review(&r).await.unwrap();
            assert_eq!(s.reads(), 2, "nothing may land: read anew");
            continue;
        }
        let again = again.unwrap();
        assert_eq!(again.changes[0].item, "auditor");
        assert_eq!(of(&again, "auditor.ua"), Some(hex(&s.ua(FEE2))));
        s.nothing(
            s.pay(&r, &v.confirm).await,
            CHANGED,
            &before,
            "the old word",
        )
        .await;
        s.pay(&r, &again.confirm).await.unwrap();
        assert_eq!(s.now().await.0, before.0 + 1);
    }
}

/// OPL-0010, 8: a reference paid from a note under another UA of the seed is warned of, while that payment's row is kept and once its
/// stub is all that is left.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_warns_reference_paid_under_another_ua() {
    let s = S::both_routes().await;
    let d = &s.t.d;
    let (ua, h) = d.payee();
    let theirs = d.paying(V, d.request(&h, 3)).await;
    let theirs = d.r.api().zether_anon_deposit_public(theirs).await.unwrap();
    let first = ZetherAnonTaxPay {
        scan: d.scan_of(&ua),
        pay: s.invoiced(),
        ..s.ask("first", d.land(&theirs, None))
    };
    let second = ZetherAnonTaxPay {
        pay: s.invoiced(),
        ..s.ask("second", s.note(V).await)
    };
    let warned = async || of(&s.review(&second).await.unwrap(), "warning.paid");
    assert_eq!(warned().await, None, "nothing is paid yet");
    let op = d.send(&s.both(&first).await.unwrap()).await;
    let said = warned().await.expect("another UA's row");
    assert!(said.ends_with(&format!(": {op}")), "{said}");
    s.ended_long_ago(&op, "landed").await;
    warned().await.expect("another UA's stub");
}

/// ZTX-0003, ZPX §6.2: a reference paid from the balance is warned of before a note pays it again, and the other way round; a fresh
/// one is not.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_cross_route_pay_id_warning() {
    for note_first in [false, true] {
        let s = S::both_routes().await;
        let at = s.note(V).await;
        let pay = s.invoiced();
        let note = ZetherAnonTaxPay {
            pay: pay.clone(),
            ..s.ask("note", at)
        };
        let balance = BalancePayment {
            pay,
            ..s.balance("balance")
        };
        // OPL-0010, 6: another payee under the seller's signature is refused before a page or a gateway is asked
        let mut forged = note.clone();
        if let ZetherTaxPay::Invoice { invoice, .. } = &mut forged.pay {
            invoice.invoice.to = hex(&s.ua(FEE));
        }
        forget(s.c());
        assert_eq!(code(s.review(&forged).await), "QrSignatureInvalid");
        assert!(trace(s.c()).is_empty(), "nothing read");
        let api = s.t.d.r.api();
        let warned = |v: &ZetherTaxReview| of(v, "warning.paid").is_some();
        let (op, a, b) = if note_first {
            let a = s.review(&note).await.unwrap();
            let op = s.t.d.send(&s.pay(&note, &a.confirm).await.unwrap()).await;
            let b = api.zether_tax_review(balance.clone(), None).await.unwrap();
            (op, a, b)
        } else {
            let a = api.zether_tax_review(balance.clone(), None).await.unwrap();
            let p = api.prepare_zether_tax_payment(balance.clone(), a.confirm.clone());
            let op = s.t.d.send(&p.await.unwrap()).await;
            // the balance's sealed record is the same seed's: the note's route opens it for the seller's last tax account
            s.tax_account(FEE);
            let b = s.review(&note).await.unwrap();
            assert!(of(&b, "warning.taxAccount").is_some());
            (op, a, b)
        };
        assert_eq!((warned(&a), warned(&b)), (false, true), "{note_first}");
        let fresh = s.ask("fresh", s.note(V).await);
        assert!(!warned(&s.review(&fresh).await.unwrap()));
        // its row gone and the wallet started again: its sealed record still has the reference
        s.ended_long_ago(&op, "landed").await;
        if note_first {
            s.as_of_the_balance().await;
        }
        let again = s.t.d.r.reopened().await;
        let api = again.confidential();
        let b = match note_first {
            true => api.zether_tax_review(balance, None).await,
            false => api.zether_anon_tax_review(note, None).await,
        };
        assert!(warned(&b.unwrap()), "{note_first}: after the prune");
        let fresh = api.zether_anon_tax_review(fresh, None).await.unwrap();
        assert!(!warned(&fresh), "{note_first}: another reference");
    }
}

fn row(kind: &str, variant: Option<&str>, gas: u64, regular: u64) -> GasBase {
    GasBase {
        variant: variant.map(str::to_owned),
        per_item_also: None,
        entry: ENTRY.into(),
        kind: kind.into(),
        fresh: true,
        gas,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: Some(regular),
    }
}

/// A chain's own rows: these and the transaction's.
fn gas(mut base: Vec<GasBase>) -> GasRows {
    base.push(GasBase {
        entry: "transaction".into(),
        fresh: false,
        per_byte: Some(GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        regular: None,
        ..row("evm", None, 21_000, 0)
    });
    GasRows {
        base,
        verify: vec![],
    }
}

fn exceeds(e: Result<ZetherTaxReview, SdkError>) -> TaxFit {
    match e {
        Err(SdkError::TxExceedsChainLimit(f)) => *f,
        e => panic!("{e:?}"),
    }
}

/// The dearest form, on the dearest circuit: a hidden fee above a rate, both envelopes, `CREATOR`, `CHAIN_DERIVED` and the link.
const DEAREST: &str =
    "legs-3.bounds-0-3.audited.envelopes-2.derived.creator.link.no-delivery.bundle";

async fn dearest(edit: impl FnOnce(&mut ChainProfile)) -> (S, ZetherAnonTaxPay) {
    let s = S::new(1).await;
    s.terms(100, class(80_000, 120_000), (10_000, 0));
    s.kem(PAYEE, 1, |v| v);
    s.kem(TAX, 1, |v| v);
    s.takes(0, 0, Some(s.ua(FEE)));
    let slot = pin_slot("ragequitMode");
    let word = with_field(s.t.get(&slot), "ragequitMode", 1);
    s.t.put(&slot, &with_field(word, "auditorLink", 1));
    let at = s.note(V).await;
    chain_derived(s.c(), &s.t.token(), 0);
    let s = s
        .over(|c| {
            c.gas = gas(vec![row("zether", Some(DEAREST), 12_000_000, 10_000_000)]);
            edit(c);
        })
        .await;
    let mut r = s.ask("a", at);
    r.hidden_fee = Some("5".into());
    r.reference.seal = ZetherTaxSeal::PayeeAndTaxAccount;
    (s, r)
}

/// ZPX-0014: the dearest form is refused by name, no proof made, where the chain's cap does not hold it, and built and landed where
/// it does; the user's own account sends it on the confirmation that names the link alone.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_fit_cap_read() {
    let (s, r) = dearest(|c| c.tx_gas_cap = Some(11_000_000)).await;
    let before = s.now().await;
    let f = exceeds(s.review(&r).await);
    assert_eq!(
        (f.regular_cap, f.block_gas_limit),
        (Some(11_000_000), 30_000_000)
    );
    assert!(f.regular_gas > 11_000_000 && f.total_gas < 30_000_000);
    assert_eq!(s.now().await, before);
    // the cap holds an own account's figure without its margin (CLI-SDK-0009), as the fit does
    let (s, r) = dearest(|_| ()).await;
    let p = s.both(&r).await.unwrap();
    assert_eq!(p.t.gas_variants.get().unwrap(), &[DEAREST.to_owned()]);
    let form = TaxForm {
        entry: ENTRY,
        bounds: [0, 2],
        fee_leg: true,
        fee_rate: true,
        audited: true,
        envelopes: 2,
        route: "derived.creator.link.no-delivery.bundle".into(),
        calldata: CALLDATA + LINK_COLUMN,
        ..TaxForm::default()
    };
    let len = crate::op::submit::unsigned(&p).unwrap().calldata.len();
    assert_eq!((form.variant().as_str(), form.calldata()), (DEAREST, len));
    // and the refusal above priced it: the form's row, the transaction's and 64 a byte, with the 96 of a native signature that
    // every unsigned pool entry is priced with
    assert_eq!(f.regular_gas, 10_021_000 + 64 * (len as u64 + 96));
    // the figure held to the block is that and the row's state gas, no margin on it: a block of exactly that takes the payment,
    // though the gas limit asked (that and half) is above it, and one gas less does not
    let whole = f.regular_gas + 2_000_000;
    assert_eq!(f.total_gas, whole);
    let block = |n| s.c().lock().unwrap().block_gas_limit = n;
    for (limit, fits) in [(whole, true), (whole - 1, false)] {
        block(limit);
        assert_eq!(s.review(&r).await.is_ok(), fits, "a block of {limit}");
    }
    block(30_000_000);
    let (payer, path) = s.own_account();
    let op = s.sdk().op();
    let q = op.quote(p.clone(), path).await.unwrap();
    assert_eq!(q.regular_gas, f.regular_gas, "the fit's own");
    let before = s.now().await;
    s.nothing(
        op.submit(p.clone(), q.clone()).await,
        "ConfirmationMissing",
        &before,
        "no link",
    )
    .await;
    let from = crate::op::quote::payer_address(s.sdk(), &payer).unwrap();
    let link = ConfirmPayerLink {
        payer: from.to_string(),
    };
    let id = op.submit_linked(p.clone(), q, link).await.unwrap();
    s.land(&p);
    assert!(s.landed(&id).await);
}

/// The same against the block's limit, which holds regular and state gas together.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_fit_block_read() {
    let (s, r) = dearest(|_| ()).await;
    let block = |n| s.c().lock().unwrap().block_gas_limit = n;
    block(12_500_000);
    let before = s.now().await;
    let f = exceeds(s.review(&r).await);
    assert_eq!(
        (f.regular_cap, f.block_gas_limit),
        (Some(1 << 24), 12_500_000)
    );
    assert!(f.regular_gas < 12_500_000 && f.total_gas > 12_500_000);
    // the row's state gas beside the regular figure, no margin: what the blocks below are set from
    assert_eq!(f.total_gas, f.regular_gas + 2_000_000);
    assert_eq!(s.now().await, before);
    block(30_000_000);
    let v = s.review(&r).await.unwrap();
    // the limit fell between the review and the proof, to one gas under the payment
    block(f.total_gas - 1);
    let p = s.pay(&r, &v.confirm).await;
    s.nothing(
        p,
        "TX_EXCEEDS_CHAIN_LIMIT",
        &before,
        "refused before its proof",
    )
    .await;
    // an own account's quote takes what the fit took: a block of its whole figure, its limit cut to it. Both are of the block the
    // payment was prepared at: a decrypting operation's quote reads nothing (ARCH-POS-0013)
    block(f.total_gas);
    let p = s.pay(&r, &v.confirm).await.unwrap();
    let q = s.sdk().op().quote(p.clone(), s.own_account().1).await;
    assert_eq!(q.unwrap().gas_limit, f.total_gas);
    block(30_000_000);
    let id = s.t.d.send(&p).await;
    s.land(&p);
    assert!(s.landed(&id).await);
}

const PLAIN: &str = "legs-2.bounds-2-0.audited.envelopes-0.all.lineage.no-link.no-delivery.bundle";
const LINKED: &str = "legs-2.bounds-2-0.audited.envelopes-0.all.lineage.link.no-delivery.bundle";
const HIDDEN_FEE: &str =
    "legs-3.bounds-2-0.audited.envelopes-0.all.lineage.no-link.no-delivery.bundle";

/// The reference table's rows of the entry are named as the forms that run, each with its regular part.
#[test]
fn zpool_tax_fit_reference_rows() {
    let t = GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    let rows = t.rows.base.iter().filter(|r| r.entry == ENTRY);
    // the PQZ pool's entry of the same name has rows of its own, by its form
    let rows = rows.filter(|r| !r.kind.starts_with("pqz."));
    let rows: Vec<_> = rows
        .inspect(|r| assert!(r.kind == "zether" && r.fresh && r.regular.is_some()))
        .map(|r| r.variant.clone().unwrap())
        .collect();
    let delivered = DEAREST.replace("no-delivery", "delivery-memo");
    for form in [PLAIN, HIDDEN_FEE, &delivered] {
        assert!(rows.iter().any(|r| r == form), "{form}");
    }
    assert_eq!(rows.len(), 2 * 39);
}

fn rows() -> Vec<GasBase> {
    vec![
        row("zether", Some(PLAIN), 14_000_000, 5_000_000),
        row("zether", Some(LINKED), 14_500_000, 6_500_000),
        row("zether", Some(HIDDEN_FEE), 17_000_000, 5_700_000),
        row("zether.point-held", None, 1_000_000, 10_000),
    ]
}

impl S {
    /// The wallet's own account on the chain, and the path that sends from it.
    fn own_account(&self) -> (KeyRef, SubmitPath) {
        let payer = KeyRef::Native {
            seed: self.t.d.r.seed.clone(),
            network: "evm".into(),
            index: 0,
        };
        (payer.clone(), SubmitPath::SelfRelay { payer })
    }

    /// Whether the two points of `a`'s pending amount are written; its counter is once they were.
    fn pending(&self, a: u32, points: bool) {
        let base = map_slot(&self.ua(a), &add(&ROOT, 8));
        for i in [2, 3] {
            self.t.put(&add(&base, i), &be(u64::from(points)));
        }
        self.t.put(&add(&base, 4), &be(1));
    }
}

/// ZPX-0014: two payments of one form on both sides of a limit, by the auditor link, by what the receivers' accounts hold, and by a
/// receiver's rollover, whose counter stays: the one that fits is built, the other refused before a proof.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_fit_payment_at_the_boundary() {
    let s = S::new(1).await;
    s.takes(0, 0, Some(s.ua(FEE)));
    let at = s.note(V).await;
    let s = s
        .over(|c| {
            c.gas = gas(rows());
            c.tx_gas_cap = Some(7_200_000);
        })
        .await;
    let block = |n| s.c().lock().unwrap().block_gas_limit = n;
    let slot = pin_slot("auditorLink");
    let link = |on: u64| {
        let w = with_field(s.t.get(&slot), "auditorLink", on);
        s.t.put(&slot, &w);
    };
    link(1);
    let before = s.now().await;
    let f = exceeds(s.review(&s.ask("linked", at)).await);
    assert!(f.regular_gas > 7_200_000 && f.fits.is_empty(), "{f:?}");
    link(0);
    s.review(&s.ask("not linked", at)).await.unwrap();
    // two receivers never credited, then both with points: four of them less
    block(13_000_000);
    exceeds(s.review(&s.ask("new", at)).await);
    s.pending(PAYEE, true);
    s.pending(TAX, true);
    let held = s.ask("held", at);
    let v = s.review(&held).await.unwrap();
    // a hidden fee is what does not fit
    let mut fee = s.ask("fee", at);
    fee.hidden_fee = Some("5".into());
    assert_eq!(
        exceeds(s.review(&fee).await).fits,
        [TaxFitOffer::WithoutHiddenFee]
    );
    // right after the seller's rollover
    s.pending(PAYEE, false);
    s.pending(TAX, false);
    exceeds(s.review(&s.ask("rolled over", at)).await);
    assert_eq!(s.now().await, before);
    s.pay(&held, &v.confirm).await.unwrap();
}

/// ZPX-0014's retry: what the accounts hold is the kept record's, asked of nobody; where that is no longer so the node's own refusal
/// makes one new read, and the payment is refused before another proof; with nothing changed the refusal stands.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_fit_retry_after_rollover() {
    for rolled in [true, false] {
        let s = S::new(3).await;
        (0..3).for_each(|i| s.takes(i, 0, None));
        let at = s.note(V).await;
        let s = s.over(|c| c.gas = gas(rows())).await;
        s.c().lock().unwrap().block_gas_limit = 13_000_000;
        s.pending(PAYEE, true);
        s.pending(TAX, true);
        let r = s.ask("a", at);
        s.t.d.send(&s.both(&r).await.unwrap()).await;
        if rolled {
            s.pending(TAX, false);
            s.pending(PAYEE, false);
        }
        forget(s.c());
        let p = s.both(&r).await.unwrap();
        assert_eq!((s.about_seller(), s.now().await.0), (0, 2));
        s.t.d.send(&p).await;
        let before = s.now().await;
        let v = s.told(&r, Some("TX_EXCEEDS_CHAIN_LIMIT")).await;
        assert_eq!(s.reads(), 1);
        match rolled {
            true => assert!(exceeds(v).total_gas > 13_000_000),
            false => {
                assert!(of(&v.unwrap(), "warning.live").is_some());
                assert_eq!(code(s.both(&r).await), "LaneCommitted");
            }
        }
        assert_eq!(s.now().await, before);
    }
}

/// OPL-0010, 3: two builds of one id from two notes, or for two gateways from one, prepared before either was sent: one is sent.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_two_prepares_one_payment() {
    for one_note in [false, true] {
        let s = S::new(2).await;
        (0..2).for_each(|i| s.takes(i, 0, None));
        let (a, b) = (s.note(V).await, s.note(V).await);
        let first = s.ask("a", a);
        let second = ZetherAnonTaxPay {
            gateway: Some(1),
            ..s.ask("a", if one_note { a } else { b })
        };
        let one = s.both(&first).await.unwrap();
        let two = s.both(&second).await.unwrap();
        assert_eq!(s.now().await, (2, vec![0, 0], 0));
        let op = s.sdk().op();
        let q = op.quote(two.clone(), SubmitPath::Gateway).await.unwrap();
        let id = s.t.d.send(&one).await;
        let before = s.now().await;
        s.nothing(op.submit(two, q).await, "PreparedStale", &before, "second")
            .await;
        s.land(&one);
        assert!(s.landed(&id).await);
        assert_eq!(code(s.review(&second).await), "PaymentLanded");
    }
}

/// OPL-0010, 8: of two payments of one reference prepared before either was sent the second is stale, from two notes and from a note
/// and a balance, and goes through once it was shown the first.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reference_compared_at_submit() {
    for (first, second) in [("note", "note"), ("note", "balance"), ("balance", "note")] {
        let what = format!("{first}, {second}");
        let s = S::both_routes().await;
        let (pay, notes) = (s.invoiced(), [s.note(V).await, s.note(V).await]);
        let prepared = async |route: &str, id: &str, at: u64| {
            if route == "note" {
                let r = ZetherAnonTaxPay {
                    pay: pay.clone(),
                    ..s.ask(id, at)
                };
                return s.both(&r).await.unwrap();
            }
            let r = BalancePayment {
                pay: pay.clone(),
                ..s.balance(id)
            };
            let v = s.balance_review(&r).await.unwrap();
            let api = s.t.d.r.api();
            api.prepare_zether_tax_payment(r, v.confirm).await.unwrap()
        };
        let one = prepared(first, "a", notes[0]).await;
        let two = prepared(second, "b", notes[1]).await;
        let op = s.sdk().op();
        let q = op.quote(two.clone(), SubmitPath::Gateway).await.unwrap();
        s.t.d.send(&one).await;
        let before = s.now().await;
        s.nothing(op.submit(two, q).await, "PreparedStale", &before, &what)
            .await;
        let two = prepared(second, "b", notes[1]).await;
        s.t.d.send(&two).await;
        assert_eq!(s.now().await.2, 2, "{what}");
    }
}

/// OPL-0010, 8, ZAP-0078: a hidden set's payment is told of a main one of its reference sent since its prepare, and writes nothing; the
/// other way round is the stated limit: a main one never learns of it.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reference_of_a_hidden_set() {
    for main_first in [true, false] {
        let s = S::new(2).await;
        (0..2).for_each(|i| s.takes(i, 0, None));
        let (a, b) = (s.note(V).await, s.note(V).await);
        let set = open_set(s.sdk(), &s.t.d.r.seed).unwrap();
        let of_seed = (s.t.d.r.seed.clone(), set);
        s.sdk().hidden.lock().unwrap().insert("h1".into(), of_seed);
        let main = ZetherAnonTaxPay {
            pay: s.invoiced(),
            ..s.ask("a", a)
        };
        let mut hidden = ZetherAnonTaxPay {
            pay: s.invoiced(),
            ..s.ask("b", b)
        };
        hidden.scan.seed = "h1".into();
        let (main, of_set) = (s.both(&main).await.unwrap(), s.both(&hidden).await.unwrap());
        let (one, two) = match main_first {
            true => (main, of_set),
            false => (of_set, main),
        };
        let op = s.sdk().op();
        let q = op.quote(two.clone(), SubmitPath::Gateway).await.unwrap();
        let first = s.t.d.send(&one).await;
        let (before, items) = (s.now().await, s.t.d.r.store.items().clone());
        let late = op.submit(two, q).await;
        if !main_first {
            assert_eq!(code(late), "Ok");
            continue;
        }
        s.nothing(late, "PreparedStale", &before, "the hidden set's")
            .await;
        assert!(*s.t.d.r.store.items() == items, "nothing in the item");
        let v = s.review(&hidden).await.unwrap();
        assert!(of(&v, "warning.paid").unwrap().contains(&first));
        s.t.d.send(&s.pay(&hidden, &v.confirm).await.unwrap()).await;
    }
}

/// OPL-0010, 2 (b): while one operation of an id may land, the other route, another account and another note are refused; the name on
/// the rows is one for both routes.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_one_id_one_route() {
    let (mut on_rows, id) = (vec![], "order-7f3a");
    for note_first in [false, true] {
        let s = S::both_routes().await;
        let (a, b) = (s.note(V).await, s.note(V).await);
        let (note, balance) = (s.ask(id, a), s.balance(id));
        let mut account = balance.clone();
        account.account = 1;
        let mut sent = None;
        let op = if note_first {
            let p = s.both(&note).await.unwrap();
            let op = s.t.d.send(&p).await;
            sent = Some(p);
            op
        } else {
            s.balance_sent(&balance).await
        };
        let before = s.now().await;
        let other = if note_first {
            let own = s.review(&note).await.unwrap();
            assert!(of(&own, "warning.live").unwrap().contains(&op));
            let own = s.pay(&note, &own.confirm).await;
            assert_eq!(code(own), "NoFreeRelayer", "its one gateway holds it");
            (
                s.review(&s.ask(id, b)).await,
                s.balance_review(&balance).await,
            )
        } else {
            (s.review(&note).await, s.review(&s.ask(id, b)).await)
        };
        for r in [other.0, other.1, s.balance_review(&account).await] {
            s.nothing(r, "LaneCommitted", &before, "may land").await;
        }
        let row = state::row(s.sdk(), &op).await.unwrap();
        on_rows.push(row.payment.unwrap());
        for b in s.t.d.r.store.items().values() {
            assert!(!String::from_utf8_lossy(b).contains(id), "the id in clear");
        }
        // an operation that landed makes the payment for every route
        if let Some(p) = sent {
            s.land(&p);
            assert_eq!(code(s.balance_review(&balance).await), "PaymentLanded");
            assert_eq!(code(s.balance_review(&account).await), "PaymentLanded");
        }
    }
    assert_eq!(on_rows[0], on_rows[1]);
}

/// OPL-0010, 5: with its record gone, changed or another payment's, the payment is built again from its own note alone, and the
/// review says so.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_lost_record_rows_bind() {
    for how in ["deleted", "changed", "exchanged"] {
        lost_record_rows_bind(how).await;
    }
}

async fn lost_record_rows_bind(how: &str) {
    let s = S::new(2).await;
    (0..2).for_each(|i| s.takes(i, 0, None));
    let (a, b) = (s.note(V).await, s.note(V).await);
    let r = s.ask("a", a);
    let first = s.both(&r).await.unwrap();
    s.t.d.send(&first).await;
    let other = s.review(&s.ask("b", b)).await.unwrap();
    let own = s.review(&r).await.unwrap();
    for v in [&other, &own] {
        assert_eq!(of(v, "warning.record"), None, "{how}: before");
    }
    s.lose_record(how).await;
    let before = s.now().await;
    s.nothing(
        s.review(&s.ask("a", b)).await,
        "LaneCommitted",
        &before,
        &format!("{how}: another note"),
    )
    .await;
    let v = s.review(&r).await.unwrap();
    assert!(
        of(&v, "warning.record").is_some() && of(&v, "live.0").is_some(),
        "{how}"
    );
    let again = s.pay(&r, &v.confirm).await.unwrap();
    assert_eq!(s.written(&again).nf, s.written(&first).nf);
    s.t.d.send(&again).await;
    s.land(&first);
    assert_eq!(code(s.review(&r).await), "PaymentLanded");
}

/// OPL-0010, 5: a record that does not open is a lost one though nothing was sent of it: the review that reads anew says so, once.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_broken_record_is_said() {
    for how in ["deleted", "changed"] {
        let s = S::new(1).await;
        s.takes(0, 0, None);
        let r = s.ask("a", s.note(V).await);
        s.review(&r).await.unwrap();
        s.lose_record(how).await;
        let said = s.review(&r).await.unwrap();
        let want = how == "changed";
        assert_eq!(of(&said, "warning.record").is_some(), want, "{how}");
        let v = s.review(&r).await.unwrap();
        assert_eq!(of(&v, "warning.record"), None, "{how}: once");
    }
}

/// OPL-0010, 2 and 5: two attempts that leave one change are told apart: neither is the other's loss, and a refusal is noted on the
/// attempt it is of.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_attempts_with_one_change() {
    let s = S::new(3).await;
    (0..3).for_each(|i| s.takes(i, 0, None));
    let r = s.ask("a", s.note(V).await);
    let first = s.both(&r).await.unwrap();
    let a = s.t.d.send(&first).await;
    let second = s.both(&r).await.unwrap();
    let b = s.t.d.send(&second).await;
    assert_eq!(s.written(&first).leaf, s.written(&second).leaf, "the case");
    let v = s.told(&r, Some("TaxTermsMismatch()")).await.unwrap();
    assert_eq!(of(&v, "warning.record"), None);
    let refusal = async |op: &str| state::row(s.sdk(), op).await.unwrap().refusal;
    assert_eq!(refusal(&a).await, None);
    assert_eq!(refusal(&b).await, Some("TaxTermsMismatch()".into()));
}

/// OPL-0010, 2: of two attempts over one note the second landed: the prepare after it says so, though the first one's note is spent.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_second_attempt_landed() {
    let s = S::new(3).await;
    (0..3).for_each(|i| s.takes(i, 0, None));
    let r = s.ask("a", s.note(V).await);
    s.t.d.send(&s.both(&r).await.unwrap()).await;
    let second = s.both(&r).await.unwrap();
    s.t.d.send(&second).await;
    let v = s.review(&r).await.unwrap();
    s.land(&second);
    assert_eq!(code(s.pay(&r, &v.confirm).await), "PaymentLanded");
    assert_eq!(code(s.review(&r).await), "PaymentLanded");
}

/// OPL-0010, limit (iii), ZAP-0078: a hidden set's taxed payment binds its id for its session and leaves nothing in the store.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_hidden_set_writes_nothing() {
    for hidden in [true, false] {
        let s = S::new(1).await;
        s.takes(0, 0, None);
        let (a, b) = (s.note(V).await, s.note(V).await);
        let set = open_set(s.sdk(), &s.t.d.r.seed).unwrap();
        let of_seed = (s.t.d.r.seed.clone(), set);
        s.sdk().hidden.lock().unwrap().insert("h1".into(), of_seed);
        let on = |at| {
            let mut r = s.ask("a", at);
            if hidden {
                r.scan.seed = "h1".into();
            }
            r
        };
        let items = || s.t.d.r.store.items().clone();
        let before = items();
        let p = s.both(&on(a)).await.unwrap();
        let op = s.t.d.send(&p).await;
        let row = state::row(s.sdk(), &op).await.unwrap();
        assert!(row.payment.is_some());
        assert_eq!(code(s.review(&on(b)).await), "LaneCommitted");
        assert_eq!(items() == before, hidden, "hidden {hidden}");
    }
}

/// OPL-0010, 2: the gateway's own job says that the token refuses the payment, a new read shows no change, and the job lives on: no
/// other note, no further build, until it lands or can no longer.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reported_refusal_ends_nothing() {
    for lands in [true, false] {
        let s = S::new(2).await;
        (0..2).for_each(|i| s.takes(i, 0, None));
        let (a, b) = (s.note(V).await, s.note(V).await);
        let (r, other) = (s.ask("a", a), s.ask("a", b));
        let p = s.both(&r).await.unwrap();
        let op = s.t.d.send(&p).await;
        s.job_says(&p, "BadTaxSigma()");
        let v = s.review(&r).await.unwrap();
        let until = p.t.pool.get().unwrap().until.to_string();
        let live = of(&v, "warning.live").unwrap();
        assert!(live.contains(&op) && live.contains(&until), "{live}");
        assert_eq!(state::row(s.sdk(), &op).await.unwrap().state, "sent");
        let before = s.now().await;
        for r in [s.both(&r).await, s.both(&other).await] {
            s.nothing(r, "LaneCommitted", &before, "may land").await;
        }
        match lands {
            true => s.land(&p),
            false => s.passed(),
        }
        let want = ["LaneCommitted", "PaymentLanded"][usize::from(lands)];
        let built = s.pay(&r, &v.confirm).await;
        s.nothing(built, want, &before, "decided, not written")
            .await;
        s.sdk().op().state(op).await.unwrap();
        let before = s.now().await;
        let want = ["TaxRefusalStands", "PaymentLanded"][usize::from(lands)];
        let built = s.pay(&r, &v.confirm).await;
        s.nothing(built, want, &before, "decided").await;
        // none landed: read anew, and another note may pay it
        let want = ["Ok", "PaymentLanded"][usize::from(lands)];
        assert_eq!(code(s.both(&other).await), want);
    }
}

/// OPL-0010, 4: an attempt shown as reverted still binds its note, at any age, until the chain decided it.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reverted_row_binds() {
    for lands in [true, false] {
        let s = S::new(2).await;
        (0..2).for_each(|i| s.takes(i, 0, None));
        let (a, b) = (s.note(V).await, s.note(V).await);
        let own = s.ask("a", a);
        let p = s.both(&own).await.unwrap();
        let op = s.t.d.send(&p).await;
        let mut row = state::row(s.sdk(), &op).await.unwrap();
        (row.state, row.ended_at) = ("reverted".into(), Some(1));
        row.landed = Some((1, hex(&[1; 32])));
        state::force(s.sdk(), &row).await.unwrap();
        state::put_cursor(s.sdk(), "later", 1).await.unwrap();
        let other = s.ask("a", b);
        assert_eq!(code(s.review(&other).await), "LaneCommitted");
        // what is built over its note names it: another attempt, another payment, a withdraw
        // a second attempt is built beside it, at the other gateway
        let shows = |p: &Prepared, k| p.review().iter().any(|f| f.name == k);
        assert!(shows(&s.both(&own).await.unwrap(), "live.0"));
        let taxed = s.both(&s.ask("b", a)).await.unwrap();
        assert!(shows(&taxed, "live.other.0"));
        let plain = s.t.d.r.api().zether_anon_withdraw(s.plain(a)).await;
        assert!(shows(&plain.unwrap(), "live.other.0"));
        match lands {
            true => s.land(&p),
            false => s.passed(),
        }
        let want = if lands { "PaymentLanded" } else { "Ok" };
        assert_eq!(code(s.review(&other).await), want);
        let end = if lands { "landed" } else { "expired" };
        assert_eq!(state::row(s.sdk(), &op).await.unwrap().state, end);
    }
}

/// ZPX §6.2 over ZTX-0005: a revert that says no reason makes no read about the seller; the control is a refusal by name.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_bare_revert_reads_nothing() {
    let s = S::new(1).await;
    s.takes(0, 0, None);
    let r = s.ask("a", s.note(V).await);
    let op = s.t.d.send(&s.both(&r).await.unwrap()).await;
    let mut row = state::row(s.sdk(), &op).await.unwrap();
    row.state = "reverted".into();
    row.landed = Some((1, hex(&[1; 32])));
    state::force(s.sdk(), &row).await.unwrap();
    s.c().lock().unwrap().requests.clear();
    s.review(&r).await.unwrap();
    assert_eq!(s.about_seller(), 0, "a bare revert");
    row.refusal = Some("TaxTermsMismatch()".into());
    state::force(s.sdk(), &row).await.unwrap();
    s.review(&r).await.unwrap();
    assert_eq!(s.reads(), 1, "a refusal by name");
}

/// ZTX-0005: a relayer's account whose key is not its own is refused by that name where no other gateway takes the payment, and
/// one without a key stays passed over; where another takes it, the payment goes there.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_relayer_key_mismatch_named() {
    let s = S::new(2).await;
    let at = s.note(V).await;
    s.takes(0, 0, Some(s.ua(FEE)));
    let ptr = hex(&[0x90 + FEE as u8; 20]);
    let code_of = |a: u32| hex(&[&[0u8][..], &s.t.of(a).y].concat());
    let set = |c: String| s.c().lock().unwrap().code.insert(ptr.clone(), c);
    let ask = |id: &str| ZetherAnonTaxPay {
        hidden_fee: Some("7".into()),
        ..s.ask(id, at)
    };
    set(code_of(FEE2));
    assert_eq!(code(s.review(&ask("a")).await), "RECIPIENT_KEY_MISMATCH");
    set("0x".into());
    assert_eq!(code(s.review(&ask("b")).await), "SubmitPathNone");
    set(code_of(FEE2));
    s.takes(1, 0, Some(s.ua(FEE2)));
    let v = s.review(&ask("c")).await.unwrap();
    assert_eq!(of(&v, "gateway"), Some("1".into()));
}

/// ZTX §6.5: the seller's tax account of this seed's last payment to it is known on either route from either.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_last_account_of_either_route() {
    for (first_from_note, then_from_note) in [(false, true), (true, false), (true, true)] {
        let s = &S::both_routes().await;
        let (a, b) = (s.note(V).await, s.note(V).await);
        match first_from_note {
            true => drop(s.t.d.send(&s.both(&s.ask("a", a)).await.unwrap()).await),
            false => drop(s.balance_sent(&s.balance("a")).await),
        }
        let next = |id: &'static str| async move {
            let v = match then_from_note {
                true => s.review(&s.ask(id, b)).await,
                false => s.balance_review(&s.balance(id)).await,
            };
            of(&v.unwrap(), "warning.taxAccount")
        };
        let what = format!("{first_from_note} {then_from_note}");
        assert_eq!(next("b").await, None, "{what}: the same account");
        s.tax_account(FEE);
        assert_eq!(next("c").await, Some(hex(&s.ua(TAX))), "{what}");
    }
}

/// ZTX-0005: of two payments from notes the last is the one read at the newest block, whichever was sent last, their records kept or
/// lost.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_last_account_by_the_read_block() {
    for lost in [false, true] {
        let s = S::new(1).await;
        s.takes(0, 0, None);
        let later = || {
            let mut c = s.c().lock().unwrap();
            (c.head, c.finalized) = (c.head + 0x10, c.finalized + 0x10);
        };
        let mut r = vec![];
        for id in ["a", "b", "c", "d"] {
            r.push(s.ask(id, s.note(V).await));
        }
        s.review(&r[0]).await.unwrap();
        later();
        s.tax_account(FEE);
        s.t.d.send(&s.both(&r[1]).await.unwrap()).await;
        later();
        s.t.d.send(&s.both(&r[0]).await.unwrap()).await;
        if lost {
            s.lose_records().await;
        }
        let warned = async |r| of(&s.review(r).await.unwrap(), "warning.taxAccount");
        assert_eq!(warned(&r[2]).await, None, "{lost}: that of b");
        s.tax_account(TAX);
        assert_eq!(warned(&r[3]).await, Some(hex(&s.ua(FEE))), "{lost}");
    }
}

impl S {
    /// A withdraw of the note at `at` that is no taxed payment.
    fn plain(&self, at: u64) -> ZetherAnonWithdraw {
        ZetherAnonWithdraw {
            own_account: None,
            own_link: None,
            scan: self.t.d.scan_of(&self.t.d.r.ua),
            note: ZetherAnonNoteRef::Root { root: at },
            position: at,
            leg: ZetherAnonLeg::Public,
            recipient: hex(&[0x77; 32]),
            amount: "500".into(),
            relayers: vec![ZetherAnonRelayer {
                gateway: 0,
                relayer: native(0),
                fee: "2".into(),
            }],
            payee: None,
            confirmed: None,
            change: None,
            valid_blocks: OFFSET,
            second_auditor: None,
        }
    }

    /// The record of every payment is lost.
    async fn lose_records(&self) {
        let r = &self.t.d.r;
        let at = At::of(self.sdk(), "local", &r.token).unwrap();
        let set = open_set(self.sdk(), &r.seed).unwrap();
        let shelf = at.shelf(&r.seed, &set, r.ua).unwrap();
        for n in names(&shelf).await.unwrap() {
            if n.text().unwrap().contains("tax-") {
                remove(&shelf, &n).await.unwrap();
            }
        }
    }

    /// The row `op` in the state `state`, ended long ago, and a later write of the item, which prunes.
    async fn ended_long_ago(&self, op: &str, state: &str) {
        let mut row = state::row(self.sdk(), op).await.unwrap();
        (row.state, row.ended_at) = (state.into(), Some(1));
        state::force(self.sdk(), &row).await.unwrap();
        state::put_cursor(self.sdk(), "later", 1).await.unwrap();
        assert!(state::row(self.sdk(), op).await.is_err());
    }

    /// The operations' item with `left` bytes of room; `None`: with all of it.
    async fn room(&self, left: Option<usize>) {
        state::fill(self.sdk(), &self.t.d.r.store, left).await;
    }
}

/// OPL-0010, 3: a build from the balance and one from a note, both prepared before either was sent: one is sent.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_two_routes_prepared_one_sent() {
    for note_first in [false, true] {
        let s = S::both_routes().await;
        let at = s.note(V).await;
        let r = s.balance("a");
        let v = s.balance_review(&r).await.unwrap();
        let c = s.t.d.r.api();
        let balance = c.prepare_zether_tax_payment(r, v.confirm).await.unwrap();
        let note = s.both(&s.ask("a", at)).await.unwrap();
        let (one, two) = if note_first {
            (note, balance)
        } else {
            (balance, note)
        };
        let op = s.sdk().op();
        let q = op.quote(two.clone(), SubmitPath::Gateway).await.unwrap();
        s.t.d.send(&one).await;
        let before = s.now().await;
        s.nothing(op.submit(two, q).await, "PreparedStale", &before, "second")
            .await;
    }
}

/// OPL-0010, 2: what may land is named whatever the gateways say of it or of themselves, and a payment they hold is not built.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_live_is_named_whatever_the_gateways() {
    for how in ["holds it", "takes none", "dead"] {
        let s = S::new(1).await;
        s.takes(0, 0, None);
        let r = s.ask("a", s.note(V).await);
        let v = s.review(&r).await.unwrap();
        let p = s.pay(&r, &v.confirm).await.unwrap();
        let op = s.t.d.send(&p).await;
        let none = |on: bool| {
            let tokens = json!([]);
            match on {
                true => {
                    s.t.d.g.lock().unwrap().gw_info["chains"][0]["pool_tokens"] = tokens;
                }
                false => s.takes(0, 0, None),
            }
        };
        let want = match how {
            "holds it" => "NoFreeRelayer",
            "takes none" => {
                none(true);
                "SubmitPathNone"
            }
            _ => {
                let job = json!({"intent_id": p.id(), "state": "dead", "reason": "gone"});
                s.t.d.g.lock().unwrap().intent = Some((200, job));
                "LaneCommitted"
            }
        };
        let before = s.now().await;
        let shown = s.review(&r).await.unwrap();
        let until = p.t.pool.get().unwrap().until.to_string();
        let live = of(&shown, "warning.live").unwrap();
        assert!(live.contains(&op) && live.contains(&until), "{how}: {live}");
        for word in [&v.confirm, &shown.confirm] {
            s.nothing(s.pay(&r, word).await, want, &before, how).await;
        }
        s.passed();
        let after = s.review(&r).await;
        if how == "takes none" {
            assert_eq!(code(after), "SubmitPathNone", "nothing of it may land");
            continue;
        }
        assert!(of(&after.unwrap(), "warning.live").is_none(), "{how}");
    }
}

/// OPL-0010, 4: a note's payment sent from an own account whose transaction failed for good says so, and may still land.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_failed_transaction_stays_in_flight() {
    let s = S::new(1).await;
    s.takes(0, 0, None);
    let at = s.note(V).await;
    let s = s.over(|c| c.gas = gas(rows())).await;
    let r = s.ask("a", at);
    let p = s.both(&r).await.unwrap();
    let (payer, path) = s.own_account();
    let op = s.sdk().op();
    let q = op.quote(p.clone(), path).await.unwrap();
    let from = crate::op::quote::payer_address(s.sdk(), &payer).unwrap();
    let link = ConfirmPayerLink {
        payer: from.to_string(),
    };
    let id = op.submit_linked(p.clone(), q, link).await.unwrap();
    let sent = state::when(s.sdk(), &id, |r| r.state == "sent").await;
    let tx = sent.tx_id.unwrap();
    s.c().lock().unwrap().receipts.insert(tx, false);
    let failed = crate::events::InFlight::TxFinalFailed;
    assert_eq!(s.t.d.state(&id).await, OpState::InFlight { detail: failed });
    s.land(&p);
    assert!(s.landed(&id).await);
}

/// ZAP-0059 "The own account" (1) to (3), ZPX-0011 (2): a taxed payment with no gateway. The review shows the account, so its word covers
/// the choice; the confirmation is asked before anything is read; the build pays no relayer and no hidden fee, and lands.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_from_the_own_account() {
    let s = S::new(1).await;
    s.takes(0, 0, Some(s.ua(FEE)));
    let at = s.note(V).await;
    let s = s
        .over(|c| {
            c.gas = gas(rows());
            c.gateways.clear();
        })
        .await;
    let d = &s.t.d;
    d.forget_gateways();
    let before = s.now().await;
    let none = s.review(&s.ask("a", at)).await;
    s.nothing(none, "SubmitPathNone", &before, "no choice")
        .await;
    let ask = |own: u32, link: Option<u32>| ZetherAnonTaxPay {
        own_account: Some(d.own(own).1),
        own_link: link.map(|i| ConfirmPayerLink { payer: d.own(i).1 }),
        ..s.ask("a", at)
    };
    let mut beside = [ask(0, Some(0)), ask(0, Some(0))];
    beside[0].gateway = Some(0);
    beside[1].hidden_fee = Some("5".into());
    for r in &beside {
        s.nothing(s.review(r).await, "Argument", &before, "a gateway's")
            .await;
    }
    let v = s.review(&ask(0, None)).await.unwrap();
    assert_eq!(of(&v, "own-account"), Some(d.own(0).1));
    assert_eq!(of(&v, "fee").as_deref(), Some("0"));
    assert_eq!((of(&v, "relayer"), of(&v, "gateway")), (None, None));
    for link in [None, Some(1)] {
        forget(s.c());
        let r = s.pay(&ask(0, link), &v.confirm).await;
        s.nothing(r, "ConfirmationMissing", &before, "unconfirmed")
            .await;
        assert!(s.c().lock().unwrap().requests.is_empty(), "nothing read");
    }
    let r = s.pay(&ask(1, Some(1)), &v.confirm).await;
    s.nothing(r, CHANGED, &before, "another account's word")
        .await;
    let p = s.pay(&ask(0, Some(0)), &v.confirm).await.unwrap();
    let w = &p.t.message["p"];
    let zero = json!(hex(&[0; 32]));
    assert_eq!((&w["relayer"], &w["fee"]), (&zero, &json!("0")));
    assert_eq!(w["feePayee"], zero);
    d.one_path(&p, 0).await;
    let id = d.own_send(&p, 0, None).await.unwrap();
    s.land(&p);
    assert!(s.landed(&id).await);
    d.unasked();
}

/// ZAP-0060 for a taxed payment: refused before it was sent from an own account it leaves its gateway free; once sent it does not.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_refused_self_relay_is_built_again() {
    let s = S::new(1).await;
    s.takes(0, 0, None);
    let at = s.note(V).await;
    let s = s.over(|c| c.gas = gas(rows())).await;
    let r = s.ask("a", at);
    let p = s.both(&r).await.unwrap();
    let (payer, path) = s.own_account();
    let op = s.sdk().op();
    let q = op.quote(p.clone(), path).await.unwrap();
    let from = crate::op::quote::payer_address(s.sdk(), &payer).unwrap();
    let link = ConfirmPayerLink {
        payer: from.to_string(),
    };
    let needs = |n| std::mem::replace(&mut s.c().lock().unwrap().gas, n);
    let own = needs(q.gas_limit * 2);
    let id = op.submit_linked(p, q.clone(), link).await.unwrap();
    state::when(s.sdk(), &id, |r| r.detail == "SimRefused").await;
    needs(own);
    assert_eq!(code(s.both(&r).await), "Ok", "refused before it was sent");
    op.resend(id, q).await.unwrap();
    assert_eq!(s.c().lock().unwrap().sent.len(), 1);
    let word = s.review(&r).await.unwrap().confirm;
    assert_eq!(code(s.pay(&r, &word).await), "NoFreeRelayer", "sent");
}

/// OPL-0010, 2 (c): a note that another call spent, which its record shows, frees the payment: another note or the balance pays it.
/// A balance's nonce spent does not: from the note too it is the same answer. Both the same once the row is pruned.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_consumed_two_meanings() {
    for pruned in [false, true] {
        let s = S::both_routes().await;
        let (a, b) = (s.note(V).await, s.note(V).await);
        let p = s.both(&s.ask("a", a)).await.unwrap();
        let op = s.t.d.send(&p).await;
        s.t.spent(&s.written(&p).nf, 1, &be(99), 0, 10);
        s.t.d.later();
        assert!(matches!(s.t.d.state(&op).await, OpState::Consumed { .. }));
        if pruned {
            s.ended_long_ago(&op, "consumed").await;
        }
        assert_eq!(code(s.balance_review(&s.balance("a")).await), "Ok");
        assert_eq!(code(s.both(&s.ask("a", b)).await), "Ok", "{pruned}");

        let op = s.balance_sent(&s.balance("b")).await;
        let token = s.t.token();
        s.c().lock().unwrap().nonces.insert(token, 1);
        assert!(matches!(s.t.d.state(&op).await, OpState::Consumed { .. }));
        if pruned {
            s.ended_long_ago(&op, "consumed").await;
        }
        let of_note = s.review(&s.ask("b", b)).await;
        assert_eq!(code(of_note), "PaymentNonceSpent", "{pruned}");
        let of_balance = s.balance_review(&s.balance("b")).await;
        assert_eq!(code(of_balance), "PaymentNonceSpent", "{pruned}");
    }
}

/// OPL-0010, 3: a prepare writes nothing, whatever it sees of an earlier attempt or its gateway says of it. A landing refuses it; an
/// expiry, or another call that spent the note, frees nothing until a review wrote it down.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_prepare_writes_nothing() {
    for (then, want, after) in [
        ("lives", "Ok", "Ok"),
        ("said", "TaxReadUnconfirmed", "Ok"),
        ("dead", "LaneCommitted", "Ok"),
        ("lands", "PaymentLanded", "PaymentLanded"),
        ("spent", "LaneCommitted", "Ok"),
        ("passed", "LaneCommitted", "Ok"),
    ] {
        let s = S::new(2).await;
        (0..2).for_each(|i| s.takes(i, 0, None));
        let r = s.ask("a", s.note(V).await);
        let p = s.both(&r).await.unwrap();
        s.t.d.send(&p).await;
        let v = s.review(&r).await.unwrap();
        match then {
            "said" => s.job_says(&p, "TaxTermsMismatch()"),
            "dead" => {
                let job = json!({"intent_id": p.id(), "state": "dead", "reason": "x"});
                s.t.d.g.lock().unwrap().intent = Some((200, job));
            }
            "lands" => s.land(&p),
            "spent" => {
                s.t.spent(&s.written(&p).nf, 1, &be(99), 0, 10);
                s.t.d.later();
            }
            "passed" => s.passed(),
            _ => (),
        }
        // the pool's own scan is kept apart from the rows, the records and the stubs
        let items = || s.t.d.r.store.items().get("sdk.state").cloned();
        let before = items();
        assert_eq!(code(s.pay(&r, &v.confirm).await), want, "{then}");
        assert!(items() == before, "{then}: a prepare wrote");
        let other = s.ask("a", s.note(V).await);
        let next = if matches!(then, "spent" | "passed") {
            &other
        } else {
            &r
        };
        assert_eq!(code(s.review(next).await), after, "{then}");
        assert_eq!(
            items() != before,
            then != "lives",
            "{then}: its review does"
        );
    }
}

/// OPL-0010, 4: a note's payment whose row is pruned answers what the row did, by either route.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_retry_after_prune() {
    for (end, want) in [("landed", "PaymentLanded"), ("expired", "Ok")] {
        let s = S::both_routes().await;
        let (a, b) = (s.note(V).await, s.note(V).await);
        let op = s.t.d.send(&s.both(&s.ask("a", a)).await.unwrap()).await;
        assert_eq!(code(s.both(&s.ask("a", b)).await), "LaneCommitted");
        s.ended_long_ago(&op, end).await;
        assert_eq!(code(s.both(&s.ask("a", b)).await), want);
        assert_eq!(code(s.balance_review(&s.balance("a")).await), want);
    }
}

/// OPL-0010, 3 and 4: with no room for its row a note's payment is refused before its proof; one the item took no more at its submit
/// leaves its record written and is submitted again as it is once there is room. Another record in its place still makes it stale.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_full_store() {
    for overtaken in [false, true] {
        let s = S::new(1).await;
        s.takes(0, 0, None);
        let r = s.ask("a", s.note(V).await);
        state::put_cursor(s.sdk(), "x", 1).await.unwrap();
        let v = s.review(&r).await.unwrap();
        let before = s.now().await;
        s.room(Some(10_000)).await;
        let full = s.pay(&r, &v.confirm).await;
        s.nothing(full, "StateFull", &before, "before its proof")
            .await;
        s.room(None).await;
        let p = s.pay(&r, &v.confirm).await.unwrap();
        let op = s.sdk().op();
        let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        s.room(Some(10_000)).await;
        let before = s.now().await;
        let full = op.submit(p.clone(), q.clone()).await;
        s.nothing(full, "StateFull", &before, "at its submit").await;
        s.room(None).await;
        if overtaken {
            s.lose_record("deleted").await;
            s.review(&r).await.unwrap();
            let late = op.submit(p, q).await;
            s.nothing(late, "PreparedStale", &before, "overtaken").await;
            continue;
        }
        let id = op.submit(p.clone(), q).await.unwrap();
        s.land(&p);
        assert!(s.landed(&id).await);
        assert_eq!(code(s.review(&r).await), "PaymentLanded");
    }
}

/// OPL-0010, 1: one id to two payees is two payments from notes too.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_id_is_per_payee() {
    let s = S::new(2).await;
    (0..2).for_each(|i| s.takes(i, 0, None));
    let (seller, tax) = (B256::from(s.ua(FEE)), B256::from(s.ua(TAX)));
    s.answer(abi::taxAccountOfCall { seller }, tax.abi_encode());
    let (r, mut other) = (s.ask("a", s.note(V).await), s.ask("a", s.note(V).await));
    if let ZetherTaxPay::Amounts { payee, .. } = &mut other.pay {
        *payee = hex(&s.ua(FEE));
    }
    let p = s.both(&r).await.unwrap();
    s.t.d.send(&p).await;
    let q = s.both(&other).await.unwrap();
    s.t.d.send(&q).await;
    s.land(&p);
    assert_eq!(code(s.review(&r).await), "PaymentLanded");
    assert_eq!(code(s.review(&other).await), "Ok");
}

/// OPL-0010, 1 and 2: one id to one payee is one payment on every token: an attempt from a note of one pool binds it in another's,
/// where no record says so and no gateway need take it.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_live_binds_another_token() {
    let s = S::new(1).await;
    s.takes(0, 0, None);
    let r = s.ask("a", s.note(V).await);
    let v = s.review(&r).await.unwrap();
    let p = s.pay(&r, &v.confirm).await.unwrap();
    s.t.d.send(&p).await;
    let two = [0xC2; 20];
    let slots = [rec_slot(&s.t.addr()), rec_slot(&two)].map(|x| hex(&x));
    twin(s.c(), &s.t.token(), &hex(&two), (FACTORY, slots));
    let mut other = r.clone();
    other.scan.token = hex(&two);
    assert_eq!(code(s.review(&other).await), "LaneCommitted");
    assert_eq!(code(s.pay(&other, &v.confirm).await), "LaneCommitted");
    assert_eq!(code(s.review(&r).await), "Ok", "its own goes on");
    s.land(&p);
    assert_eq!(code(s.review(&other).await), "PaymentLanded");
}

/// OPL-0010, 4: a note's row drops its proof, ciphertexts and calldata once the chain decided it; its end stays readable.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_decided_row_is_small() {
    use crate::confidential::zether_tax::tests::longest;
    let s = S::new(1).await;
    s.takes(0, 0, None);
    let r = s.ask("a", s.note(V).await);
    let p = s.both(&r).await.unwrap();
    let op = s.t.d.send(&p).await;
    let first = state::row(s.sdk(), &op).await.unwrap();
    let live = serde_json::to_value(&first).unwrap();
    let body = s.t.d.at(0).lock().unwrap().bodies[0].clone();
    holds_what_was_sent(&live, &body);
    let built = (&p.t.message, &p.t.extra);
    assert!((&first.message, &first.extra) == built, "it may land");
    state::put_cursor(s.sdk(), "later", 1).await.unwrap();
    let later = state::row(s.sdk(), &op).await.unwrap();
    assert!(later == first, "it may land");
    s.land(&p);
    assert!(s.landed(&op).await);
    let row = serde_json::to_value(state::row(s.sdk(), &op).await.unwrap()).unwrap();
    println!(
        "a landed Zether pool row: {} of {} bytes",
        row.to_string().len(),
        live.to_string().len()
    );
    assert!(longest(&row) <= 128, "{}", longest(&row));
    for k in ["digest", "payment", "pool", "contract"] {
        assert_eq!(row[k], live[k], "{k}");
    }
    assert_eq!(row["message"]["p"]["payId"], live["message"]["p"]["payId"]);
    assert_eq!(code(s.review(&r).await), "PaymentLanded");
}

/// Rows 24 and 25 on the pool's taxed payment: the payer is told what the second auditor reads and what naming it costs a payer from a
/// note, the word binds it, each party it may not be is refused before a proof, and the payment lands from the own account, no gateway
/// having the entry. SAU-0070's hidden fee has its own answer beside a relayer alone, which this entry has none of yet.
#[tokio::test(flavor = "multi_thread")]
async fn second_auditor_shown_built_and_landed() {
    const ENTRY2: &str = "mtxPoolPayWithTaxSecondAuditor";
    let s = S::new(1).await;
    s.takes(0, 0, None);
    s.register(SECOND);
    let at = s.note(V).await;
    let of_second = |r: GasBase| GasBase {
        entry: ENTRY2.into(),
        ..r
    };
    let s = s
        .over(|c| {
            let both = rows().into_iter().map(of_second).chain(rows());
            c.gas = gas(both.collect());
        })
        .await;
    let d = &s.t.d;
    let ask = |who: W| ZetherAnonTaxPay {
        own_account: Some(d.own(0).1),
        own_link: Some(ConfirmPayerLink { payer: d.own(0).1 }),
        second_auditor: Some(hex(&who)),
        ..s.ask("a", at)
    };
    let before = s.now().await;
    for (what, who, want) in [
        ("nobody", [0; 32], "SecondAuditorRequired"),
        ("no key", [7; 32], "SecondAuditorKeyMissing"),
        ("the seller", s.ua(PAYEE), "SecondAuditorAsParty"),
        ("the tax account", s.ua(TAX), "SecondAuditorAsParty"),
        ("the token's", s.ua(AUDITOR), "SecondAuditorAsParty"),
    ] {
        s.nothing(s.review(&ask(who)).await, want, &before, what)
            .await;
    }
    let r = ask(s.ua(SECOND));
    let relayed = ZetherAnonTaxPay {
        own_account: None,
        own_link: None,
        ..r.clone()
    };
    let no = s.review(&relayed).await;
    s.nothing(no, "SubmitPathNone", &before, "no gateway's job")
        .await;
    let v = s.review(&r).await.unwrap();
    assert_eq!(of(&v, "secondAuditor.ua"), Some(hex(&s.ua(SECOND))));
    for (k, says) in [
        ("secondAuditor.key", "from the registry"),
        ("secondAuditor.public", "in public"),
        ("secondAuditor.reads", "the net amount"),
        ("secondAuditor.reads", "not who paid"),
        ("secondAuditor.reads", "no copy of the tax"),
        ("secondAuditor.group", "no decryption of its own"),
        ("secondAuditor.cost", "counts you"),
        ("secondAuditor.private", "without a second auditor"),
    ] {
        assert!(of(&v, k).unwrap().contains(says), "{k}: {says}");
    }
    let plain = ZetherAnonTaxPay {
        second_auditor: None,
        ..r.clone()
    };
    let no = s.pay(&plain, &v.confirm).await;
    s.nothing(no, CHANGED, &before, "the word of another payment")
        .await;
    // the figure is the form's, one gas apart at the block's limit
    let block = |n| s.c().lock().unwrap().block_gas_limit = n;
    block(1_000_000);
    let f = exceeds(s.review(&r).await);
    assert!(f.total_gas > 14_000_000 && f.fits.is_empty());
    block(f.total_gas - 1);
    exceeds(s.review(&r).await);
    block(f.total_gas);
    s.review(&r).await.unwrap();
    assert_eq!(s.now().await, before);
    block(30_000_000);

    let p = s.pay(&r, &v.confirm).await.unwrap();
    assert_eq!(p.entry(), ENTRY2);
    assert_eq!(p.t.gas_variants.get().unwrap(), &[PLAIN.to_owned()]);
    let form = TaxForm {
        entry: ENTRY2,
        bounds: [2, 0],
        audited: true,
        route: "all.lineage.no-link.no-delivery.bundle".into(),
        calldata: CALLDATA + TAIL,
        ..TaxForm::default()
    };
    let len = crate::op::submit::unsigned(&p).unwrap().calldata.len();
    assert_eq!((form.variant().as_str(), form.calldata()), (PLAIN, len));
    let id = d.own_send(&p, 0, None).await.unwrap();
    // as the contract writes it: C's copy after the payee's, in the mappings of its own
    let copy = ["x0", "x1", "y0", "y1"].map(|x| {
        let half = p.t.extra["a"]["cA2"][x].as_str().unwrap();
        unhex(half).unwrap()
    });
    let mut w = s.written(&p);
    w.second = Some(copy.concat().try_into().unwrap());
    s.t.second_words(&w.nf, true, w.legs.len(), 5, None);
    s.t.write(&w);
    assert!(s.landed(&id).await, "the record is the one proved");

    // a chain without a row of the form: nothing is guessed
    let s = S::new(1).await;
    s.register(SECOND);
    let at = s.note(V).await;
    let s = s
        .over(|c| (c.gas, c.gas_opt_in) = (gas(rows()), vec![]))
        .await;
    let before = s.now().await;
    let r = ZetherAnonTaxPay {
        own_account: Some(s.t.d.own(0).1),
        second_auditor: Some(hex(&s.ua(SECOND))),
        ..s.ask("a", at)
    };
    s.nothing(s.review(&r).await, "GasUnquoted", &before, "no row")
        .await;
}
