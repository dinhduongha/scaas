// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-pool-tax P12: taxed payments from the pool over the fake chain, each proven by `scaas-ua` and landed there as the contract
//! writes it, then recovered by its payer, its receivers and the auditor from the pages alone (ZPX-0012). UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool::{on_handle, open_set, spend};
use crate::confidential::pool_audit::{
    ZetherAnonAuditAmount, ZetherAnonAuditLeg, ZetherAnonAuditRequest,
};
use crate::confidential::pool_deposit::tests::{counted, D};
use crate::confidential::pool_notes::ZetherAnonScanRequest;
use crate::confidential::pool_read::tests::{
    forget, get, keyed, log, note_root, pin_slot, publish, put as put_word, token_slots, trace,
    FACTORY, REGISTRY,
};
use crate::confidential::pool_read::{since, LookFrom};
use crate::confidential::pool_receive::tests::code;
use crate::confidential::pool_srs::load_for_tests;
use crate::confidential::read::ns;
use crate::confidential::words::{add, be, map_slot, rec_slot, W};
use crate::confidential::{
    ZetherAnonAmount, ZetherAnonNotes, ZetherAnonTaxPayment, ZetherAnonTaxReference,
    ZetherReceivedFrom, ZetherTaxCreditsRequest, ZetherTaxReceiver, COIN_EVM,
};
use crate::op::follow::{ended, Ended};
use crate::op::row::PoolRow;
use crate::op::unhex;
use crate::tax::invoice::InvoiceReference;
use crate::tax::terms;
use alloy::primitives::B256;
use alloy::sol_types::{SolCall, SolValue};
use scaas_ua::facade::tax_read::{
    HiddenFee, KemCache, KemLatest, PayReference, PaymentKemRead, PaymentKemRecord, SealTo, Served,
    TaxPayment, TermsRead,
};
use scaas_ua::facade::zether::USE_CONF;
use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_pool::typed::PoolDomain;
use scaas_ua::facade::zether_tax::{AuditorKey, ZetherAuditorRead, ZetherBuildRead};
use scaas_ua::pay::PayMeta;
use scaas_ua::tax::{StatedTax, TaxClass, TaxWords};
use scaas_ua::ua_portable::UASig;
use scaas_ua::wallet::{
    KemVersionShown, NoteOpening, PoolTaxArgs, PoolTaxSecondPayment, SecondWithdrawal, Wallet,
    WithdrawArgs, WithdrawAuditor, WithdrawPayout, WithdrawSecondAuditor, ZetherPoolSpend,
};
use serde_json::json;
use std::sync::OnceLock;

alloy::sol! {
    struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
    function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
}

#[path = "pool_tax_pay_tests.rs"]
mod pay;

const PAYEE: u32 = 1;
const TAX: u32 = 2;
const FEE: u32 = 3;
const AUDITOR: u32 = 4;
/// The second auditor.
const SECOND: u32 = 5;
/// What a note holds, and what a payment takes of it beside the public fee.
const V: u64 = 1_000;
const PUBLIC: u64 = 5;
/// The reference of a payout with a second auditor.
const PAY_ID: W = [0x77; 32];

fn keys() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(|| {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"
        );
        PoolKeys::from_transcript(&std::fs::read(p).unwrap()).unwrap()
    })
}

fn meta() -> PayMeta {
    PayMeta {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
        save: false,
        schema: 0,
        body: vec![],
    }
}

fn opened() -> InvoiceReference {
    InvoiceReference {
        salt: hex(&[0x5A; 32]),
        pay_no: hex(&[0x9A; 32]),
    }
}

fn value(v: u64) -> ZetherAnonAmount {
    ZetherAnonAmount::Value {
        amount: v.to_string(),
    }
}

/// A part of a split, as the payer's memo states it.
fn stated(v: u64) -> ZetherAnonAmount {
    ZetherAnonAmount::Unverified {
        amount: v.to_string(),
    }
}

/// `(net, tax, hidden fee)`.
type Split = (u64, u64, u64);

/// A Zether account of the wallet's words.
struct Party {
    y: Vec<u8>,
    ua: W,
    kem_pk: Vec<u8>,
    /// the version of the key: 2 of the tax account's, 1 of every other
    version: u64,
    sig: UASig,
}

fn party(w: &Wallet, a: u32) -> Party {
    let k = w.zether_key(COIN_EVM, a, USE_CONF).unwrap();
    let ua = k.ua();
    let version = 1 + u64::from(a == TAX);
    let kem = w.payment_kem_key(ua, 1, version).unwrap();
    let shown = KemVersionShown {
        family: 1,
        version,
        kem_pk_hash: kem.kem_pk_hash(),
        custody_terms: false,
    };
    let signature = k.sign_payment_kem_record(&kem, &shown).unwrap();
    Party {
        y: k.y(),
        ua,
        kem_pk: kem.kem_pk(),
        version,
        sig: UASig {
            signature,
            ..UASig::default()
        },
    }
}

/// What the entry stores of one payment.
struct Written {
    nf: W,
    leaf: W,
    fee: u64,
    wmemo: W,
    /// each leg's `Y`, `c`, `D_w`, `cA`, `dA`
    legs: Vec<[Vec<u8>; 5]>,
    /// each envelope's flag, bytes and KEM version
    envelopes: Vec<(u8, Vec<u8>, u64)>,
    class: u8,
    /// the payee, the tax account, the fee payee, `payId`
    words: [W; 4],
    split: Vec<u8>,
    /// the second auditor's copy of the first leg
    second: Option<[u8; 128]>,
}

/// A pool whose wallet deposits notes of [`V`] and pays from them; the parties are accounts 1 to 5 of the same words.
struct T {
    d: D,
    who: Vec<Party>,
}

impl T {
    async fn new() -> T {
        T::over(1).await
    }

    /// The same over `n` gateways, each taking both withdraws at 2.
    async fn over(n: usize) -> T {
        load_for_tests();
        let d = D::over("lineage_bundle", "final", n).await;
        (0..n).for_each(|i| d.takes(i, 2));
        let set = open_set(&d.r.s, &d.r.seed).unwrap();
        let who = (0..=SECOND).map(|a| party(&set.wallet, a)).collect();
        let t = T { d, who };
        for a in [PAYEE, TAX] {
            let k = &t.who[a as usize].kem_pk;
            t.serve_kem(&t.who[a as usize].ua, Some(k));
        }
        t
    }

    fn of(&self, a: u32) -> &Party {
        &self.who[a as usize]
    }

    fn token(&self) -> String {
        self.d.r.token.to_ascii_lowercase()
    }

    fn addr(&self) -> [u8; 20] {
        unhex(&self.token()).unwrap().try_into().unwrap()
    }

    fn uid(&self) -> W {
        unhex(&self.d.r.uid).unwrap().try_into().unwrap()
    }

    fn put(&self, slot: &W, w: &W) {
        put_word(&self.d.r.c, &self.token(), slot, w);
    }

    fn get(&self, slot: &W) -> W {
        get(&self.d.r.c, &self.token(), slot)
    }

    /// What the registry answers of `ua`'s version.
    fn serve_kem(&self, ua: &W, pk: Option<&[u8]>) {
        let call = paymentKemAtCall {
            ua: B256::from(*ua),
            family: 1,
            version: self.who.iter().find(|p| p.ua == *ua).unwrap().version,
        };
        let data = hex(&call.abi_encode());
        let ret = pk.map(|pk| {
            let k = KemKey {
                scheme: pk[0],
                mlkemEk: pk[1..1569].to_vec().into(),
                x25519: B256::from_slice(&pk[1569..]),
            };
            let empty = alloy::primitives::Bytes::new();
            let hash = B256::from(scaas_ua::keccak256(pk));
            hex(&(k, hash, empty).abi_encode_params())
        });
        let mut c = self.d.r.c.lock().unwrap();
        c.answers.retain(|(_, d, _)| *d != data);
        // before the fixture's own answer, "no record", to every account
        let answer = (REGISTRY.into(), data, ret.unwrap_or("0x".into()));
        c.answers.insert(0, answer);
    }

    /// The payment KEM keys asked for since the log was forgotten, by UA and version, sorted: a run's calls go out side by side.
    fn kem_calls(&self) -> Vec<(W, u64)> {
        let sel = hex(&paymentKemAtCall::SELECTOR);
        let calls = log(&self.d.r.c)
            .into_iter()
            .filter(|r| r["method"] == "eth_call")
            .filter_map(|r| {
                let i = &r["params"][0];
                let i = i.get("input").or_else(|| i.get("data"))?;
                Some(i.as_str()?.to_owned())
            });
        let word = |i: &[u8], n: usize| -> W { i[4 + 32 * n..][..32].try_into().unwrap() };
        let mut out: Vec<(W, u64)> = calls
            .filter(|i| i.starts_with(&sel))
            .map(|i| unhex(&i).unwrap())
            .map(|i| {
                (
                    word(&i, 0),
                    u64::from_be_bytes(i[4 + 88..][..8].try_into().unwrap()),
                )
            })
            .collect();
        out.sort();
        out
    }

    fn handle(&self, ua: W) -> ZetherPoolSpend {
        spend(&self.d.r.s, &self.d.r.seed, ua, self.uid(), self.addr())
            .unwrap()
            .1
    }

    fn leaves(&self) -> Vec<W> {
        let n = counted(self.get(&pin_slot("nextIndex")), "nextIndex").0;
        (0..n)
            .map(|i| self.get(&keyed("leaves[U]", &be(i))))
            .collect()
    }

    /// The wallet's own note of [`V`], landed: its position and its opening.
    async fn note(&self) -> (u64, NoteOpening<'static>) {
        let api = self.d.r.api();
        let p = api.zether_anon_deposit_public(self.d.public(V)).await;
        let p = p.unwrap();
        let at = self.d.land(&p, None);
        let Ends::Deposit { label, counter, .. } = p.t.pool.get().unwrap().ends.clone() else {
            panic!()
        };
        let salt = unhex(p.t.message["salt"].as_str().unwrap()).unwrap();
        let o = NoteOpening::Deposit {
            v: V,
            label: unhex(&label).unwrap().try_into().unwrap(),
            source: 2,
            nonce: counter,
            salt: salt.try_into().unwrap(),
        };
        (at, o)
    }

    /// `split` paid by `h` from the note at `at`, with an envelope to the payee and, `both`, one to the tax account; `audited`: with
    /// the copies.
    fn pay(
        &self,
        h: &ZetherPoolSpend,
        note: (u64, NoteOpening<'_>),
        split: Split,
        both: bool,
        audited: bool,
    ) -> PoolTaxPayment {
        self.pay_by(note, split, (both, audited), |a, r, p| {
            h.pay_with_tax(keys(), a, r, p, &mut KemCache::default(), None)
        })
        .unwrap()
    }

    /// The same with [`SECOND`] as its second auditor.
    fn pay_second(
        &self,
        h: &ZetherPoolSpend,
        note: (u64, NoteOpening<'_>),
        split: Split,
        audited: bool,
    ) -> PoolTaxSecondPayment {
        let s = self.of(SECOND);
        let to = AuditorKey { ua: s.ua, y: &s.y };
        self.pay_by(note, split, (true, audited), |a, r, p| {
            let cache = &mut KemCache::default();
            h.pay_with_tax_second_auditor(keys(), a, r, p, &to, cache, None)
        })
        .unwrap()
    }

    fn pay_by<X>(
        &self,
        (at, opening): (u64, NoteOpening<'_>),
        (net, tax, fee): Split,
        (both, audited): (bool, bool),
        by: impl FnOnce(&PoolTaxArgs<'_>, &ZetherBuildRead<'_>, &TaxPayment) -> X,
    ) -> X {
        let kem = |p: &'_ Party| PaymentKemRead {
            ua: p.ua,
            latest: Some(KemLatest::Version(p.version)),
            record: None,
        };
        let record = |a: u32| {
            let p = self.of(a);
            PaymentKemRead {
                record: Some(PaymentKemRecord {
                    version: p.version,
                    kem_pk: &p.kem_pk,
                    kem_pk_hash: scaas_ua::keccak256(&p.kem_pk),
                    sig: &p.sig,
                    kind: 0x0141,
                    key_data: &p.y,
                    members: &|_| None,
                    at: &|_, _| None,
                    accepted: None,
                }),
                ..kem(p)
            }
        };
        let a = self.of(AUDITOR);
        let class = TaxClass {
            id: 1,
            retired: false,
            words: TaxWords {
                rate_lo: 0,
                floor: 0,
                rate_hi: 1_000_000,
                cap: 0,
            },
        };
        let r = ZetherBuildRead {
            served: Served::NamedOrDefault,
            chain_id: 31337,
            chain_uid: self.uid(),
            registry: unhex(REGISTRY).unwrap().try_into().unwrap(),
            token: self.addr(),
            tax_account: Some(self.of(TAX).ua),
            auditor: Some(ZetherAuditorRead::Optional(AuditorKey {
                ua: a.ua,
                y: &a.y,
            })),
            terms: Some(TermsRead {
                classes: vec![class],
                min_amt: 0,
                fee_rate_lo: 0,
                fee_floor: 0,
            }),
            keys: [PAYEE, TAX, FEE]
                .map(|a| (self.of(a).ua, self.of(a).y.as_slice()))
                .to_vec(),
            payment_kem: vec![record(PAYEE), record(TAX)],
        };
        let p = TaxPayment {
            payee: self.of(PAYEE).ua,
            net: net.into(),
            tax: tax.into(),
            stated: StatedTax::Nothing,
            class: Some(1),
            hidden_fee: (fee > 0).then(|| HiddenFee {
                payee: self.of(FEE).ua,
                amount: fee.into(),
            }),
            audited,
            reference: PayReference::Sealed {
                meta: meta(),
                to: match both {
                    true => SealTo::PayeeAndTaxAccount,
                    false => SealTo::Payee,
                },
            },
        };
        let (from, page) = (TreeState::empty(), self.leaves().concat());
        let pages = [&page[..]];
        let args = PoolTaxArgs {
            creator: false,
            auditor_link: false,
            auditor_epoch: 0,
            index: u32::try_from(at).unwrap(),
            from: &from,
            pages: &pages,
            path: None,
            opening,
            association: None,
            relayer: [0x33; 32],
            fee: PUBLIC,
            valid_until_block: 1 << 40,
            payee: None,
        };
        by(&args, &r, &p)
    }

    /// `v` to the payee's account from the note at `at`, its amount hidden, with [`SECOND`] as its second auditor.
    fn withdraw_second(
        &self,
        h: &ZetherPoolSpend,
        (at, opening): (u64, NoteOpening<'_>),
        v: u64,
        copy: bool,
    ) -> SecondWithdrawal {
        let (from, page) = (TreeState::empty(), self.leaves().concat());
        let pages = [&page[..]];
        let key = |a: u32| <&[u8; 128]>::try_from(&self.of(a).y[..]).unwrap();
        let domain = PoolDomain {
            contract: self.addr(),
            chain_id: 31337,
            chain_uid: self.uid(),
        };
        let args = WithdrawArgs {
            domain: &domain,
            creator: false,
            auditor_link: false,
            auditor: Some(WithdrawAuditor {
                key: key(AUDITOR),
                epoch: u32::from_be_bytes(self.epoch()).into(),
                full: false,
            }),
            index: u32::try_from(at).unwrap(),
            from: &from,
            pages: &pages,
            path: None,
            opening,
            association: None,
            payout: WithdrawPayout::Hidden {
                y_rcpt: key(PAYEE),
                auditor_copy: copy,
            },
            recipient: self.of(PAYEE).ua,
            amount: v,
            relayer: [0x33; 32],
            fee: PUBLIC,
            valid_until_block: 1 << 40,
            payee: None,
        };
        let s = self.of(SECOND);
        let to = WithdrawSecondAuditor {
            auditor: AuditorKey { ua: s.ua, y: &s.y },
            pay_id: PAY_ID,
        };
        h.withdraw_second_auditor(keys(), &args, &to, None).unwrap()
    }

    /// The words of `scaas.zether` beside a payout with a second auditor (SAU-0034), its reference where the form keeps it apart.
    fn second_words(&self, nf: &W, copy: bool, legs: usize, form: u8, pay_id: Option<W>) {
        // from the low bit: index(64), stateCopy(1), pool(1), legs(8), form(8), landedBlock(64)
        let low = 7 | u128::from(copy) << 64 | 1 << 65 | (legs as u128) << 66;
        let low = low | u128::from(form) << 74 | 9 << 82;
        let mut meta = [0; 32];
        meta[16..].copy_from_slice(&low.to_be_bytes());
        let words = [(26, self.of(SECOND).ua), (27, meta)];
        for (n, w) in words.into_iter().chain(pay_id.map(|w| (28, w))) {
            let slot = map_slot(nf, &add(&zether_prover::state::ROOT, n));
            self.put(&slot, &w);
        }
    }

    /// `p` as the token writes it.
    fn land_withdraw(&self, p: &SecondWithdrawal, copy: bool) {
        let o = &p.withdrawal.out;
        let (nf, c) = (o.nf, o.credit.as_ref().unwrap());
        self.spent(&nf, 5, &o.change_leaf, PUBLIC, 0);
        self.put(&keyed("withdrawMemos[V]", &nf), &o.wmemo);
        let y = &self.of(PAYEE).y[..];
        let record = [&[0], y, &c.c_w, &c.d_w, &c.c_wa, &c.d_wa, &p.c_wa2].concat();
        let ptr = &scaas_ua::keccak256(&nf)[..20];
        let mut code = self.d.r.c.lock().unwrap();
        code.code.insert(hex(ptr), hex(&record));
        drop(code);
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(ptr);
        w[8..12].copy_from_slice(&self.epoch());
        self.put(&keyed("poolCreditsSecondAuditor[V].pointer", &nf), &w);
        self.second_words(&nf, copy, 1, 4, Some(PAY_ID));
        self.d.later();
    }

    /// `p` as `ZetherPoolTaxLib` writes it.
    fn land(&self, p: &PoolTaxPayment) {
        self.land_by(p, None);
    }

    /// The same of a payment with a second auditor.
    fn land_second(&self, p: &PoolTaxSecondPayment) {
        let (b, legs) = (&p.payment.statement.block, &p.payment.out.legs);
        self.second_words(
            &p.payment.out.nf,
            legs[0].c_a != [0; 128],
            legs.len(),
            5,
            None,
        );
        assert_ne!(b.payee, p.second_auditor);
        self.land_by(&p.payment, Some(p.c_a2));
    }

    fn land_by(&self, p: &PoolTaxPayment, second: Option<[u8; 128]>) {
        let (s, o) = (&p.statement, &p.out);
        let b = &s.block;
        let legs = s.keys.iter().zip(&o.legs);
        let envelopes = o.envelopes.iter().zip([4, 8]);
        self.write(&Written {
            nf: o.nf,
            leaf: o.change_leaf,
            fee: s.fee,
            wmemo: o.wmemo,
            legs: legs
                .map(|(y, l)| [&y[..], &l.c, &o.d_w, &l.c_a, &l.d_a].map(<[u8]>::to_vec))
                .collect(),
            envelopes: envelopes
                .map(|(e, flag)| (flag, e.bytes.to_vec(), e.kem_version))
                .collect(),
            class: s.tax_class,
            words: [b.payee, b.tax_account, b.fee_payee, b.pay_id],
            split: o.split_memo.to_vec(),
            second,
        });
    }

    fn write(&self, p: &Written) {
        let of = |l: &str| match p.second {
            None => l.to_owned(),
            Some(_) => l.replace("[V]", "SecondAuditor[V]"),
        };
        let kind = if p.second.is_some() { 6 } else { 4 };
        self.spent(&p.nf, kind, &p.leaf, p.fee, 0);
        self.put(&keyed("withdrawMemos[V]", &p.nf), &p.wmemo);
        let mut legs: Vec<Vec<u8>> = p.legs.iter().map(|l| l.concat()).collect();
        legs[0].extend(p.second.iter().flatten());
        let record = [vec![0u8], legs.concat()].concat();
        let mut flags = u8::from(p.legs.len() == 3);
        flags |= if p.legs[0][3] == [0; 128] { 0 } else { 2 };
        let mut data = vec![0u8];
        for (flag, bytes, version) in &p.envelopes {
            flags |= flag;
            data.extend(bytes);
            data.extend(version.to_be_bytes());
        }
        let own =
            |x: u8| <[u8; 20]>::try_from(&scaas_ua::keccak256(&[&p.nf[..], &[x]].concat())[..20]);
        let (at, env) = (own(1).unwrap(), own(2).unwrap());
        {
            let mut c = self.d.r.c.lock().unwrap();
            c.code.insert(hex(&at), hex(&record));
            c.code.insert(hex(&env), hex(&data));
        }
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&at);
        w[8..12].copy_from_slice(&self.epoch());
        self.put(&keyed(&of("poolTaxCredits[V].pointer"), &p.nf), &w);
        let mut head = [0u8; 32];
        (head[31], head[30]) = (p.class, flags);
        if !p.envelopes.is_empty() {
            head[10..30].copy_from_slice(&env);
        }
        let mut memo = [0u8; 32];
        memo[8..].copy_from_slice(&p.split);
        let base = keyed(&of("poolTaxRecords[V].taxClass"), &p.nf);
        let [payee, account, fee, id] = p.words;
        for (i, w) in (0..).zip([head, payee, account, fee, id, memo]) {
            self.put(&add(&base, i), &w);
        }
        self.d.later();
    }

    /// The nullifier `nf` spent by `kind`, its change `leaf` inserted (none by a ragequit).
    fn spent(&self, nf: &W, kind: u8, leaf: &W, fee: u64, amount: u64) {
        let counters = self.get(&pin_slot("nextIndex"));
        let (at, counters) = match kind {
            2 => (0, counters),
            _ => counted(counters, "nextIndex"),
        };
        if kind != 2 {
            let mut leaves = self.leaves();
            leaves.push(*leaf);
            self.put(&keyed("leaves[U]", &be(at)), leaf);
            self.put(&pin_slot("roots[0]"), &note_root(&leaves));
        }
        let (i, counters) = counted(counters, "spendCount");
        self.put(&keyed("spends[U]", &be(i)), nf);
        let mut r = [0u8; 32];
        r[31] = kind;
        r[27..31].copy_from_slice(&u32::try_from(at).unwrap().to_be_bytes());
        r[19..27].copy_from_slice(&amount.to_be_bytes());
        r[11..19].copy_from_slice(&fee.to_be_bytes());
        self.put(&keyed("nullifiers[V]", nf), &r);
        self.put(&pin_slot("nextIndex"), &counters);
    }

    fn of_account(&self, a: u32) -> ZetherAnonScanRequest {
        ZetherAnonScanRequest {
            account: Some(a),
            table_bits: Some(18),
            bound_bits: Some(20),
            ..self.d.scan_of(&self.of(a).ua)
        }
    }

    async fn scan(&self, r: &ZetherAnonScanRequest) -> ZetherAnonNotes {
        self.d.r.api().zether_anon_scan(r.clone()).await.unwrap()
    }

    /// The token's auditor is account `a` at the epoch answered, its copy the payer's choice.
    fn audited_by(&self, a: u32) -> [u8; 4] {
        let root = zether_prover::state::ROOT;
        let mut modes = self.get(&root);
        modes[31 - 21] = 2;
        self.put(&root, &modes);
        let slot = add(&root, 5);
        let y = &self.of(a).y;
        self.put(&slot, &be(2 * y.len() as u64 + 1));
        let data = scaas_ua::keccak256(&slot);
        for (i, w) in (0..).zip(y.as_chunks::<32>().0) {
            self.put(&add(&data, i), w);
        }
        self.epoch()
    }

    /// The epoch of the token's auditor.
    fn epoch(&self) -> [u8; 4] {
        let modes = self.get(&zether_prover::state::ROOT);
        modes[6..10].try_into().unwrap()
    }

    async fn audit(
        &self,
        a: u32,
    ) -> Result<crate::confidential::pool_audit::ZetherAnonAudit, SdkError> {
        let r = ZetherAnonAuditRequest {
            seed: self.d.r.seed.clone(),
            account: a,
            chain: "local".into(),
            token: self.d.r.token.clone(),
            table_bits: Some(18),
            bound_bits: Some(20),
        };
        self.d.r.api().zether_anon_audit_scan(r).await
    }

    /// The payer's payments, after a scan of its own pool.
    async fn paid(&self) -> Vec<ZetherAnonTaxPayment> {
        self.scan(&self.d.scan_of(&self.d.r.ua)).await.paid
    }
}

/// ZPX-0012: the payer, whose UA has no Zether account, finds its split, the parties and both references; each receiver its own leg
/// and its reference; from the ordered pages, `paymentKemAt` of the recipients they name, and nothing keyed by a note. The
/// payments are in the pages' order whoever reads, one call an envelope, a recipient asked again for each.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_recovery_pages_only() {
    let t = T::new().await;
    let h = t.handle(t.d.r.ua);
    let mut nf = vec![];
    for (split, both) in [
        ((500, 50, 5), true),
        ((200, 0, 0), false),
        ((300, 1, 0), false),
    ] {
        let p = t.pay(&h, t.note().await, split, both, false);
        t.land(&p);
        nf.push(hex(&p.out.nf));
    }
    let (payee, tax) = (t.of(PAYEE).ua, t.of(TAX).ua);
    // the version each envelope names, a recipient asked again for each
    let mut asked = [(payee, 1), (tax, 2), (payee, 1), (payee, 1)];
    asked.sort();
    forget(&t.d.r.c);
    let paid = t.paid().await;
    assert_eq!(t.kem_calls(), asked);
    assert_eq!(paid.len(), 3);
    let one = paid.iter().find(|p| p.nf == nf[0]).unwrap();
    assert_eq!((&one.total, one.fee.as_str()), (&value(555), "5"));
    let d = one.detail.as_ref().unwrap();
    assert_eq!(
        [format!("{one:?}"), format!("{d:?}")],
        ["ZetherAnonTaxPayment", "ZetherAnonTaxDetail"]
    );
    assert_eq!(
        (&d.net, &d.tax, &d.hidden_fee),
        (&stated(500), &stated(50), &stated(5))
    );
    assert_eq!((&d.payee, &d.tax_account), (&hex(&payee), &hex(&tax)));
    assert_eq!((&d.fee_payee, d.tax_class), (&Some(hex(&t.of(FEE).ua)), 1));
    let reference = ZetherAnonTaxReference::Opened {
        reference: opened(),
    };
    assert_eq!(
        (&d.payee_reference, &d.tax_reference),
        (&reference, &reference)
    );
    let two = paid.iter().find(|p| p.nf == nf[1]).unwrap();
    let two = two.detail.as_ref().unwrap();
    assert_eq!(two.tax_reference, ZetherAnonTaxReference::NoEnvelope);
    // kept with the checkpoint: shown with nothing read
    forget(&t.d.r.c);
    let kept =
        t.d.r
            .api()
            .zether_anon_notes(t.d.scan_of(&t.d.r.ua))
            .await
            .unwrap();
    assert_eq!(kept.paid, paid);
    assert!(log(&t.d.r.c).is_empty());

    for (a, receiver, amounts) in [
        (PAYEE, ZetherTaxReceiver::Payee, &[500, 200, 300][..]),
        (TAX, ZetherTaxReceiver::TaxAccount, &[50, 0, 1]),
        (FEE, ZetherTaxReceiver::FeePayee, &[5]),
    ] {
        forget(&t.d.r.c);
        let got = t.scan(&t.of_account(a)).await;
        assert_eq!(t.kem_calls(), asked, "the same calls whoever reads");
        assert!(got.paid.is_empty() && got.credits.is_empty());
        assert_eq!(got.taxed.len(), amounts.len());
        for (nf, v) in nf.iter().zip(amounts) {
            let c = got.taxed.iter().find(|c| c.nf == *nf).unwrap();
            assert_eq!(format!("{c:?}"), "ZetherAnonTaxCredit");
            assert_eq!((c.receiver, &c.amount), (receiver, &value(*v)));
            assert_eq!((&c.payee, c.tax_class), (&hex(&payee), 1));
            // the first payment alone has an envelope to the tax account
            let want = (a == PAYEE || (a, *v) == (TAX, 50)).then(opened);
            assert_eq!(c.reference, want, "account {a}");
        }
    }
    // no view but the two of the registry, no slot of a credit of another kind
    let views: std::collections::BTreeSet<String> = log(&t.d.r.c)
        .iter()
        .filter(|r| r["method"] == "eth_call")
        .filter_map(|r| {
            let i = &r["params"][0];
            let i = i.get("input").or_else(|| i.get("data"))?.as_str()?;
            Some(i[..10].to_owned())
        })
        .collect();
    let of = |s: &str| hex(&scaas_ua::keccak256(s.as_bytes())[..4]);
    let known = [
        of("holderOf(bytes32)"),
        hex(&paymentKemAtCall::SELECTOR),
        of("factory()"),
    ];
    assert!(views.iter().all(|v| known.contains(v)), "{views:?}");
}

/// PFS-0007, PFS-0012: the seller finds a payment from the pool among its own credits, as one from a balance: its leg's amount, the
/// spend's nullifier and no payer, the words it landed under by the versions its record keeps, the public fee, its reference.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_credited_to_the_seller() {
    let t = T::new().await;
    let h = t.handle(t.d.r.ua);
    let p = t.pay(&h, t.note().await, (500, 50, 5), true, false);
    t.land(&p);
    let nf = p.out.nf;
    let head = keyed("poolTaxRecords[V].taxClass", &nf);
    let mut w = t.get(&head);
    // the versions of the class's words, of the least amount and of the fee floors
    (w[9], w[7], w[5]) = (2, 3, 4);
    t.put(&head, &w);
    let answer = |call: Vec<u8>, ret: Vec<u8>| {
        let mut c = t.d.r.c.lock().unwrap();
        c.answers.insert(0, (t.token(), hex(&call), hex(&ret)));
    };
    let words = terms::TaxTerms {
        mode: 1,
        taxRateLo: 80_000,
        taxFloor: 0,
        taxRateHi: 100_000,
        taxCap: 0,
    };
    let class = terms::confTaxClassAtCall {
        taxClass: 1,
        version: 2,
    };
    answer(class.abi_encode(), (words, 5u64).abi_encode());
    let min = terms::confMinAmtAtCall { version: 3 };
    answer(min.abi_encode(), (40u64, 5u64).abi_encode());
    let floors = terms::confFeeFloorsAtCall { version: 4 };
    answer(floors.abi_encode(), (10_000u32, 1u64, 5u64).abi_encode());
    // a kind that takes taxed payments, and the credit in the seller's index
    let mut rec = [0; 32];
    (rec[29], rec[31]) = (10, 1);
    put_word(&t.d.r.c, FACTORY, &rec_slot(&t.addr()), &rec);
    let ua = t.of(PAYEE).ua;
    let mut counters = [0; 32];
    counters[23] = 1;
    let account = map_slot(&ua, &ns("acct[U].accSeq").unwrap());
    t.put(&add(&account, 4), &counters);
    let index = map_slot(&ua, &ns("creditRefs[U][3]").unwrap());
    t.put(&map_slot(&be(1), &index), &nf);
    t.d.later();

    let r = ZetherTaxCreditsRequest {
        seed: t.d.r.seed.clone(),
        account: PAYEE,
        chain: "local".into(),
        token: t.d.r.token.clone(),
        handled: 0,
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    let api = t.d.r.s.confidential();
    let got = api.zether_tax_credits(r.clone()).await.unwrap();
    assert_eq!((got.handled, got.complete, got.refused), (1, true, vec![]));
    let [x] = got.credits.as_slice() else {
        panic!("{} credits", got.credits.len())
    };
    assert_eq!((x.pending_seq, x.receiver), (1, ZetherTaxReceiver::Payee));
    assert_eq!((x.amount.as_str(), x.tax_class), ("500", 1));
    assert_eq!(x.nullifier, Some(hex(&nf)));
    assert_eq!((&x.from_ua, &x.entry_ref), (&None, &None));
    assert_eq!(x.payee, hex(&ua));
    assert_eq!(x.tax_account, hex(&t.of(TAX).ua));
    assert_eq!(x.reference, Some(opened()));
    let l = &x.landing;
    let class = (l.terms.id, l.terms.rate_min_ppm, l.terms.rate_max_ppm);
    assert_eq!(class, (1, 80_000, 100_000));
    let rest = (l.min_amt, l.fee_rate_min_ppm, l.fee_floor);
    assert_eq!((rest, l.fee.as_str()), ((40, 10_000, 1), "5"));
    // the unfiltered walk names the same spend
    let all = api.zether_received(r).await.unwrap();
    let from = ZetherReceivedFrom::Pool {
        nullifier: hex(&nf),
        kind: 4,
        tax_class: 1,
    };
    assert_eq!(all.credits.len(), 1);
    assert_eq!(all.credits[0].amount.as_deref(), Some("500"));
    assert!(all.credits[0].from == from);
}

/// SAU-0033, SAU-0039: the two payouts with a second auditor are spends as any other. The payer's line goes on past them, the payee's and the
/// tax account's credits are theirs, the state's auditor reads what it has a copy of and every other spend beside them; the same
/// pages without them are read before (the control). A kind no entry writes still fails the read for every reader: what is not
/// known cannot be left out of a balance.
#[tokio::test(flavor = "multi_thread")]
async fn second_auditor_payouts_stop_no_scan() {
    let t = T::new().await;
    t.audited_by(AUDITOR);
    let h = t.handle(t.d.r.ua);
    let own = t.d.scan_of(&t.d.r.ua);
    let first = t.pay(&h, t.note().await, (500, 50, 5), false, true);
    t.land(&first);
    assert_eq!(t.scan(&own).await.paid.len(), 1, "control");

    let mut nf = vec![first.out.nf];
    for copy in [true, false] {
        let p = t.withdraw_second(&h, t.note().await, 600, copy);
        t.land_withdraw(&p, copy);
        nf.push(p.withdrawal.out.nf);
        let p = t.pay_second(&h, t.note().await, (300, 30, 3), copy);
        t.land_second(&p);
        nf.push(p.payment.out.nf);
    }
    let last = t.pay(&h, t.note().await, (200, 20, 0), false, true);
    t.land(&last);
    nf.push(last.out.nf);

    // the payer, from the checkpoint and from position 0
    let api = t.d.r.api();
    for replay in [false, true] {
        let got = match replay {
            true => api.zether_anon_replay(own.clone()).await.unwrap(),
            false => t.scan(&own).await,
        };
        let live: Vec<_> = got.notes.iter().map(|n| n.live_value.clone()).collect();
        for v in [V - 560, V - 605, V - 338, V - 225] {
            assert!(live.contains(&value(v)), "{v}: {live:?}");
        }
        assert_eq!(got.paid.len(), 4);
        let taxed = got.paid.iter().find(|p| p.nf == hex(&nf[2])).unwrap();
        let d = taxed.detail.as_ref().unwrap();
        assert_eq!(
            (&d.net, &d.tax, &d.hidden_fee),
            (&stated(300), &stated(30), &stated(3))
        );
    }
    // the receivers
    let got = t.scan(&t.of_account(PAYEE)).await;
    let hidden: Vec<_> = got.credits.iter().map(|c| (&c.nf, &c.amount)).collect();
    let (one, two, six) = (hex(&nf[1]), hex(&nf[3]), value(600));
    assert_eq!(hidden.len(), 2);
    assert!(hidden.contains(&(&one, &six)) && hidden.contains(&(&two, &six)));
    let net: Vec<_> = got.taxed.iter().map(|c| c.amount.clone()).collect();
    assert_eq!(net.len(), 4);
    for v in [500, 300, 200] {
        assert!(net.contains(&value(v)), "{v}: {net:?}");
    }
    let got = t.scan(&t.of_account(TAX)).await;
    let tax: Vec<_> = got.taxed.iter().map(|c| c.amount.clone()).collect();
    assert_eq!(tax.iter().filter(|a| **a == value(30)).count(), 2);

    // the state's auditor
    let got = t.audit(AUDITOR).await.unwrap();
    // the world's own spends come first
    let before = got.spends.len() - nf.len();
    let spends = &got.spends[before..];
    let kinds: Vec<u8> = spends.iter().map(|s| s.kind).collect();
    assert_eq!(kinds, [4, 5, 6, 5, 6, 4]);
    let v = |v: u64| ZetherAnonAuditAmount::Value {
        amount: v.to_string(),
    };
    let leg = |(a, amount): (u32, ZetherAnonAuditAmount)| ZetherAnonAuditLeg {
        to: hex(&t.of(a).ua),
        amount,
    };
    let legs = |l: Vec<(u32, ZetherAnonAuditAmount)>| ZetherAnonAuditAmount::Taxed {
        legs: l.into_iter().map(leg).collect(),
    };
    let none = || ZetherAnonAuditAmount::Absent;
    let want = [
        legs(vec![(PAYEE, v(500)), (TAX, v(50)), (FEE, v(5))]),
        v(600),
        legs(vec![(PAYEE, v(300)), (TAX, v(30)), (FEE, v(3))]),
        none(),
        legs(vec![(PAYEE, none()), (TAX, none()), (FEE, none())]),
        legs(vec![(PAYEE, v(200)), (TAX, v(20))]),
    ];
    for (i, (s, want)) in spends.iter().zip(want).enumerate() {
        assert_eq!(s.payout, want, "spend {i}");
        assert_eq!(
            s.link,
            crate::confidential::pool_audit::ZetherAnonAuditLink::Absent,
            "spend {i}"
        );
    }
    // another key reads none of the copies, and where there is none it is told the same as the auditor
    let other = t.audit(FEE).await.unwrap();
    for i in [0, 1, 2, 5] {
        assert_eq!(
            other.spends[before + i].payout,
            ZetherAnonAuditAmount::Refused
        );
    }

    // a kind above the last one an entry of the listed releases writes
    let slot = keyed("nullifiers[V]", &nf[4]);
    let mut w = t.get(&slot);
    w[31] = 7;
    t.put(&slot, &w);
    t.d.later();
    assert!(t.audit(AUDITOR).await.is_err());
    assert!(api.zether_anon_replay(own.clone()).await.is_err());
    w[31] = 6;
    t.put(&slot, &w);
    t.d.later();
    assert!(api.zether_anon_replay(own).await.is_ok(), "control");
}

/// ZPX-0012's read rule: a scan's requests are the same for the wallet that owns the taxed spends, for one of the same UA that holds
/// nothing of them, for one that has read them before and reads all again, and where an envelope does not open again; a key the
/// registry does not answer for is a reference unavailable and no failed scan.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_recovery_trace_equal() {
    let t = T::new().await;
    let own = t.d.scan_of(&t.d.r.ua);
    // the chain profile's own chain is checked once, by the first read
    t.scan(&own).await;
    let h = t.handle(t.d.r.ua);
    let one = t.pay(&h, t.note().await, (500, 50, 5), true, false);
    t.land(&one);
    let api = t.d.r.api();
    let traced = || async {
        forget(&t.d.r.c);
        let n = api.zether_anon_replay(own.clone()).await.unwrap();
        // a run's requests go out side by side, its views too
        let mut sent = trace(&t.d.r.c);
        sent.sort_by_cached_key(|r| r.to_string());
        (sent, n.paid[0].detail.clone().unwrap())
    };
    let (sent, d) = traced().await;
    assert!(
        matches!(d.payee_reference, ZetherAnonTaxReference::Opened { .. }),
        "{d:?}"
    );
    // held warm: the same read, call for call
    assert_eq!(traced().await.0, sent);
    let calls = t.kem_calls();
    let mut asked = [(t.of(PAYEE).ua, 1), (t.of(TAX).ua, 2)];
    asked.sort();
    assert_eq!(calls, asked);
    // the payee's key is another than the envelope was sealed to; the tax account's is not answered
    t.serve_kem(&t.of(PAYEE).ua, Some(&t.of(TAX).kem_pk));
    let (other, d) = traced().await;
    assert_eq!(other, sent);
    assert_eq!(d.payee_reference, ZetherAnonTaxReference::Unavailable);
    assert!(matches!(
        d.tax_reference,
        ZetherAnonTaxReference::Opened { .. }
    ));
    assert_eq!(d.net, stated(500), "the split needs no envelope");
    // a wallet of another UA, whose pool holds no note: the reads of the pages are the same, the calls too
    forget(&t.d.r.c);
    let none = t.scan(&t.d.scan_of(&t.of(AUDITOR).ua)).await;
    assert!(none.paid.is_empty() && none.taxed.is_empty());
    assert_eq!(t.kem_calls(), calls);
}

/// ZAP-0078's Change of 2026-12-27: the records of a taxed payment the recovery refuses (its payee is not the key the credit
/// record names), which only the payer's match hands to it, are the line's own state: the scan commits, the note waits with no
/// live value, and the next scan starts at the checkpoint. That one matches the spend again by the three words kept, as for a
/// note found late: its change is followed, its payment shown without its details. Before, the payer's scan alone ended with
/// nothing kept.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_refused_record_waits() {
    let t = T::new().await;
    let own = t.d.scan_of(&t.d.r.ua);
    t.scan(&own).await;
    let h = t.handle(t.d.r.ua);
    let one = t.pay(&h, t.note().await, (500, 50, 5), true, false);
    t.land(&one);
    let base = keyed("poolTaxRecords[V].taxClass", &one.out.nf);
    let payee = add(&base, 1);
    let mut w = t.get(&payee);
    w[31] ^= 1;
    put_word(&t.d.r.c, &t.token(), &payee, &w);
    let first = keyed("spends[U]", &be(0));
    for n in 0..2 {
        forget(&t.d.r.c);
        let got = t.scan(&own).await;
        let [note] = got.notes.as_slice() else {
            panic!("scan {n}: {got:?}")
        };
        if n == 0 {
            assert_eq!(
                note.state,
                crate::confidential::ZetherAnonNoteState::Waiting
            );
            assert_eq!(note.live_value, ZetherAnonAmount::Unknown);
            assert!(got.paid.is_empty(), "{got:?}");
        } else {
            assert_eq!(note.live_value, value(V - 560));
            assert_eq!((got.paid.len(), &got.paid[0].detail), (1, &None));
        }
        let (read, _) = token_slots(&t.d.r.c, &t.token());
        assert!(
            !read.contains(&hex(&first)),
            "scan {n}: from the checkpoint"
        );
        t.d.later();
    }
}

/// ZPX-0012 "Below a checkpoint": a note found after its taxed spend was passed is followed by the three words kept, its payment
/// shown without its details, and nothing is read for it; the replay the person asks for recovers them, as a fresh wallet does.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_late_note_below_checkpoint() {
    let t = T::new().await;
    let (ua, h) = t.d.payee();
    let theirs = t.d.scan_of(&ua);
    let request = t.d.request(&h, 3);
    let p = t.d.r.api();
    let p = p
        .zether_anon_deposit_public(t.d.paying(V, request).await)
        .await;
    let at = t.d.land(&p.unwrap(), None);
    // the note's opening, by its own handle, before the wallet reads anything
    let n = counted(t.get(&pin_slot("deliveryCount")), "deliveryCount").0 - 1;
    let w = t.get(&keyed("deliveries[U].leafIndex", &be(n)));
    let ptr = hex(&w[8..28]);
    let record = t.d.r.c.lock().unwrap().code[&ptr].clone();
    let leaves = t.leaves();
    let run = json!({"start": 0, "pages": [leaves.iter().map(|l| hex(l)).collect::<Vec<_>>()],
        "nextIndex": leaves.len(), "deliveries": [{"leafIndex": at, "code": record}]});
    let got = json!({"versions": [1], "creator": false, "run": run, "entries": []});
    let got = on_handle(&h, "poolScan", &got).unwrap();
    let entry = got["kept"][0].as_str().unwrap();
    // its version is not listed yet: the first scan passes the note and its spend
    publish(&t.d.r.c, &ua, &[]);
    let opening = NoteOpening::Kept { version: 1, entry };
    let one = t.pay(&h, (at, opening), (500, 50, 5), true, false);
    t.land(&one);
    let first = t.scan(&theirs).await;
    assert!(first.notes.is_empty() && first.paid.is_empty(), "{first:?}");
    publish(&t.d.r.c, &ua, &[(1, h.kem_pk_hash(1).unwrap())]);
    t.d.later();
    forget(&t.d.r.c);
    let late = t.scan(&theirs).await;
    let [p] = late.paid.as_slice() else {
        panic!("{late:?}")
    };
    assert_eq!((&p.total, &p.detail), (&value(555), &None));
    assert_eq!(
        late.notes[0].live_value,
        value(V - 560),
        "its change is followed"
    );
    assert!(t.kem_calls().is_empty());
    let read = token_slots(&t.d.r.c, &t.token()).0;
    for l in [
        "poolTaxCredits[V].pointer",
        "poolTaxRecords[V].taxClass",
        "nullifiers[V]",
    ] {
        assert!(
            !read.contains(&hex(&keyed(l, &one.out.nf))),
            "{l} read for the note"
        );
    }
    let whole =
        t.d.r
            .api()
            .zether_anon_replay(theirs.clone())
            .await
            .unwrap();
    let d = whole.paid[0].detail.as_ref().expect("recovered");
    assert_eq!(
        (&d.net, &d.tax, &d.hidden_fee),
        (&stated(500), &stated(50), &stated(5))
    );
    assert_eq!(whole.notes, late.notes);
}

/// ZPX-0012 "An older wallet": a token of a release the SDK does not list is refused by name before a page is read, what the last
/// scan kept untouched; the listed ones are read (the control).
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_old_release_refused() {
    let t = T::new().await;
    t.note().await;
    let own = t.d.scan_of(&t.d.r.ua);
    let before = t.scan(&own).await;
    let slot = rec_slot(&t.addr());
    let rec = get(&t.d.r.c, FACTORY, &slot);
    let version = |v: u64| {
        let mut w = rec;
        w[20..28].copy_from_slice(&v.to_be_bytes());
        put_word(&t.d.r.c, FACTORY, &slot, &w);
    };
    for v in [2, 1 << 40] {
        version(v);
        forget(&t.d.r.c);
        let api = t.d.r.api();
        assert_eq!(
            code(api.zether_anon_scan(own.clone()).await),
            "PoolReleaseUnsupported"
        );
        assert_eq!(
            code(api.zether_anon_replay(own.clone()).await),
            "PoolReleaseUnsupported"
        );
        assert_eq!(
            token_slots(&t.d.r.c, &t.token()).1,
            0,
            "nothing of the pool read"
        );
        assert_eq!(api.zether_anon_notes(own.clone()).await.unwrap(), before);
    }
    version(1);
    assert_eq!(t.scan(&own).await.notes, before.notes);
}

/// ZPX-0012 "When a taxed payment has landed": the record of this build is landed; one that differs in any value the pages hold, or a
/// spend of another kind, is another's, and the note is consumed.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_landed_predicate() {
    let t = T::new().await;
    let h = t.handle(t.d.r.ua);
    let note = t.note().await;
    let first = t.pay(&h, (note.0, note.1), (500, 50, 5), true, false);
    // the same note, the same sum and so the same change value: to the same parties another split; built anew the same one
    let split = t.pay(&h, (note.0, note.1), (505, 45, 5), true, false);
    let again = t.pay(&h, (note.0, note.1), (500, 50, 5), true, false);
    assert_eq!(first.out.nf, split.out.nf);
    let from = LookFrom {
        deposit: 0,
        spend: 0,
        delivery: Some(0),
    };
    let none = Counted {
        public: "0".into(),
        hidden: None,
    };
    let row = |p: &PoolTaxPayment| PoolRow {
        paid: None,
        ends: ends(p, None, None, none.clone()).unwrap(),
        from: (0, 0),
        until: 1 << 40,
        attempt: None,
        signer: None,
        variants: vec![],
    };
    let (_, _, pool) = crate::op::evm(&t.d.r.s, "local").unwrap();
    let look = |p: PoolRow| {
        let (pool, token) = (&pool, t.addr());
        async move {
            let at = scaas_rpc::pool::BlockChoice::Latest;
            let s = pool
                .read_at_block(at, scaas_rpc::Purpose::Plain, |at| async move {
                    since(pool, &at, token, &[0; 32], from).await
                })
                .await
                .unwrap()
                .value;
            ended(&p, &s, 1).unwrap()
        }
    };
    assert_eq!(look(row(&first)).await, Ended::Live);
    let before = t.d.r.c.lock().unwrap().storage.clone();
    t.land(&first);
    assert_eq!(look(row(&first)).await, Ended::Landed);
    assert_eq!(look(row(&split)).await, Ended::Consumed);
    assert_eq!(
        look(row(&again)).await,
        Ended::Consumed,
        "another build's record"
    );
    // each value alone
    let nf = first.out.nf;
    for (label, byte) in [
        ("poolTaxRecords[V].taxClass", 31),
        ("poolTaxRecords[V].payee", 0),
        ("poolTaxRecords[V].taxAccount", 0),
        ("poolTaxRecords[V].feePayee", 0),
        ("poolTaxRecords[V].payId", 0),
        ("poolTaxRecords[V].splitMemo", 31),
        ("withdrawMemos[V]", 31),
        ("nullifiers[V]", 18),
    ] {
        let slot = keyed(label, &nf);
        let was = t.get(&slot);
        let mut w = was;
        w[byte] ^= 2;
        t.put(&slot, &w);
        assert_eq!(look(row(&first)).await, Ended::Consumed, "{label}");
        t.put(&slot, &was);
    }
    assert_eq!(look(row(&first)).await, Ended::Landed, "the control");
    let env = t.get(&keyed("poolTaxRecords[V].taxClass", &nf));
    for (what, ptr) in [("credit", None), ("envelope", Some(hex(&env[10..30])))] {
        let w = t.get(&keyed("poolTaxCredits[V].pointer", &nf));
        let ptr = ptr.unwrap_or(hex(&w[12..]));
        let was = t.d.r.c.lock().unwrap().code[&ptr].clone();
        let mut c = unhex(&was).unwrap();
        c[200] ^= 1;
        let set = |v: String| t.d.r.c.lock().unwrap().code.insert(ptr.clone(), v);
        set(hex(&c));
        assert_eq!(look(row(&first)).await, Ended::Consumed, "{what}");
        set(was);
    }
    // a ragequit ahead of it, and a hidden withdraw of the note
    for kind in [2, 1] {
        t.d.r.c.lock().unwrap().storage = before.clone();
        t.spent(&nf, kind, &first.out.change_leaf, PUBLIC, 0);
        assert_eq!(look(row(&first)).await, Ended::Consumed, "kind {kind}");
    }
}

/// ZPX-0012's auditor row: a taxed payment is its legs, each to its own account, under the auditor's own key; without the copies each
/// leg is absent and never a 0; another key is refused.
#[tokio::test(flavor = "multi_thread")]
async fn zpool_tax_audit_every_leg() {
    let t = T::new().await;
    let h = t.handle(t.d.r.ua);
    let epoch = t.audited_by(AUDITOR);
    let mut nf = vec![];
    for (split, audited) in [((500, 50, 5), true), ((200, 20, 0), false)] {
        let p = t.pay(&h, t.note().await, split, false, audited);
        t.land(&p);
        let slot = keyed("poolTaxCredits[V].keyEpoch", &p.out.nf);
        let mut w = t.get(&slot);
        w[8..12].copy_from_slice(&epoch);
        t.put(&slot, &w);
        nf.push(hex(&p.out.nf));
    }
    let leg = |a: u32, amount: ZetherAnonAuditAmount| ZetherAnonAuditLeg {
        to: hex(&t.of(a).ua),
        amount,
    };
    let v = |v: u64| ZetherAnonAuditAmount::Value {
        amount: v.to_string(),
    };
    let of = |s: &crate::confidential::pool_audit::ZetherAnonAudit, nf: &str| {
        let s = s.spends.iter().find(|s| s.nf == nf).unwrap();
        (s.kind, s.fee.clone(), s.payout.clone())
    };
    let got = t.audit(AUDITOR).await.unwrap();
    let legs = vec![leg(PAYEE, v(500)), leg(TAX, v(50)), leg(FEE, v(5))];
    assert_eq!(
        of(&got, &nf[0]),
        (4, "5".into(), ZetherAnonAuditAmount::Taxed { legs })
    );
    let none = |a| leg(a, ZetherAnonAuditAmount::Absent);
    let legs = vec![none(PAYEE), none(TAX)];
    assert_eq!(of(&got, &nf[1]).2, ZetherAnonAuditAmount::Taxed { legs });
    let other = t.audit(FEE).await.unwrap();
    assert_eq!(of(&other, &nf[0]).2, ZetherAnonAuditAmount::Refused);
}
