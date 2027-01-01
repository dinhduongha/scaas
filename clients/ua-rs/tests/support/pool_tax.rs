// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from the pool, shared by its test files: a wallet with one deposit in the tree, the four parties of a build
//! read, and what of a prepared payment a chain would hold. UNAUDITED.
#![allow(dead_code)]
use pqz_ffi::pool::hash::{self as ph, PoolMatrix, PoolSet};
use pqz_ffi::pqzl;
use pqz_ffi::stmt::pool::{PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
use scaas_ua::facade::pqz::{
    AuditorRead, BuildRead, HiddenFee, KeyCache, KeyRecord, PartyRead, PayReference, Served,
    TaxError, TaxPayment, TermsRead, TokenKeyClass,
};
use scaas_ua::facade::pqz_pool::tree::{TreeFollow, TreePath, TreeState, Trees};
use scaas_ua::facade::pqz_pool::{
    vectors_pqz_pool_proves, Elem, Line, Out, PqzPoolDomain, PqzPoolNoteSpent, PqzPoolOpening,
    PqzPoolRules, PqzPoolSender, PqzPoolSpend, PqzPoolSpendArgs, PqzPoolStepARecord,
    PqzPoolTaxConfirmed, PqzPoolTaxDeposits, PqzPoolTaxFeasible, PqzPoolTaxLanded, PqzPoolTaxPay,
    PqzPoolTaxPrepared, PqzPoolToken,
};
use scaas_ua::facade::{vectors_seals, vectors_unlock, TestOnly};
use scaas_ua::keccak256;
use scaas_ua::pay::PayMeta;
use scaas_ua::tax::{StatedTax, TaxClass, TaxRefusal, TaxWords};
use scaas_ua::wallet::Wallet;
use serde_json::Value;

pub const WORDS: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
pub const UA: [u8; 32] = [0x51; 32];
pub const PAYEE: [u8; 32] = [0x79; 32];
pub const TAX: [u8; 32] = [0x7A; 32];
pub const FEE: [u8; 32] = [0x7B; 32];
pub const AUD: [u8; 32] = [0x7C; 32];
pub const UID: [u8; 32] = [0xC1; 32];
pub const TOKEN: [u8; 20] = [0x11; 20];
pub const NO: u32 = 7;
pub const V: u64 = 10_000_000_007;
pub const SALT: [u8; 16] = [0x5A; 16];
/// Step A's public fee and the link's.
pub const FEE_A: u64 = 11;
pub const FEE_L: u64 = 5;
pub const EPOCH: u64 = 4;
pub const DOMAIN: PqzPoolDomain = PqzPoolDomain {
    contract: TOKEN,
    chain_id: 22779,
    chain_uid: UID,
};
pub const SENDER_A: PqzPoolSender = sender(0xA0, 900);
pub const SENDER_L: PqzPoolSender = sender(0xA1, 901);
pub const SENDER_B: PqzPoolSender = sender(0xA2, 902);
const fn sender(b: u8, valid_until_block: u64) -> PqzPoolSender {
    PqzPoolSender {
        relayer: [b; 20],
        fee_recipient: [b; 32],
        valid_until_block,
    }
}
/// A registry-key token with an auditor.
pub const PLAIN: PqzPoolRules = PqzPoolRules {
    creator: false,
    association: false,
    auditor_link: false,
    withdraw_form: 2,
    auditor: true,
    opening: false,
    key_scope: 1,
    reads_agreed: true,
};
/// A token whose holders use its own key, with openings.
pub const OPENING: PqzPoolRules = PqzPoolRules {
    opening: true,
    key_scope: 3,
    ..PLAIN
};
pub const NO_AUDITOR: PqzPoolRules = PqzPoolRules {
    auditor: false,
    ..PLAIN
};

pub fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
pub fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
pub fn elem(b: &[u8]) -> Elem {
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}
pub fn digest(v: &Value) -> Elem {
    elem(&[h(&v["w0"]), h(&v["w1"])].concat())
}
pub fn tax<T>(e: TaxRefusal) -> Result<T, TaxError> {
    Err(TaxError::Tax(e))
}
/// This thread's `(seals, pool proofs)`: an encryption of a payment and every seal of it is one call of the sealer.
pub fn counters() -> (usize, usize) {
    (vectors_seals(), vectors_pqz_pool_proves())
}

/// A party whose keys come from one byte, as the registry's own verified record.
pub fn party(ua: [u8; 32], b: u8, version: u64) -> PartyRead {
    PartyRead {
        ua,
        record: Some(KeyRecord {
            kind: 0x0131,
            version,
            ptr: [b; 20],
            pop_hash: [0; 32],
            proven: true,
        }),
        key: Some(pqzl::keygen(&[b; 32]).unwrap().pk.to_vec()),
        proof: None,
        open_kem: Some(pqz_ffi::opening::open_kem_pk(&[b; 96]).to_vec()),
    }
}
pub fn class_of(rules: &PqzPoolRules) -> TokenKeyClass {
    match rules.key_scope {
        1 => TokenKeyClass::Registry,
        2 => TokenKeyClass::OffchainShared,
        _ => TokenKeyClass::OffchainToken {
            opening: rules.opening,
        },
    }
}
/// Class 1 exactly 10 %, a net of at least 500, a hidden fee of at least 1 %; the parties at versions 1 to 4.
pub fn read(rules: &PqzPoolRules) -> BuildRead<'static> {
    let words = TaxWords {
        rate_lo: 100_000,
        floor: 0,
        rate_hi: 100_000,
        cap: 0,
    };
    BuildRead {
        served: Served::NamedOrDefault,
        chain_uid: UID,
        registry: [0x22; 20],
        token: TOKEN,
        class: class_of(rules),
        tax_account: Some(TAX),
        auditor: Some(match rules.auditor {
            true => AuditorRead::Optional {
                ua: AUD,
                epoch: EPOCH,
            },
            false => AuditorRead::Off,
        }),
        terms: Some(TermsRead {
            classes: vec![TaxClass {
                id: 1,
                retired: false,
                words,
            }],
            min_amt: 500,
            fee_rate_lo: 10_000,
            fee_floor: 0,
        }),
        parties: vec![
            party(PAYEE, 0x60, 1),
            party(TAX, 0x61, 2),
            party(FEE, 0x62, 3),
            party(AUD, 0x63, 4),
        ],
        payment_kem: vec![],
    }
}
/// 1,000 net, 100 tax and, asked for, a hidden fee of 13.
pub fn payment(fee: bool) -> TaxPayment {
    TaxPayment {
        payee: PAYEE,
        net: 1000,
        tax: 100,
        stated: StatedTax::Nothing,
        class: Some(1),
        hidden_fee: fee.then_some(HiddenFee {
            payee: FEE,
            amount: 13,
        }),
        // not read by the pool's builder: the copy follows the token
        audited: false,
        reference: PayReference::HandedOver { pay_id: [0x1D; 32] },
    }
}
pub fn meta() -> PayMeta {
    PayMeta {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
        save: false,
        schema: 0,
        body: vec![],
    }
}
/// Ten hidden deposits: nothing to confirm on its own.
pub fn deposits(fee_l: u64) -> PqzPoolTaxDeposits {
    PqzPoolTaxDeposits {
        step_a_fees: FEE_A + fee_l,
        admitted: (0..10).map(|n| (n, None)).collect(),
        own_ended: vec![],
        foreign_ragequits: 0,
    }
}
pub fn pay<'a>(
    r: &'a BuildRead<'a>,
    p: &'a TaxPayment,
    d: Option<&'a PqzPoolTaxDeposits>,
) -> PqzPoolTaxPay<'a> {
    PqzPoolTaxPay {
        read: r,
        pay: p,
        second_auditor: None,
        sender: SENDER_B,
        bundle: None,
        quote: None,
        paid: &[],
        deposits: d,
    }
}
/// The values carried back as they were shown, and the confirmation of its own where one is asked.
pub fn yes(p: &PqzPoolTaxPrepared) -> PqzPoolTaxConfirmed {
    PqzPoolTaxConfirmed {
        shown: p.shown().clone(),
        one_deposit: !matches!(p.shown().feasible, PqzPoolTaxFeasible::Of(_)),
    }
}
/// Step A's record as the token keeps it once it landed.
pub fn landed(op: &Value, rules: &PqzPoolRules) -> PqzPoolTaxLanded {
    PqzPoolTaxLanded {
        record: PqzPoolStepARecord {
            nullifier: digest(&op["nullifier"]),
            salt: h(&op["salt"]).try_into().unwrap(),
            cw: digest(&op["cw"]),
            w_memo: h(&op["wMemo"]).try_into().unwrap(),
            recipient: h(&op["recipient"]).try_into().unwrap(),
        },
        fee_b: match &op["feeB"] {
            Value::String(s) => s.parse().unwrap(),
            v => v.as_u64().unwrap(),
        },
        auditor_epoch: if rules.auditor { EPOCH } else { 0 },
        second_auditor: None,
    }
}

/// The spender with a public self-deposit of [`V`] at leaf 3 of five.
pub struct World {
    pub t: PqzPoolToken,
    pub w: Wallet,
    pub h: PqzPoolSpend,
    pub rho: Elem,
    /// The deposit's commitment.
    pub pre: Elem,
    path: TreePath,
    roots: Vec<Elem>,
}
pub fn wallet() -> Wallet {
    vectors_unlock(TestOnly);
    Wallet::from_mnemonic(WORDS, "").unwrap()
}
pub fn world(matrix: PoolMatrix) -> World {
    let w = wallet();
    let h = w.pqz_pool_spend(UA).unwrap();
    let set = PoolSet::from_name(pqz_ffi::stmt::SET).unwrap();
    let t = PqzPoolToken {
        chain_uid: UID,
        token: TOKEN,
        set,
        matrix,
        pool_psid: match matrix {
            PoolMatrix::Mds => PQZH_POOL_ID_MDS,
            PoolMatrix::P2 => PQZH_POOL_ID_P2,
        },
    };
    let line = Line::Rho {
        chain_uid: UID,
        token: TOKEN,
        salt: SALT,
    };
    let Out::W(rho) = h.vectors_derive(set, &line).unwrap() else {
        panic!("an element")
    };
    let trees = Trees::new(set, matrix, &UID, &TOKEN);
    let dom = pi(&t);
    let sponge = |tag, m: &[u64]| {
        let mut o = [0; 8];
        ph::sponge(set, matrix, tag, &dom, m, &mut o).unwrap();
        o
    };
    let mut pre = [0; 8];
    let a = h.address(set, matrix, 0, 0).unwrap();
    ph::tcompress(set, matrix, 7, &dom, &a, &rho, &mut pre).unwrap();
    let label = sponge(6, &[NO.into()]);
    let leaf = sponge(
        1,
        &[&[V & 0xFFFF_FFFF, V >> 32, 0][..], &label, &pre].concat(),
    );
    let leaves = [[1; 8], [2; 8], [3; 8], leaf, [5; 8]];
    let run = trees
        .leaf_run(&TreeState::empty(), &[&leaves], Some(&TreeFollow::new(3)))
        .unwrap();
    World {
        t,
        w,
        h,
        rho,
        pre,
        path: run.path.unwrap(),
        roots: vec![[9; 8], run.root],
    }
}
/// The pool's domain words (PQP-0011).
fn pi(t: &PqzPoolToken) -> [u64; 6] {
    let q = ph::constants(t.set, t.matrix).q;
    let mut out = vec![];
    for ctr in 0u64.. {
        let d = [
            &b"SCAAS-POOL-DOM-V0"[..],
            &t.chain_uid,
            &t.token,
            &ctr.to_be_bytes(),
        ]
        .concat();
        for w in keccak256(&d).as_chunks::<8>().0 {
            let w = u64::from_be_bytes(*w) & (u64::MAX >> q.leading_zeros());
            if w < q {
                out.push(w);
            }
        }
        if out.len() >= 6 {
            break;
        }
    }
    out[..6].try_into().unwrap()
}
impl World {
    pub fn args(&self, rules: PqzPoolRules) -> PqzPoolSpendArgs<'_> {
        PqzPoolSpendArgs {
            token: &self.t,
            domain: &DOMAIN,
            rules,
            note: PqzPoolNoteSpent {
                path: &self.path,
                roots: &self.roots,
                leaf_count: 5,
                opening: PqzPoolOpening::PublicDeposit {
                    deposit_no: NO,
                    salt: SALT,
                    denomination: V,
                },
                line: None,
                association: None,
            },
            sender: SENDER_A,
            fee: FEE_A,
            fee_l: if rules.auditor_link { FEE_L } else { 0 },
            pass: None,
        }
    }
    /// The payment prepared from step A on, as [`pay`] has it.
    pub fn prepare(
        &self,
        rules: PqzPoolRules,
        fee_b: u64,
        r: &BuildRead,
        p: &TaxPayment,
    ) -> Result<PqzPoolTaxPrepared, TaxError> {
        let a = self.args(rules);
        let d = deposits(a.fee_l);
        let link = rules.auditor_link.then_some(SENDER_L);
        let cache = &mut KeyCache::default();
        self.h
            .prepare_tax_payment(&a, fee_b, link, &pay(r, p, Some(&d)), cache)
    }
    /// Step B prepared again for `after`.
    pub fn again(
        &self,
        rules: PqzPoolRules,
        after: &PqzPoolTaxLanded,
        r: &BuildRead,
        p: &TaxPayment,
    ) -> Result<PqzPoolTaxPrepared, TaxError> {
        let (d, cache) = (deposits(0), &mut KeyCache::default());
        let p = pay(r, p, Some(&d));
        self.h
            .prepare_tax_step_b(&self.t, &DOMAIN, &rules, after, FEE_A, None, &p, cache)
    }
}
