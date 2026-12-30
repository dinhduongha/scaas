// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool statements' builder and canonical decoder (core §7, PQP-0040, PQP-0052; pqz-pool L0 Task 6): a fixture per
//! `(name, flags)` round-trips at `stmt_len` bytes, and one negative per decoder rule (review P-6), each beside its
//! positive control. Offsets come from the generated layout (`pool::layout`). UNAUDITED.

use pqz_stmt::pool::{
    aud2_variants, decode_pool, layout, op_tag, preimage, rows, stmt_len, tax_variants, Amount,
    Body, Flags, Header, Link, NoteIn, NoteOut, NoteOutTax, Payout, PoolName, PoolStmt, Ragequit,
    SecondCopy, TaxLeg, Withdraw, WithdrawHidden, HAS_POOL, OP_POOL_NOTE_OUT_TAX,
    OP_POOL_NOTE_OUT_TAX_AUD2, OP_TAGS, PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2,
    PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2, PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2,
    PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2,
};
use pqz_stmt::tax::{TaxBlock, OP_TAG_TRANSFER_TAX, PQZL_TAX_ID, PQZL_TAX_SPLIT_ID, TAX_PPM};
use pqz_stmt::{Reject, Word, N, PQZH_ID, PQZL_ID, PQZL_SPLIT_ID, Q};

/// deterministic words below q (distinct per call)
struct G(u64);
impl G {
    fn w(&mut self) -> u64 {
        self.0 += 1;
        (self.0 * 0x9E37_79B9) % Q
    }
    fn a<const K: usize>(&mut self) -> [u64; K] {
        std::array::from_fn(|_| self.w())
    }
    fn v(&mut self, k: usize) -> Vec<u64> {
        (0..k).map(|_| self.w()).collect()
    }
}

fn fixture(n: PoolName, f: Flags, psid: Word) -> PoolStmt {
    let g = &mut G(n as u64 * 1000);
    let mut token = [0u8; 20];
    token[19] = 0x22;
    let header = Header {
        op_tag: op_tag(n, f),
        psid,
        chain_id: [0x11; 32],
        token,
        chain_uid: [0x76; 32],
        ctx: [0xc7; 32],
    };
    let f = n.norm(f);
    let memo = |g: &mut G| f.c.then(|| (g.a(), g.a()));
    let pk_a = |g: &mut G| f.u.then(|| g.v(N));
    let c = |g: &mut G| SecondCopy {
        pk_c: g.v(N),
        v_c: g.a(),
    };
    let body = match n {
        PoolName::NoteIn => Body::NoteIn(NoteIn {
            pi: g.a(),
            label: g.a(),
            c: g.a(),
            cm: g.a(),
            pk_pool: g.v(N),
            u: g.v(N),
            v_t: g.a(),
        }),
        PoolName::Withdraw | PoolName::WithdrawCommit => Body::Withdraw(Withdraw {
            pi: g.a(),
            root: g.a(),
            asp_root: f.a.then(|| g.a()),
            nf: g.a(),
            change_leaf: g.a(),
            v_memo_salt: memo(g),
            amount: if n == PoolName::Withdraw {
                Amount::Public(u64::MAX)
            } else {
                Amount::Commit {
                    cw: g.a(),
                    fee_b: 7,
                }
            },
            fee: 5,
            link: f.l.then(|| (g.a(), 9)),
        }),
        PoolName::WithdrawHidden | PoolName::WithdrawHiddenAud2 => {
            let x = WithdrawHidden {
                pi: g.a(),
                root: g.a(),
                nf: g.a(),
                change_leaf: g.a(),
                v_memo_salt: memo(g),
                fee: 5,
                pk_r: g.v(N),
                pk_a: pk_a(g),
                u: g.v(N),
                v_r: g.a(),
                v_a: f.u.then(|| g.a()),
            };
            if n.aud2() {
                Body::WithdrawHiddenAud2(x, c(g))
            } else {
                Body::WithdrawHidden(x)
            }
        }
        PoolName::NoteOut | PoolName::NoteOutAud2 => {
            let x = NoteOut {
                pi: g.a(),
                cw: g.a(),
                pk_r: g.v(N),
                pk_a: pk_a(g),
                u: g.v(N),
                v_r: g.a(),
                v_a: f.u.then(|| g.a()),
            };
            if n.aud2() {
                Body::NoteOutAud2(x, c(g))
            } else {
                Body::NoteOut(x)
            }
        }
        PoolName::RagequitPub | PoolName::RagequitHid => Body::Ragequit(Ragequit {
            depositor: [0xff; 32],
            pi: g.a(),
            idx: u32::MAX,
            cm: g.a(),
            label: g.a(),
            nf: g.a(),
            payout: if n == PoolName::RagequitPub {
                Payout::Public(1234)
            } else {
                Payout::Hidden {
                    pk_d: g.v(N),
                    pk_a: pk_a(g),
                    u: g.v(N),
                    v_d: g.a(),
                    v_a: f.u.then(|| g.a()),
                }
            },
        }),
        PoolName::Link => Body::Link(Link {
            pi: g.a(),
            link_commit: g.a(),
            pk_a: g.v(N),
            u_l: g.v(N),
            v_l: g.a(),
        }),
        // op 17 and op 22 (every name left is a taxed payout)
        _ => {
            let groups = n.leg_groups();
            let legs: usize = groups.iter().sum();
            let x = NoteOutTax {
                pi: g.a(),
                cw: g.a(),
                block: tax_block(legs == 3),
                legs: (0..legs)
                    .map(|_| TaxLeg {
                        pk: g.v(N),
                        v: g.a(),
                        v_a: f.u.then(|| g.a()),
                    })
                    .collect(),
                pk_a: pk_a(g),
                u: groups.iter().map(|_| g.v(N)).collect(),
            };
            if n.aud2() {
                Body::NoteOutTaxAud2(x, c(g))
            } else {
                Body::NoteOutTax(x)
            }
        }
    };
    PoolStmt { header, body }
}

/// a block whose twelve words are pairwise distinct, each number at the top of its range or near it
fn tax_block(fee: bool) -> TaxBlock {
    TaxBlock {
        payee: [0xa1; 32],
        tax_account: [0xa2; 32],
        fee_payee: [0xa3 * fee as u8; 32],
        tax_rate_lo: TAX_PPM - 1,
        tax_floor: u64::MAX,
        tax_rate_hi: TAX_PPM,
        tax_cap: u64::MAX - 1,
        min_amt: u64::MAX - 2,
        fee_rate_lo: (TAX_PPM - 2) * fee as u64,
        fee_floor: (u64::MAX - 3) * fee as u64,
        pay_id: [0xaa; 32],
        env_hash: [0xab; 32],
    }
}

/// the two ids that serve `n` (matrix MDS, P2)
fn ids_of(n: PoolName) -> [Word; 2] {
    match (n.aud2(), n.leg_groups().is_empty()) {
        (false, true) => pool_ids(),
        (false, false) => TAX_IDS,
        (true, true) => AUD2_IDS,
        (true, false) => TAX_AUD2_IDS,
    }
}

fn pool_ids() -> [Word; 2] {
    [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2]
}

/// the byte offset of `field` in the `(n, f)` layout
fn off(n: PoolName, f: Flags, field: &str) -> usize {
    let mut o = 0;
    for &(nm, w) in layout(n, f) {
        if nm == field {
            return o;
        }
        o += w;
    }
    panic!("no field {field} in {n:?} {f:?}")
}

fn put8(b: &mut [u8], at: usize, x: u64) {
    b[at..at + 8].copy_from_slice(&x.to_be_bytes());
}

/// the fixture's bytes, with `edit` applied: (control, edited) decode results
fn pair(
    n: PoolName,
    f: Flags,
    edit: impl Fn(&mut Vec<u8>),
) -> (Result<PoolStmt, Reject>, Result<PoolStmt, Reject>) {
    let id = ids_of(n)[0];
    let b = fixture(n, f, id).encode().expect("the fixture encodes");
    let mut x = b.clone();
    edit(&mut x);
    (decode_pool(n.op(), &b), decode_pool(n.op(), &x))
}

fn fl(s: &str) -> Flags {
    let b = s.as_bytes();
    Flags {
        a: b[1] == b'1',
        c: b[3] == b'1',
        l: b[5] == b'1',
        u: b[7] == b'1',
    }
}

#[test]
fn roundtrip_every_tag() {
    for &(n, f) in OP_TAGS.iter() {
        for id in pool_ids() {
            let s = fixture(n, f, id);
            if !HAS_POOL {
                assert_eq!(s.encode(), Err(Reject::Id), "{n:?} {f:?}");
                continue;
            }
            let b = s.encode().expect("encodes");
            assert_eq!(b.len(), stmt_len(n, f), "{n:?} {f:?}");
            assert_eq!(layout(n, f).iter().map(|x| x.1).sum::<usize>(), b.len());
            assert_eq!(decode_pool(n.op(), &b), Ok(s), "{n:?} {f:?}");
        }
    }
}

/// without a pool every pool statement is refused by its id (n2816-kmax65536)
#[test]
fn no_pool_refuses_by_id() {
    if HAS_POOL {
        return;
    }
    for &(n, f) in OP_TAGS.iter() {
        let mut b = vec![0u8; stmt_len(n, f)];
        b[..32].copy_from_slice(&op_tag(n, f));
        assert_eq!(decode_pool(n.op(), &b), Err(Reject::Id));
    }
}

macro_rules! pool_only {
    () => {
        if !HAS_POOL {
            return;
        }
    };
}

#[test]
fn refuses_field_word_q() {
    pool_only!();
    for (n, f, field) in [
        (PoolName::Withdraw, "A1C0L0U0", "root"),
        (PoolName::Withdraw, "A1C0L0U0", "aspRoot"),
        (PoolName::NoteIn, "A0C0L0U0", "pi"),
        (PoolName::RagequitPub, "A0C0L0U0", "nf"),
    ] {
        let f = fl(f);
        let at = off(n, f, field) + 8; // the second word
        let (ok, bad) = pair(n, f, |b| put8(b, at, Q));
        assert!(ok.is_ok(), "control {field}");
        assert_eq!(bad, Err(Reject::NonCanonical), "{field} word = q");
        let (_, below) = pair(n, f, |b| put8(b, at, Q - 1));
        assert!(below.is_ok(), "{field} word = q - 1 accepted");
    }
}

#[test]
fn refuses_coeff_q() {
    pool_only!();
    for (n, f, field) in [
        (PoolName::NoteIn, "A0C0L0U0", "pk_pool"),
        (PoolName::WithdrawHidden, "A0C0L0U1", "v_a"),
        (PoolName::Link, "A0C0L0U0", "u_l"),
    ] {
        let f = fl(f);
        let at = off(n, f, field) + 16;
        let (ok, bad) = pair(n, f, |b| put8(b, at, Q));
        assert!(ok.is_ok());
        assert_eq!(bad, Err(Reject::Coefficient), "{field} coefficient = q");
        let (_, below) = pair(n, f, |b| put8(b, at, Q - 1));
        assert!(below.is_ok());
    }
}

/// `amount`, `fee`, `feeB`, `feeL` are `be8`: `2^64 - 1` decodes; one byte more is a length
#[test]
fn integer_words_are_be8() {
    pool_only!();
    for (n, f, field) in [
        (PoolName::Withdraw, "A0C0L1U0", "amount"),
        (PoolName::Withdraw, "A0C0L1U0", "fee"),
        (PoolName::Withdraw, "A0C0L1U0", "feeL"),
        (PoolName::WithdrawCommit, "A0C0L0U0", "feeB"),
        (PoolName::RagequitPub, "A0C0L0U0", "amount"),
    ] {
        let f = fl(f);
        let at = off(n, f, field);
        let (_, max) = pair(n, f, |b| put8(b, at, u64::MAX));
        assert!(max.is_ok(), "{field} = 2^64 - 1");
        let (_, long) = pair(n, f, |b| b.insert(at, 0));
        assert_eq!(long, Err(Reject::Length), "{field} as 9 bytes");
    }
}

#[test]
fn refuses_idx_2_pow_32() {
    pool_only!();
    for n in [PoolName::RagequitPub, PoolName::RagequitHid] {
        let f = fl("A0C0L0U0");
        let at = off(n, f, "idx");
        let (_, last) = pair(n, f, |b| put8(b, at, (1 << 32) - 1));
        assert!(last.is_ok(), "idx 2^32 - 1");
        let (_, bad) = pair(n, f, |b| put8(b, at, 1 << 32));
        assert_eq!(bad, Err(Reject::Index), "idx 2^32");
    }
}

#[test]
fn refuses_salt_word_q() {
    pool_only!();
    let (n, f) = (PoolName::Withdraw, fl("A0C1L0U0"));
    let at = off(n, f, "salt");
    for k in [0, 8] {
        let (ok, bad) = pair(n, f, |b| put8(b, at + k, Q));
        assert!(ok.is_ok());
        assert_eq!(bad, Err(Reject::NonCanonical), "salt word {k}");
        let (_, below) = pair(n, f, |b| put8(b, at + k, Q - 1));
        assert!(below.is_ok());
    }
    let at = off(n, f, "vMemo");
    let (_, bad) = pair(n, f, |b| put8(b, at, Q));
    assert_eq!(bad, Err(Reject::NonCanonical), "vMemo word = q");
}

#[test]
fn refuses_token_leading_byte() {
    pool_only!();
    let (n, f) = (PoolName::Link, fl("A0C0L0U0"));
    let at = off(n, f, "token");
    for k in 0..12 {
        let (ok, bad) = pair(n, f, |b| b[at + k] = 1);
        assert!(ok.is_ok());
        assert_eq!(bad, Err(Reject::Token), "token byte {k}");
    }
    let (_, addr) = pair(n, f, |b| b[at + 12] = 0xff);
    assert!(addr.is_ok(), "the address's first byte is free");
}

#[test]
fn depositor_taken_as_is() {
    pool_only!();
    let (n, f) = (PoolName::RagequitPub, fl("A0C0L0U0"));
    let at = off(n, f, "depositor");
    for w in [[0u8; 32], [0xff; 32]] {
        let (_, d) = pair(n, f, |b| b[at..at + 32].copy_from_slice(&w));
        match d {
            Ok(PoolStmt {
                body: Body::Ragequit(r),
                ..
            }) => assert_eq!(r.depositor, w),
            x => panic!("{x:?}"),
        }
    }
}

#[test]
fn refuses_wrong_length() {
    pool_only!();
    for &(n, f) in OP_TAGS.iter() {
        let (ok, more) = pair(n, f, |b| b.push(0));
        assert!(ok.is_ok());
        assert_eq!(more, Err(Reject::Length), "{n:?} {f:?} one byte more");
        let (_, less) = pair(n, f, |b| {
            b.pop();
        });
        assert_eq!(less, Err(Reject::Length), "{n:?} {f:?} one byte less");
    }
    assert_eq!(
        decode_pool(8, &[0u8; 191]),
        Err(Reject::Length),
        "shorter than the header"
    );
}

#[test]
fn refuses_tag_of_other_op() {
    pool_only!();
    let b = fixture(PoolName::NoteIn, fl("A0C0L0U0"), PQZH_POOL_ID_MDS)
        .encode()
        .unwrap();
    assert!(decode_pool(8, &b).is_ok());
    assert_eq!(decode_pool(9, &b), Err(Reject::OpTag));
    let mut x = b.clone();
    x[0] ^= 1;
    assert_eq!(decode_pool(8, &x), Err(Reject::OpTag), "an unknown word");
}

#[test]
fn refuses_non_pool_psid() {
    pool_only!();
    let (n, f) = (PoolName::Withdraw, fl("A0C0L0U0"));
    let at = off(n, f, "proofSystemId");
    for id in pool_ids() {
        let (_, ok) = pair(n, f, |b| b[at..at + 32].copy_from_slice(&id));
        assert!(ok.is_ok());
    }
    for id in [PQZH_ID, PQZL_ID, [0u8; 32]] {
        let (_, bad) = pair(n, f, |b| b[at..at + 32].copy_from_slice(&id));
        assert_eq!(bad, Err(Reject::Id));
    }
}

/// the builder refuses what the decoder would: a body that is not the opTag's variant, a word >= q
#[test]
fn builder_refuses() {
    pool_only!();
    let mut s = fixture(PoolName::Withdraw, fl("A0C0L0U0"), PQZH_POOL_ID_MDS);
    s.header.op_tag = op_tag(PoolName::Withdraw, fl("A1C0L0U0"));
    assert_eq!(s.encode(), Err(Reject::OpTag), "A1's tag without aspRoot");
    let mut s = fixture(PoolName::Withdraw, fl("A0C0L0U0"), PQZH_POOL_ID_MDS);
    if let Body::Withdraw(w) = &mut s.body {
        w.root[3] = Q;
    }
    assert_eq!(s.encode(), Err(Reject::NonCanonical));
    let mut s = fixture(PoolName::Link, fl("A0C0L0U0"), PQZH_POOL_ID_MDS);
    if let Body::Link(l) = &mut s.body {
        l.pk_a.pop();
    }
    assert_eq!(s.encode(), Err(Reject::Length));
}

// ---- op 17, the taxed payout (spec 2026-12-22-pqz-pool-taxed-payment, PPX-0010 to PPX-0014)

const TAX_IDS: [Word; 2] = [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2];

/// the six preimages of the spec; at a set of two audited legs per group the shared group of three has no tag
#[test]
fn pool_tax_tags() {
    let all: Vec<String> = tax_variants().map(|(n, f)| preimage(n, f)).collect();
    if !HAS_POOL {
        assert!(all.is_empty());
        return;
    }
    let mut want = Vec::new();
    for n in ["NOTE-OUT-TAX", "NOTE-OUT-TAX-FEE", "NOTE-OUT-TAX-FEE2"] {
        for u in 0..2 {
            if !(pqz_stmt::S_AUD == 2 && n == "NOTE-OUT-TAX-FEE" && u == 1) {
                want.push(format!("SCAAS-PQZ-OP-POOL-{n}-A0C0L0U{u}-V1"));
            }
        }
    }
    assert_eq!(all, want);
    // the first bytes of the spec's table, in its order
    let heads = [
        0x09ff7605u32,
        0xbb4db1b7,
        0x3976a1d1,
        0xbc61ec11,
        0x06eb8a08,
        0xa0c0e125,
    ];
    let mut seen: Vec<Word> = OP_TAGS.iter().map(|&(n, f)| op_tag(n, f)).collect();
    for (n, f) in tax_variants() {
        let (fee, groups) = n.tax_form().unwrap();
        let t = op_tag(n, f);
        let i = 2 * (fee as usize + groups - 1) + f.u as usize;
        assert_eq!(t[..4], heads[i].to_be_bytes(), "{n:?} {f:?}");
        assert!(!seen.contains(&t));
        seen.push(t);
        assert_eq!(n.op(), OP_POOL_NOTE_OUT_TAX);
    }
    // the built tag, by the same lookup
    let built = op_tag(PoolName::NoteOut, fl("A0C0L0U1"));
    assert_eq!(built[..4], 0xb336cb67u32.to_be_bytes());
}

/// the length is PPX-0014's formula and the layout's, and what is built decodes to itself, under both matrices
#[test]
fn pool_tax_len() {
    pool_only!();
    for (n, f) in tax_variants() {
        let (fee, g) = n.tax_form().unwrap();
        let (fee, a) = (fee as usize, f.u as usize);
        let want = 688 + 8 * N * (2 + fee + a + g) + 128 * (2 + fee) * (1 + a);
        assert_eq!(stmt_len(n, f), want, "{n:?} {f:?}");
        assert_eq!(layout(n, f).iter().map(|x| x.1).sum::<usize>(), want);
        if N == 2304 {
            let t = [
                [[56_240, 74_928], [0, 0]],
                [[74_800, 93_616], [93_232, 112_048]],
            ];
            assert_eq!(want, t[fee][g - 1][a], "the spec's table");
        }
        for id in TAX_IDS {
            let s = fixture(n, f, id);
            let b = s.encode().expect("encodes");
            assert_eq!(b.len(), want);
            assert_eq!(decode_pool(n.op(), &b), Ok(s), "{n:?} {f:?}");
        }
        // op 17 is in the exported length table, under the tax pool ids, one row per tag and matrix (Task PA7)
        assert!(TAX_IDS
            .iter()
            .all(|id| rows().contains(&(OP_POOL_NOTE_OUT_TAX, *id, want))));
    }
}

/// PTX-0001's order: each block word where the layout names it, and no two alike in the fixture
#[test]
fn pool_tax_block_order() {
    pool_only!();
    for (n, f) in tax_variants() {
        let fee = n.tax_form().unwrap().0;
        let b = fixture(n, f, PQZH_POOL_TAX_ID_P2).encode().unwrap();
        let k = tax_block(fee);
        let num = |x: u64| {
            let mut w = [0u8; 32];
            w[24..].copy_from_slice(&x.to_be_bytes());
            w
        };
        let want = [
            ("payee", k.payee),
            ("taxAccount", k.tax_account),
            ("feePayee", k.fee_payee),
            ("taxRateLo", num(k.tax_rate_lo)),
            ("taxFloor", num(k.tax_floor)),
            ("taxRateHi", num(k.tax_rate_hi)),
            ("taxCap", num(k.tax_cap)),
            ("minAmt", num(k.min_amt)),
            ("feeRateLo", num(k.fee_rate_lo)),
            ("feeFloor", num(k.fee_floor)),
            ("payId", k.pay_id),
            ("envHash", k.env_hash),
        ];
        for (i, (name, w)) in want.iter().enumerate() {
            assert_eq!(off(n, f, name), 304 + 32 * i, "{name}");
            assert_eq!(b[304 + 32 * i..336 + 32 * i], w[..], "{name}");
        }
    }
}

/// PPX-0011: a tax pool id serves op 17 only and nothing else serves op 17; in the pool decoder the id is refused before the
/// length, in the generic one as an unknown id
#[test]
fn pool_tax_id_serves_only_tax() {
    pool_only!();
    for (i, id) in TAX_IDS.iter().enumerate() {
        assert_eq!(pqz_stmt::max_proof(id), Some(pqz_stmt::MAX_PROOF_PQZH));
        for &(n, f) in OP_TAGS.iter() {
            let b = fixture(n, f, pool_ids()[i]).encode().unwrap();
            assert!(decode_pool(n.op(), &b).is_ok(), "control {n:?} {f:?}");
            let mut x = b.clone();
            x[32..64].copy_from_slice(id);
            assert_eq!(decode_pool(n.op(), &x), Err(Reject::Id), "{n:?} {f:?}");
            x.pop();
            assert_eq!(
                decode_pool(n.op(), &x),
                Err(Reject::Id),
                "before the length"
            );
            assert_eq!(fixture(n, f, *id).encode(), Err(Reject::Id));
        }
        for (n, f) in tax_variants() {
            let b = fixture(n, f, *id).encode().unwrap();
            assert!(decode_pool(17, &b).is_ok(), "control {n:?} {f:?}");
            let [m, p] = pool_ids();
            for other in [
                m,
                p,
                PQZL_ID,
                PQZL_SPLIT_ID,
                PQZL_TAX_ID,
                PQZL_TAX_SPLIT_ID,
                PQZH_ID,
                [0; 32],
            ] {
                let mut x = b.clone();
                x[32..64].copy_from_slice(&other);
                assert_eq!(decode_pool(17, &x), Err(Reject::Id), "{n:?} {f:?}");
                assert_eq!(fixture(n, f, other).encode(), Err(Reject::Id));
            }
            // a taxed tag is op 17's, and op 17 takes no other
            assert_eq!(decode_pool(11, &b), Err(Reject::OpTag));
            let full = pqz_stmt::input(17, &b, &[1]);
            assert!(pqz_stmt::decode_input(&full).is_ok(), "the frame");
        }
        // the generic decoder: the tag, then the id, before the length (the control: the op's own id reaches the length)
        let transfer = pqz_stmt::Form::Transfer.op_tag();
        for (op, tag, own) in [
            (1, transfer, PQZL_ID),
            (16, OP_TAG_TRANSFER_TAX, PQZL_TAX_ID),
        ] {
            let parse = |id: &Word| pqz_stmt::parse(op, &[tag, *id].concat()).err();
            assert_eq!(parse(&own), Some(Reject::Length), "control op {op}");
            assert_eq!(parse(id), Some(Reject::ProofSystemId), "op {op}");
        }
    }
    let b = fixture(PoolName::NoteOut, fl("A0C0L0U0"), PQZH_POOL_ID_MDS).encode();
    assert_eq!(decode_pool(17, &b.unwrap()), Err(Reject::OpTag));
}

/// one negative per rule of the decoder, each one change of a statement that decodes
#[test]
fn pool_tax_every_rule_rejects() {
    pool_only!();
    for (n, f) in tax_variants() {
        let (fee, groups) = n.tax_form().unwrap();
        let bad = |field: &str, at: usize, x: &[u8], want: Reject| {
            let at = off(n, f, field) + at;
            let (ok, bad) = pair(n, f, |b| b[at..at + x.len()].copy_from_slice(x));
            assert!(ok.is_ok(), "control {n:?} {f:?}");
            assert_eq!(bad, Err(want), "{n:?} {f:?} {field}");
        };
        let q = Q.to_be_bytes();
        bad("opTag", 0, &[0], Reject::OpTag);
        bad("token", 0, &[1], Reject::Token);
        bad("pi", 40, &q, Reject::NonCanonical);
        bad("cw", 56, &q, Reject::NonCanonical);
        for w in ["taxRateLo", "taxRateHi"] {
            bad(w, 24, &(TAX_PPM + 1).to_be_bytes(), Reject::TaxWord(w));
        }
        for w in ["taxFloor", "taxCap", "minAmt"] {
            bad(w, 23, &[1], Reject::TaxWord(w));
        }
        if fee {
            bad(
                "feeRateLo",
                24,
                &(TAX_PPM + 1).to_be_bytes(),
                Reject::TaxWord("feeRateLo"),
            );
            bad("feeFloor", 23, &[1], Reject::TaxWord("feeFloor"));
            // no fee payee under a tag with the fee leg: both fee words 0 as well, so that this rule alone is broken
            let at = off(n, f, "feePayee");
            let (_, x) = pair(n, f, |b| {
                b[at..at + 32].fill(0);
                b[at + 6 * 32..at + 8 * 32].fill(0);
            });
            assert_eq!(x, Err(Reject::TaxWord("feePayee")), "{n:?} {f:?}");
        } else {
            for w in ["feeRateLo", "feeFloor"] {
                bad(w, 31, &[1], Reject::MustBeZero(w));
            }
            bad("feePayee", 31, &[1], Reject::TaxWord("feePayee"));
        }
        let mut coeffs = vec!["pk_payee", "pk_tax", "u_pay", "v_N", "v_T"];
        coeffs.extend(fee.then_some(["pk_fee", "v_F"]).into_iter().flatten());
        coeffs.extend((groups == 2).then_some("u_fee"));
        coeffs.extend(
            f.u.then_some(["pk_a", "v_aN", "v_aT"])
                .into_iter()
                .flatten(),
        );
        coeffs.extend((fee && f.u).then_some("v_aF"));
        for c in coeffs {
            bad(c, 120, &q, Reject::Coefficient);
        }
        let (_, more) = pair(n, f, |b| b.push(0));
        assert_eq!(more, Err(Reject::Length));
        let (_, less) = pair(n, f, |b| {
            b.pop();
        });
        assert_eq!(less, Err(Reject::Length));
        // the builder refuses a body that is not the tag's, and a block the decoder would refuse
        let of = |edit: &dyn Fn(&mut NoteOutTax)| {
            let mut s = fixture(n, f, PQZH_POOL_TAX_ID_MDS);
            let Body::NoteOutTax(b) = &mut s.body else {
                panic!()
            };
            edit(b);
            s.encode().err()
        };
        assert_eq!(of(&|_| ()), None, "control");
        let tag = Some(Reject::OpTag);
        assert_eq!(of(&|b| drop(b.legs.pop())), tag);
        assert_eq!(of(&|b| b.u.clear()), tag);
        assert_eq!(of(&|b| b.legs.push(b.legs[0].clone())), tag);
        let flip = |b: &mut NoteOutTax| {
            b.legs[1].v_a = match b.legs[1].v_a {
                Some(_) => None,
                None => Some([0; 16]),
            }
        };
        assert_eq!(of(&flip), tag);
        assert_eq!(
            of(&|b| b.block.tax_rate_hi = TAX_PPM + 1),
            Some(Reject::TaxWord("taxRateHi"))
        );
        assert_eq!(
            of(&|b| b.block = tax_block(!fee)),
            Some(Reject::TaxWord("feePayee"))
        );
    }
}

// ---- ops 20 to 22, the payouts with the second auditor (spec 2026-12-27-second-auditor, SAU-0025 to SAU-0028)

const AUD2_IDS: [Word; 2] = [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2];
const TAX_AUD2_IDS: [Word; 2] = [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2];

/// every variant decodes to itself at its length, and C's key and copy are what its twin's statement does not have
#[test]
fn pool_aud2_roundtrip() {
    let mut count = 0;
    for (n, f) in aud2_variants() {
        for id in ids_of(n) {
            let s = fixture(n, f, id);
            let b = s.encode().expect("encodes");
            assert_eq!(b.len(), stmt_len(n, f), "{n:?} {f:?}");
            assert_eq!(layout(n, f).iter().map(|x| x.1).sum::<usize>(), b.len());
            assert_eq!(decode_pool(n.op(), &b), Ok(s), "{n:?} {f:?}");
        }
        count += 1;
    }
    // ops 20 and 21: 2 + 4 tags; op 22: the set's closed list
    let want = match (HAS_POOL, pqz_stmt::SET) {
        (false, _) => 0,
        (_, "n2048-kmax1024") => 13,
        (_, "n2304-kmax4096") => 11,
        _ => 12,
    };
    assert_eq!(count, want);
}

/// the decoder's rules on what is new, each beside its control ([`pair`]): C's key and copy canonical, the exact length, no id but
/// the op's own two
#[test]
fn pool_aud2_refuses() {
    for (n, f) in aud2_variants() {
        let v_c = if n.op() == OP_POOL_NOTE_OUT_TAX_AUD2 {
            "v_cN"
        } else {
            "v_c"
        };
        for field in ["pk_c", v_c] {
            let at = off(n, f, field) + 8;
            let (ok, bad) = pair(n, f, |b| put8(b, at, Q));
            assert!(ok.is_ok(), "control {n:?} {f:?}");
            assert_eq!(bad, Err(Reject::Coefficient), "{n:?} {f:?} {field} = q");
            let (_, below) = pair(n, f, |b| put8(b, at, Q - 1));
            assert!(below.is_ok(), "{n:?} {f:?} {field} = q - 1");
        }
        let (_, more) = pair(n, f, |b| b.push(0));
        assert_eq!(more, Err(Reject::Length), "{n:?} {f:?} one byte more");
        let (_, less) = pair(n, f, |b| {
            b.pop();
        });
        assert_eq!(less, Err(Reject::Length), "{n:?} {f:?} one byte less");
        let own = ids_of(n);
        let all = [pool_ids(), TAX_IDS, AUD2_IDS, TAX_AUD2_IDS].concat();
        for id in all.into_iter().chain([PQZH_ID, PQZL_ID]) {
            let (_, got) = pair(n, f, |b| b[32..64].copy_from_slice(&id));
            assert_eq!(got.is_ok(), own.contains(&id), "{n:?} {f:?}");
            assert!(got.is_ok() || got == Err(Reject::Id));
        }
    }
    // and the new ids serve no built op
    for &(n, f) in OP_TAGS.iter().filter(|_| HAS_POOL) {
        for id in [AUD2_IDS, TAX_AUD2_IDS].concat() {
            let (_, got) = pair(n, f, |b| b[32..64].copy_from_slice(&id));
            assert_eq!(got, Err(Reject::Id), "{n:?} {f:?}");
        }
    }
}
