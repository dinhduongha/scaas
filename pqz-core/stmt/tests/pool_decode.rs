// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool statements' builder and canonical decoder (core §7, PQP-0040, PQP-0052; pqz-pool L0 Task 6): a fixture per
//! `(name, flags)` round-trips at `stmt_len` bytes, and one negative per decoder rule (review P-6), each beside its
//! positive control. Offsets come from the generated layout (`pool::layout`). UNAUDITED.

use pqz_stmt::pool::{
    decode_pool, layout, op_tag, stmt_len, Amount, Body, Flags, Header, Link, NoteIn, NoteOut,
    Payout, PoolName, PoolStmt, Ragequit, Withdraw, WithdrawHidden, HAS_POOL, OP_TAGS,
    PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2,
};
use pqz_stmt::{Reject, Word, N, PQZH_ID, PQZL_ID, Q};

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
        PoolName::WithdrawHidden => Body::WithdrawHidden(WithdrawHidden {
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
        }),
        PoolName::NoteOut => Body::NoteOut(NoteOut {
            pi: g.a(),
            cw: g.a(),
            pk_r: g.v(N),
            pk_a: pk_a(g),
            u: g.v(N),
            v_r: g.a(),
            v_a: f.u.then(|| g.a()),
        }),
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
    };
    PoolStmt { header, body }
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
    let b = fixture(n, f, PQZH_POOL_ID_MDS)
        .encode()
        .expect("the fixture encodes");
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
