// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 17 (PQP-0112, PQP-0091; controller calls 11, 14, 15): `poolRecover` over the words of one read. The
//! histories are scripted here on `tests/support/pool_history.rs`: every leaf, commitment, nullifier, memo and record word is
//! computed from PQP-0011's table on the test side, `ρ` and the pads from the handle's derivations (feature `vectors`), the
//! passes' deliveries sealed by the product's payer. The hidden deposit with a step-1 credit is `pqz_pool_deposit.rs`'s, the
//! merged hidden payout, the proofs from a head and the creator's ragequit `pqz_pool_withdraw.rs`'s. UNAUDITED.
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
use pqz_ffi::pool::hash as ph;
use scaas_ua::facade::pqz_pool::{
    deposit_lines, Elem, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolDomain, PqzPoolLineEnd,
    PqzPoolModes, PqzPoolOwnDeposit, PqzPoolPages, PqzPoolPublicArgs, PqzPoolRecoverRead,
    PqzPoolSpend, PqzPoolSpendWords, PqzPoolToken, POOL_ENTRY_LEN, POOL_SCAN_MAX,
};
use scaas_ua::wallet::{Error, Expect, Wallet};

include!("support/pool_history.rs");

const OWNER: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const OWNER_UA: [u8; 32] = [0x51; 32];
const VARIANT: &str = "k4-precompile-mds-all-A0C0L0U1";
const V: u64 = 10_000_000_000_007;

fn wallet(words: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}

/// One read of a history: its words as the calls take them.
struct Read {
    token: PqzPoolToken,
    creator: bool,
    next_index: u64,
    deposit_count: u64,
    leaves: Vec<Elem>,
    deposits: Vec<(u64, PqzPoolDepositWords)>,
    deliveries: Vec<PqzPoolDeliveryWords>,
    own: Vec<PqzPoolOwnDeposit<'static>>,
    spends: Vec<PqzPoolSpendWords<'static>>,
}
impl Read {
    fn of(h: &History, creator: bool) -> Read {
        Read {
            token: h.token,
            creator,
            next_index: h.next_index,
            deposit_count: h.deposit_count,
            leaves: h.leaves.values().copied().collect(),
            deposits: h.deposits(),
            deliveries: h.deliveries.clone(),
            own: vec![],
            spends: vec![],
        }
    }
    /// The whole read: every leaf, record and spend, no entry.
    fn all(&self) -> PqzPoolRecoverRead<'_> {
        PqzPoolRecoverRead {
            token: &self.token,
            creator: self.creator,
            opening: false,
            reads_agreed: true,
            next_index: Some(self.next_index),
            deposit_count: Some(self.deposit_count),
            leaf_page: (0, &self.leaves),
            leaves: &[],
            deposits: &self.deposits,
            sinks: &[],
            own: &self.own,
            spends: &self.spends,
            deliveries: &self.deliveries,
            first_delivery: Some(0),
            delivery_count: Some(self.deliveries.len() as u64),
            carries: &[],
            entries: &[],
        }
    }
}

/// The product's own public deposit of `V`, landed on a replayed history: `(the wallet, the handle, the read, its leaf)`.
fn deposited() -> (Wallet, PqzPoolSpend, Read, u32) {
    let w = wallet(OWNER);
    let h = w.pqz_pool_spend(OWNER_UA).unwrap();
    let mut hist = History::entries(VARIANT);
    let t = hist.token;
    let domain = PqzPoolDomain {
        contract: t.token,
        chain_id: 22779,
        chain_uid: t.chain_uid,
    };
    let modes = PqzPoolModes {
        creator: false,
        named_asp: false,
        reads_agreed: true,
    };
    let a = PqzPoolPublicArgs {
        token: &t,
        domain: &domain,
        modes,
        denomination: V,
        payee: None,
        batch: "0",
        nonce: "1",
        valid_until_block: 900,
    };
    let e = Expect::PqzPoolPublicDeposit {
        token: t.token,
        chain_id: 22779,
        chain_uid: t.chain_uid,
        depositor: OWNER_UA,
        denomination: V,
        creator: false,
        payee: None,
        batch: "0".into(),
        nonce: "1".into(),
        valid_until_block: 900,
    };
    let l = deposit_lines(modes, false, false, false, None, None, None);
    let d = h
        .seal_and_sign_public_deposit(&a, &e, &l, None)
        .unwrap()
        .deposit;
    let (no, i) = hist.public_deposit(history_digest(&d["precommitment"]), V, false, None);
    let mut r = Read::of(&hist, false);
    r.own.push(PqzPoolOwnDeposit {
        deposit_no: no,
        salt: history_hex(&d["salt"]).try_into().unwrap(),
        denomination: V,
        credit: None,
        creator_memo: None,
    });
    (w, h, r, i)
}

/// PQP-0112's Change of 2026-12-22: a line with no spend returns its entry and its live nullifier; a later call goes on from the
/// entry alone, with no input of the root, and names the line by the entry and the label it holds.
#[test]
fn own_deposit_found_and_continued_from_its_entry_alone() {
    let (_w, h, r, i) = deposited();
    let a = h.pool_recover(&r.all()).unwrap();
    let l = &a.lines[0];
    assert_eq!((a.lines.len(), l.deposit_no), (1, r.own[0].deposit_no));
    assert_eq!((l.from, l.end), (None, PqzPoolLineEnd::Live));
    let n = l.notes[0];
    assert_eq!(
        (n.position, n.v, n.beta, n.passed),
        (Some(i), Some(V), false, false)
    );
    let kept = l.entry.as_ref().unwrap();
    assert_eq!(kept.entry.len(), POOL_ENTRY_LEN);
    let word = [(i, r.leaves[i as usize])];
    let entries = [&kept.entry[..]];
    let alone = PqzPoolRecoverRead {
        own: &[],
        deposits: &[],
        leaf_page: (0, &[]),
        leaves: &word,
        entries: &entries,
        ..r.all()
    };
    let b = h.pool_recover(&alone).unwrap();
    assert_eq!(b.lines[0].from, Some(kept.identity), "named by the entry");
    assert_eq!(b.lines[0].deposit_no, l.deposit_no);
    assert_eq!(
        (&b.lines[0].notes, b.lines[0].nullifier),
        (&l.notes, l.nullifier)
    );
    assert_eq!(b.lines[0].entry.as_ref(), Some(kept), "as it was");
    // root and entry handed together: one line, credited once
    let both = PqzPoolRecoverRead {
        entries: &entries,
        ..r.all()
    };
    assert_eq!(h.pool_recover(&both).unwrap().lines, b.lines, "one line");
    let f = h.full_view().unwrap();
    assert_eq!(f.pool_recover(&r.all()).unwrap().lines[0].notes, l.notes);
    assert_eq!(
        f.pool_recover(&alone).err(),
        Some(Error::Argument),
        "another tier's entry"
    );
}

/// The public checks, each `Argument` beside the whole input as the control.
#[test]
fn recover_refuses_bad_reads() {
    let (_w, h, r, i) = deposited();
    let good = r.all();
    let word = r.leaves[i as usize];
    let q = ph::constants(r.token.set, r.token.matrix).q;
    let mut over = word;
    over[7] = q;
    let short = (0, &r.leaves[..i as usize]);
    let (dup, page, bad, end) = (
        [(i, word), (i, word)],
        [(i, word)],
        [(i, over)],
        [(i + 1, word)],
    );
    let named = PqzPoolRecoverRead {
        leaf_page: short,
        leaves: &page,
        ..good
    };
    assert_eq!(
        h.pool_recover(&good).unwrap().lines[0].end,
        PqzPoolLineEnd::Live
    );
    assert_eq!(
        h.pool_recover(&named).unwrap().lines[0].end,
        PqzPoolLineEnd::Live
    );
    let own2 = [r.own[0], r.own[0]];
    let mut past = r.deposits.clone();
    let own = past.iter_mut().find(|d| d.0 == r.own[0].deposit_no);
    own.unwrap().1.leaf_index = u32::try_from(r.next_index).unwrap();
    let many = vec![r.deliveries.first().cloned().unwrap_or(gap_record(0)); POOL_SCAN_MAX + 1];
    let n = many.len() as u64;
    for (what, p) in [
        (
            "an index named twice",
            PqzPoolRecoverRead {
                leaves: &dup,
                own: &own2,
                ..named
            },
        ),
        (
            "an index the page covers",
            PqzPoolRecoverRead {
                leaves: &page,
                ..good
            },
        ),
        (
            "a word that is not canonical",
            PqzPoolRecoverRead {
                leaves: &bad,
                ..named
            },
        ),
        (
            "an index at the leaf count",
            PqzPoolRecoverRead {
                leaves: &end,
                ..good
            },
        ),
        (
            "more words than records handed",
            PqzPoolRecoverRead {
                leaves: &page,
                own: &[],
                ..named
            },
        ),
        (
            "an own deposit at the deposit count",
            PqzPoolRecoverRead {
                deposit_count: Some(r.own[0].deposit_no),
                ..good
            },
        ),
        (
            "an own deposit's leaf at the leaf count",
            PqzPoolRecoverRead {
                deposits: &past,
                ..good
            },
        ),
        (
            "no leaf count",
            PqzPoolRecoverRead {
                next_index: None,
                ..good
            },
        ),
        (
            "no deposit count",
            PqzPoolRecoverRead {
                deposit_count: None,
                ..good
            },
        ),
        (
            "reads not agreed",
            PqzPoolRecoverRead {
                reads_agreed: false,
                ..good
            },
        ),
        (
            "a deposit named twice",
            PqzPoolRecoverRead { own: &own2, ..good },
        ),
        (
            "no record of an own deposit",
            PqzPoolRecoverRead {
                deposits: &[],
                ..good
            },
        ),
        (
            "one delivery over the bound",
            PqzPoolRecoverRead {
                deliveries: &many,
                delivery_count: Some(n),
                ..good
            },
        ),
        (
            "records past the delivery count",
            PqzPoolRecoverRead {
                deliveries: &many[..2],
                delivery_count: Some(1),
                ..good
            },
        ),
    ] {
        assert_eq!(h.pool_recover(&p).err(), Some(Error::Argument), "{what}");
    }
    let bounded = PqzPoolRecoverRead {
        deliveries: &many[1..],
        delivery_count: Some(n - 1),
        ..good
    };
    assert!(h.pool_recover(&bounded).is_ok(), "control: at the bound");
    let opening = PqzPoolRecoverRead {
        opening: true,
        ..good
    };
    assert_eq!(
        h.pool_recover(&opening).unwrap().lines[0].notes,
        h.pool_recover(&good).unwrap().lines[0].notes,
        "an own public deposit on a token with openings"
    );
}

/// A hidden deposit's delivery record: it carries no leaf. Its bytes are never opened here.
fn gap_record(no: u64) -> PqzPoolDeliveryWords {
    PqzPoolDeliveryWords {
        leaf_index: HISTORY_PENDING,
        deposit_no: no,
        kem_scheme: 1,
        kem_ct: vec![0; 1600],
        sealed_note: vec![0; 133],
        creator_memo: vec![0; 81],
    }
}

// ------------------------------------------------------------------ scripted lines

#[cfg(feature = "vectors")]
mod lines {
    use super::*;
    use scaas_ua::facade::pqz_pool::{
        Line, MemoId, Out, PqzPoolCarry, PqzPoolFull, PqzPoolIdentity, PqzPoolIssueRead,
        PqzPoolLineNote, PqzPoolNote, PqzPoolRecovered, PqzPoolRecoveredLine, PqzPoolRequest,
        PqzPoolRequestOrigin, PqzPoolWaits, Spent, POOL_ENTRY_HEAD, POOL_ENTRY_HEAD_UNKNOWN,
    };
    use scaas_ua::wallet::Result;
    use PqzPoolLineEnd::{Dropped, Live, Outgoing, Pending, Ragequit, Waiting};

    const PAYEE: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    const PAYEE_UA: [u8; 32] = [0x52; 32];

    /// A note as its owner holds it.
    #[derive(Clone, Copy)]
    struct N {
        no: u32,
        at: u32,
        v: u64,
        beta: bool,
        a: Elem,
        rho: Elem,
    }
    /// What a spend's change is.
    #[derive(Clone, Copy, PartialEq)]
    enum Change {
        Kept,
        /// to the payee, its delivery appended
        Passed,
        /// to the payee, the empty delivery
        PassedBare,
    }
    #[derive(Clone, Copy, PartialEq)]
    enum How {
        Public,
        StepA,
    }

    struct Sim {
        _w: (Wallet, Wallet),
        me: PqzPoolSpend,
        payee: PqzPoolSpend,
        full: PqzPoolFull,
        hist: History,
        creator: bool,
        own: Vec<PqzPoolOwnDeposit<'static>>,
        spends: Vec<PqzPoolSpendWords<'static>>,
        salts: u8,
    }

    fn el(h: &PqzPoolSpend, t: &PqzPoolToken, l: Line) -> Elem {
        match h.vectors_derive(t.set, &l).unwrap() {
            Out::W(w) => w,
            Out::Bytes(_) => panic!("an element"),
        }
    }

    fn sim(creator: bool) -> Sim {
        let (a, b) = (wallet(OWNER), wallet(PAYEE));
        let me = a.pqz_pool_spend(OWNER_UA).unwrap();
        Sim {
            full: me.full_view().unwrap(),
            me,
            payee: b.pqz_pool_spend(PAYEE_UA).unwrap(),
            _w: (a, b),
            hist: History::empty(History::entries(VARIANT).token),
            creator,
            own: vec![],
            spends: vec![],
            salts: 0,
        }
    }

    impl Sim {
        fn t(&self) -> PqzPoolToken {
            self.hist.token
        }
        fn salt(&mut self) -> [u8; 16] {
            self.salts += 1;
            [self.salts; 16]
        }
        fn read(&self) -> Read {
            let mut r = Read::of(&self.hist, self.creator);
            r.own.clone_from(&self.own);
            r.spends.clone_from(&self.spends);
            r
        }
        fn rho(&self, salt: [u8; 16]) -> Elem {
            let t = self.t();
            let l = Line::Rho {
                chain_uid: t.chain_uid,
                token: t.token,
                salt,
            };
            el(&self.me, &t, l)
        }
        /// This UA's public deposit for itself.
        fn public(&mut self, v: u64) -> N {
            let salt = self.salt();
            let (t, rho) = (self.t(), self.rho(salt));
            let a = self.me.address(t.set, t.matrix, 0, 0).unwrap();
            let p = self.hist.hash().pre(&a, &rho);
            let (no, at) = self.hist.public_deposit(p, v, false, None);
            self.own.push(PqzPoolOwnDeposit {
                deposit_no: no,
                salt,
                denomination: v,
                credit: None,
                creator_memo: None,
            });
            let no = no as u32;
            N {
                no,
                at,
                v,
                beta: false,
                a,
                rho,
            }
        }
        /// This UA's hidden deposit for itself, completed; its amount in no word of the read.
        fn hidden(&mut self, v: u64) -> N {
            let salt = self.salt();
            let (t, rho, h) = (self.t(), self.rho(salt), self.hist.hash());
            let a = self.me.address(t.set, t.matrix, 0, 0).unwrap();
            let p = h.pre(&a, &rho);
            let no = self.hist.deposit_count as u32;
            let at = self.hist.push_leaf(h.leaf(v, false, no, &p));
            self.hist.deposit(h.commit(&p, false), at, 1);
            self.own.push(PqzPoolOwnDeposit {
                deposit_no: no.into(),
                salt,
                denomination: 0,
                credit: None,
                creator_memo: None,
            });
            N {
                no,
                at,
                v,
                beta: false,
                a,
                rho,
            }
        }
        /// Another's leaf: an insert this UA has no part in.
        fn other_leaf(&mut self) -> u32 {
            self.hist.push_leaf([3; 8])
        }
        fn nf(&self, by: &PqzPoolSpend, n: &N) -> Elem {
            let h = self.hist.hash();
            if self.creator {
                h.sponge(2, &[n.at.into()], &n.rho)
            } else {
                h.two(10, &[n.at.into()], &n.rho, &el(by, &self.t(), Line::Nk))
            }
        }
        fn request(&self) -> PqzPoolRequest {
            let read = PqzPoolIssueRead {
                kem_pk_hash: self.payee.payment_kem_key(1).unwrap().kem_pk_hash(),
                record: None,
                reads_agreed: true,
            };
            let f = self
                .payee
                .issue_request(&self.t(), 1, 5, &read, None)
                .unwrap();
            PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap()
        }
        /// `by` (the owner of `n`) spends it, `w` to anyone at a fee of 11: the change lands, its record with it.
        fn spend(&mut self, by: &PqzPoolSpend, n: &N, w: u64, how: How, change: Change) -> N {
            let salt = self.salt();
            self.spend_with(by, n, w, how, change, salt, None)
        }
        #[allow(clippy::too_many_arguments)]
        fn spend_with(
            &mut self,
            by: &PqzPoolSpend,
            n: &N,
            w: u64,
            how: How,
            change: Change,
            salt: [u8; 16],
            memo_of: Option<MemoId>,
        ) -> N {
            let (t, h, nf) = (self.t(), self.hist.hash(), self.nf(by, n));
            let id = Spent {
                chain_uid: t.chain_uid,
                token: t.token,
                nf,
                salt,
            };
            let words = [
                u64::from_be_bytes(salt[..8].try_into().unwrap()),
                u64::from_be_bytes(salt[8..].try_into().unwrap()),
            ];
            let fee_b = if how == How::StepA { 3 } else { 0 };
            let v = n.v - w - 11 - fee_b;
            let passed = change != Change::Kept;
            let beta = n.beta || passed;
            assert!(!passed || (self.creator && !n.beta));
            let rho = match (n.beta, passed) {
                (true, _) => h.sponge(8, &[], &n.rho),
                (_, true) => h.sponge(8, &words, &n.rho),
                _ => el(by, &t, Line::RhoChange(id.clone())),
            };
            let q = self.request();
            let a = if passed {
                self.payee.address(t.set, t.matrix, 1, 5).unwrap()
            } else {
                n.a
            };
            let leaf = h.leaf(v, beta, n.no, &h.pre(&a, &rho));
            let at = if change == Change::Passed {
                let note = PqzPoolNote {
                    v,
                    beta: true,
                    rho,
                    deposit_no: n.no.into(),
                    seed_leg: [0; 32],
                };
                let memo = memo_of.unwrap_or(MemoId::Passed { nf, salt });
                let d = by.vectors_seal_os(&q, &t, &note, &leaf, &memo).unwrap();
                self.hist
                    .change(leaf, (d.kem_ct, d.sealed_note, d.creator_memo))
            } else {
                self.hist.push_leaf(leaf)
            };
            let pad = h.two(9, &words, &rho, &nf);
            let low = |x: u64| x & 0xFFFF_FFFF;
            let hide = |i: usize, x: u64| (x + pad[i]) % h.q();
            let rho_w = el(by, &t, Line::RhoW(id.clone()));
            let Out::Bytes(w_pad) = by.vectors_derive(t.set, &Line::WMemoPad(id)).unwrap() else {
                panic!("bytes")
            };
            let a_step = how == How::StepA;
            self.spends.push(PqzPoolSpendWords {
                key: key_of(&nf),
                kind: if a_step { 3 } else { 1 },
                change_index: at,
                w: if a_step { 0 } else { w },
                fee: 11,
                fee_b,
                fee_l: 0,
                salt,
                v_memo: if self.creator {
                    [hide(0, low(v)), hide(1, v >> 32)]
                } else {
                    [0; 2]
                },
                cw: if a_step {
                    h.sponge(4, &[], &[&[low(w), w >> 32], &rho_w[..]].concat())
                } else {
                    [0; 8]
                },
                w_memo: if a_step {
                    core::array::from_fn(|i| w.to_be_bytes()[i] ^ w_pad[i])
                } else {
                    [0; 8]
                },
                hidden: false,
                paid: None,
            });
            N {
                no: n.no,
                at,
                v,
                beta,
                a,
                rho,
            }
        }
        fn mine(&mut self, n: &N, w: u64, how: How, change: Change) -> N {
            let kept = wallet(OWNER);
            let me = kept.pqz_pool_spend(OWNER_UA).unwrap();
            self.spend(&me, n, w, how, change)
        }
        fn theirs(&mut self, n: &N, w: u64) -> N {
            let kept = wallet(PAYEE);
            let p = kept.pqz_pool_spend(PAYEE_UA).unwrap();
            self.spend(&p, n, w, How::StepA, Change::Kept)
        }
        fn ragequit(&mut self, n: &N) {
            let nf = self.nf(&self.me, n);
            self.spends.push(PqzPoolSpendWords {
                key: key_of(&nf),
                kind: 2,
                change_index: 0,
                w: 0,
                fee: 0,
                ..BARE
            });
        }
    }
    const BARE: PqzPoolSpendWords<'static> = PqzPoolSpendWords {
        key: [0; 32],
        kind: 2,
        change_index: 0,
        w: 0,
        fee: 0,
        fee_b: 0,
        fee_l: 0,
        salt: [0; 16],
        v_memo: [0; 2],
        cw: [0; 8],
        w_memo: [0; 8],
        hidden: false,
        paid: None,
    };
    fn key_of(nf: &Elem) -> [u8; 32] {
        let b: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
        scaas_ua::keccak256(&b)
    }

    type Call<'a> = &'a dyn Fn(&PqzPoolRecoverRead) -> Result<PqzPoolRecovered>;

    fn values(l: &PqzPoolRecoveredLine) -> Vec<Option<u64>> {
        l.notes.iter().map(|n| n.v).collect()
    }
    fn spent(l: &PqzPoolRecoveredLine) -> Vec<(Option<u64>, bool)> {
        let s = l.notes.iter().filter_map(|n| n.spent);
        s.map(|s| (s.w, s.w_verified)).collect()
    }
    fn entry(l: &PqzPoolRecoveredLine) -> String {
        l.entry.as_ref().expect("an entry").entry.clone()
    }

    /// The line of `r`'s first own deposit over runs of one spend each, every run given the head the run before returned and the
    /// words at its two positions, none of the line's earlier ones; `pages`: with the whole delivery log. Its notes joined.
    fn in_runs(f: Call, r: &Read, pages: bool) -> (Vec<PqzPoolLineNote>, PqzPoolRecoveredLine) {
        let first = PqzPoolRecoverRead {
            spends: &[],
            ..r.all()
        };
        let mut last = f(&first).unwrap().lines.remove(0);
        let mut notes = last.notes.clone();
        for s in &r.spends {
            let (e, at) = (entry(&last), notes.last().unwrap().position.unwrap());
            let word = |i: u32| (i, r.leaves[i as usize]);
            let (words, one) = ([word(at), word(s.change_index)], [*s]);
            let p = PqzPoolRecoverRead {
                own: &[],
                leaf_page: (0, &[]),
                leaves: &words,
                spends: &one,
                entries: &[&e[..]],
                deliveries: if pages { &r.deliveries } else { &[] },
                first_delivery: pages.then_some(0),
                delivery_count: pages.then_some(r.deliveries.len() as u64),
                ..r.all()
            };
            let a = f(&p).unwrap();
            assert_eq!((a.lines.len(), a.unmatched.len()), (1, 0));
            last = a.lines[0].clone();
            assert_eq!(entry(&last).len(), POOL_ENTRY_LEN, "one length");
            notes.pop();
            notes.extend(&last.notes);
        }
        (notes, last)
    }

    #[test]
    fn recover_one_history_on_spend_handle() {
        let mut s = sim(false);
        let a = s.public(V);
        s.other_leaf();
        let b = s.mine(&a, 100, How::Public, Change::Kept);
        let c = s.mine(&b, 2_000, How::StepA, Change::Kept);
        let exit = s.public(70);
        s.ragequit(&exit);
        let r = s.read();
        let got = s.me.pool_recover(&r.all()).unwrap();
        assert_eq!(got.lines.len(), 2);
        let l = &got.lines[0];
        assert_eq!(values(l), [Some(V), Some(b.v), Some(c.v)]);
        assert_eq!(spent(l), [(Some(100), true), (Some(2_000), true)]);
        assert_eq!((l.end, l.notes[2].position), (Live, Some(c.at)));
        assert_eq!(l.nullifier, Some(s.nf(&s.me, &c)), "the live note's");
        let l = &got.lines[1];
        assert_eq!((l.end, l.nullifier), (Ragequit, None));
        assert!(l.entry.is_none(), "an ended line has no entry");
        // the full handle reads the same: a step A's w held by the change leaf
        let full = s.full.pool_recover(&r.all()).unwrap();
        for (x, y) in full.lines.iter().zip(&got.lines) {
            assert_eq!(
                (&x.notes, x.end, x.nullifier),
                (&y.notes, y.end, y.nullifier)
            );
        }
        assert_eq!(
            format!("{got:?}").matches(&V.to_string()).count(),
            0,
            "Debug prints no amount"
        );
    }

    /// A zero change does not end a line (PQP-0091).
    #[test]
    fn zero_change_goes_on() {
        let mut s = sim(false);
        let a = s.public(100);
        let b = s.mine(&a, 89, How::Public, Change::Kept);
        let r = s.read();
        let l = &s.me.pool_recover(&r.all()).unwrap().lines[0];
        assert_eq!((b.v, values(l), l.end), (0, vec![Some(100), Some(0)], Live));
    }

    #[test]
    fn change_leaf_mismatch_drops_line() {
        let mut s = sim(false);
        let a = s.public(V);
        let b = s.mine(&a, 100, How::Public, Change::Kept);
        let mut r = s.read();
        assert_eq!(
            s.me.pool_recover(&r.all()).unwrap().lines[0].end,
            Live,
            "control"
        );
        r.leaves[b.at as usize][0] ^= 1;
        let l = s.me.pool_recover(&r.all()).unwrap().lines.remove(0);
        assert_eq!(l.end, Dropped, "another change leaf");
        assert!(l.entry.is_none() && l.nullifier.is_none(), "nothing kept");
        // its root: another commitment, another leaf
        for leaf in [true, false] {
            let mut r = s.read();
            if leaf {
                r.leaves[a.at as usize][0] ^= 1;
            } else {
                r.deposits[0].1.commitment[0] ^= 1;
            }
            let l = s.me.pool_recover(&r.all()).unwrap().lines.remove(0);
            assert_eq!((l.end, l.notes.len()), (Dropped, 0), "leaf {leaf}");
        }
    }

    #[test]
    fn wmemo_checked_against_cw() {
        let mut s = sim(false);
        let a = s.public(V);
        s.mine(&a, 2_000, How::StepA, Change::Kept);
        let mut r = s.read();
        let good = s.me.pool_recover(&r.all()).unwrap();
        assert_eq!(spent(&good.lines[0]), [(Some(2_000), true)], "control");
        r.spends[0].cw[0] ^= 1;
        let l = s.me.pool_recover(&r.all()).unwrap().lines.remove(0);
        assert_eq!(l.end, Dropped, "another cw");
        assert_eq!(spent(&l), [(None, false)], "no amount of it");
    }

    #[test]
    fn restored_payee_finds_7_of_10_after_3() {
        let mut s = sim(false);
        let (t, q) = (s.t(), s.request());
        let rho = [21; 8];
        let a = s.payee.address(t.set, t.matrix, 1, 5).unwrap();
        let p = s.hist.hash().pre(&a, &rho);
        let note = PqzPoolNote {
            v: 1_000,
            beta: false,
            rho,
            deposit_no: u64::MAX,
            seed_leg: [0; 32],
        };
        let d =
            s.me.vectors_seal_os(&q, &t, &note, &p, &MemoId::Deposit([9; 16]))
                .unwrap();
        let (no, at) = s.hist.public_deposit(
            p,
            1_000,
            false,
            Some((d.kem_ct, d.sealed_note, d.creator_memo)),
        );
        let n = N {
            no: no as u32,
            at,
            v: 1_000,
            beta: false,
            a,
            rho,
        };
        let kept = wallet(PAYEE);
        let payee = kept.pqz_pool_spend(PAYEE_UA).unwrap();
        s.spend(&payee, &n, 289, How::Public, Change::Kept);
        let r = s.read();
        // the restored payee: its scan's entry, then its line
        let (l, d) = (s.hist.leaves(), s.hist.deposits());
        let v = [(1, payee.payment_kem_key(1).unwrap().kem_pk_hash())];
        let scan = payee
            .pool_scan(&s.hist.pages(&l, &d, &v, &[], false))
            .unwrap();
        let e = [&scan.kept[0].entry[..]];
        let p = PqzPoolRecoverRead {
            entries: &e,
            ..r.all()
        };
        let got = payee.pool_recover(&p).unwrap();
        let l = &got.lines[0];
        assert_eq!((l.from, l.end), (Some(PqzPoolIdentity::Deposit(no)), Live));
        assert_eq!(values(l), [Some(1_000), Some(700)]);
        assert_eq!(
            (l.notes[1].k, l.notes[1].kem_version, l.notes[1].passed),
            (5, 1, false)
        );
        // the depositor: outgoing by its public identity, no owner, not followed
        let mut r = s.read();
        let memo: &'static [u8] = s.hist.deliveries[0].creator_memo.clone().leak();
        r.own = vec![PqzPoolOwnDeposit {
            deposit_no: no,
            salt: [9; 16],
            denomination: 1_000,
            credit: None,
            creator_memo: Some(memo),
        }];
        // its ρ is not the salt's here: the commitment does not rebuild
        assert_eq!(s.me.pool_recover(&r.all()).unwrap().lines[0].end, Dropped);
    }

    /// A deposit for another owner: outgoing under `LINEAGE`, followed by its creator under `CREATOR` through the payee's
    /// spends by `vMemo` alone.
    #[test]
    fn deposit_for_another_owner() {
        for creator in [false, true] {
            let mut s = sim(creator);
            let (t, q, salt) = (s.t(), s.request(), s.salt());
            let rho = s.rho(salt);
            let a = s.payee.address(t.set, t.matrix, 1, 5).unwrap();
            let p = s.hist.hash().pre(&a, &rho);
            let note = PqzPoolNote {
                v: V,
                beta: creator,
                rho,
                deposit_no: u64::MAX,
                seed_leg: [0; 32],
            };
            let d =
                s.me.vectors_seal_os(&q, &t, &note, &p, &MemoId::Deposit(salt))
                    .unwrap();
            let memo: &'static [u8] = d.creator_memo.clone().leak();
            let (no, at) = s.hist.public_deposit(
                p,
                V,
                creator,
                Some((d.kem_ct, d.sealed_note, d.creator_memo)),
            );
            s.own.push(PqzPoolOwnDeposit {
                deposit_no: no,
                salt,
                denomination: V,
                credit: None,
                creator_memo: Some(memo),
            });
            let n = N {
                no: no as u32,
                at,
                v: V,
                beta: creator,
                a,
                rho,
            };
            let m = s.theirs(&n, 5_000);
            let r = s.read();
            let l = s.me.pool_recover(&r.all()).unwrap().lines.remove(0);
            assert!(l.notes.iter().all(|n| n.passed), "another owner's");
            assert_eq!((l.notes[0].v, l.notes[0].position), (Some(V), Some(at)));
            if creator {
                assert_eq!((values(&l)[1], l.end), (Some(m.v), Live));
                assert_eq!(
                    spent(&l),
                    [(None, false)],
                    "the payee's hidden w is not the creator's"
                );
            } else {
                assert_eq!((l.end, l.notes.len()), (Outgoing, 1));
                assert!(l.nullifier.is_none() && l.entry.is_none());
            }
        }
    }

    /// The payee's merged hidden spend of a note passed to it holds up no line of the creator's: its amount is not the creator's to
    /// read, so its payout words are not waited for.
    #[test]
    fn another_owners_hidden_payout_not_waited_for() {
        let mut s = sim(true);
        let a = s.public(V);
        let b = s.mine(&a, 100, How::Public, Change::Passed);
        let c = s.theirs(&b, 30);
        let x = s.spends.last_mut().unwrap();
        (x.kind, x.w, x.hidden) = (1, 0, true);
        let r = s.read();
        for l in [
            s.me.pool_recover(&r.all()).unwrap(),
            s.full.pool_recover(&r.all()).unwrap(),
        ] {
            let l = &l.lines[0];
            assert_eq!(l.end, Live, "goes on");
            assert_eq!(values(l), [Some(V), Some(b.v), Some(c.v)]);
            assert_eq!(spent(l), [(Some(100), true), (None, false)]);
        }
    }

    /// A kept line and a passed one, each of more spends than several runs: every run from the head before it equals the whole run.
    #[test]
    fn line_longer_than_several_runs() {
        for passed in [false, true] {
            let mut s = sim(passed);
            let mut n = s.public(V);
            n = s.mine(&n, 1, How::StepA, Change::Kept);
            if passed {
                n = s.mine(&n, 2, How::Public, Change::Passed);
                for w in 3..7 {
                    n = s.theirs(&n, w);
                }
            } else {
                for w in 2..7 {
                    n = s.mine(&n, w, How::StepA, Change::Kept);
                }
            }
            let r = s.read();
            let whole = s.me.pool_recover(&r.all()).unwrap().lines.remove(0);
            assert_eq!((whole.notes.len(), whole.end), (7, Live));
            assert_eq!(whole.notes[6].v, Some(n.v));
            assert_eq!(whole.notes[6].passed, passed);
            for f in [
                &(|p: &PqzPoolRecoverRead| s.me.pool_recover(p)) as Call,
                &|p: &PqzPoolRecoverRead| s.full.pool_recover(p),
            ] {
                let (notes, last) = in_runs(f, &r, passed);
                assert_eq!(notes, whole.notes, "passed {passed}: equal to one run");
                assert_eq!((last.nullifier, last.end), (whole.nullifier, whole.end));
            }
        }
    }

    #[test]
    fn head_unmatched_after_a_changed_earlier_transition() {
        let mut s = sim(false);
        let a = s.public(V);
        let b = s.mine(&a, 100, How::Public, Change::Kept);
        let r = s.read();
        let head = entry(&s.me.pool_recover(&r.all()).unwrap().lines[0]);
        let e = [&head[..]];
        let with = |r: &Read| {
            s.me.pool_recover(&PqzPoolRecoverRead {
                entries: &e,
                ..r.all()
            })
        };
        let id = PqzPoolIdentity::Leaf(b.at);
        assert_eq!(with(&r).unwrap().lines[0].from, Some(id), "control");
        // the spend replaced on the canonical branch by another of the same note
        let mut s2 = sim(false);
        let a2 = s2.public(V);
        s2.salts = 9;
        let b2 = s2.mine(&a2, 200, How::Public, Change::Kept);
        let got = with(&s2.read()).unwrap();
        assert_eq!(got.unmatched, [id]);
        assert_eq!(got.lines[0].from, None, "again from its root");
        assert_eq!(values(&got.lines[0]), [Some(V), Some(b2.v)]);
        // no root handed: named unmatched, no line made of it
        let r2 = s2.read();
        let p = PqzPoolRecoverRead {
            entries: &e,
            own: &[],
            ..r2.all()
        };
        let got = s.me.pool_recover(&p).unwrap();
        assert_eq!((got.lines.len(), got.unmatched), (0, vec![id]));
        // its word withheld: not advanced, not unmatched, returned as it was
        let p = PqzPoolRecoverRead {
            entries: &e,
            leaf_page: (0, &r.leaves[..b.at as usize]),
            ..r.all()
        };
        let got = s.me.pool_recover(&p).unwrap();
        let on = Waiting {
            position: b.at,
            on: PqzPoolWaits::Leaf,
        };
        assert_eq!((got.lines[0].end, got.unmatched.len()), (on, 0));
        assert_eq!(entry(&got.lines[0]), head);
    }

    /// X5-3: the spend that made the head's change is gone from the canonical branch; both kinds of head.
    #[test]
    fn head_past_the_tree_end_unmatched() {
        for hidden in [false, true] {
            let mut s = sim(false);
            let a = if hidden { s.hidden(V) } else { s.public(V) };
            let b = s.mine(&a, 100, How::Public, Change::Kept);
            let r = s.read();
            let head = entry(&s.full.pool_recover(&r.all()).unwrap().lines[0]);
            let e = [&head[..]];
            let mut cut = Read::of(&s.hist.without_last_insert(), false);
            cut.own.clone_from(&s.own);
            let p = PqzPoolRecoverRead {
                entries: &e,
                ..cut.all()
            };
            let got = s.full.pool_recover(&p).unwrap();
            assert_eq!(
                got.unmatched,
                [PqzPoolIdentity::Leaf(b.at)],
                "hidden {hidden}"
            );
            let whole = s.full.pool_recover(&cut.all()).unwrap();
            assert_eq!(got.lines[0].notes, whole.lines[0].notes);
            assert_eq!((got.lines[0].from, got.lines[0].end), (None, Live));
        }
    }

    /// R2-2, X5-2: a full handle's own hidden deposit, its value in no answer and no entry; followed spend after spend.
    #[test]
    fn unknown_value_line_three_spends_in_three_runs() {
        let mut s = sim(false);
        let a = s.hidden(V);
        let b = s.mine(&a, 100, How::Public, Change::Kept);
        let c = s.mine(&b, 2_000, How::StepA, Change::Kept);
        let d = s.mine(&c, 30, How::Public, Change::Kept);
        let r = s.read();
        let whole = s.full.pool_recover(&r.all()).unwrap().lines.remove(0);
        assert_eq!(values(&whole), [None; 4], "no value claimed");
        assert_eq!(
            spent(&whole),
            [(Some(100), true), (Some(2_000), false), (Some(30), true)],
            "a step A's w unverified"
        );
        let (notes, last) = in_runs(&|p| s.full.pool_recover(p), &r, false);
        assert_eq!(
            (notes, last.nullifier),
            (whole.notes.clone(), whole.nullifier)
        );
        assert_eq!(whole.nullifier, Some(s.nf(&s.me, &d)));
        // the entry's fields: the root's identity, the position, the leaf word, ρ′; the rest zero
        let kept = last.entry.unwrap();
        assert_eq!(kept.mark, POOL_ENTRY_HEAD_UNKNOWN);
        let f = s.full.vectors_entry_fields(&s.t(), &kept.entry).unwrap();
        assert_eq!((f.deposit_no, f.leaf_index), (d.no.into(), d.at));
        assert_eq!((f.word, f.rho), (r.leaves[d.at as usize], d.rho));
        assert_eq!(
            (f.v, f.beta, f.other, f.version, f.k),
            (0, false, false, 0, 0)
        );
        assert_eq!(f.seed_leg, [0; 32]);
        // another leaf word at its position: unmatched
        let mut r2 = s.read();
        r2.leaves[d.at as usize][0] ^= 1;
        let e = [&kept.entry[..]];
        let p = PqzPoolRecoverRead {
            entries: &e,
            own: &[],
            ..r2.all()
        };
        let got = s.full.pool_recover(&p).unwrap();
        assert_eq!((got.lines.len(), got.unmatched.len()), (0, 1));
        // a scan never shows it as a note
        let (l, d) = (s.hist.leaves(), s.hist.deposits());
        let scan = s
            .full
            .pool_scan(&s.hist.pages(&l, &d, &[], &e, false))
            .unwrap();
        assert!(scan.notes.is_empty() && scan.unmatched.is_empty());
    }

    /// Controller call 14: under `CREATOR` the memo gives the change's value: ordinary heads, on a kept and on a passed line.
    #[test]
    fn unknown_value_line_under_creator() {
        for (first, second) in [(false, false), (true, false), (false, true)] {
            let to = |p| if p { Change::Passed } else { Change::Kept };
            let mut s = sim(true);
            let a = s.hidden(V);
            let b = s.mine(&a, 2_000, How::StepA, to(first));
            let c = if first {
                s.theirs(&b, 30)
            } else {
                s.mine(&b, 30, How::StepA, to(second))
            };
            let d = if first || second {
                s.theirs(&c, 4)
            } else {
                s.mine(&c, 4, How::Public, to(false))
            };
            let r = s.read();
            let whole = s.full.pool_recover(&r.all()).unwrap().lines.remove(0);
            assert_eq!(
                values(&whole),
                [None, Some(b.v), Some(c.v), Some(d.v)],
                "{first} {second}"
            );
            assert_eq!(
                spent(&whole)[0],
                (Some(2_000), false),
                "the first w unverified"
            );
            assert_eq!(whole.entry.as_ref().unwrap().mark, POOL_ENTRY_HEAD);
            let (notes, last) = in_runs(&|p| s.full.pool_recover(p), &r, first || second);
            assert_eq!((notes, last.nullifier), (whole.notes, whole.nullifier));
            // at its root: an entry of no value, held to the deposit's record
            let p = PqzPoolRecoverRead {
                spends: &[],
                ..r.all()
            };
            let l = s.full.pool_recover(&p).unwrap().lines.remove(0);
            let k = l.entry.expect("an entry at the root");
            assert_eq!((l.end, k.mark), (Live, POOL_ENTRY_HEAD_UNKNOWN));
            assert_eq!(k.identity, PqzPoolIdentity::Deposit(a.no.into()));
            let f = s.full.vectors_entry_fields(&s.t(), &k.entry).unwrap();
            assert_eq!((f.v, f.leaf_index, f.rho), (0, a.at, a.rho));
            let mut other = s.read();
            other.deposits[0].1.commitment[0] ^= 1;
            let e = [&k.entry[..]];
            let p = PqzPoolRecoverRead {
                entries: &e,
                own: &[],
                ..other.all()
            };
            let got = s.full.pool_recover(&p).unwrap();
            assert_eq!((got.lines.len(), got.unmatched), (0, vec![k.identity]));
        }
    }

    /// The passes of X6-1's rows: a note of known or unknown value, its change passed by the spend `r.spends[0]` at position
    /// `at` with its delivery record or none, `under` and `over` inserts of others' withdraws with deliveries around it.
    struct Pass {
        s: Sim,
        r: Read,
        at: u32,
        v: u64,
    }
    fn pass(hidden: bool, change: Change, under: bool, over: bool) -> Pass {
        let mut s = sim(true);
        let a = if hidden { s.hidden(V) } else { s.public(V) };
        let other = |s: &mut Sim| {
            let g = gap_record(0);
            s.hist
                .change([4; 8], (g.kem_ct, g.sealed_note, g.creator_memo));
        };
        if under {
            other(&mut s);
        }
        let b = s.mine(&a, 100, How::Public, change);
        if over {
            other(&mut s);
        }
        let r = s.read();
        Pass {
            r,
            s,
            at: b.at,
            v: b.v,
        }
    }
    impl Pass {
        fn run(&self, p: &PqzPoolRecoverRead) -> PqzPoolRecovered {
            self.s.full.pool_recover(p).unwrap()
        }
    }

    #[test]
    fn passed_change_owner_from_the_delivery_pages() {
        for hidden in [true, false] {
            let x = pass(hidden, Change::Passed, true, true);
            let on = Waiting {
                position: x.at,
                on: PqzPoolWaits::Deliveries,
            };
            // the head of the line at its root, of an unknown value too (L2-2)
            let start = PqzPoolRecoverRead {
                spends: &[],
                ..x.r.all()
            };
            let head = x.run(&start).lines[0].entry.clone();
            assert!(head.is_some(), "hidden {hidden}");
            let e: Vec<&str> = head.iter().map(|k| &k.entry[..]).collect();
            let good = PqzPoolRecoverRead {
                entries: &e,
                ..x.r.all()
            };
            let l = x.run(&good).lines.remove(0);
            assert_eq!(
                (l.end, l.notes[1].v, l.notes[1].passed),
                (Live, Some(x.v), true)
            );
            let k = l.entry.unwrap();
            assert_eq!(k.mark, POOL_ENTRY_HEAD);
            let f = x.s.full.vectors_entry_fields(&x.s.t(), &k.entry).unwrap();
            let t = x.s.t();
            let a2 = x.s.payee.address(t.set, t.matrix, 1, 5).unwrap();
            assert_eq!(
                (f.other, f.word, f.beta),
                (true, a2, true),
                "the memo's owner"
            );
            // each part of the delivery input withheld by itself: the head as it was, waiting
            for (what, p) in [
                (
                    "the records",
                    PqzPoolRecoverRead {
                        deliveries: &[],
                        ..good
                    },
                ),
                (
                    "the first ordinal",
                    PqzPoolRecoverRead {
                        first_delivery: None,
                        ..good
                    },
                ),
                (
                    "the count",
                    PqzPoolRecoverRead {
                        delivery_count: None,
                        ..good
                    },
                ),
                (
                    "a run short of it",
                    PqzPoolRecoverRead {
                        deliveries: &x.r.deliveries[..1],
                        ..good
                    },
                ),
            ] {
                let l = x.run(&p).lines.remove(0);
                assert_eq!(l.end, on, "{what}: waiting, not dropped");
                assert_eq!(l.entry, head, "{what}: the head as it was");
                assert_eq!((l.notes.len(), l.notes[0].spent), (1, None), "{what}");
            }
            // a kept change needs no page
            let y = pass(hidden, Change::Kept, false, false);
            let p = PqzPoolRecoverRead {
                first_delivery: None,
                delivery_count: None,
                ..y.r.all()
            };
            assert_eq!(y.run(&p).lines[0].end, Live, "a kept change settles alone");
        }
    }

    /// A pass whose delivery is not there or not this pass's: the line dropped exactly where the log is closed on both sides.
    #[test]
    fn passed_change_without_its_delivery() {
        let on = |x: &Pass| Waiting {
            position: x.at,
            on: PqzPoolWaits::Deliveries,
        };
        let end = |x: &Pass, p: PqzPoolRecoverRead| x.run(&p).lines[0].end;
        let bare = |under, over| pass(false, Change::PassedBare, under, over);
        for (what, under, over) in [
            ("a record on each side", true, true),
            ("the end at the count", true, false),
            ("a count of 0", false, false),
            ("ordinal 0, a record above", false, true),
        ] {
            let x = bare(under, over);
            assert_eq!(end(&x, x.r.all()), Dropped, "{what}: absent");
        }
        let x = bare(false, true);
        let later = PqzPoolRecoverRead {
            first_delivery: Some(1),
            delivery_count: Some(2),
            ..x.r.all()
        };
        assert_eq!(end(&x, later), on(&x), "control: not closed below");
        // R4-4: a hidden deposit's record closes nothing above
        let x = bare(true, false);
        let d = [x.r.deliveries[0].clone(), gap_record(7)];
        let p = PqzPoolRecoverRead {
            deliveries: &d,
            delivery_count: Some(3),
            ..x.r.all()
        };
        assert_eq!(end(&x, p), on(&x), "a hidden deposit's record over it");
        // R3-4: a public deposit's record closes a side
        let public = |leaf_index| PqzPoolDeliveryWords {
            leaf_index,
            ..gap_record(7)
        };
        let x = bare(true, true);
        let d = [public(x.at - 1), public(x.at + 1)];
        let p = |d| PqzPoolRecoverRead {
            deliveries: d,
            first_delivery: Some(4),
            delivery_count: Some(9),
            ..x.r.all()
        };
        assert_eq!(
            end(&x, p(&d)),
            Dropped,
            "closed by public deposits' records"
        );
        // one index takes one insert
        let d = [public(x.at)];
        assert_eq!(
            x.s.full.pool_recover(&p(&d)).err(),
            Some(Error::Argument),
            "at the position"
        );
        // a delivery at the position whose memo is another spend's, or whose owner is not the leaf's
        let mut s = sim(true);
        let a = s.public(V);
        let kept = wallet(OWNER);
        let me = kept.pqz_pool_spend(OWNER_UA).unwrap();
        let other = MemoId::Passed {
            nf: [1; 8],
            salt: [2; 16],
        };
        s.spend_with(
            &me,
            &a,
            100,
            How::Public,
            Change::Passed,
            [77; 16],
            Some(other),
        );
        let r = s.read();
        assert_eq!(
            s.me.pool_recover(&r.all()).unwrap().lines[0].end,
            Dropped,
            "another memo"
        );
    }

    #[test]
    fn creator_memo_checked_against_leaf() {
        let x = pass(false, Change::Passed, false, false);
        let mut r = x.s.read();
        r.leaves[x.at as usize][0] ^= 1;
        let l = x.run(&r.all()).lines.remove(0);
        assert_eq!(
            (l.end, l.entry),
            (Dropped, None),
            "the memo opens, the leaf differs"
        );
        assert_eq!(x.run(&x.r.all()).lines[0].end, Live, "control");
    }

    /// R3-2: the fragments of a closed run longer than a command, joined by the carry.
    #[test]
    fn absence_over_a_gap_longer_than_several_runs() {
        for under in [true, false] {
            let x = pass(false, Change::PassedBare, under, false);
            let on = Waiting {
                position: x.at,
                on: PqzPoolWaits::Deliveries,
            };
            let mut log = x.r.deliveries.clone();
            log.extend((0..3 * POOL_SCAN_MAX as u64 + 5).map(|i| gap_record(20 + i)));
            let count = log.len() as u64;
            let head = {
                let p = PqzPoolRecoverRead {
                    spends: &[],
                    ..x.r.all()
                };
                entry(&x.run(&p).lines[0])
            };
            let e = [&head[..]];
            let run =
                |log: &[PqzPoolDeliveryWords], from: usize, n: usize, c: &[PqzPoolCarry], count| {
                    let to = (from + n).min(log.len());
                    let p = PqzPoolRecoverRead {
                        entries: &e,
                        deliveries: &log[from..to],
                        first_delivery: Some(from as u64),
                        delivery_count: Some(count),
                        carries: c,
                        ..x.r.all()
                    };
                    let a = x.run(&p);
                    (a.lines[0].clone(), a.carries)
                };
            let n = POOL_SCAN_MAX;
            // main row: waiting, the carry moved on, then absent
            let (mut at, mut c) = (0, vec![]);
            while at + n < log.len() {
                let (l, next) = run(&log, at, n, &c, count);
                assert_eq!((l.end, entry(&l)), (on, head.clone()), "fragment at {at}");
                at += n;
                let want = PqzPoolCarry {
                    position: x.at,
                    delivery_count: count,
                    next: at as u64,
                };
                assert_eq!(next, [want], "the carry moved on");
                c = next;
            }
            assert_eq!(at, 3 * n, "more than three runs");
            let (l, next) = run(&log, at, n, &c, count);
            assert_eq!(
                (l.end, next.len()),
                (Dropped, 0),
                "closed at the count: absent"
            );
            // one change each: the carry as it was, still waiting
            let c1 = [PqzPoolCarry {
                position: x.at,
                delivery_count: count,
                next: n as u64,
            }];
            let cases = [
                ("a fragment left out", 2 * n, count, c1[0]),
                ("a fragment one record early", n - 1, count, c1[0]),
                ("another count", n, count + 1, c1[0]),
                (
                    "another position",
                    n,
                    count,
                    PqzPoolCarry {
                        position: x.at + 9,
                        ..c1[0]
                    },
                ),
            ];
            for (what, from, count, c) in cases {
                let (l, next) = run(&log, from, n, &[c], count);
                assert_eq!((l.end, next), (on, vec![c]), "{what}");
            }
            let left_out = run(&log, 3 * n, n, &c1, count);
            assert_eq!(
                left_out.0.end, on,
                "the last fragment after a gap: not closed below"
            );
            assert_eq!(
                run(&log, n, n, &[], count).1,
                [],
                "not closed below: no carry"
            );
            // the record that names the position, in the third fragment
            let y = pass(false, Change::Passed, under, false);
            let named = y.r.deliveries.last().unwrap().clone();
            let mut log = log.clone();
            log[2 * n + 3] = named;
            let c2 = PqzPoolCarry {
                position: y.at,
                delivery_count: count,
                next: 2 * n as u64,
            };
            let p = PqzPoolRecoverRead {
                deliveries: &log[2 * n..3 * n],
                first_delivery: Some(2 * n as u64),
                delivery_count: Some(count),
                carries: &[c2],
                ..y.r.all()
            };
            let a = y.run(&p);
            assert_eq!((a.lines[0].end, a.carries.len()), (Live, 0), "present");
            // one carry over the count
            let many: Vec<_> = (0..=n as u32)
                .map(|i| PqzPoolCarry { position: i, ..c2 })
                .collect();
            let p = PqzPoolRecoverRead {
                carries: &many,
                ..y.r.all()
            };
            assert_eq!(y.s.full.pool_recover(&p).err(), Some(Error::Argument));
        }
    }

    /// R3-3: a spend's change at or above the leaf count of its read, from a root, a head and a head of unknown value.
    #[test]
    fn followed_spend_change_past_the_leaf_count_refused() {
        for (hidden, from_head) in [(false, false), (false, true), (true, true)] {
            let mut s = sim(false);
            let a = if hidden { s.hidden(V) } else { s.public(V) };
            let b = s.mine(&a, 100, How::Public, Change::Kept);
            let r = s.read();
            let p = PqzPoolRecoverRead {
                spends: &[],
                ..r.all()
            };
            let head = entry(&s.full.pool_recover(&p).unwrap().lines[0]);
            let e = [&head[..]];
            let at = |count: Option<u64>| PqzPoolRecoverRead {
                next_index: count,
                leaf_page: (
                    0,
                    &r.leaves[..count.unwrap_or(0).min(r.leaves.len() as u64) as usize],
                ),
                entries: if from_head { &e } else { &[] },
                own: if from_head { &[] } else { &r.own },
                ..r.all()
            };
            let uses = scaas_ua::facade::pqz_pool::vectors_pqz_pool_derivations();
            for count in [Some(u64::from(b.at)), Some(u64::from(b.at) - 1), None] {
                let got = s.full.pool_recover(&at(count)).err();
                assert_eq!(got, Some(Error::Argument), "count {count:?}");
            }
            assert_eq!(
                scaas_ua::facade::pqz_pool::vectors_pqz_pool_derivations(),
                uses,
                "nothing derived"
            );
            let l = s.full.pool_recover(&at(Some(u64::from(b.at) + 1))).unwrap();
            assert_eq!(l.lines[0].notes.len(), 2, "control: one above");
        }
    }

    /// X7-2: the change's leaf word withheld: the head as it was, waiting; with the word, as the whole run.
    #[test]
    fn change_leaf_word_withheld_waits() {
        for (creator, hidden) in [(false, false), (true, false), (false, true)] {
            let mut s = sim(creator);
            let a = if hidden { s.hidden(V) } else { s.public(V) };
            let b = s.mine(&a, 100, How::Public, Change::Kept);
            let r = s.read();
            let head = s.full.pool_recover(&PqzPoolRecoverRead {
                spends: &[],
                ..r.all()
            });
            let head = entry(&head.unwrap().lines[0]);
            let e = [&head[..]];
            let p = PqzPoolRecoverRead {
                entries: &e,
                ..r.all()
            };
            let short = PqzPoolRecoverRead {
                leaf_page: (0, &r.leaves[..b.at as usize]),
                ..p
            };
            let got = s.full.pool_recover(&short).unwrap();
            let on = Waiting {
                position: b.at,
                on: PqzPoolWaits::Leaf,
            };
            assert_eq!((got.lines[0].end, got.unmatched.len()), (on, 0));
            assert_eq!(entry(&got.lines[0]), head, "as it was");
            let whole = s.full.pool_recover(&r.all()).unwrap();
            let got = s.full.pool_recover(&p).unwrap();
            assert_eq!(got.lines[0].notes, whole.lines[0].notes);
        }
    }

    /// An entry the other mode's lines never give: a head of unknown value under `CREATOR`, another owner's note under `LINEAGE`.
    #[test]
    fn entry_of_the_other_mode_refused() {
        let mut s = sim(false);
        s.hidden(V);
        let unknown = (s.read(), s.full.pool_recover(&s.read().all()).unwrap());
        let x = pass(false, Change::Passed, false, false);
        let passed = (x.s.read(), x.run(&x.r.all()));
        for (what, f, (r, a)) in [
            ("unknown value, CREATOR", &s.full, unknown),
            ("another owner's, LINEAGE", &x.s.full, passed),
        ] {
            let head = entry(&a.lines[0]);
            let e = [&head[..]];
            let own = PqzPoolRecoverRead {
                own: &[],
                spends: &[],
                entries: &e,
                ..r.all()
            };
            assert_eq!(f.pool_recover(&own).unwrap().lines[0].end, Live, "control");
            let other = PqzPoolRecoverRead {
                creator: !own.creator,
                ..own
            };
            assert_eq!(
                f.pool_recover(&other).err(),
                Some(Error::Argument),
                "{what}"
            );
        }
    }

    /// Two entries of one line, an earlier and its head: one line, from the later; the order handed does not matter.
    #[test]
    fn two_entries_of_a_line_give_one_line() {
        let mut s = sim(false);
        let a = s.public(V);
        let b = s.mine(&a, 100, How::Public, Change::Kept);
        let r = s.read();
        let run = |p: &PqzPoolRecoverRead| s.me.pool_recover(p).unwrap();
        let early = entry(
            &run(&PqzPoolRecoverRead {
                spends: &[],
                ..r.all()
            })
            .lines[0],
        );
        let late = entry(&run(&r.all()).lines[0]);
        for e in [[&early[..], &late[..]], [&late, &early]] {
            // the spend not handed: the earlier note is not live
            let got = run(&PqzPoolRecoverRead {
                entries: &e,
                spends: &[],
                ..r.all()
            });
            assert_eq!(got.lines.len(), 1, "one line");
            assert_eq!(values(&got.lines[0]), [Some(b.v)], "the later note alone");
        }
        // the earlier alone: followed again to the same result
        let e = [&early[..]];
        let got = run(&PqzPoolRecoverRead {
            entries: &e,
            ..r.all()
        });
        assert_eq!(got.lines[0].notes, run(&r.all()).lines[0].notes);
    }

    /// A pass to one's own request, spent on (LR-4): the head a recovery from the root answers holds the owner's address alone;
    /// beside the scan's entry of the passed note, whose address it is, the line is this handle's. Beside an own entry of
    /// another address it stays another owner's.
    #[test]
    fn pass_to_ones_own_request_is_no_other_owners() {
        for own in [true, false] {
            let mut s = sim(true);
            if own {
                s.payee = s._w.0.pqz_pool_spend(OWNER_UA).unwrap();
            }
            let a = s.public(V);
            let b = s.mine(&a, 100, How::Public, Change::Passed);
            let c = s.mine(&b, 100, How::Public, Change::Kept);
            let r = s.read();
            let run = |p: &PqzPoolRecoverRead| s.me.pool_recover(p).unwrap().lines.remove(0);
            let head = run(&r.all());
            let passed: Vec<bool> = head.notes.iter().map(|n| n.passed).collect();
            assert_eq!(passed, [false, true, true], "from the root alone");
            let head = entry(&head);
            let early = if own {
                let v = [(1, s.me.payment_kem_key(1).unwrap().kem_pk_hash())];
                let (l, d) = (s.hist.leaves(), s.hist.deposits());
                let mut found =
                    s.me.pool_scan(&s.hist.pages(&l, &d, &v, &[], true))
                        .unwrap();
                assert_eq!(
                    (found.notes[0].position, found.notes[0].v),
                    (Some(b.at), b.v)
                );
                found.kept.remove(0).entry
            } else {
                entry(&run(&PqzPoolRecoverRead {
                    spends: &[],
                    ..r.all()
                }))
            };
            let mut sealed = vec![];
            for e in [[&early[..], &head[..]], [&head, &early]] {
                let l = run(&PqzPoolRecoverRead {
                    entries: &e,
                    spends: &[],
                    ..r.all()
                });
                let n = l.notes[0];
                assert_eq!((l.end, l.notes.len()), (Live, 1), "own {own}");
                assert_eq!((n.position, n.v), (Some(c.at), Some(c.v)), "the furthest");
                let who = if own { (false, 1, 5) } else { (true, 0, 0) };
                assert_eq!((n.passed, n.kem_version, n.k), who, "own {own}: whose");
                sealed.push(entry(&l));
            }
            // the entry answered needs no other beside it
            let e = [&sealed[0][..]];
            let n = run(&PqzPoolRecoverRead {
                entries: &e,
                ..r.all()
            })
            .notes[0];
            assert_eq!((n.position, n.passed), (Some(c.at), !own), "kept {own}");
        }
    }

    /// A deposit in the sink: pending, its entry; its step 2 landed, the line goes on from that entry.
    #[test]
    fn pending_deposit_then_landed() {
        let mut s = sim(false);
        let a = s.public(V);
        // the same note as a hidden deposit in the sink would be: its value not known here
        let mut s2 = sim(false);
        let h = s2.hidden(V);
        let mut r = s2.read();
        (r.deposits[0].1.leaf_index, r.deposits[0].1.status) = (0, 1);
        r.leaves.clear();
        r.next_index = 0;
        let l = s2.full.pool_recover(&r.all()).unwrap().lines.remove(0);
        assert_eq!(
            (l.end, l.notes[0].position, l.notes[0].v),
            (Pending, None, None)
        );
        assert!(l.nullifier.is_none());
        // from that entry alone, once landed: at its leaf, under the same key; then through the line's first spend
        let root = l.entry.expect("an entry while pending");
        assert_eq!(root.identity, PqzPoolIdentity::Deposit(h.no.into()));
        s2.mine(&h, 100, How::Public, Change::Kept);
        let landed = s2.read();
        let run = |e: &str, spends| {
            let p = PqzPoolRecoverRead {
                entries: &[e],
                own: &[],
                spends,
                ..landed.all()
            };
            s2.full.pool_recover(&p).unwrap().lines.remove(0)
        };
        let l = run(&root.entry, &[]);
        assert_eq!((l.end, l.notes[0].position), (Live, Some(h.at)));
        let again = l.entry.unwrap();
        assert_eq!(again.identity, root.identity, "never keyed again (LR-3)");
        let l = run(&again.entry, &landed.spends);
        assert_eq!((l.end, l.notes.len()), (Live, 2), "its first spend");
        let r = s.read();
        assert_eq!(
            s.me.pool_recover(&r.all()).unwrap().lines[0].notes[0].position,
            Some(a.at)
        );
    }

    /// The answer names no secret: `ρ`, `ρ′`, `a′` and the values are in no clear field but the notes' own `v`, and in no
    /// entry's bytes.
    #[test]
    fn recover_answer_holds_no_head_secret() {
        let mut s = sim(true);
        let a = s.public(V);
        let b = s.mine(&a, 100, How::Public, Change::Passed);
        let r = s.read();
        let l = s.me.pool_recover(&r.all()).unwrap().lines.remove(0);
        // every field of the answer, listed: a new one is seen here
        let PqzPoolRecoveredLine {
            deposit_no: _,
            from: _,
            notes,
            end: _,
            nullifier,
            entry,
        } = l;
        for n in &notes {
            let PqzPoolLineNote {
                position: _,
                v: _,
                beta: _,
                passed: _,
                k: _,
                kem_version: _,
                spent: _,
            } = *n;
        }
        assert!(![a.rho, b.rho, a.a, b.a].contains(&nullifier.unwrap()));
        let bytes = entry.unwrap().entry.into_bytes();
        for e in [a.rho, b.rho, b.a] {
            let clear: Vec<u8> = e[0].to_be_bytes().to_vec();
            assert!(!bytes.windows(8).any(|w| w == clear));
        }
    }
}
