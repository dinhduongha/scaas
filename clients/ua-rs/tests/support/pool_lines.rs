// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Scripted lines of a PQZ pool (PQZ pool L3 Task 17, L4 Task 11; `include!`d after `support/pool_history.rs` by `ua-rs`'s
// recovery tests and the SDK's scan tests): the deposits, spends and passes of an owner and a payee, every leaf, nullifier,
// memo and record word computed from PQP-0011's table on the test side, `ρ` and the pads from the handles' derivations
// (feature `vectors`). UNAUDITED.
//
// Needs in scope, beside the history's: `scaas_ua::facade::pqz_pool::{Line, MemoId, Out, PqzPoolFull, PqzPoolIssueRead,
// PqzPoolNote, PqzPoolOwnDeposit, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolSpend, PqzPoolSpendWords, Spent}`,
// `scaas_ua::wallet::Wallet`, `wallet(words)`, `OWNER`, `OWNER_UA`.

pub const PAYEE: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
pub const PAYEE_UA: [u8; 32] = [0x52; 32];

/// A note as its owner holds it.
#[derive(Clone, Copy)]
pub struct N {
    pub no: u32,
    pub at: u32,
    pub v: u64,
    pub beta: bool,
    pub a: Elem,
    pub rho: Elem,
}
/// What a spend's change is.
#[derive(Clone, Copy, PartialEq)]
pub enum Change {
    Kept,
    /// to the payee, its delivery appended
    Passed,
    /// to the payee, the empty delivery
    PassedBare,
}
#[derive(Clone, Copy, PartialEq)]
pub enum How {
    Public,
    StepA,
    /// the merged hidden payout: its amount in no word of the record
    Merged,
}

pub struct Sim {
    pub _w: (Wallet, Wallet),
    pub me: PqzPoolSpend,
    pub payee: PqzPoolSpend,
    pub full: PqzPoolFull,
    pub hist: History,
    pub creator: bool,
    pub own: Vec<PqzPoolOwnDeposit<'static>>,
    pub spends: Vec<PqzPoolSpendWords<'static>>,
    pub salts: u8,
}

pub fn derived(h: &PqzPoolSpend, t: &PqzPoolToken, l: Line) -> Elem {
    match h.vectors_derive(t.set, &l).unwrap() {
        Out::W(w) => w,
        Out::Bytes(_) => panic!("an element"),
    }
}

/// An empty pool of `token` with its two wallets.
pub fn sim_of(token: PqzPoolToken, creator: bool) -> Sim {
    let (a, b) = (wallet(OWNER), wallet(PAYEE));
    let me = a.pqz_pool_spend(OWNER_UA).unwrap();
    Sim {
        full: me.full_view().unwrap(),
        me,
        payee: b.pqz_pool_spend(PAYEE_UA).unwrap(),
        _w: (a, b),
        hist: History::empty(token),
        creator,
        own: vec![],
        spends: vec![],
        salts: 0,
    }
}

impl Sim {
    pub fn t(&self) -> PqzPoolToken {
        self.hist.token
    }
    pub fn salt(&mut self) -> [u8; 16] {
        self.salts += 1;
        [self.salts; 16]
    }
    pub fn rho(&self, salt: [u8; 16]) -> Elem {
        let t = self.t();
        let l = Line::Rho {
            chain_uid: t.chain_uid,
            token: t.token,
            salt,
        };
        derived(&self.me, &t, l)
    }
    /// This UA's public deposit for itself.
    pub fn public(&mut self, v: u64) -> N {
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
    pub fn hidden(&mut self, v: u64) -> N {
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
    /// This UA's hidden deposit of `v` to the payee's request, still in the sink: the payee's note, at no leaf.
    #[allow(dead_code)]
    pub fn sunk(&mut self, v: u64, beta: bool, of: (u64, u32)) -> N {
        self.sunk_by(v, beta, of, [0; 32])
    }
    /// The same, its note naming the seed of the step-1 leg.
    pub fn sunk_by(
        &mut self,
        v: u64,
        beta: bool,
        (version, k): (u64, u32),
        seed_leg: [u8; 32],
    ) -> N {
        let salt = self.salt();
        let (t, rho, h) = (self.t(), self.rho(salt), self.hist.hash());
        let a = self.payee.address(t.set, t.matrix, version, k).unwrap();
        let c = h.commit(&h.pre(&a, &rho), beta);
        let note = PqzPoolNote {
            v,
            beta,
            rho,
            deposit_no: u64::MAX,
            seed_leg,
        };
        let (q, id) = (self.request(version, k), MemoId::Deposit(salt));
        let d = self.me.vectors_seal_os(&q, &t, &note, &c, &id).unwrap();
        let no = self.hist.deposit(c, HISTORY_PENDING, 1);
        self.hist
            .deliver(HISTORY_PENDING, no, d.kem_ct, d.sealed_note, d.creator_memo);
        self.own.push(PqzPoolOwnDeposit {
            deposit_no: no,
            salt,
            denomination: 0,
            credit: None,
            creator_memo: None,
        });
        N {
            no: no as u32,
            at: HISTORY_PENDING,
            v,
            beta,
            a,
            rho,
        }
    }
    /// Step 2 of the deposit of `n`.
    #[allow(dead_code)]
    pub fn completed(&mut self, n: &N) -> N {
        let h = self.hist.hash();
        let at = self
            .hist
            .push_leaf(h.leaf(n.v, n.beta, n.no, &h.pre(&n.a, &n.rho)));
        self.hist.land(n.no.into(), at);
        N { at, ..*n }
    }
    /// Another's leaf: an insert this UA has no part in.
    pub fn other_leaf(&mut self) -> u32 {
        self.hist.push_leaf([3; 8])
    }
    pub fn nf(&self, by: &PqzPoolSpend, n: &N) -> Elem {
        let h = self.hist.hash();
        if self.creator {
            h.sponge(2, &[n.at.into()], &n.rho)
        } else {
            h.two(
                10,
                &[n.at.into()],
                &n.rho,
                &derived(by, &self.t(), Line::Nk),
            )
        }
    }
    pub fn request(&self, version: u64, k: u32) -> PqzPoolRequest {
        let read = PqzPoolIssueRead {
            kem_pk_hash: self.payee.payment_kem_key(version).unwrap().kem_pk_hash(),
            record: None,
            reads_agreed: true,
        };
        let f = self
            .payee
            .issue_request(&self.t(), version, k, &read, None)
            .unwrap();
        PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap()
    }
    /// This UA's public deposit of `v` to the payee's request `(version, k)`, `beta` as its opening says, its delivery sealed by
    /// the product: the payee's note.
    #[allow(dead_code)]
    pub fn paid(&mut self, v: u64, beta: bool, (version, k): (u64, u32)) -> N {
        let salt = self.salt();
        let (t, rho, h) = (self.t(), self.rho(salt), self.hist.hash());
        let a = self.payee.address(t.set, t.matrix, version, k).unwrap();
        let (p, no) = (h.pre(&a, &rho), self.hist.deposit_count);
        let note = PqzPoolNote {
            v,
            beta,
            rho,
            deposit_no: u64::MAX,
            seed_leg: [0; 32],
        };
        let q = self.request(version, k);
        let id = MemoId::Deposit(salt);
        let d = self.me.vectors_seal_os(&q, &t, &note, &p, &id).unwrap();
        let sealed = Some((d.kem_ct, d.sealed_note, d.creator_memo));
        let (_, at) = self.hist.public_deposit(p, v, beta, sealed);
        self.own.push(PqzPoolOwnDeposit {
            deposit_no: no,
            salt,
            denomination: v,
            credit: None,
            creator_memo: None,
        });
        N {
            no: no as u32,
            at,
            v,
            beta,
            a,
            rho,
        }
    }
    /// `by` (the owner of `n`) spends it, `w` to anyone at a fee of 11: the change lands, its record with it.
    pub fn spend(&mut self, by: &PqzPoolSpend, n: &N, w: u64, how: How, change: Change) -> N {
        let salt = self.salt();
        self.spend_with(by, n, w, how, change, salt, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn spend_with(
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
            _ => derived(by, &t, Line::RhoChange(id.clone())),
        };
        let q = self.request(1, 5);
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
        let rho_w = derived(by, &t, Line::RhoW(id.clone()));
        let Out::Bytes(w_pad) = by.vectors_derive(t.set, &Line::WMemoPad(id)).unwrap() else {
            panic!("bytes")
        };
        let a_step = how == How::StepA;
        self.spends.push(PqzPoolSpendWords {
            key: key_of(&nf),
            kind: if a_step { 3 } else { 1 },
            change_index: at,
            w: if how == How::Public { w } else { 0 },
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
            hidden: how == How::Merged,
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
    pub fn mine(&mut self, n: &N, w: u64, how: How, change: Change) -> N {
        let kept = wallet(OWNER);
        let me = kept.pqz_pool_spend(OWNER_UA).unwrap();
        self.spend(&me, n, w, how, change)
    }
    pub fn theirs(&mut self, n: &N, w: u64) -> N {
        let kept = wallet(PAYEE);
        let p = kept.pqz_pool_spend(PAYEE_UA).unwrap();
        self.spend(&p, n, w, How::StepA, Change::Kept)
    }
    /// Its depositor takes `n` back, paid out in public.
    pub fn ragequit(&mut self, n: &N) {
        let (nf, salt) = (self.nf(&self.me, n), self.salt());
        self.spends.push(PqzPoolSpendWords {
            key: key_of(&nf),
            kind: 2,
            w: n.v,
            salt,
            ..BARE
        });
    }
}
pub const BARE: PqzPoolSpendWords<'static> = PqzPoolSpendWords {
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
pub fn key_of(nf: &Elem) -> [u8; 32] {
    let b: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
    scaas_ua::keccak256(&b)
}
