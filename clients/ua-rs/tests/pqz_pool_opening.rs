// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 15b, the reads of a token with openings (PQP-0020, PQP-0092, PQP-0112's A-2; R2-1, R3-1, R4-1, X5-3): the
//! payee's check of a hidden deposit's step-1 credit with the `seedLeg` its note brings, in `poolScan`, `poolImport`, the kept
//! entries' recheck and `poolRecover`, and again at every proving call over a received note (owner 2026-12-24). The credit is made by the depositor's side of `pqz-ffi` (`tests/support/pool_sink_credit.rs`),
//! the deliveries sealed by the product's payer, the leaves and commitments computed on the test side. UNAUDITED.
#![cfg(all(feature = "vectors", not(feature = "pqz-set-n2816-kmax65536")))]
use pqz_ffi::opening::{self as op, Role};
use pqz_ffi::pool::hash as ph;
use pqz_ffi::stmt::{DELTA, Q};
use scaas_ua::facade::pqz_pool::tree::{TreeFollow, TreePath, TreeState, Trees};
use scaas_ua::facade::pqz_pool::{
    deposit_lines, pass_lines, pqz_key_hash, vectors_pqz_pool_kem_uses, vectors_pqz_pool_proves,
    Elem, MemoId, PqzPoolDeliveryAt, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolDomain,
    PqzPoolIdentity, PqzPoolIssueRead, PqzPoolKeyRecord, PqzPoolLineEnd, PqzPoolLineWords,
    PqzPoolModes, PqzPoolNote, PqzPoolNoteSpent, PqzPoolOpening, PqzPoolPages, PqzPoolPass,
    PqzPoolPassShown, PqzPoolPublicArgs, PqzPoolRagequitArgs, PqzPoolRagequitTo, PqzPoolReaderKey,
    PqzPoolRecoverRead, PqzPoolRecovered, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolResend,
    PqzPoolRules, PqzPoolScanned, PqzPoolSender, PqzPoolSinkWords, PqzPoolSpend, PqzPoolSpendArgs,
    PqzPoolSpendWords, PqzPoolToken, PqzPoolWaits, POOL_RECOVER_BLOBS_MAX,
};
use scaas_ua::keccak256;
use scaas_ua::pqz3k::LAYOUT;
use scaas_ua::wallet::{Error, Expect, PqzPoolPayee, Result, Wallet};
use serde_json::{json, Value};

#[path = "support/pool_link.rs"]
mod pool_link;
#[path = "support/pool_sink.rs"]
mod pool_sink;
#[path = "support/pool_sink_credit.rs"]
mod pool_sink_credit;
mod pqz_chain;
use pool_link::{auditor, AUD, VERSION};
use pool_sink_credit::{word, Sink, AMOUNT};

include!("support/pool_history.rs");

include!("support/pool_payee.rs");

/// The auditor's keys as a caller hands them.
#[derive(Clone)]
struct Auditor {
    pk: Vec<u8>,
    kem: Vec<u8>,
    record: PqzPoolKeyRecord,
}
impl Auditor {
    fn of(k: &scaas_ua::pqz3k::PqzKeyHandle) -> Auditor {
        let (pk, kem) = (k.pk(), k.open_kem_pk());
        Auditor {
            record: PqzPoolKeyRecord {
                scope: 2,
                version: k.version(),
                pqz_key_hash: pqz_key_hash(&pk).unwrap(),
                open_kem_hash: keccak256(&kem),
            },
            pk,
            kem,
        }
    }
    fn get(&self) -> PqzPoolReaderKey<'_> {
        PqzPoolReaderKey {
            ua: AUD,
            key: &self.pk,
            open_kem: Some(&self.kem),
            record: &self.record,
        }
    }
}

/// A credit as one read gives it: its deposit, its slot, its code.
type Given = (u64, [u8; 32], Vec<u8>);
fn given(no: u64, c: &Sink) -> Given {
    (no, word(16, 16 + LAYOUT.pkp, false), c.code())
}

/// The payer, the payee, a pool of the opening token, its auditor and an audited step-1 credit.
struct O {
    w: World,
    aud: Auditor,
    /// the auditor of another epoch, at the same key version
    other: Auditor,
    c: Sink,
}

fn opening() -> O {
    let mut w = world();
    w.hist = History::empty(pool_link::token());
    let k = auditor(&w._w.0, AUD, VERSION);
    O {
        aud: Auditor::of(&k),
        other: Auditor::of(&auditor(&w._w.1, AUD, VERSION)),
        c: Sink::new(&k),
        w,
    }
}

impl O {
    fn sealed(&self, note: &PqzPoolNote, anchor: &Elem) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let q = self.w.request(1, 3);
        let id = MemoId::Passed {
            nf: [1; 8],
            salt: [2; 16],
        };
        let d = self
            .w
            .payer
            .vectors_seal_os(&q.1, &self.w.t(), note, anchor, &id)
            .unwrap();
        (d.kem_ct, d.sealed_note, d.creator_memo)
    }
    fn a(&self) -> Elem {
        self.w.request(1, 3).terms().a_k
    }
    /// A deposit of `v` to the payee by step 1 (`source` 1), its delivery with `seed_leg`; landed when `land`. Its number.
    fn deposit(&mut self, v: u64, seed_leg: [u8; 32], land: bool) -> u64 {
        let h = self.w.hist.hash();
        let rho = [21 + self.w.hist.deposit_count; 8];
        let p = h.pre(&self.a(), &rho);
        let c = h.commit(&p, false);
        let note = PqzPoolNote {
            v,
            beta: false,
            rho,
            deposit_no: u64::MAX,
            seed_leg,
        };
        let d = self.sealed(&note, &c);
        let no = self.w.hist.deposit_count;
        let i = match land {
            true => {
                let leaf = h.leaf(v, false, u32::try_from(no).unwrap(), &p);
                self.w.hist.push_leaf(leaf)
            }
            false => HISTORY_PENDING,
        };
        self.w.hist.deposit(c, i, 1);
        self.w.hist.deliver(HISTORY_PENDING, no, d.0, d.1, d.2);
        no
    }
    /// The payer's deposit of `source`, of which the payee holds nothing.
    fn others(&mut self, source: u8) -> u64 {
        let i = self.w.hist.push_leaf([3; 8]);
        self.w.hist.deposit([4; 8], i, source)
    }
    /// A pass of `v` on the line of `no`, its delivery with `seed_leg`. Its leaf index.
    fn pass(&mut self, no: u64, v: u64, seed_leg: [u8; 32]) -> u32 {
        let h = self.w.hist.hash();
        let rho = [31 + self.w.hist.next_index; 8];
        let p = h.pre(&self.a(), &rho);
        let leaf = h.leaf(v, true, u32::try_from(no).unwrap(), &p);
        let note = PqzPoolNote {
            v,
            beta: true,
            rho,
            deposit_no: no,
            seed_leg,
        };
        let d = self.sealed(&note, &leaf);
        self.w.hist.change(leaf, d)
    }
    fn with<T>(
        &self,
        h: &History,
        sinks: &[Given],
        aud: Option<&Auditor>,
        kept: &[&str],
        f: impl Fn(&PqzPoolPages) -> Result<T>,
    ) -> Result<T> {
        let (l, d, v) = (h.leaves(), h.deposits(), self.w.versions());
        let sinks = sink_words(sinks, aud);
        f(&PqzPoolPages {
            opening: true,
            sinks: &sinks,
            ..h.pages(&l, &d, &v, kept, true)
        })
    }
    /// A scan of `h` with the credits `sinks` and the auditor's keys.
    fn scan(&self, h: &History, sinks: &[Given], kept: &[&str]) -> PqzPoolScanned {
        self.with(h, sinks, Some(&self.aud), kept, |p| {
            self.w.payee.pool_scan(p)
        })
        .unwrap()
    }
    /// The entries alone, as a later scan rechecks them.
    fn recheck(&self, h: &History, sinks: &[Given], kept: &str) -> PqzPoolScanned {
        self.scan(&no_records(h), sinks, &[kept])
    }
}
fn no_records(h: &History) -> History {
    let mut h = h.clone();
    h.deliveries.clear();
    h
}
fn sink_words<'a>(s: &'a [Given], aud: Option<&'a Auditor>) -> Vec<(u64, PqzPoolSinkWords<'a>)> {
    s.iter()
        .map(|(no, word, code)| {
            let w = PqzPoolSinkWords {
                word: *word,
                code,
                auditor: aud.map(Auditor::get),
            };
            (*no, w)
        })
        .collect()
}
/// One more unit in the first digit.
fn moved(v: &[u8; 128]) -> [u8; 128] {
    let mut v = *v;
    let x = u64::from_be_bytes(v[..8].try_into().unwrap());
    v[..8].copy_from_slice(&((x + DELTA as u64) % Q).to_be_bytes());
    v
}
/// `c` with one byte of its auditor's opening changed: the smallest change of a credit that no holder's key shows.
fn bad_oa(c: &Sink) -> Sink {
    let mut c = c.clone();
    c.o_a[op::OPENING - 1] ^= 1;
    c
}
fn empty(s: &PqzPoolScanned) -> bool {
    s.notes.is_empty() && s.kept.is_empty() && s.unmatched.is_empty() && s.needs.is_empty()
}
fn waits(s: &PqzPoolScanned, no: u64) -> bool {
    s.notes.is_empty() && s.kept.is_empty() && s.unmatched.is_empty() && s.needs == [no]
}

#[test]
fn pass_first_scan_two_calls() {
    let mut o = opening();
    let no = o.others(1);
    let i = o.pass(no, AMOUNT - 100, o.c.seed_leg);
    // the first call: neither the line's deposit record nor its credit, which the caller cannot name yet
    let mut first = o.w.hist.clone();
    first.deposits.clear();
    assert!(waits(&o.scan(&first, &[], &[]), no), "its number alone");
    let s = o.scan(&o.w.hist, &[given(no, &o.c)], &[]);
    let n = s.notes[0];
    assert_eq!(
        (n.identity, n.position, n.v, n.deposit_no),
        (PqzPoolIdentity::Leaf(i), Some(i), AMOUNT - 100, no)
    );
    assert_eq!((s.kept.len(), s.needs.len()), (1, 0));
    // the entry alone from then on: the same note, held to the same words
    let e = &s.kept[0].entry;
    let again = o.recheck(&o.w.hist, &[given(no, &o.c)], e);
    assert_eq!(again.notes, s.notes);
}

#[test]
fn pass_second_call_without_words_accepts_nothing() {
    let mut o = opening();
    let no = o.others(1);
    o.pass(no, AMOUNT, o.c.seed_leg);
    assert!(waits(&o.scan(&o.w.hist, &[], &[]), no), "the record alone");
    let mut h = o.w.hist.clone();
    h.deposits.clear();
    let s = o.scan(&h, &[given(no, &o.c)], &[]);
    assert!(waits(&s, no), "the credit alone");
    let s = o.scan(&o.w.hist, &[given(no + 1, &o.c)], &[]);
    assert!(waits(&s, no), "a credit under another number");
    let e = o.scan(&o.w.hist, &[given(no, &o.c)], &[]).kept.remove(0);
    let s = o.recheck(&o.w.hist, &[], &e.entry);
    assert!(waits(&s, no), "a kept one: not used, not named unmatched");
}

/// The credit of another deposit under the pass's number: the seed the note brings makes another ciphertext.
#[test]
fn pass_with_other_deposits_credit_dropped() {
    let mut o = opening();
    let no = o.others(1);
    let mut seed = o.c.seed_leg;
    seed[31] ^= 1;
    o.pass(no, AMOUNT, seed);
    let g = [given(no, &o.c)];
    assert!(empty(&o.scan(&o.w.hist, &g, &[])), "another leg's seed");
    // a sealed seed of none is no pass on a hidden line
    let mut o = opening();
    let no = o.others(1);
    o.pass(no, AMOUNT, [0; 32]);
    assert!(empty(&o.scan(&o.w.hist, &g, &[])), "no seed");
    o.pass(no, AMOUNT, o.c.seed_leg);
    assert_eq!(o.scan(&o.w.hist, &g, &[]).notes.len(), 1, "control");
}

#[test]
fn pass_on_public_line_accepted_on_the_record_alone() {
    let mut o = opening();
    let no = o.others(2);
    o.pass(no, V, [0; 32]);
    let s = o.scan(&o.w.hist, &[], &[]);
    assert_eq!((s.notes.len(), s.needs.len()), (1, 0));
    // the payee's own pass of that note: no step-1 seed, whatever the payer sealed (LA-4)
    let mut o = opening();
    let no = o.others(2);
    o.pass(no, V, [7; 32]);
    let s = o.scan(&o.w.hist, &[], &[]);
    let f = o.w.payee.vectors_entry_fields(&o.w.t(), &s.kept[0].entry);
    assert_eq!(f.unwrap().seed_leg, [0; 32]);
}

/// Words the contract never writes (F-3): refused below the deposit count, not read past it.
#[test]
fn deposit_record_of_no_kind_refused() {
    let mut o = opening();
    let no = o.others(2);
    o.pass(no, V, [0; 32]);
    let run = |source, status| {
        let mut h = o.w.hist.clone();
        let d = h.deposits.get_mut(&no).unwrap();
        (d.source, d.status) = (source, status);
        o.with(&h, &[], None, &[], |p| o.w.payee.pool_scan(p))
    };
    for (source, status) in [(0, 2), (3, 2), (2, 0), (2, 1), (2, 3), (1, 0), (1, 3)] {
        let r = run(source, status);
        assert_eq!(r.err(), Some(Error::Argument), "{source}, {status}");
    }
    assert_eq!(run(2, 2).unwrap().notes.len(), 1, "control");
}

/// The number a delivery seals is told only once the leaf at its position holds it.
#[test]
fn no_number_before_the_leaf_check() {
    let mut o = opening();
    let no = o.others(1);
    let i = o.pass(no, AMOUNT, o.c.seed_leg);
    let mut h = o.w.hist.clone();
    h.leaves.insert(i, [7; 8]);
    for sinks in [&[][..], &[given(no, &o.c)]] {
        assert!(empty(&o.scan(&h, sinks, &[])), "another leaf there");
    }
    h.leaves.remove(&i);
    assert!(empty(&o.scan(&h, &[], &[])), "the leaf withheld");
    assert!(waits(&o.scan(&o.w.hist, &[], &[]), no), "control");
    // a payer's note sealed against the leaf that stands there, which it does not rebuild: opened, its number not told
    let mut o = opening();
    let note = PqzPoolNote {
        v: AMOUNT,
        beta: true,
        rho: [9; 8],
        deposit_no: o.others(1),
        seed_leg: o.c.seed_leg,
    };
    let d = o.sealed(&note, &[7; 8]);
    o.w.hist.change([7; 8], d);
    assert!(empty(&o.scan(&o.w.hist, &[], &[])), "no leaf of the note");
}

/// A delivered deposit's own note, pending and landed: the credit's amount is the note's.
#[test]
fn deposit_held_to_its_credits_amount() {
    for land in [false, true] {
        for (v, ok) in [(AMOUNT, true), (AMOUNT + 1, false)] {
            let mut o = opening();
            let no = o.deposit(v, o.c.seed_leg, land);
            assert!(waits(&o.scan(&o.w.hist, &[], &[]), no));
            let s = o.scan(&o.w.hist, &[given(no, &o.c)], &[]);
            assert_eq!(s.notes.len(), usize::from(ok), "land {land}, {v}");
            assert!(ok || empty(&s));
        }
    }
}

/// Anyone writes a hidden deposit's delivery: one whose `seedLeg` is not its credit's, and one with a `β` no note has, on a deposit that
/// is what it says otherwise, are left out alone, the good one of the same page beside them.
#[test]
fn a_strangers_hidden_deposit_is_left_out_alone() {
    let mut o = opening();
    let (seed, hash) = (o.c.seed_leg, o.w.hist.hash());
    let mut near = seed;
    near[31] ^= 1;
    let mut good = vec![];
    for land in [false, true] {
        for s in [near, [0; 32], [0xff; 32]] {
            o.deposit(AMOUNT, s, land);
        }
        for beta in [2, u8::MAX, 0] {
            let no = o.deposit(AMOUNT, seed, land);
            if beta == 0 {
                good.push(PqzPoolIdentity::Deposit(no));
                continue;
            }
            let rho = [21 + no; 8];
            let c = hash.commit(&hash.pre(&o.a(), &rho), false);
            let note = PqzPoolNote {
                v: AMOUNT,
                beta: false,
                rho,
                deposit_no: u64::MAX,
                seed_leg: seed,
            };
            let (q, t) = (o.w.request(1, 3), o.w.t());
            let id = MemoId::Deposit([9; 16]);
            let d =
                o.w.payer
                    .vectors_seal_k(&q.1, &t, &note, (3, beta), &c, &id);
            let d = d.unwrap();
            let r = o.w.hist.deliveries.last_mut().unwrap();
            (r.kem_ct, r.sealed_note) = (d.kem_ct, d.sealed_note);
        }
    }
    let g: Vec<Given> = (0..o.w.hist.deposit_count)
        .map(|n| given(n, &o.c))
        .collect();
    let s = o.scan(&o.w.hist, &g, &[]);
    let got: Vec<_> = s.notes.iter().map(|n| n.identity).collect();
    assert_eq!(got, good);
    assert!(s.unmatched.is_empty() && s.needs.is_empty());
}

/// PQP-0005's modes: no auditor; an optional one with a copy in the leg and without; a full one, whose copy must hold.
#[test]
fn sink_check_per_auditor_mode() {
    let mut o = opening();
    let no = o.others(1);
    o.pass(no, AMOUNT, o.c.seed_leg);
    let run = |o: &O, c: &Sink, aud: Option<&Auditor>| {
        let g = [given(no, c)];
        o.with(&o.w.hist, &g, aud, &[], |p| o.w.payee.pool_scan(p))
    };
    let notes = |r: Result<PqzPoolScanned>| r.unwrap().notes.len();
    let good = o.c.clone();
    assert_eq!(notes(run(&o, &good, Some(&o.aud))), 1, "audited");
    assert_eq!(
        run(&o, &good, None).err(),
        Some(Error::Argument),
        "audited, the auditor's keys not given"
    );
    // each part of the leg changed alone
    let change = |f: &dyn Fn(&mut Sink)| {
        let mut c = good.clone();
        f(&mut c);
        c
    };
    let bad = [
        ("v_t", change(&|c| c.v_t = moved(&c.v_t))),
        (
            "v_a, its opening made again",
            change(&|c| {
                c.v_a = c.v_a.as_ref().map(moved);
                c.o_a = c.sealed(Role::Auditor, &c.kem_a, &AUD);
            }),
        ),
        (
            "the recipient's slot",
            change(&|c| c.o_t[op::OPENING - 1] = 1),
        ),
    ];
    for (what, c) in &bad {
        assert!(empty(&run(&o, c, Some(&o.aud)).unwrap()), "{what}");
    }
    // the auditor of another epoch, its key at the same version and on its own record: the honest credit fails under it, which
    // is why the caller holds the epoch
    assert!(empty(&run(&o, &good, Some(&o.other)).unwrap()));
    // no copy in the leg: no auditor's keys needed, those handed not read
    let alone = Sink::alone();
    let mut p = opening();
    let no = p.others(1);
    p.pass(no, AMOUNT, alone.seed_leg);
    assert_eq!(notes(run(&p, &alone, None)), 1, "no copy");
    assert_eq!(notes(run(&p, &alone, Some(&p.aud))), 1, "no copy, keys");
    // off the digits' grid: no amount (a whole digit more is an encryption of another amount, which binds a deposit's own note)
    let mut c = alone.clone();
    c.v_t[7] ^= 1;
    assert!(empty(&run(&p, &c, None).unwrap()), "v_t");
}

/// One byte of the auditor's opening: everything the payee can spend is right, and the auditor reads nothing.
#[test]
fn only_o_a_changed_record_dropped() {
    let mut o = opening();
    let no = o.others(1);
    o.pass(no, AMOUNT, o.c.seed_leg);
    let dep = o.deposit(AMOUNT, o.c.seed_leg, true);
    let run = |c: &Sink| o.scan(&o.w.hist, &[given(no, c), given(dep, c)], &[]);
    assert_eq!(run(&o.c).notes.len(), 2, "control");
    assert!(empty(&run(&bad_oa(&o.c))));
}

/// R3-1, R4-1: an entry whose leaf stands, its line's step-1 credit another one in this read; and a line that was public when the
/// entry was kept and is hidden now.
#[test]
fn kept_pass_with_unchanged_leaf_and_changed_step1_credit_unmatched() {
    let mut o = opening();
    let (hidden, public) = (o.others(1), o.others(2));
    let i = o.pass(hidden, AMOUNT, o.c.seed_leg);
    let j = o.pass(public, V, [0; 32]);
    let good = [given(hidden, &o.c)];
    let s = o.scan(&o.w.hist, &good, &[]);
    let e: Vec<String> = s.kept.into_iter().map(|k| k.entry).collect();
    assert_eq!(e.len(), 2);
    assert_eq!(o.recheck(&o.w.hist, &good, &e[0]).notes.len(), 1, "control");
    let s = o.recheck(&o.w.hist, &[given(hidden, &bad_oa(&o.c))], &e[0]);
    assert_eq!(
        (s.notes.len(), &s.unmatched[..]),
        (0, &[PqzPoolIdentity::Leaf(i)][..]),
        "another credit"
    );
    assert_eq!(o.recheck(&o.w.hist, &[], &e[1]).notes.len(), 1, "control");
    let mut h = o.w.hist.clone();
    h.deposits.get_mut(&public).unwrap().source = 1;
    assert!(waits(&o.recheck(&h, &[], &e[1]), public), "hidden now");
    let s = o.recheck(&h, &[given(public, &o.c)], &e[1]);
    assert_eq!(
        (s.notes.len(), &s.unmatched[..]),
        (0, &[PqzPoolIdentity::Leaf(j)][..]),
        "hidden now, its credit given: the note brought no seed"
    );
}

fn resend_of(o: &O, d: &PqzPoolDeliveryWords, i: u32) -> PqzPoolResend {
    let (t, x) = (o.w.t(), |b: &[u8]| format!("0x{}", hex::encode(b)));
    let r = json!({"chainUid": x(&t.chain_uid), "token": x(&t.token), "depositNo": x(&u64::MAX.to_be_bytes()),
        "leafIndex": x(&i.to_be_bytes()), "kemVersion": x(&1u64.to_be_bytes()),
        "kemCt": x(&d.kem_ct), "sealedNote": x(&d.sealed_note)});
    PqzPoolResend::read(&r).unwrap()
}

#[test]
fn imported_pass_with_unchanged_leaf_and_changed_step1_credit_unmatched() {
    let mut o = opening();
    let no = o.others(1);
    let i = o.pass(no, AMOUNT, o.c.seed_leg);
    let r = resend_of(&o, o.w.hist.deliveries.last().unwrap(), i);
    let h = no_records(&o.w.hist);
    let import = |h: &History, sinks: &[Given]| {
        o.with(h, sinks, Some(&o.aud), &[], |p| {
            o.w.payee.pool_import(&r, p)
        })
    };
    // two calls, as a scan
    let mut first = h.clone();
    first.deposits.clear();
    assert!(waits(&import(&first, &[]).unwrap(), no));
    let bad = [given(no, &bad_oa(&o.c))];
    assert_eq!(import(&h, &bad).err(), Some(Error::Argument), "refused");
    let good = [given(no, &o.c)];
    let s = import(&h, &good).unwrap();
    assert_eq!((s.notes.len(), s.needs.len()), (1, 0));
    let e = &s.kept[0].entry;
    assert_eq!(o.recheck(&h, &good, e).notes, s.notes, "control");
    let s = o.recheck(&h, &bad, e);
    assert_eq!(s.unmatched, [PqzPoolIdentity::Leaf(i)]);
    assert!(s.notes.is_empty());
}

/// A recovery from the entry of a received pass, and from the head it answers: held to the same credit each time.
#[test]
fn recovered_head_held_to_its_credit() {
    let mut o = opening();
    let no = o.others(1);
    let i = o.pass(no, AMOUNT, o.c.seed_leg);
    let good = [given(no, &o.c)];
    let kept = o.scan(&o.w.hist, &good, &[]).kept.remove(0).entry;
    let run = |sinks: &[Given], e: &str| -> PqzPoolRecovered {
        let h = &o.w.hist;
        let (l, d, s) = (h.leaves(), h.deposits(), sink_words(sinks, Some(&o.aud)));
        let read = PqzPoolRecoverRead {
            token: &h.token,
            creator: true,
            opening: true,
            reads_agreed: true,
            next_index: Some(h.next_index),
            deposit_count: Some(h.deposit_count),
            leaf_page: (0, &[]),
            leaves: &l[usize::try_from(i).unwrap()..],
            deposits: &d,
            sinks: &s,
            own: &[],
            spends: &[],
            deliveries: &[],
            first_delivery: None,
            delivery_count: None,
            carries: &[],
            entries: &[e],
        };
        o.w.payee.pool_recover(&read).unwrap()
    };
    let l = run(&good, &kept).lines.remove(0);
    assert_eq!(
        (l.end, l.notes[0].v, l.deposit_no),
        (PqzPoolLineEnd::Live, Some(AMOUNT), no)
    );
    let head = l.entry.unwrap().entry;
    for e in [&kept, &head] {
        assert_eq!(run(&good, e).lines[0].end, PqzPoolLineEnd::Live);
        let r = run(&[given(no, &bad_oa(&o.c))], e);
        assert_eq!(r.unmatched, [PqzPoolIdentity::Leaf(i)]);
        assert!(r.lines.is_empty(), "no line of it");
        let r = run(&[], e);
        assert_eq!(
            r.lines[0].end,
            PqzPoolLineEnd::Waiting {
                position: i,
                on: PqzPoolWaits::Deposit
            }
        );
        assert_eq!(r.lines[0].nullifier, None);
    }
}

/// The two calls through the command door (`poolScan`'s `sinkCredits` and `needs`); the largest scan with its credits fits one
/// command.
#[test]
fn pass_scanned_through_the_door() {
    use scaas_ua::facade::pqz::CMD_MAX;
    use scaas_ua::facade::pqz_pool::{PqzPoolHandles, POOL_ENTRY_LEN, POOL_SCAN_MAX};
    let mut o = opening();
    let no = o.others(1);
    let i = o.pass(no, AMOUNT, o.c.seed_leg);
    let x = |b: &[u8]| format!("0x{}", hex::encode(b));
    let el = |e: &Elem| x(&e.map(u64::to_be_bytes).concat());
    let (t, h) = (o.w.t(), &o.w.hist);
    let (d, rec) = (&h.deliveries[0], &h.deposits[&no]);
    let delivery = json!({"leafIndex": i, "depositNo": u64::MAX.to_string(), "kemScheme": 1, "kemCt": x(&d.kem_ct),
        "sealedNote": x(&d.sealed_note), "creatorMemo": x(&d.creator_memo)});
    let (_, word, code) = given(no, &o.c);
    let r = &o.aud.record;
    let credit = json!({"depositNo": no, "word": x(&word), "code": x(&code), "auditor": {"ua": x(&AUD),
        "pqzKey": x(&o.aud.pk), "openKem": x(&o.aud.kem), "record": {"scope": 2, "version": r.version,
        "pqzKeyHash": x(&r.pqz_key_hash), "openKemHash": x(&r.open_kem_hash)}}});
    let mut b = json!({"token": {"chainUid": x(&t.chain_uid), "token": x(&t.token), "set": pqz_ffi::stmt::SET,
        "hashMatrix": 0, "poolPsid": x(&t.pool_psid)}, "creator": true, "opening": true, "readsAgreed": true,
        "nextIndex": h.next_index, "depositCount": h.deposit_count, "deliveryCount": 1, "firstDelivery": 0,
        "deliveries": [delivery], "leaves": [{"index": i, "leaf": el(&h.leaves[&i])}], "deposits": [],
        "versions": [{"version": 1, "kemPkHash": x(&o.w.hash(1))}], "kept": []});
    let call = |b: &Value| -> Value {
        let none = PqzPoolHandles::default();
        let r =
            o.w.payee
                .pool_call("poolScan", b.to_string().as_bytes(), &none);
        serde_json::from_str(&r.unwrap()).unwrap()
    };
    let first = call(&b);
    assert_eq!(first["needs"], json!([no.to_string()]));
    assert_eq!((&first["notes"], &first["kept"]), (&json!([]), &json!([])));
    let deposit = json!({"depositNo": no, "commitment": el(&rec.commitment), "leafIndex": rec.leaf_index, "source": 1, "status": rec.status});
    b["deposits"] = json!([deposit]);
    b["sinkCredits"] = json!([credit]);
    let second = call(&b);
    assert_eq!(second["needs"], json!([]));
    assert_eq!(second["notes"].as_array().unwrap().len(), 1);
    let len = |v: &Value| v.to_string().len() + 1;
    let most = len(&b)
        + POOL_RECOVER_BLOBS_MAX * len(&credit)
        + POOL_SCAN_MAX
            * (len(&delivery) + 2 * len(&b["leaves"][0]) + 2 * len(&deposit) + 2 * POOL_ENTRY_LEN);
    assert!(most <= CMD_MAX, "{most}");
}

/// Words that are no sink credit's, and keys that are not the auditor's of the record: `Argument`, no KEM key used.
#[test]
fn bad_credit_words_refused_before_the_key() {
    let mut o = opening();
    let no = o.others(1);
    o.pass(no, AMOUNT, o.c.seed_leg);
    let run = |sinks: &[Given], aud: &Auditor| {
        o.with(&o.w.hist, sinks, Some(aud), &[], |p| o.w.payee.pool_scan(p))
    };
    let g = given(no, &o.c);
    assert_eq!(
        run(std::slice::from_ref(&g), &o.aud).unwrap().notes.len(),
        1,
        "control"
    );
    let before = vectors_pqz_pool_kem_uses();
    let aud = |f: &dyn Fn(&mut Auditor)| {
        let mut a = o.aud.clone();
        f(&mut a);
        a
    };
    let code = |f: &dyn Fn(&mut Sink)| {
        let mut c = o.c.clone();
        f(&mut c);
        given(no, &c)
    };
    let (w, off) = (g.1, word(17, 16 + LAYOUT.pkp, false));
    let many: Vec<Given> = (0..=POOL_RECOVER_BLOBS_MAX as u64)
        .map(|n| (n, w, g.2.clone()))
        .collect();
    for (what, sinks, a) in [
        ("offsets", vec![(no, off, g.2.clone())], o.aud.clone()),
        ("no STOP", vec![(no, w, g.2[1..].to_vec())], o.aud.clone()),
        (
            "another recipient",
            vec![code(&|c| c.to[0] ^= 1)],
            o.aud.clone(),
        ),
        ("given twice", vec![g.clone(), g.clone()], o.aud.clone()),
        ("one over the bound", many, o.aud.clone()),
        (
            "another version",
            vec![g.clone()],
            aud(&|a| a.record.version += 1),
        ),
        (
            "a registry key",
            vec![g.clone()],
            aud(&|a| a.record.scope = 1),
        ),
        (
            "a key off its record",
            vec![g.clone()],
            aud(&|a| a.record.pqz_key_hash[0] ^= 1),
        ),
        (
            "a KEM key off its record",
            vec![g.clone()],
            aud(&|a| a.kem[9] ^= 1),
        ),
        (
            "a KEM key cut short",
            vec![g.clone()],
            aud(&|a| {
                a.kem.pop();
            }),
        ),
    ] {
        assert_eq!(run(&sinks, &a).err(), Some(Error::Argument), "{what}");
    }
    // a token without openings has no such credit
    let (l, d, v) = (o.w.hist.leaves(), o.w.hist.deposits(), o.w.versions());
    let sinks = [g];
    let sinks = sink_words(&sinks, Some(&o.aud));
    let p = PqzPoolPages {
        sinks: &sinks,
        ..o.w.hist.pages(&l, &d, &v, &[], true)
    };
    assert_eq!(o.w.payee.pool_scan(&p).err(), Some(Error::Argument));
    assert_eq!(vectors_pqz_pool_kem_uses(), before, "no key used");
}

// ------------------------------------------------------------------ the proving calls (owner 2026-12-24)

/// The opening token's rules.
const RULES: PqzPoolRules = PqzPoolRules {
    creator: true,
    association: false,
    auditor_link: false,
    withdraw_form: 2,
    auditor: true,
    opening: true,
    key_scope: 2,
    reads_agreed: true,
};
const SENDER: PqzPoolSender = PqzPoolSender {
    relayer: [0xAB; 20],
    fee_recipient: [0xCD; 32],
    valid_until_block: 900,
};

/// A received note at a proving call: its path at the head, the pool's domain.
struct Spent {
    t: PqzPoolToken,
    domain: PqzPoolDomain,
    path: TreePath,
    root: [Elem; 1],
    count: u64,
}
impl O {
    fn spent(&self, i: u32) -> Spent {
        let (h, t) = (&self.w.hist, self.w.t());
        let leaves: Vec<Elem> = h.leaves.values().copied().collect();
        let run = Trees::new(t.set, t.matrix, &t.chain_uid, &t.token)
            .leaf_run(&TreeState::empty(), &[&leaves], Some(&TreeFollow::new(i)))
            .unwrap();
        Spent {
            domain: PqzPoolDomain {
                contract: t.token,
                chain_id: 22779,
                chain_uid: t.chain_uid,
            },
            path: run.path.unwrap(),
            root: [run.root],
            count: h.next_index,
            t,
        }
    }
    /// The words of the line `no`, its credit `c` under the auditor's keys `aud`.
    fn line<'a>(
        &self,
        no: u64,
        c: Option<&'a Given>,
        aud: Option<&'a Auditor>,
    ) -> PqzPoolLineWords<'a> {
        PqzPoolLineWords {
            deposit_count: self.w.hist.deposit_count,
            deposit: (no, self.w.hist.deposits[&no]),
            credit: c.map(|c| sink_words(std::slice::from_ref(c), aud)[0]),
        }
    }
    /// The delivery record `d` as its payee hands it to a proving call.
    fn at(&self, d: &PqzPoolDeliveryWords, s: &Spent) -> PqzPoolDeliveryAt {
        let own = d.deposit_no != u64::MAX;
        PqzPoolDeliveryAt {
            chain_uid: s.t.chain_uid,
            token: s.t.token,
            deposit_no: d.deposit_no,
            kem_version: 1,
            kem_ct: d.kem_ct.clone(),
            sealed_note: d.sealed_note.clone(),
            commitment: own.then(|| self.w.hist.deposits[&d.deposit_no].commitment),
            leaf: (!own).then_some(s.path.leaf),
        }
    }
}
impl Spent {
    fn args<'a>(
        &'a self,
        opening: PqzPoolOpening<'a>,
        line: Option<PqzPoolLineWords<'a>>,
    ) -> PqzPoolSpendArgs<'a> {
        PqzPoolSpendArgs {
            token: &self.t,
            domain: &self.domain,
            rules: RULES,
            note: PqzPoolNoteSpent {
                path: &self.path,
                roots: &self.root,
                leaf_count: self.count,
                opening,
                line,
                association: None,
            },
            sender: SENDER,
            fee: 1,
            fee_l: 0,
            pass: None,
        }
    }
}

/// F-1: a received pass and a received deposit, each from its kept entry and from its delivery record, in a withdraw and in a
/// cooperative exit: proved only with the line's good credit; without its words the refusal has its own name; no proof before.
#[test]
fn received_note_proved_only_with_its_credit() {
    for deposit in [false, true] {
        let mut o = opening();
        let no = match deposit {
            true => o.deposit(AMOUNT, o.c.seed_leg, true),
            false => o.others(1),
        };
        let i = match deposit {
            true => o.w.hist.deposits[&no].leaf_index,
            false => o.pass(no, AMOUNT, o.c.seed_leg),
        };
        let (other, good) = (o.others(2), given(no, &o.c));
        let kept = o.scan(&o.w.hist, std::slice::from_ref(&good), &[]).kept;
        let (s, bad) = (o.spent(i), given(no, &bad_oa(&o.c)));
        let at = o.at(&o.w.hist.deliveries[0], &s);
        let needed = Some(Error::PqzSinkCreditNeeded);
        let elsewhere = (other, good.1, good.2.clone());
        let aud = Some(&o.aud);
        let cases = [
            ("no words", None, needed),
            ("the record alone", Some(o.line(no, None, None)), needed),
            (
                "another deposit's record",
                Some(o.line(other, None, None)),
                needed,
            ),
            (
                "a credit under another number",
                Some(o.line(no, Some(&elsewhere), aud)),
                needed,
            ),
            (
                "the auditor's opening changed",
                Some(o.line(no, Some(&bad), aud)),
                Some(Error::Argument),
            ),
            (
                "the auditor's keys not given",
                Some(o.line(no, Some(&good), None)),
                Some(Error::Argument),
            ),
            ("control", Some(o.line(no, Some(&good), aud)), None),
        ];
        for delivered in [false, true] {
            let open = || match delivered {
                true => PqzPoolOpening::Delivered(&at),
                false => PqzPoolOpening::Kept(&kept[0].entry),
            };
            for (what, line, want) in &cases {
                let what = format!("deposit {deposit}, delivered {delivered}: {what}");
                let before = vectors_pqz_pool_proves();
                let a = s.args(open(), *line);
                let w = o.w.payee.prove_withdraw(&a, [0xEE; 32], 5);
                assert_eq!(w.err(), *want, "{what}, withdraw");
                let exit = PqzPoolRagequitArgs {
                    token: &s.t,
                    domain: &s.domain,
                    rules: RULES,
                    depositor: PAYER_UA,
                    deposit_no: u32::try_from(no).unwrap(),
                    leaf: s.path.leaf,
                    leaf_index: i,
                    leaf_count: s.count,
                    opening: open(),
                    line: *line,
                    to: PqzPoolRagequitTo::Cooperative {
                        depositor: PAYER_UA,
                        value: AMOUNT,
                    },
                    valid_until_block: 900,
                };
                let q = o.w.payee.prove_ragequit(&exit);
                assert_eq!(q.err(), *want, "{what}, exit");
                let proofs = if want.is_none() { 2 } else { 0 };
                assert_eq!(vectors_pqz_pool_proves(), before + proofs, "{what}");
            }
        }
        // a token without openings takes no such words
        let mut a = s.args(PqzPoolOpening::Delivered(&at), cases[6].1);
        a.rules.opening = false;
        let w = o.w.payee.prove_withdraw(&a, [0xEE; 32], 5);
        assert_eq!(w.err(), Some(Error::Argument), "no openings");
    }
}

/// A public deposit's delivery handed straight to a pass (LA-4's last case): the record alone settles the line, and the seed its
/// payer sealed there, which would make the line a hidden one, does not stop the pass.
#[test]
fn delivered_note_of_a_public_line_passed_without_a_seed() {
    let mut o = opening();
    let h = o.w.hist.hash();
    let p = h.pre(&o.a(), &[21; 8]);
    let note = PqzPoolNote {
        v: V,
        beta: false,
        rho: [21; 8],
        deposit_no: u64::MAX,
        seed_leg: [7; 32],
    };
    let (no, i) =
        o.w.hist
            .public_deposit(p, V, false, Some(o.sealed(&note, &p)));
    let (s, q) = (o.spent(i), o.w.request(1, 4));
    let at = o.at(&o.w.hist.deliveries[0], &s);
    let shown = PqzPoolPassShown {
        payee: q.terms(),
        change: V - 6,
        lines: pass_lines(true, false),
    };
    let run = |line| {
        let mut a = s.args(PqzPoolOpening::Delivered(&at), line);
        a.pass = Some(PqzPoolPass {
            request: &q.1,
            hidden_line: false,
            shown: &shown,
        });
        o.w.payee.prove_withdraw(&a, [0xEE; 32], 5)
    };
    assert_eq!(run(None).err(), Some(Error::PqzSinkCreditNeeded));
    let b = run(Some(o.line(no, None, None))).unwrap();
    let d = &b.op["delivery"];
    let next = PqzPoolDeliveryAt {
        deposit_no: u64::MAX,
        kem_ct: history_hex(&d["kemCt"]),
        sealed_note: history_hex(&d["sealedNote"]),
        commitment: None,
        leaf: Some(history_digest(&b.op["changeLeaf"])),
        ..at.clone()
    };
    let n = o.w.payee.vectors_open_delivery(&next).unwrap();
    assert_eq!((n.v, n.beta), (V - 6, true));
}

/// LA-6: a note of a hidden line brings its step-1 seed. A pass of it says so (`hidden_line`, the line shown) and hands the seed
/// on, with which the next payee's scan accepts the change; a change kept keeps it too, through a recovery's step.
#[test]
fn change_of_a_hidden_line_keeps_its_seed() {
    let mut o = opening();
    let no = o.deposit(AMOUNT, o.c.seed_leg, true);
    let good = [given(no, &o.c)];
    let kept = o.scan(&o.w.hist, &good, &[]).kept.remove(0).entry;
    let (s, q) = (
        o.spent(o.w.hist.deposits[&no].leaf_index),
        o.w.request(1, 4),
    );
    let line = Some(o.line(no, Some(&good[0]), Some(&o.aud)));
    let run = |hidden_line, shown_line| {
        let shown = PqzPoolPassShown {
            payee: q.terms(),
            change: AMOUNT - 6,
            lines: pass_lines(true, shown_line),
        };
        let mut a = s.args(PqzPoolOpening::Kept(&kept), line);
        a.pass = Some(PqzPoolPass {
            request: &q.1,
            hidden_line,
            shown: &shown,
        });
        o.w.payee.prove_withdraw(&a, [0xEE; 32], 5)
    };
    let before = vectors_pqz_pool_proves();
    let refused = Some(Error::Argument);
    assert_eq!(run(false, false).err(), refused, "the line not told");
    assert_eq!(run(true, false).err(), refused, "the line not shown");
    assert_eq!(vectors_pqz_pool_proves(), before);
    let b = run(true, true).unwrap();
    let d = &b.op["delivery"];
    let d = ["kemCt", "sealedNote", "creatorMemo"].map(|k| history_hex(&d[k]));
    let mut h = o.w.hist.clone();
    let [ct, sealed, memo] = d;
    let j = h.change(history_digest(&b.op["changeLeaf"]), (ct, sealed, memo));
    let seen = o.scan(&h, &good, &[]);
    let n = seen.notes.iter().find(|n| n.position == Some(j));
    assert_eq!(n.map(|n| n.v), Some(AMOUNT - 6), "the next payee's scan");

    // the change kept, followed by a recovery, its head held to the same credit by a later scan
    let a = s.args(PqzPoolOpening::Kept(&kept), line);
    let b = o.w.payee.prove_withdraw(&a, [0xEE; 32], 5).unwrap();
    let nf = &b.op["nullifier"];
    let key = [history_hex(&nf["w0"]), history_hex(&nf["w1"])].concat();
    let [v0, v1, ..] = history_digest(&b.op["vMemo"]);
    let mut h = o.w.hist.clone();
    let j = h.push_leaf(history_digest(&b.op["changeLeaf"]));
    let spends = [PqzPoolSpendWords {
        key: keccak256(&key),
        kind: 1,
        change_index: j,
        w: 5,
        fee: 1,
        fee_b: 0,
        fee_l: 0,
        salt: history_hex(&b.op["salt"]).try_into().unwrap(),
        v_memo: [v0, v1],
        cw: [0; 8],
        w_memo: [0; 8],
        hidden: false,
        paid: None,
    }];
    let (l, d, w) = (h.leaves(), h.deposits(), sink_words(&good, Some(&o.aud)));
    let read = PqzPoolRecoverRead {
        token: &h.token,
        creator: true,
        opening: true,
        reads_agreed: true,
        next_index: Some(h.next_index),
        deposit_count: Some(h.deposit_count),
        leaf_page: (0, &[]),
        leaves: &l,
        deposits: &d,
        sinks: &w,
        own: &[],
        spends: &spends,
        deliveries: &[],
        first_delivery: None,
        delivery_count: None,
        carries: &[],
        entries: &[&kept],
    };
    let l = o.w.payee.pool_recover(&read).unwrap().lines.remove(0);
    assert_eq!((l.end, l.notes.len()), (PqzPoolLineEnd::Live, 2));
    let again = o.recheck(&h, &good, &l.entry.unwrap().entry);
    let n = again.notes.first().map(|n| (n.position, n.v));
    assert_eq!(n, Some((Some(j), AMOUNT - 6)), "the recovered change");
}

/// The line's words through the command door (`note.line`, `poolRagequit`'s `line`).
#[test]
fn line_handed_through_the_door() {
    use scaas_ua::facade::pqz_pool::PqzPoolHandles;
    let mut o = opening();
    let no = o.others(1);
    let i = o.pass(no, AMOUNT, o.c.seed_leg);
    let g = given(no, &o.c);
    let kept = o.scan(&o.w.hist, std::slice::from_ref(&g), &[]).kept;
    let (s, rec, r) = (o.spent(i), &o.w.hist.deposits[&no], &o.aud.record);
    let x = |b: &[u8]| format!("0x{}", hex::encode(b));
    let el = |e: &Elem| x(&e.map(u64::to_be_bytes).concat());
    let token = json!({"chainUid": x(&s.t.chain_uid), "token": x(&s.t.token), "set": pqz_ffi::stmt::SET,
        "hashMatrix": 0, "poolPsid": x(&s.t.pool_psid)});
    let domain =
        json!({"contract": x(&s.t.token), "chainId": 22779, "chainUid": x(&s.t.chain_uid)});
    let rules = json!({"creator": true, "association": false, "auditorLink": false, "withdrawForm": 2,
        "auditor": true, "opening": true, "keyScope": 2, "readsAgreed": true});
    let line = json!({"depositCount": o.w.hist.deposit_count,
        "deposit": {"depositNo": no, "commitment": el(&rec.commitment), "leafIndex": rec.leaf_index,
            "source": rec.source, "status": rec.status},
        "sinkCredit": {"depositNo": no, "word": x(&g.1), "code": x(&g.2), "auditor": {"ua": x(&AUD),
            "pqzKey": x(&o.aud.pk), "openKem": x(&o.aud.kem), "record": {"scope": 2, "version": r.version,
            "pqzKeyHash": x(&r.pqz_key_hash), "openKemHash": x(&r.open_kem_hash)}}}});
    let mut spend = json!({"recipient": x(&[0xEE; 32]), "amount": 5, "args": {"token": token, "domain": domain,
        "rules": rules, "fee": 1, "feeL": 0,
        "sender": {"relayer": x(&[0xAB; 20]), "feeRecipient": x(&[0xCD; 32]), "validUntilBlock": 900},
        "note": {"path": {"index": i, "leaf": el(&s.path.leaf),
            "siblings": s.path.siblings.iter().map(el).collect::<Vec<_>>()},
            "roots": [el(&s.root[0])], "leafCount": s.count, "opening": {"kept": kept[0].entry}}}});
    let mut exit = json!({"token": token, "domain": domain, "rules": rules, "depositor": x(&PAYER_UA),
        "depositNo": no, "leaf": el(&s.path.leaf), "leafIndex": i, "leafCount": s.count,
        "opening": {"kept": kept[0].entry}, "validUntilBlock": 900,
        "to": {"cooperative": {"depositor": x(&PAYER_UA), "value": AMOUNT}}});
    let call = |name: &str, b: &Value| {
        let none = PqzPoolHandles::default();
        o.w.payee
            .pool_call(name, b.to_string().as_bytes(), &none)
            .err()
    };
    let needed = Some(Error::PqzSinkCreditNeeded);
    assert_eq!(call("poolWithdraw", &spend), needed);
    assert_eq!(call("poolRagequit", &exit), needed);
    spend["args"]["note"]["line"] = line.clone();
    exit["line"] = line;
    assert_eq!(call("poolWithdraw", &spend), None);
    assert_eq!(call("poolRagequit", &exit), None);
}
