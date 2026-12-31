// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vector files of the payments with the second auditor (spec 2026-12-27-second-auditor; UNAUDITED), apart from the files
//! before them, whose bytes stay: `proof_pqzl_aud2.json`, `negative_aud2.json`, `opening_aud2.json`.
use super::*;
use pqz_ffi::fixture as fx;
use pqz_ffi::opening::{self as op, Party as Reader, Role, Sealer};
use pqz_ffi::payout_seed as ps;
use pqz_ffi::stmt::aud2::{
    is_aud2_id, parse_aud2, Aud2Form, AUD2_FORMS, OP_TRANSFER_AUD2, OP_TRANSFER_TAX_AUD2,
    PQZL_AUD2_ID, PQZL_AUD2_SPLIT_ID,
};
use pqz_ffi::tax::{
    self, Group, GroupAuditor, GroupLeg, GroupSecond, Party, Payment, RefContext, Reference, Source,
};

/// An honest input: the case, its form (`None`: C's disclosure), op, statement, proof.
struct Base {
    case: String,
    form: Option<&'static Aud2Form>,
    op: u8,
    stmt: Vec<u8>,
    proof: Vec<u8>,
}

fn id_name(id: &[u8]) -> &'static str {
    ["pqzl_aud2", "pqzl_aud2_split"][(id == PQZL_AUD2_SPLIT_ID) as usize]
}

/// Proved twice, taken by both verifiers and off chain; the row's fields from the statement on.
fn proved(
    case: &str,
    opc: u8,
    stmt: &[u8],
    wit: &[u8],
    i: u8,
) -> (Vec<u8>, Vec<(&'static str, J)>) {
    let (id, rnd) = (&stmt[32..64].try_into().expect("an id"), [i; 32]);
    let p = prove(id, opc, stmt, wit, &rnd);
    assert_eq!(p, prove(id, opc, stmt, wit, &rnd), "{case}: twice");
    let inp = st::input(opc, stmt, &p);
    assert_eq!(offchain(&inp), Ok(true), "{case}: off-chain");
    let g = pqzl::verify_generic(opc, stmt, &p).expect("no fault");
    assert!(g, "{case}: generic");
    let served = precompile(&inp).0 == "1";
    assert_eq!(served, *id == PQZL_AUD2_ID, "{case}: precompile");
    eprintln!("pqzl_aud2 {case} proof {:6} B", p.len());
    let kv = vec![
        ("stmt", hx(stmt)),
        ("stmt_keccak", hx(&keccak(&[stmt]))),
        ("wit", hx(wit)),
        ("wit_keccak", hx(&keccak(&[wit]))),
        ("rnd32", hx(&rnd)),
        ("proof_bytes", J::from(p.len())),
        ("proof_keccak", hx(&keccak(&[&p]))),
        ("proof_fnv", J::from(fnv(&p))),
        ("expect", J::from(true)),
        ("precompile", J::from(served)),
        ("proof", hx(&p)),
    ];
    (p, kv)
}

fn proof_file() -> ((String, String), Vec<Base>) {
    let (mut rows, mut bases) = (Vec::new(), Vec::new());
    for (i, f) in AUD2_FORMS.iter().enumerate() {
        let c = fx::aud2_case(i).expect(f.name);
        let (taxed, m) = (f.op == OP_TRANSFER_TAX_AUD2, f.place.len());
        let (p, tail) = proved(f.name, f.op, &c.stmt, &c.wit, 0xB0 + i as u8);
        let keys: Vec<[u8; 32]> = if taxed {
            fx::TAX_SEEDS[1..1 + m].to_vec()
        } else {
            (0..m).map(|j| [0x60 + j as u8; 32]).collect()
        };
        let amounts: &[u64] = if taxed {
            &fx::TAX_AMOUNTS
        } else {
            &fx::AUD2_AMOUNTS
        };
        let word = |i: usize| hx(&c.stmt[32 * i..32 * i + 32]);
        let mut kv = vec![
            ("case", J::from(f.name)),
            ("op", J::from(f.op)),
            ("id", J::from(id_name(&c.stmt[32..64]))),
            ("split", J::from(f.split as u8)),
            ("feeLeg", J::from(f.fee as u8)),
            ("auditorOn", J::from(f.aud as u8)),
            ("groups", J::from(f.groups)),
            ("pk_f", hx(&fx::TAX_SEEDS[0])),
            ("leg_keys", J::A(keys.iter().map(|k| hx(k)).collect())),
        ];
        kv.extend(f.aud.then(|| ("pk_a", hx(&fx::TAX_SEEDS[4]))));
        kv.extend([
            ("pk_c", hx(&fx::AUD2_SEED)),
            ("sigma_seed_enc", hx(&fx::TAX_SIGMA_SEED)),
            ("balance", J::from(fx::BALANCE)),
            ("seed_enc", hx(&fx::aud2_seed_enc(i))),
            ("amounts", nums(&amounts[..m])),
            ("header", J::A((0..20).map(word).collect())),
        ]);
        kv.push(if taxed {
            ("block", J::A((20..32).map(word).collect()))
        } else {
            ("payId", word(20))
        });
        if !c.memo.is_empty() {
            let uas = if taxed {
                vec![word(20), word(21), word(22)][..m].to_vec()
            } else {
                (0..m).map(|j| hx(&fx::leg_ua(j))).collect()
            };
            kv.extend([
                ("uas", J::A(uas)),
                ("memo_key_seed", hx(&fx::MEMO_KEY_SEED)),
                ("memo", hx(&c.memo)),
            ]);
        }
        kv.extend(tail);
        rows.push(o(kv));
        bases.push(Base {
            case: f.name.into(),
            form: Some(f),
            op: f.op,
            stmt: c.stmt,
            proof: p,
        });
    }
    let mut discs = Vec::new();
    for (i, (of, leg, c)) in fx::aud2_disclose_cases()
        .expect("C's disclosures")
        .into_iter()
        .enumerate()
    {
        let w = |i: usize| hx(&c.stmt[32 * i..32 * i + 32]);
        let case = match (of.name, of.place[leg].1) {
            ("aud2m80", w) => format!("DISCLOSE-AUD2-w{w}"),
            (of, w) => format!("DISCLOSE-AUD2-{of}-w{w}"),
        };
        let (p, tail) = proved(&case, 5, &c.stmt, &c.wit, 0xE0 + i as u8);
        let mut kv = vec![
            ("case", J::from(case.as_str())),
            ("op", J::from(5u8)),
            ("id", J::from("pqzl_aud2")),
            ("pk_c", hx(&fx::AUD2_SEED)),
            ("of", J::from(of.name)),
            ("leg", J::from(leg)),
            ("window", J::from(of.place[leg].1)),
            ("words", J::A((0..9).map(w).collect())),
        ];
        kv.extend(tail);
        discs.push(o(kv));
        bases.push(Base {
            case,
            form: None,
            op: 5,
            stmt: c.stmt,
            proof: p,
        });
    }
    let f = file(
        "proof_pqzl_aud2.json",
        "PQZL proofs of the payments with the second auditor C (spec 2026-12-27-second-auditor SAU-20 to SAU-25; UNAUDITED): op 18 \
         aud2m<M><A> (M legs) and aud2s<A> (an opening token's one leg), op 19 aud2t<S><F><A>, A the state's auditor. stmt = the \
         header (20 words) || payId, on op 19 the rule block (12 words) || pk_f || the legs' keys || [pk_a] || pk_c || u || v of \
         the sender's total (Enc([pk_f], [balance], sigma_seed_enc)) || the leg groups' u || [op 19, S = 1: u_f] || the legs' v \
         || v_f || [v_a of each leg] || v_c of each leg, on op 19 of the payee's alone || [aud2s: u_f]. groups: the number of \
         randomness groups, the sender's own among them. A group is one Enc to its legs, then (its first group, no opening) pk_f \
         with the new balance, then pk_a once per leg at the leg's window, then pk_c once per copy at the leg's window; op 18 \
         holds S_AUD legs per group with C alone and S_AUD2 with both. Seeds: seed_enc_g; with an opening seed_leg, and \
         seed_grp(g) on op 19, the sender's own group from seed_enc. New balance = balance - fee - the amounts. wit: \
         s_f || e_f || (r || e1) per group || e2 of each leg || of v_f || of each v_a || of each v_c || digits of each amount || of \
         the new balance. header words 6 and 10 of aud2m are recipientsHash and M. disclosures: C's opening of its copy of \
         a leg of the case `of` (SAU-50), op 5, kind word 3 + 256 window. Deterministic (fixed rnd32). expect: both PQZL verifiers and \
         the off-chain entry; precompile: its answer (never the split id's).",
        vec![
            (
                "proof_system_ids",
                o(vec![
                    ("pqzl_aud2", hx(&PQZL_AUD2_ID)),
                    ("pqzl_aud2_split", hx(&PQZL_AUD2_SPLIT_ID)),
                ]),
            ),
            (
                "params",
                o(vec![
                    ("max_proof", J::from(st::aud2::MAX_PROOF_AUD2)),
                    ("s_aud", J::from(st::S_AUD)),
                    ("s_aud2", J::from(st::aud2::S_AUD2)),
                ]),
            ),
            ("rows", J::A(rows)),
            ("disclosures", J::A(discs)),
        ],
    );
    (f, bases)
}

/// Per case one row per decoder rule, per relation row and per object of C, from its honest input.
fn negatives(bases: &[Base]) -> Vec<(String, usize, Vec<E>)> {
    let w = |x: u64| st::u64_word(x).to_vec();
    let mut v = Vec::new();
    for (i, b) in bases.iter().enumerate() {
        let (s, n, pl, h) = (&b.stmt, b.stmt.len(), b.proof.len(), |i: usize| 32 * i);
        let split = s[32..64] == PQZL_AUD2_SPLIT_ID;
        let mut add = |name: &str, e: Vec<E>| v.push((format!("{}: {name}", b.case), i, e));
        let more = |at: usize| {
            let x = st::word_u64(&s[at..at + 32].try_into().expect("a word")).expect("a number");
            vec![E::StmtSet(at, w(x + 1))]
        };
        add(
            "unknown proofSystemId (zero word)",
            vec![E::StmtSet(32, vec![0; 32])],
        );
        for (name, id) in [
            ("PQZL", PQZL_ID),
            ("PQZL split", st::PQZL_SPLIT_ID),
            ("PQZL tax", st::tax::PQZL_TAX_ID),
            ("PQZL tax split", st::tax::PQZL_TAX_SPLIT_ID),
        ] {
            add(
                &format!("{name} proofSystemId"),
                vec![E::StmtSet(32, id.to_vec())],
            );
        }
        let other = if split {
            PQZL_AUD2_ID
        } else {
            PQZL_AUD2_SPLIT_ID
        };
        add(
            "the other aud2 proofSystemId",
            vec![E::StmtSet(32, other.to_vec())],
        );
        add("statement length - 1", vec![E::StmtResize(n - 1)]);
        add("statement length + 1", vec![E::StmtResize(n + 1)]);
        add("header cut", vec![E::StmtResize(200)]);
        add(
            "last coefficient = q",
            vec![E::StmtSet(n - 8, Q.to_be_bytes().to_vec())],
        );
        add("empty proof", vec![E::ProofResize(0)]);
        add(
            "MAX_PROOF + 1",
            vec![E::ProofResize(st::aud2::MAX_PROOF_AUD2 + 1)],
        );
        add(
            "proof middle byte bit 3 flipped",
            vec![E::ProofFlip(pl / 2, 3)],
        );
        // on every payment form this is the edit of a `v_c{j}` below too, under a second name: one input fewer than names;
        // it goes at the next change of the file's rows (review O-5)
        add(
            "the last object's low bit flipped",
            vec![E::StmtFlip(n - 1, 0)],
        );
        let Some(f) = b.form else {
            add(
                "kind 3 of another window",
                vec![E::StmtSet(h(8), w(3 + 256 * u64::from(s[h(8) + 30] == 0)))],
            );
            add(
                "kind window S_AUD",
                vec![E::StmtSet(h(8), w(3 + 256 * st::S_AUD as u64))],
            );
            add("kind 2", vec![E::StmtSet(h(8), w(2))]);
            add("amount + 1", more(h(7)));
            continue;
        };
        let taxed = f.op == OP_TRANSFER_TAX_AUD2;
        let bl = |i: usize| 32 * (20 + i);
        let twin = if taxed { st::tax::OP_TRANSFER_TAX } else { 7 };
        add("under the twin's op", vec![E::Op(twin)]);
        add(
            "under the other aud2 op",
            vec![E::Op(OP_TRANSFER_AUD2 + OP_TRANSFER_TAX_AUD2 - f.op)],
        );
        add("auditorOn 2", vec![E::StmtSet(h(st::H_AUDITOR_ON), w(2))]);
        add(
            "auditorOn flipped",
            vec![E::StmtSet(h(st::H_AUDITOR_ON), w(!f.aud as u64))],
        );
        add("fee 2^64", vec![E::StmtSet(h(st::H_FEE) + 23, vec![1])]);
        add("amount 1", vec![E::StmtSet(h(st::H_AMOUNT), w(1))]);
        add("salt high half", vec![E::StmtSet(h(st::H_SALT), vec![1])]);
        if taxed {
            add("toUA 1", vec![E::StmtSet(h(st::H_TO), w(1))]);
            add(
                "feePayee flipped",
                vec![E::StmtSet(bl(2), w(!f.fee as u64))],
            );
            add(
                "taxRateLo over its range",
                vec![E::StmtSet(bl(3), w(st::tax::TAX_PPM + 1))],
            );
            add("row L: taxFloor + 1", more(bl(4)));
            if f.fee {
                add("row F: feeFloor + 1", more(bl(9)));
            }
            add("payId changed", vec![E::StmtFlip(bl(10) + 31, 0)]);
        } else {
            add("payId changed", vec![E::StmtFlip(bl(0) + 31, 0)]);
        }
        if taxed || f.split {
            add("recipient 1", vec![E::StmtSet(h(st::H_RECIPIENT), w(1))]);
        } else {
            for m in [0, 3, 16] {
                add(&format!("M {m}"), vec![E::StmtSet(h(st::H_LEGS), w(m))]);
            }
            let m = if f.place.len() == 8 {
                4
            } else {
                2 * f.place.len() as u64
            };
            add("another built M", vec![E::StmtSet(h(st::H_LEGS), w(m))]);
        }
        add("row 7: fee + 1", more(h(st::H_FEE)));
        // the objects of C and of the state's auditor, by their places in the statement
        let x = parse_aud2(f.op, s).expect("honest");
        let at = |o: &[u8]| o.as_ptr() as usize - s.as_ptr() as usize;
        add("pk_c low bit flipped", vec![E::StmtFlip(at(x.pk_c) + 7, 0)]);
        for j in 0..f.copies {
            let c = x.v_c(j).expect("a copy");
            add(
                &format!("v_c{j} low bit flipped"),
                vec![E::StmtFlip(at(c) + 127, 0)],
            );
            add(
                &format!("v_c{j} is the leg's v"),
                vec![E::StmtSet(at(c), x.v(j).to_vec())],
            );
        }
        if f.copies > 1 {
            let (a, c) = (x.v_c(0).expect("a copy"), x.v_c(1).expect("a copy"));
            add(
                "v_c0 and v_c1 swapped",
                vec![E::StmtSet(at(a), c.to_vec()), E::StmtSet(at(c), a.to_vec())],
            );
        }
        if let (Some(pk), Some(a)) = (x.pk_a, x.v_a(0)) {
            let c = x.v_c(0).expect("a copy");
            add(
                "pk_a and pk_c swapped",
                vec![
                    E::StmtSet(at(pk), x.pk_c.to_vec()),
                    E::StmtSet(at(x.pk_c), pk.to_vec()),
                ],
            );
            add(
                "v_a0 and v_c0 swapped",
                vec![E::StmtSet(at(a), c.to_vec()), E::StmtSet(at(c), a.to_vec())],
            );
        }
        // another form's proof, of the same op where it has one
        let q = bases
            .iter()
            .find(|q| q.op == b.op && q.case != b.case)
            .expect("another form");
        add(
            "another form's proof",
            vec![E::TaxProofFrom(q.case.clone(), q.proof.clone())],
        );
    }
    v
}

fn negative_file(bases: &[Base]) -> (String, String) {
    let none = Default::default();
    let mp = MProofs::new();
    let rows = negatives(bases)
        .into_iter()
        .map(|(name, i, edits)| {
            let b = &bases[i];
            let input = apply_to(&edits, b.op, b.stmt.clone(), b.proof.clone(), 0, &none, &mp);
            let (out, reason) = precompile(&input);
            assert_eq!(out, "0", "negative accepted: {name}");
            assert_eq!(offchain(&input), Ok(false), "accepted off-chain: {name}");
            if let Ok(d) = pqz_ffi::decode(&input) {
                let id = d.stmt.proof_system_id().is_some_and(|i| is_aud2_id(i));
                assert!(id, "{name}: decoded under another id");
                let g = pqzl::verify_generic(d.op, d.stmt_bytes, d.proof).expect("no fault");
                assert!(!g, "{name}: generic verifier");
            }
            o(vec![
                ("name", J::from(name.as_str())),
                ("case", J::from(b.case.as_str())),
                ("edits", J::A(edits.iter().map(E::json).collect())),
                ("input_bytes", J::from(input.len())),
                (
                    "input_sha3",
                    hx(&<Sha3_256 as sha3::Digest>::digest(&input)),
                ),
                ("expect", J::from(out)),
                ("offchain", J::from("0")),
                ("reason", J::from(reason)),
            ])
        })
        .collect();
    file(
        "negative_aud2.json",
        "Inputs of the payments with the second auditor that must give 0 (spec 2026-12-27-second-auditor; UNAUDITED): the edits of \
         negative.json on a row of proof_pqzl_aud2.json, by its case; tax_proof_from = the proof of another case of that file. \
         expect: the precompile; offchain: the off-chain entry; reason: the decoder's Reject, or verify (both PQZL verifiers \
         refuse).",
        vec![("rows", J::A(rows))],
    )
}

const UAS: [[u8; 32]; 5] = [[0x11; 32], [0x22; 32], [0x33; 32], [0xA0; 32], [0xC0; 32]];
const KVS: [u64; 5] = [3, 4, 5, 6, 7];
const CHAIN: [u8; 32] = [0xC1; 32];
const TOKEN: [u8; 20] = [0x70; 20];

/// The aad of the opening of `vs` to the reader `who`, from the spec's preimage.
fn aad_of(who: usize, u: &[u8], vs: &[[u8; 128]]) -> Vec<u8> {
    let packed: Vec<u8> = vs.iter().flat_map(|v| op::pack(v)).collect();
    let h = keccak(&[&op::pack(u), &packed]);
    [&CHAIN[..], &TOKEN, &UAS[who], &KVS[who].to_be_bytes(), &h].concat()
}

/// One opening, its coins, info and aad from the spec's preimages written here.
fn opening_row(
    label: &str,
    seed: &[u8],
    named: &[u8],
    (who, kem_seed, kem_pk): (usize, &[u8; 96], &[u8]),
    u: &[u8],
    vs: &[[u8; 128]],
    sealed: &[u8],
) -> J {
    let coins = shake256(
        &[
            label.as_bytes(),
            b"-COINS-V1",
            seed,
            named,
            &keccak(&[kem_pk]),
        ],
        64,
    );
    let mut kv = vec![("role", J::from(named[0]))];
    kv.extend(named.get(1).map(|&l| ("leg", J::from(l))));
    kv.extend([
        ("keyVersion", J::from(KVS[who])),
        ("openKemSeed", hx(kem_seed)),
        ("kemPk_keccak", hx(&keccak(&[kem_pk]))),
        ("coins", hx(&coins)),
        (
            "kek_info",
            hx(&[label.as_bytes(), b"-KEK-V1", named].concat()),
        ),
        ("aad", hx(&aad_of(who, u, vs))),
        ("opening", hx(sealed)),
    ]);
    o(kv)
}

fn hexes<T: AsRef<[u8]>>(v: impl IntoIterator<Item = T>) -> J {
    J::A(v.into_iter().map(|x| hx(x.as_ref())).collect())
}

/// The readers' keys: the payee, the tax account, the fee payee, the state's auditor, C.
struct Readers {
    kf: Key,
    keys: [Key; 5],
    kems: [[u8; 96]; 5],
    kem_pk: [Vec<u8>; 5],
}

impl Readers {
    fn party(&self, i: usize) -> Party<'_> {
        Party {
            ua: &UAS[i],
            key_version: KVS[i],
            pk: pk_ref(&self.keys[i].pk),
            kem_pk: &self.kem_pk[i],
        }
    }
}

/// One change of an honest entry (`reads`): its name, the changed opening's place, the amounts of a changed `v`, the entry.
type Change<S> = (String, Option<usize>, Option<Vec<u64>>, S);

/// `reads`, op 18: who reads the leg of `legs` with `auditorOn` = `aud` (SAU-23).
fn leg_reads(r: &Readers, aud: bool, seed_enc: &[u8; 32], rest: u64, amount: u64) -> Vec<J> {
    use op::AuditorOutcome as Ao;
    // the payee's, the state's auditor's, C's: the ciphertext and the opening
    type Leg = (Vec<u8>, [[u8; 128]; 3], [Vec<u8>; 3]);
    const WHO: [usize; 3] = [0, 3, 4];
    fn who<'a>(r: &'a Readers, x: &'a Leg, k: usize) -> Reader<'a> {
        let p = r.party(WHO[k]);
        Reader {
            ua: p.ua,
            key_version: p.key_version,
            pk: p.pk,
            kem_pk: p.kem_pk,
            v: &x.1[k],
            opening: &x.2[k],
        }
    }
    fn credit<'a>(r: &'a Readers, x: &'a Leg, aud: bool) -> op::Credit<'a> {
        op::Credit {
            chain_uid: &CHAIN,
            token: &TOKEN,
            u: pk_ref(&x.0),
            to: who(r, x, 0),
            auditor: aud.then(|| who(r, x, 1)),
        }
    }
    let kf = pk_ref(&r.kf.pk);
    let build = |amount: u64| -> Leg {
        let pk = |i: usize| r.party(i).pk;
        let (pk_a, own, d) = (aud.then(|| pk(3)), digits(rest), digits(amount));
        let s = op::enc_split_aud2(kf, own, &UAS[0], pk(0), d, pk_a, pk(4), seed_enc);
        let s = s.expect("no fault").expect("the split");
        let v = [0, 1, 1 + aud as usize].map(|i| s.leg.vs[i]);
        let mut x: Leg = (s.leg.u.to_vec(), v, Default::default());
        let mut sealer = Sealer::new();
        for (k, role) in [
            (0, Role::Recipient),
            (1, Role::Auditor),
            (2, Role::SecondAuditor),
        ] {
            if k != 1 || aud {
                let (c, w) = (credit(r, &x, aud), who(r, &x, 2));
                let o = sealer.seal_leg_aud2(seed_enc, role, &c, &w, &s.own.u, &s.own.vs[0]);
                x.2[k] = o.expect("the guarded seal");
            }
        }
        x
    };
    // another amount under the same seed and keys has the same `u`
    let (a, b) = (build(amount), build(amount + 1));
    assert_eq!(a.0, b.0);
    let mut changes: Vec<Change<Leg>> = vec![("control".into(), None, None, a.clone())];
    let names = || {
        [("t", 0), ("a", 1), ("c", 2)]
            .into_iter()
            .filter(|n| aud || n.1 != 1)
    };
    for (n, k) in names() {
        let mut x = a.clone();
        x.2[k][300] ^= 1;
        changes.push((format!("O_{n}: one bit"), Some(k), None, x));
    }
    for (n, k) in names() {
        let mut x = a.clone();
        (x.1[k], x.2[k]) = (b.1[k], b.2[k].clone());
        let case = format!("v_{n}: another amount, its opening honest");
        changes.push((case, Some(k), Some(vec![amount + 1]), x));
    }
    let row = |(case, k, amounts, x): Change<Leg>| {
        let (c, s) = (credit(r, &x, aud), who(r, &x, 2));
        let mut kv = vec![
            ("of", J::from(format!("leg A{}", aud as u8))),
            ("case", J::from(case)),
        ];
        kv.extend(k.map(|k| ("role", J::from(k as u8))));
        if let (Some(k), Some(am)) = (k, amounts) {
            kv.extend(another(&am, WHO[k], &x.0, &[x.1[k]]));
        }
        kv.extend(k.map(|k| ("opening", hx(&x.2[k]))));
        let second = op::check_second_auditor(&r.kems[4], &c, &s).expect("the check ran");
        let second = second.map_or("unreadable".into(), |d| format!("read:{}", hex(&d)));
        kv.push(("second", J::from(second)));
        let payee = op::check_recipient_aud2(&r.kems[0], &c, &s).expect("the check ran");
        kv.extend(payee_kv(payee.map(|(d, c)| (d, Some(c)))));
        if aud {
            let (o, c) = op::check_auditor_aud2(&r.kems[3], &c, &s).expect("the check ran");
            let read = match o {
                Ao::Read(d) => format!("read:{}", hex(&d)),
                Ao::RecipientUnreadable => "recipient-unreadable".into(),
                Ao::Unreadable => "unreadable".into(),
            };
            kv.push(("auditor", J::A(vec![J::from(read)])));
            kv.push(("auditor_second_reads", J::from(c)));
        }
        o(kv)
    };
    changes.into_iter().map(row).collect()
}

/// a changed ciphertext: the legs' amounts it is of, what its opening covers, that opening's aad
fn another(amounts: &[u64], who: usize, u: &[u8], vs: &[[u8; 128]]) -> [(&'static str, J); 3] {
    [
        ("amounts", nums(amounts)),
        ("vs", hexes(vs)),
        ("aad", hx(&aad_of(who, u, vs))),
    ]
}

/// `reads`, op 19: who reads the payment group of the `taxed` case `S1F<fee>A<aud>` (SAU-24).
fn tax_reads(r: &Readers, aud: bool, seed_enc: &[u8; 32], rest: u64, amounts: &[u64]) -> Vec<J> {
    #[derive(Clone)]
    struct Paid {
        u: Vec<u8>,
        /// per opening of `AT` what it covers: the payee's `v`, the tax account's, the state's copies of both, C's copy
        vs: [Vec<[u8; 128]>; 4],
        o: [Vec<u8>; 4],
    }
    /// each opening: its name, its role, its leg (an auditor's: the group), its reader
    const AT: [(&str, Role, u8, usize); 4] = [
        ("t", Role::Recipient, 0, 0),
        ("x", Role::Recipient, 1, 1),
        ("a", Role::Auditor, 1, 3),
        ("c", Role::SecondAuditor, 1, 4),
    ];
    let build = |am: &[u64]| {
        let legs = am.iter().enumerate().map(|(j, &x)| (r.party(j), digits(x)));
        let p = Payment {
            chain_uid: &CHAIN,
            token: &TOKEN,
            split: true,
            source: Source::Balance {
                pk_f: pk_ref(&r.kf.pk),
                d_f: digits(rest),
            },
            legs: &legs.collect::<Vec<_>>(),
            auditor: aud.then(|| r.party(3)),
            second: Some(r.party(4)),
            pay_id: &[0; 32],
            reference: None,
            envelopes: &[],
        };
        let b = Sealer::new()
            .build_tax(seed_enc, &p)
            .expect("the guarded build");
        let e = &b.enc;
        Paid {
            u: e.groups[0].u.to_vec(),
            vs: [
                vec![e.v[0]],
                vec![e.v[1]],
                e.v_a.iter().take(2).copied().collect(),
                e.v_c.clone(),
            ],
            o: AT.map(|(_, role, leg, _)| {
                let o = b.openings.iter().find(|o| (o.role, o.leg) == (role, leg));
                o.map_or(vec![], |o| o.bytes.clone())
            }),
        }
    };
    let a = build(amounts);
    let mut changes: Vec<Change<Paid>> = vec![("control".into(), None, None, a.clone())];
    for (k, at) in AT.iter().enumerate().filter(|(k, _)| aud || *k != 2) {
        let mut x = a.clone();
        x.o[k][300] ^= 1;
        changes.push((format!("O_{}: one bit", at.0), Some(k), None, x));
    }
    // (the ciphertext, its opening, the leg whose amount it changes)
    for (n, k, j) in [
        ("t", 0, 0),
        ("x", 1, 1),
        ("a0", 2, 0),
        ("a1", 2, 1),
        ("c", 3, 0),
    ] {
        if k == 2 && !aud {
            continue;
        }
        let mut am = amounts.to_vec();
        am[j] += 1;
        let (b, mut x) = (build(&am), a.clone());
        assert_eq!(a.u, b.u);
        (x.vs[k], x.o[k]) = (b.vs[k].clone(), b.o[k].clone());
        let case = format!("v_{n}: another amount, its opening honest");
        changes.push((case, Some(k), Some(am), x));
    }
    let row = |(case, k, am, x): Change<Paid>| {
        let legs: [GroupLeg; 2] = std::array::from_fn(|j| GroupLeg {
            who: r.party(j),
            v: &x.vs[j][0],
            opening: &x.o[j],
        });
        let reader = |k: usize| GroupAuditor {
            who: r.party(AT[k].3),
            vs: &x.vs[k],
            opening: &x.o[k],
        };
        let g = Group {
            chain_uid: &CHAIN,
            token: &TOKEN,
            u: pk_ref(&x.u),
            legs: &legs,
            auditor: aud.then(|| reader(2)),
            second: Some(GroupSecond::Reads(reader(3))),
        };
        let of = format!("S1F{}A{}", amounts.len() - 2, aud as u8);
        let mut kv = vec![("of", J::from(of)), ("case", J::from(case))];
        if let Some(k) = k {
            kv.extend([("role", J::from(AT[k].1 as u8)), ("leg", J::from(AT[k].2))]);
            kv.extend(
                am.into_iter()
                    .flat_map(|am| another(&am, AT[k].3, &x.u, &x.vs[k])),
            );
            kv.push(("opening", hx(&x.o[k])));
        }
        let second = tax::check_second_auditor(&r.kems[4], &g).expect("the check ran");
        let second = second.map_or("unreadable".into(), |x| {
            let t = x.other.expect("the tax account's");
            format!("read:{},{}", hex(&x.d), hex(&t))
        });
        kv.push(("second", J::from(second)));
        let payee = tax::check_recipient(&r.kems[0], &g, 0).expect("the check ran");
        kv.extend(payee_kv(payee.map(|x| (x.d, x.second_reads))));
        let taxed = tax::check_recipient(&r.kems[1], &g, 1).expect("the check ran");
        let taxed = taxed.map_or("skip".into(), |x| format!("accepted:{}", hex(&x.d)));
        kv.push(("tax_account", J::from(taxed)));
        if aud {
            let read = tax::check_auditor(&r.kems[3], &g).expect("the check ran");
            let one = |x: &tax::AuditedLeg| match (x.recipient_reads, x.d) {
                (true, Some(d)) => format!("read:{}", hex(&d)),
                _ => "recipient-unreadable".into(),
            };
            let (legs, c) = read.map_or((vec!["unreadable".into()], false), |(l, _)| {
                (l.iter().map(one).collect(), l[0].second_reads == Some(true))
            });
            kv.push(("auditor", J::A(legs.into_iter().map(J::from).collect())));
            kv.push(("auditor_second_reads", J::from(c)));
        }
        o(kv)
    };
    changes.into_iter().map(row).collect()
}

/// the payee's outcome and, where it accepts, what it finds of C's part
fn payee_kv(r: Option<([u8; 16], Option<bool>)>) -> Vec<(&'static str, J)> {
    let Some((d, second)) = r else {
        return vec![("payee", J::from("skip"))];
    };
    vec![
        ("payee", J::from(format!("accepted:{}", hex(&d)))),
        ("payee_second_reads", J::from(second == Some(true))),
    ]
}

fn opening_file() -> (String, String) {
    // the payee, the tax account, the fee payee, the state's auditor, C
    let seeds = [
        fx::TAX_SEEDS[1],
        fx::TAX_SEEDS[2],
        fx::TAX_SEEDS[3],
        fx::TAX_SEEDS[4],
        fx::AUD2_SEED,
    ];
    let keys = seeds.map(keygen);
    let kf = keygen(fx::TAX_SEEDS[0]);
    let kems: [[u8; 96]; 5] = [0x71, 0x72, 0x73, 0x74, 0x75].map(|b| [b; 96]);
    let kem_pk = kems.map(|k| op::open_kem_pk(&k));
    let pk = |i: usize| pk_ref(&keys[i].pk);
    let (seed_enc, rest) = ([0x7Fu8; 32], 998_880u64);

    let legs = [false, true]
        .into_iter()
        .map(|aud| {
            let d = digits(123_456);
            let s = op::enc_split_aud2(
                pk_ref(&kf.pk),
                digits(rest),
                &UAS[0],
                pk(0),
                d,
                aud.then(|| pk(3)),
                pk(4),
                &seed_enc,
            );
            let s = s.expect("no fault").expect("the split");
            let v_c = s.leg.vs.last().expect("v_c");
            let who = |i: usize, v| Reader {
                ua: &UAS[i],
                key_version: KVS[i],
                pk: pk(i),
                kem_pk: &kem_pk[i],
                v,
                opening: &[],
            };
            let c = op::Credit {
                chain_uid: &CHAIN,
                token: &TOKEN,
                u: &s.leg.u,
                to: who(0, &s.leg.vs[0]),
                auditor: aud.then(|| who(3, &s.leg.vs[1])),
            };
            let mut sealer = Sealer::new();
            let mut openings = vec![];
            for (role, i, v) in [
                (Role::Recipient, 0, Some(&s.leg.vs[0])),
                (Role::Auditor, 3, aud.then(|| &s.leg.vs[1])),
                (Role::SecondAuditor, 4, Some(v_c)),
            ] {
                let Some(v) = v else { continue };
                let sealed = sealer
                    .seal_leg_aud2(&seed_enc, role, &c, &who(4, v_c), &s.own.u, &s.own.vs[0])
                    .expect("the guarded seal");
                let at = (i, &kems[i], &kem_pk[i][..]);
                let label = "SCAAS-PQZ-OPEN-AUD2";
                openings.push(opening_row(
                    label,
                    &s.seed_leg,
                    &[role as u8],
                    at,
                    &s.leg.u[..],
                    &[*v],
                    &sealed,
                ));
            }
            let mut kv = vec![
                ("auditorOn", J::from(aud as u8)),
                ("seed_enc", hx(&seed_enc)),
                ("pk_f", hx(&fx::TAX_SEEDS[0])),
                ("toUA", hx(&UAS[0])),
                ("pk_t", hx(&seeds[0])),
            ];
            if aud {
                kv.extend([("auditorUA", hx(&UAS[3])), ("pk_a", hx(&seeds[3]))]);
            }
            kv.extend([
                ("secondAuditorUA", hx(&UAS[4])),
                ("pk_c", hx(&seeds[4])),
                ("amount", J::from(123_456u64)),
                ("new_balance", J::from(rest)),
                ("seed_leg", hx(&s.seed_leg)),
                ("u_keccak", hx(&keccak(&[&s.leg.u[..]]))),
                ("vs", hexes(&s.leg.vs)),
                ("u_f_keccak", hx(&keccak(&[&s.own.u[..]]))),
                ("v_f", hx(&s.own.vs[0])),
                ("openings", J::A(openings)),
            ]);
            o(kv)
        })
        .collect();

    let (amounts, nf, salt) = ([1000u64, 100, 13], [1u8; 64], [0x5Au8; 16]);
    let party = |i: usize| Party {
        ua: &UAS[i],
        key_version: KVS[i],
        pk: pk(i),
        kem_pk: &kem_pk[i],
    };
    let reference = Reference {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
    };
    let tax_row = |pool: bool, fee: bool, aud: bool| {
        let m = 2 + fee as usize;
        let legs: Vec<_> = (0..m).map(|j| (party(j), digits(amounts[j]))).collect();
        let source = if pool {
            Source::Pool {
                nf: &nf,
                salt: &salt,
            }
        } else {
            Source::Balance {
                pk_f: pk_ref(&kf.pk),
                d_f: digits(rest),
            }
        };
        let pay_id = reference.pay_id();
        let b = Sealer::new().build_tax(
            &seed_enc,
            &Payment {
                chain_uid: &CHAIN,
                token: &TOKEN,
                split: true,
                source,
                legs: &legs,
                auditor: aud.then(|| party(3)),
                second: Some(party(4)),
                pay_id: &pay_id,
                reference: Some(reference),
                envelopes: &[],
            },
        );
        let b = b.expect("the guarded build");
        // seed_grp(g), written out: the crate names it under feature test-hooks alone (PTX-0022)
        let grp = |g: usize| -> [u8; 32] {
            let mut x = b"SCAAS-PQZ-ENC-TAXGRP-V1".to_vec();
            x.extend_from_slice(&seed_enc);
            x.extend_from_slice(&(g as u32 + 1).to_be_bytes());
            for j in if g == 0 { 0..2 } else { 2..m } {
                x.extend_from_slice(&UAS[j]);
                x.extend_from_slice(&keccak(&[&pk(j)[..]]));
            }
            shake256(&[&x], 32).try_into().unwrap()
        };
        let openings = b
            .openings
            .iter()
            .map(|x| {
                let leg = x.leg as usize;
                let (who, g, vs) = match x.role {
                    Role::Recipient => (leg, leg / 2, vec![b.enc.v[leg]]),
                    Role::Auditor => (
                        3,
                        leg - 1,
                        b.enc.v_a[2 * (leg - 1)..m.min(2 * leg)].to_vec(),
                    ),
                    Role::SecondAuditor => (4, 0, b.enc.v_c.clone()),
                };
                let at = (who, &kems[who], &kem_pk[who][..]);
                let label = "SCAAS-PQZ-OPEN-TAX-AUD2";
                opening_row(
                    label,
                    &grp(g),
                    &[x.role as u8, x.leg],
                    at,
                    &b.enc.groups[g].u[..],
                    &vs,
                    &x.bytes,
                )
            })
            .collect();
        let sealed = b.sealed_ref.as_ref().expect("the reference");
        let zero = [0; 32];
        let at = RefContext {
            chain_uid: &CHAIN,
            token: &TOKEN,
            payee: &UAS[0],
            tax_account: &UAS[1],
            auditor: if aud { &UAS[3] } else { &zero },
            second_auditor: Some(&UAS[4]),
            pay_id: &pay_id,
        };
        assert!(at.open_own(&seed_enc, pk(0), pk(1), sealed).is_some());
        let mut kv = vec![(
            "case",
            J::from(
                format!(
                    "{}S1F{}A{}",
                    if pool { "pool " } else { "" },
                    fee as u8,
                    aud as u8
                )
                .as_str(),
            ),
        )];
        if pool {
            kv.extend([
                ("nullifier", hx(&nf)),
                ("salt", hx(&salt)),
                ("seed_pay", hx(&seed_enc)),
            ]);
        } else {
            kv.extend([
                ("seed_enc", hx(&seed_enc)),
                ("pk_f", hx(&fx::TAX_SEEDS[0])),
                ("new_balance", J::from(rest)),
            ]);
        }
        kv.extend([("leg_keys", hexes(&seeds[..m])), ("uas", hexes(&UAS[..m]))]);
        if aud {
            kv.extend([("pk_a", hx(&seeds[3])), ("auditorUA", hx(&UAS[3]))]);
        }
        kv.extend([
            ("pk_c", hx(&seeds[4])),
            ("secondAuditorUA", hx(&UAS[4])),
            ("amounts", nums(&amounts[..m])),
            ("seed_grp", hexes((0..1 + fee as usize).map(grp))),
            (
                "u_keccak",
                hexes(b.enc.groups.iter().map(|g| keccak(&[&g.u[..]]))),
            ),
            ("v", hexes(&b.enc.v)),
            ("v_a", hexes(&b.enc.v_a)),
            ("v_c", hexes(&b.enc.v_c)),
            ("openings", J::A(openings)),
            ("payId", hx(&pay_id)),
            ("payId_salt", hx(&reference.salt)),
            ("payNo", hx(&reference.pay_no)),
            ("sealed_ref", hx(sealed)),
        ]);
        o(kv)
    };
    let pools = [false, true]
        .into_iter()
        .filter(|&p| !p || st::pool::HAS_POOL);
    let taxed = pools
        .flat_map(|p| [tax_row(p, true, true), tax_row(p, false, false)])
        .collect();

    // the parent seeds of the pool's payouts, every form of their inputs
    let fvk = [9u8; 32];
    let spent = ps::Spent {
        chain_uid: &CHAIN,
        token: &TOKEN,
        nf: &nf,
        salt: &salt,
    };
    let mut parents = vec![];
    for i in (0..8u8).take(if st::pool::HAS_POOL { 8 } else { 0 }) {
        let (opening, fee, aud) = (i & 4 != 0, i & 2 != 0, i & 1 != 0);
        let a = aud.then(|| party(3));
        let named = |k: usize| {
            o(vec![
                ("ua", hx(&UAS[k])),
                ("key", hx(&seeds[k])),
                ("keyVersion", J::from(KVS[k])),
                ("kemPk_keccak", hx(&keccak(&[&kem_pk[k]]))),
            ])
        };
        let legs: Vec<Party> = (0..2 + fee as usize).map(party).collect();
        let mut kv = vec![
            ("fvkSeed", hx(&fvk)),
            ("chainUid", hx(&CHAIN)),
            ("token", hx(&TOKEN)),
            ("nullifier", hx(&nf)),
            ("salt", hx(&salt)),
            ("opening", J::from(opening as u8)),
            ("legs", J::A((0..legs.len()).map(named).collect())),
        ];
        kv.extend(aud.then(|| ("auditor", named(3))));
        kv.extend([
            ("secondAuditor", named(4)),
            (
                "seed_out",
                hx(&ps::seed_out(
                    &fvk,
                    &spent,
                    opening,
                    &legs[0],
                    a.as_ref(),
                    &party(4),
                )),
            ),
            (
                "seed_pay",
                hx(&ps::seed_pay(
                    &fvk,
                    &spent,
                    opening,
                    &legs,
                    a.as_ref(),
                    &party(4),
                )),
            ),
        ]);
        parents.push(o(kv));
    }
    let r = Readers {
        kf,
        keys,
        kems,
        kem_pk: kem_pk.clone(),
    };
    let reads = [false, true]
        .into_iter()
        .flat_map(|aud| leg_reads(&r, aud, &seed_enc, rest, 123_456))
        .chain(
            [true, false]
                .into_iter()
                .flat_map(|x| tax_reads(&r, x, &seed_enc, rest, &amounts[..2 + x as usize])),
        )
        .collect();
    file(
        "opening_aud2.json",
        "The openings of the payments with the second auditor C on an opening token (spec 2026-12-27-second-auditor SAU-23, SAU-24, \
         SAU-28; UNAUDITED), chainUid c1.., token 70..; roles 0 a recipient, 1 the state's auditor, 2 C. legs: seed_leg = SHAKE256(\
         SCAAS-PQZ-ENC-LEG-V1 || seed_enc || be4(0) || toUA || keccak256(pk_t))[0..32), vs = v_t, [v_a], v_c of one Enc from it, \
         the sender's own (u_f, v_f) from seed_enc; coins = SHAKE256(SCAAS-PQZ-OPEN-AUD2-COINS-V1 || seed_leg || u8(role) || \
         keccak256(kemPk))[0..64); kek = HKDF-SHA256(ss, -, kek_info), kek_info = SCAAS-PQZ-OPEN-AUD2-KEK-V1 || u8(role); aad = \
         chainUid || token || ua || be8(keyVersion) || keccak256(P(u) || P(v)). taxed: as opening.json `tax` with v_c, C's copy \
         of the payee's leg, the last recipient of the payment group, role 2 with the group's number 1, and the labels \
         SCAAS-PQZ-OPEN-TAX-AUD2-COINS-V1 / -KEK-V1; sealed_ref: AES-256-GCM of payId_salt || payNo under HKDF-SHA256(seed_grp[0], -, \
         SCAAS-PQZ-TAX-AUD2-PAYREF-V1 || ctx), nonce 0, aad = ctx = chainUid || token || payee || tax account || auditorUA (0 without) || \
         secondAuditorUA || payId; the pool rows with a seed_pay in seed_enc's place. payout_seeds: SAU-26's seed_out to the first \
         leg and SAU-28's seed_pay to every leg, opening = the token's flag. reads: who reads the entry `of` (a row of legs, a case of \
         taxed) as it is (control) and with one change: the opening of role (and leg) with one bit flipped, or that reader's vs of \
         the leg amounts given, with its opening honest (its aad). second: C's outcome, its own part and then the payee's whole check, on \
         a taxed payment the tax account's too; payee, tax_account: the recipients'; auditor: the state's auditor's per leg; \
         *_second_reads: what the payee and the state's auditor find of C's part, which decides nothing for them.",
        vec![
            ("legs", J::A(legs)),
            ("taxed", J::A(taxed)),
            ("payout_seeds", J::A(parents)),
            ("reads", J::A(reads)),
        ],
    )
}

/// The three files.
pub fn files() -> Vec<(String, String)> {
    let (proofs, bases) = proof_file();
    vec![proofs, negative_file(&bases), opening_file()]
}
