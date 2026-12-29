// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Research spike, 2026-12-23 (UNAUDITED, research only).
//!
//! `agg <logn> <N>`: Q1. N real round-3 Falcon keys (falcon-rs, the registry's signer), one 32-byte message, Aerie's
//! per-record proof (one thread, as `fndsa512-multi`), its verify, and the negatives, each beside its honest twin.
//! `aggc 10 <N>`: the same at degree 1024 in the pinned common-salt mode (one 40-byte salt in the proof).
//!
//! `keys <G> <N> <stride>`: R2. The committed key table of degree 1024: G members, N signers at member indexes
//! `i * stride`. The table is committed once by Akita (C_keys); a stage-4 sumcheck proves the value `v_w` that stage 3
//! of Aerie needs (`w_ring(r3)`, falcon.md (8.11)) from the committed table, and one Akita opening of C_keys at the
//! sumcheck's point closes it. Stages 1 to 3 are not run here: their points `r_Pi`, `r3` are drawn from the same
//! transcript, and `v_w` is checked against upstream's own `functional_evaluation` of the selected keys.

use std::time::Instant;

use aerie_falcon::protocol::pcs::serialized_commitment;
use aerie_falcon::protocol::ring::functional_evaluation;
use aerie_falcon::substrate::{BaseField as F, OpeningField as E, Width14Config};
use aerie_falcon::{
    verify_aggregate, AggregationParams, AggregationRecord, AggregationStatement,
    CanonicalPublicKeyBytes, CanonicalSignatureBytes, Falcon1024, Falcon512, FalconParams,
    SaltMode,
};
use aerie_prover::{prove_aggregate_with_mode, AggregationWitness, FalconAggregateSetup};
use akita_params::{lagrange_weights, CommittedGroupBatchProfile};
use akita_pcs::{
    AkitaCommitmentScheme, BasisMode, CpuBackend, DensePoly, GroupContext,
    SelectedProverOpeningData,
};
use akita_types::{GroupBatchStatement, OpeningClaims, PolynomialGroupClaims};
use falcon::round3::{falcon as r3, shake::InnerShake256Context};
use jolt_field::{Field, One, Ring, Zero};

const Q: i64 = 12_289;

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut sc = InnerShake256Context::new();
    r3::shake256_init(&mut sc);
    for p in parts {
        r3::shake256_inject(&mut sc, p);
    }
    r3::shake256_flip(&mut sc);
    r3::shake256_extract(&mut sc, out);
}

fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        })
        .unwrap_or(0)
}

// ---------------------------------------------------------------- Q1: the aggregate at both degrees

fn keypair(logn: u32, seed: &[u8; 48]) -> (Vec<u8>, Vec<u8>) {
    let mut rng = InnerShake256Context::new();
    r3::shake256_init_prng_from_seed(&mut rng, seed);
    let mut sk = vec![0; r3::falcon_privkey_size(logn)];
    let mut pk = vec![0; r3::falcon_pubkey_size(logn)];
    let mut tmp = vec![0; r3::falcon_tmpsize_keygen(logn)];
    assert_eq!(
        r3::falcon_keygen_make(&mut rng, logn, &mut sk, Some(&mut pk), &mut tmp),
        0
    );
    (sk, pk)
}

fn sign(logn: u32, sk: &[u8], msg: &[u8], salt: &[u8; 40], seed: &[u8; 48]) -> Vec<u8> {
    let mut hash = InnerShake256Context::new();
    r3::shake256_init(&mut hash);
    r3::shake256_inject(&mut hash, salt);
    r3::shake256_inject(&mut hash, msg);
    let mut rng = InnerShake256Context::new();
    r3::shake256_init_prng_from_seed(&mut rng, seed);
    let mut sig = vec![0; r3::falcon_sig_padded_size(logn)];
    let mut len = sig.len();
    let mut tmp = vec![0; r3::falcon_tmpsize_signdyn(logn)];
    let rc = r3::falcon_sign_dyn_finish(
        &mut rng,
        &mut sig,
        &mut len,
        r3::FALCON_SIG_PADDED,
        sk,
        &mut hash,
        salt,
        &mut tmp,
    );
    assert_eq!((rc, len), (0, sig.len()));
    sig
}

fn statement<P: AggregationParams>(keys: &[Vec<u8>], msg: &[u8]) -> AggregationStatement<P> {
    let records = keys
        .iter()
        .map(|k| {
            AggregationRecord::new(
                CanonicalPublicKeyBytes::<P>::parse(k).unwrap(),
                msg.to_vec(),
            )
            .unwrap()
        })
        .collect();
    AggregationStatement::new(records).unwrap()
}

/// `common`: the pinned common-salt mode (`v1c`, falcon.md §10.2): one salt for the batch, and each signer's sampler
/// seeded from a dedicated secret, the salt and the message, so a repeated request returns the same signature.
fn agg<P: AggregationParams + FalconParams>(logn: u32, n: usize, common: bool) {
    let mode = if common {
        SaltMode::Common
    } else {
        SaltMode::PerRecord
    };
    let msg = [0x5c_u8; 32];
    let t = Instant::now();
    let mut keys = Vec::with_capacity(n + 1);
    let mut sigs = Vec::with_capacity(n + 1);
    for i in 0..=n {
        let mut seed = [0u8; 48];
        shake(
            &[b"spike/key", &(i as u64).to_le_bytes(), &[logn as u8]],
            &mut seed,
        );
        let (sk, pk) = keypair(logn, &seed);
        let mut salt = [0u8; 40];
        let mut sseed = seed;
        if common {
            shake(&[b"spike/common-salt"], &mut salt);
            let mut kdet = [0u8; 32]; // the dedicated derandomization key, independent of the Falcon key pair
            shake(&[b"spike/kdet", &(i as u64).to_le_bytes()], &mut kdet);
            shake(&[b"spike/det", &kdet, &salt, &msg], &mut sseed);
        } else {
            shake(&[b"spike/salt", &(i as u64).to_le_bytes()], &mut salt);
        }
        sigs.push(sign(logn, &sk, &msg, &salt, &sseed));
        keys.push(pk);
    }
    let spare_key = keys.pop().unwrap();
    let spare_sig = sigs.pop().unwrap();
    let keygen_s = t.elapsed().as_secs_f64();

    let t = Instant::now();
    let setup = FalconAggregateSetup::<P>::new(n).unwrap();
    let setup_s = t.elapsed().as_secs_f64();
    let st = statement::<P>(&keys, &msg);
    let wit = AggregationWitness::new(
        sigs.iter()
            .map(|s| CanonicalSignatureBytes::<P>::parse(s).unwrap())
            .collect(),
    )
    .unwrap();
    let t = Instant::now();
    let proof = prove_aggregate_with_mode(&setup, &st, &wit, mode).unwrap();
    let prove_s = t.elapsed().as_secs_f64();
    let v = setup.verifier();
    let mut verify_ms = f64::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        verify_aggregate(v, &st, &proof).expect("honest proof");
        verify_ms = verify_ms.min(t.elapsed().as_secs_f64() * 1e3);
    }

    // The negatives, one change each; the honest twin is re-run right before each.
    let honest = |st: &AggregationStatement<P>| verify_aggregate(v, st, &proof).is_ok();
    let mut neg = Vec::new();
    let mut msg2 = msg;
    msg2[0] ^= 1;
    neg.push((
        "changed_message",
        honest(&st),
        verify_aggregate(v, &statement::<P>(&keys, &msg2), &proof).is_ok(),
    ));
    let mut k2 = keys.clone();
    k2[0] = spare_key.clone();
    neg.push((
        "changed_key",
        honest(&st),
        verify_aggregate(v, &statement::<P>(&k2, &msg), &proof).is_ok(),
    ));
    let salt0 = &sigs[0][1..41];
    let pos = proof.windows(40).position(|w| w == salt0);
    let mut p2 = proof.clone();
    match pos {
        Some(p) => p2[p] ^= 1,
        None => {
            let l = p2.len() / 2;
            p2[l] ^= 1
        }
    }
    neg.push((
        "changed_signature_salt_in_proof",
        honest(&st),
        verify_aggregate(v, &st, &p2).is_ok(),
    ));
    let mut p3 = proof.clone();
    let l = p3.len() * 3 / 4;
    p3[l] ^= 1;
    neg.push((
        "changed_proof_byte",
        honest(&st),
        verify_aggregate(v, &st, &p3).is_ok(),
    ));
    let missing = if n > 1 {
        let vs = FalconAggregateSetup::<P>::new(n - 1).unwrap();
        verify_aggregate(vs.verifier(), &statement::<P>(&keys[..n - 1], &msg), &proof).is_ok()
    } else {
        false
    };
    neg.push(("one_signer_missing", honest(&st), missing));
    // The prover side: a signature of another key in record 0 is refused before any proof exists.
    let mut sigs_bad = sigs.clone();
    sigs_bad[0] = spare_sig;
    let wit_bad = AggregationWitness::new(
        sigs_bad
            .iter()
            .map(|s| CanonicalSignatureBytes::<P>::parse(s).unwrap())
            .collect(),
    )
    .unwrap();
    let bad_proved = prove_aggregate_with_mode(&setup, &st, &wit_bad, mode).is_ok();
    neg.push(("prover_wrong_signature", true, bad_proved));

    let negs: Vec<String> = neg
        .iter()
        .map(|(name, twin, acc)| {
            format!("{{\"case\":\"{name}\",\"honest_twin_accepted\":{twin},\"accepted\":{acc}}}")
        })
        .collect();
    println!(
        "{{\"mode\":\"agg\",\"salt_mode\":\"{}\",\"logn\":{logn},\"n\":{n},\"proof_bytes\":{},\"salt_found_in_proof\":{},\"keygen_sign_s\":{keygen_s:.2},\"setup_s\":{setup_s:.3},\"prove_s\":{prove_s:.3},\"verify_ms_min5\":{verify_ms:.3},\"peak_rss_kib\":{},\"negatives\":[{}]}}",
        if common { "common" } else { "per_record" },
        proof.len(),
        pos.is_some(),
        peak_rss_kib(),
        negs.join(",")
    );
}

// ---------------------------------------------------------------- R2: the committed key table

struct Transcript(Vec<u8>);
impl Transcript {
    fn absorb(&mut self, label: &[u8], data: &[u8]) {
        self.0
            .extend_from_slice(&(label.len() as u64).to_le_bytes());
        self.0.extend_from_slice(label);
        self.0.extend_from_slice(&(data.len() as u64).to_le_bytes());
        self.0.extend_from_slice(data);
    }
    fn absorb_e(&mut self, label: &[u8], x: E) {
        self.absorb(label, format!("{x:?}").as_bytes());
    }
    // ponytail: two reduced u64 limbs, a bias below 2^-58; a real transcript samples exactly (Akita's own sampler).
    fn challenge(&mut self, label: &[u8]) -> E {
        let mut out = [0u8; 16];
        shake(&[&self.0, b"/challenge/", label], &mut out);
        self.absorb(b"challenge", &out);
        let a = u64::from_le_bytes(out[..8].try_into().unwrap());
        let b = u64::from_le_bytes(out[8..].try_into().unwrap());
        E::new(F::from_u64(a), F::from_u64(b))
    }
    fn points(&mut self, label: &[u8], k: usize) -> Vec<E> {
        (0..k).map(|_| self.challenge(label)).collect()
    }
    fn session(&self) -> [u8; 32] {
        let mut s = [0u8; 32];
        shake(&[&self.0, b"/session"], &mut s);
        s
    }
}

fn eq_bits(z: &[E], k: usize) -> E {
    z.iter().enumerate().fold(E::one(), |acc, (t, &zt)| {
        acc * if (k >> t) & 1 == 1 { zt } else { E::one() - zt }
    })
}

fn eq_table(z: &[E]) -> Vec<E> {
    let mut t = vec![E::one()];
    for &zt in z {
        let mut n = Vec::with_capacity(t.len() * 2);
        n.extend(t.iter().map(|&v| v * (E::one() - zt)));
        n.extend(t.iter().map(|&v| v * zt));
        t = n;
    }
    t
}

/// Λ_a of falcon.md (8.8), all a, by the prefix trie (8.9)-(8.10): O(n).
fn lambdas(l: &[E], nn: &[E]) -> Vec<E> {
    let mut st: Vec<(E, E)> = vec![(E::one(), E::zero())];
    for t in 0..l.len() {
        let p = nn[t] * l[t];
        let g = E::one() - nn[t] - l[t] + p + p;
        let lm = l[t] - p;
        let nm = nn[t] - p;
        let mut next = vec![(E::zero(), E::zero()); st.len() * 2];
        for (a, &(d0, d1)) in st.iter().enumerate() {
            next[a] = (g * d0 + lm * d1, nm * d1);
            next[a + st.len()] = (lm * d0, nm * d0 + g * d1);
        }
        st = next;
    }
    st.into_iter().map(|(d0, d1)| d0 - d1).collect()
}

/// Λ by its definition (8.8), O(n^2): the check of the trie.
fn lambdas_def(l: &[E], nn: &[E]) -> Vec<E> {
    let n = 1 << l.len();
    let el = eq_table(l);
    let en = eq_table(nn);
    (0..n)
        .map(|a| {
            (0..n).fold(E::zero(), |acc, j| {
                let s = el[(a + j) % n] * en[j];
                if a + j >= n {
                    acc - s
                } else {
                    acc + s
                }
            })
        })
        .collect()
}

struct Stage4 {
    rounds: Vec<(E, E)>,
    y: E,
}

/// Prove Σ_x H(x)·W(x) = claim, binding the variables least significant first. `shift` is a cheating offset added
/// to g(0) in round 0 (zero for an honest prover).
fn prove_stage4(
    mut h: Vec<E>,
    mut w: Vec<E>,
    claim: E,
    tr: &mut Transcript,
    shift: E,
) -> (Stage4, Vec<E>) {
    let mut rounds = Vec::new();
    let mut point = Vec::new();
    let mut claim = claim;
    let two = E::from_u64(2);
    let mut first = true;
    while h.len() > 1 {
        let half = h.len() / 2;
        let (mut g0, mut g2) = (E::zero(), E::zero());
        for k in 0..half {
            let (h0, h1, w0, w1) = (h[2 * k], h[2 * k + 1], w[2 * k], w[2 * k + 1]);
            g0 += h0 * w0;
            g2 += (h1 + h1 - h0) * (w1 + w1 - w0);
        }
        if first {
            g0 += shift;
            first = false;
        }
        tr.absorb_e(b"s4/g0", g0);
        tr.absorb_e(b"s4/g2", g2);
        let r = tr.challenge(b"s4/r");
        let g1 = claim - g0;
        claim = interp(g0, g1, g2, r, two);
        rounds.push((g0, g2));
        point.push(r);
        h = (0..half)
            .map(|k| h[2 * k] + r * (h[2 * k + 1] - h[2 * k]))
            .collect();
        w = (0..half)
            .map(|k| w[2 * k] + r * (w[2 * k + 1] - w[2 * k]))
            .collect();
    }
    let y = h[0];
    tr.absorb_e(b"s4/y", y);
    (Stage4 { rounds, y }, point)
}

/// The quadratic through (0, g0), (1, g1), (2, g2), at r.
fn interp(g0: E, g1: E, g2: E, r: E, two: E) -> E {
    let inv2 = two.inverse().unwrap();
    let l0 = (r - E::one()) * (r - two) * inv2;
    let l1 = r * (two - r);
    let l2 = r * (r - E::one()) * inv2;
    g0 * l0 + g1 * l1 + g2 * l2
}

/// Verify stage 4: replay the rounds; return (point, the claim H(ρ)·W(ρ) must equal) or None.
fn verify_stage4(s: &Stage4, claim: E, tr: &mut Transcript) -> (Vec<E>, E) {
    let two = E::from_u64(2);
    let mut claim = claim;
    let mut point = Vec::new();
    for &(g0, g2) in &s.rounds {
        tr.absorb_e(b"s4/g0", g0);
        tr.absorb_e(b"s4/g2", g2);
        let r = tr.challenge(b"s4/r");
        claim = interp(g0, claim - g0, g2, r, two);
        point.push(r);
    }
    tr.absorb_e(b"s4/y", s.y);
    (point, claim)
}

/// Canonical key bytes `0x0A ‖ 14-bit h, MSB first` for residues in [0, q).
fn key_bytes(h: &[i64]) -> Vec<u8> {
    let mut out = vec![0x0A_u8];
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in h {
        acc = (acc << 14) | c as u32;
        bits += 14;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

struct Public<'a> {
    g: usize,
    n_sig: usize,
    indexes: &'a [usize],
    c_keys: &'a [u8],
}

fn bind(tr: &mut Transcript, p: &Public<'_>) {
    tr.absorb(b"domain", b"spike/fndsa1024/c_keys/v0");
    tr.absorb(b"degree", &1024u32.to_le_bytes());
    tr.absorb(b"members", &(p.g as u64).to_le_bytes());
    tr.absorb(b"signers", &(p.n_sig as u64).to_le_bytes());
    tr.absorb(b"c_keys", p.c_keys);
    let idx: Vec<u8> = p
        .indexes
        .iter()
        .flat_map(|&i| (i as u32).to_le_bytes())
        .collect();
    tr.absorb(b"indexes", &idx);
}

fn keys(g: usize, n: usize, stride: usize) {
    const DEG: usize = 1024;
    const DC: usize = 10;
    assert!(
        n >= 1 && (n - 1) * stride < g,
        "signer indexes inside the group"
    );
    let gp = g.next_power_of_two().max(8); // the table holds at least 2^13 cells, as an Aerie group
    let dg = gp.trailing_zeros() as usize;
    let n_star = n.next_power_of_two().max(4); // Aerie's padded rows at degree 1024
    let ds = n_star.trailing_zeros() as usize;
    let indexes: Vec<usize> = (0..n).map(|i| i * stride).collect();

    // The members' canonical keys (canonical bytes over pseudo-random residues; the relation is linear in h, so no
    // Falcon key generation is needed here; Q1 runs real keys) and the canonical table: upstream's centred form.
    let t = Instant::now();
    let mut table = vec![0_i16; gp * DEG]; // padding rows: zero, as upstream pads key rows
    let mut member_keys = Vec::with_capacity(g + 1);
    for m in 0..=g {
        let mut buf = vec![0u8; 2 * DEG];
        shake(&[b"spike/member", &(m as u64).to_le_bytes()], &mut buf);
        let h: Vec<i64> = buf
            .chunks(2)
            .map(|c| i64::from(u16::from_le_bytes([c[0], c[1]])) % Q)
            .collect();
        let kb = key_bytes(&h);
        let parsed = CanonicalPublicKeyBytes::<Falcon1024>::parse(&kb).expect("canonical key");
        let centred: Vec<i16> = parsed.centered_coefficients().collect();
        if m < g {
            table[m * DEG..(m + 1) * DEG].copy_from_slice(&centred);
        }
        member_keys.push(centred);
    }
    let outsider = member_keys.pop().unwrap();
    let keys_s = t.elapsed().as_secs_f64();

    // Commit once (who forms the group: the COMMIT_KEYS work).
    let scheme =
        AkitaCommitmentScheme::<Width14Config>::new(Width14Config::catalog().unwrap().clone());
    let nv = DC + dg;
    let t = Instant::now();
    let setup = scheme.setup_prover(nv, 1).expect("setup");
    let backend = CpuBackend::new(setup.expanded.clone()).expect("backend");
    let vsetup = scheme.setup_verifier(&setup).expect("verifier setup");
    let setup_s = t.elapsed().as_secs_f64();
    let commit = |tab: &[i16]| {
        let evals: Vec<F> = tab.iter().map(|&c| F::from_i64(i64::from(c))).collect();
        let poly = DensePoly::from_field_evals(nv, evals).unwrap();
        backend
            .commit(
                scheme.schedules(),
                &backend.import_source(vec![poly]).unwrap(),
                GroupContext::scheduler_without_precommitted_groups(),
            )
            .unwrap()
    };
    let t = Instant::now();
    let out = commit(&table);
    let commit_ms = t.elapsed().as_secs_f64() * 1e3;
    let c_keys = serialized_commitment(out.committed_group.commitment()).unwrap();

    // Akita's MLE order is ours: weight of the cell x at a point is Π_t eq(point_t, bit_t(x)).
    {
        let z: Vec<E> = (0..4).map(|i| E::from_u64(3 + i)).collect();
        let lw = lagrange_weights(&z).unwrap();
        assert!((0..16).all(|x| lw[x] == eq_bits(&z, x)), "MLE bit order");
    }

    let public = Public {
        g,
        n_sig: n,
        indexes: &indexes,
        c_keys: &c_keys,
    };
    // Stand-ins for stages 1 to 3: their points from the same transcript, after the binding.
    let stage_points = |tr: &mut Transcript| {
        let rp = tr.points(b"r_pi", DC + ds);
        let r3p = tr.points(b"r3", DC + ds);
        (rp, r3p)
    };
    let j_rows = |rp: &[E], r3p: &[E]| -> Vec<E> {
        (0..n_star)
            .map(|i| eq_bits(&rp[DC..], i) * eq_bits(&r3p[DC..], i))
            .collect()
    };

    // ------------------------------------------------------------ prover
    struct Proof {
        v_w: E,
        s4: Stage4,
        opening: Vec<u8>,
    }
    let prove = |rows: &dyn Fn(usize) -> Vec<i16>,
                 idx: &[usize],
                 v_shift: E,
                 s4_shift: E,
                 open_true: bool|
     -> Proof {
        let mut tr = Transcript(Vec::new());
        bind(
            &mut tr,
            &Public {
                indexes: idx,
                ..public
            },
        );
        let (rp, r3p) = stage_points(&mut tr);
        let lam = lambdas(&rp[..DC], &r3p[..DC]);
        let j = j_rows(&rp, &r3p);
        // The prover's table: the committed one, or a cheating one with row idx[0] replaced.
        let mut htab: Vec<E> = table.iter().map(|&c| E::from_i64(i64::from(c))).collect();
        let r0 = rows(idx[0]);
        for a in 0..DEG {
            htab[idx[0] * DEG + a] = E::from_i64(i64::from(r0[a]));
        }
        let mut w = vec![E::zero(); gp * DEG];
        for (i, &m) in idx.iter().enumerate() {
            for a in 0..DEG {
                w[m * DEG + a] = lam[a] * j[i];
            }
        }
        let v_true = htab.iter().zip(&w).fold(E::zero(), |s, (&h, &w)| s + h * w);
        let v_w = v_true + v_shift;
        tr.absorb_e(b"v_w", v_w);
        let (s4, rho) = prove_stage4(htab, w, v_w, &mut tr, s4_shift);
        // The opening of C_keys at ρ. An honest prover opens the committed table; a prover whose table differs can
        // only open the committed one, so it opens the true value when `open_true`, else the claim fails at once.
        let lw = lagrange_weights(&rho).unwrap();
        let y_true = table
            .iter()
            .zip(&lw)
            .fold(E::zero(), |s, (&c, &w)| s + w * E::from_i64(i64::from(c)));
        let y = if open_true { y_true } else { s4.y };
        let fresh = commit(&table);
        let claims = OpeningClaims::from_groups(vec![PolynomialGroupClaims::new(
            rho.clone(),
            vec![y],
            fresh.committed_group,
        )
        .unwrap()])
        .unwrap();
        let opening = SelectedProverOpeningData::from_committed_claims::<Width14Config>(
            claims,
            vec![fresh.private_handle],
            scheme.schedules(),
        )
        .ok()
        .and_then(|o| {
            scheme
                .batched_prove(&setup, o, &backend, &tr.session(), BasisMode::Lagrange)
                .ok()
        })
        .unwrap_or_default();
        Proof { v_w, s4, opening }
    };

    // ------------------------------------------------------------ verifier (C_keys, indexes, proof)
    let verifier = scheme.verifier(vsetup).unwrap();
    let verify = |c: &[u8],
                  committed: &akita_types::CommittedGroup<F>,
                  idx: &[usize],
                  members: usize,
                  p: &Proof|
     -> (bool, E) {
        if idx.iter().any(|&m| m >= members) || idx.windows(2).any(|w| w[0] >= w[1]) {
            return (false, E::zero()); // BITMAP_OUT_OF_RANGE / not ascending: refused before any work
        }
        let mut tr = Transcript(Vec::new());
        bind(
            &mut tr,
            &Public {
                g: members,
                n_sig: idx.len(),
                indexes: idx,
                c_keys: c,
            },
        );
        let (rp, r3p) = stage_points(&mut tr);
        let first = rp[0];
        // Stage 3 takes this v_w in place of its own w_ring(r3); it is absorbed before stage 4's first challenge.
        tr.absorb_e(b"v_w", p.v_w);
        let (rho, claim) = verify_stage4(&p.s4, p.v_w, &mut tr);
        let lam = lambdas(&rp[..DC], &r3p[..DC]);
        let ela = eq_table(&rho[..DC]);
        let lam_r = lam
            .iter()
            .zip(&ela)
            .fold(E::zero(), |s, (&l, &e)| s + l * e);
        let j = j_rows(&rp, &r3p);
        let j_r = idx
            .iter()
            .enumerate()
            .fold(E::zero(), |s, (i, &m)| s + j[i] * eq_bits(&rho[DC..], m));
        if claim != p.s4.y * lam_r * j_r {
            return (false, first);
        }
        let claims = OpeningClaims::from_groups(vec![PolynomialGroupClaims::new(
            rho,
            vec![p.s4.y],
            committed,
        )
        .unwrap()])
        .unwrap();
        let prof = CommittedGroupBatchProfile {
            final_group: *committed.profile(),
            precommitteds: vec![],
        };
        let sel = scheme
            .schedules()
            .resolve_profiles(&prof)
            .unwrap()
            .selection();
        let ok = verifier
            .batched_verify(
                &p.opening,
                &tr.session(),
                GroupBatchStatement::new(sel, claims).unwrap(),
                BasisMode::Lagrange,
            )
            .is_ok();
        (ok, first)
    };

    let own = |m: usize| member_keys[m].clone();
    let t = Instant::now();
    let honest = prove(&own, &indexes, E::zero(), E::zero(), true);
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let cg = &out.committed_group;
    let mut vms = f64::MAX;
    let mut s4_us = f64::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        assert!(verify(&c_keys, cg, &indexes, g, &honest).0, "honest proof");
        vms = vms.min(t.elapsed().as_secs_f64() * 1e3);
        // stage 4 alone (no Akita opening): the same replay without the batched verify
        let t = Instant::now();
        let mut tr = Transcript(Vec::new());
        bind(&mut tr, &public);
        let (rp, r3p) = stage_points(&mut tr);
        tr.absorb_e(b"v_w", honest.v_w);
        let (rho, _) = verify_stage4(&honest.s4, honest.v_w, &mut tr);
        let lam = lambdas(&rp[..DC], &r3p[..DC]);
        let ela = eq_table(&rho[..DC]);
        let _ = lam
            .iter()
            .zip(&ela)
            .fold(E::zero(), |s, (&l, &e)| s + l * e);
        let j = j_rows(&rp, &r3p);
        let _ = indexes
            .iter()
            .enumerate()
            .fold(E::zero(), |s, (i, &m)| s + j[i] * eq_bits(&rho[DC..], m));
        s4_us = s4_us.min(t.elapsed().as_secs_f64() * 1e6);
    }

    // Cross-checks against upstream: the trie is (8.8), and v_w is upstream's w_ring(r3) of the selected keys.
    let mut tr = Transcript(Vec::new());
    bind(&mut tr, &public);
    let (rp, r3p) = stage_points(&mut tr);
    let trie_ok = lambdas(&rp[..DC], &r3p[..DC]) == lambdas_def(&rp[..DC], &r3p[..DC]);
    let mut sel = vec![0_i16; n_star * DEG];
    for (i, &m) in indexes.iter().enumerate() {
        sel[i * DEG..(i + 1) * DEG].copy_from_slice(&member_keys[m]);
    }
    let upstream_ok = functional_evaluation(&sel, n_star, &rp, &r3p) == honest.v_w;

    // The negatives, one change each, the honest twin re-verified before each.
    let twin = || verify(&c_keys, cg, &indexes, g, &honest).0;
    let mut neg: Vec<(String, bool, bool)> = Vec::new();
    let outsider_rows = |_m: usize| outsider.clone();
    for open_true in [true, false] {
        let p = prove(&outsider_rows, &indexes, E::zero(), E::zero(), open_true);
        neg.push((
            format!(
                "key_not_in_table(open_{})",
                if open_true { "committed" } else { "claimed" }
            ),
            twin(),
            verify(&c_keys, cg, &indexes, g, &p).0,
        ));
    }
    if g > 1 {
        let other = if indexes[0] + 1 < g {
            indexes[0] + 1
        } else {
            indexes[0] - 1
        };
        let p = prove(
            &|_m| member_keys[other].clone(),
            &indexes,
            E::zero(),
            E::zero(),
            true,
        );
        neg.push((
            "another_members_row_at_index".into(),
            twin(),
            verify(&c_keys, cg, &indexes, g, &p).0,
        ));
    }
    let mut moved = indexes.clone();
    let last = moved.len() - 1;
    let spare = (0..g).find(|m| !indexes.contains(m));
    if let Some(s) = spare {
        moved[last] = s;
        moved.sort_unstable();
        let (acc, f2) = verify(&c_keys, cg, &moved, g, &honest);
        let f1 = verify(&c_keys, cg, &indexes, g, &honest).1;
        neg.push(("changed_bitmap".into(), twin(), acc));
        neg.push(("changed_bitmap_changes_challenges".into(), true, f1 == f2));
    }
    let mut beyond = indexes.clone();
    beyond[last] = g; // a bit at the member count
    neg.push((
        "bitmap_bit_at_member_count".into(),
        twin(),
        verify(&c_keys, cg, &beyond, g, &honest).0,
    ));
    let mut t2 = table.clone();
    t2[1] = if t2[1] == 0 { 1 } else { 0 };
    let out2 = commit(&t2);
    let c2 = serialized_commitment(out2.committed_group.commitment()).unwrap();
    let (acc, f2) = verify(&c2, &out2.committed_group, &indexes, g, &honest);
    let f1 = verify(&c_keys, cg, &indexes, g, &honest).1;
    neg.push(("changed_c_keys".into(), twin(), acc));
    neg.push((
        "changed_c_keys_changes_challenges".into(),
        true,
        f1 == f2 || c2 == c_keys,
    ));
    let p = prove(&own, &indexes, E::one(), E::zero(), true);
    neg.push((
        "wrong_v_w_honest_stage4".into(),
        twin(),
        verify(&c_keys, cg, &indexes, g, &p).0,
    ));
    let p = prove(&own, &indexes, E::one(), -E::one(), true);
    neg.push((
        "wrong_v_w_round0_patched".into(),
        twin(),
        verify(&c_keys, cg, &indexes, g, &p).0,
    ));

    // Point 5: does the pinned width-4 catalog hold a grouped row with the key table as a fifth group?
    let grouped_row = {
        let deg = aerie_falcon::protocol::FalconDegree::from_degree(DEG).unwrap();
        let (mut pre, fin, _) =
            aerie_falcon::protocol::pcs::verifier_group_profiles_of(deg, n).unwrap();
        pre.insert(0, *cg.profile());
        let prof = CommittedGroupBatchProfile {
            final_group: fin,
            precommitteds: pre,
        };
        match aerie_falcon::substrate::Width4Config::catalog()
            .unwrap()
            .resolve_profiles(&prof)
        {
            Ok(_) => "found".to_string(),
            Err(e) => format!("none: {e}").replace('"', "'"),
        }
    };

    let negs: Vec<String> = neg
        .iter()
        .map(|(c, t, a)| {
            format!("{{\"case\":\"{c}\",\"honest_twin_accepted\":{t},\"accepted\":{a}}}")
        })
        .collect();
    let s4_bytes = honest.s4.rounds.len() * 2 * 16 + 16 + 16;
    println!(
        "{{\"mode\":\"keys\",\"g\":{g},\"g_padded\":{gp},\"n\":{n},\"stride\":{stride},\"table_vars\":{nv},\"c_keys_bytes\":{},\"stage4_rounds\":{},\"stage4_bytes\":{s4_bytes},\"opening_bytes\":{},\"keys_s\":{keys_s:.2},\"setup_s\":{setup_s:.3},\"commit_ms\":{commit_ms:.1},\"prove_ms\":{prove_ms:.1},\"verify_ms_min5\":{vms:.3},\"stage4_verify_us_min5\":{s4_us:.1},\"trie_matches_definition\":{trie_ok},\"v_w_matches_upstream\":{upstream_ok},\"grouped_row\":\"{grouped_row}\",\"peak_rss_kib\":{},\"negatives\":[{}]}}",
        c_keys.len(),
        honest.s4.rounds.len(),
        honest.opening.len(),
        peak_rss_kib(),
        negs.join(",")
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let num = |i: usize| a[i].parse::<usize>().expect("number");
    match a.get(1).map(String::as_str) {
        Some("agg") if num(2) == 9 => agg::<Falcon512>(9, num(3), false),
        Some("agg") if num(2) == 10 => agg::<Falcon1024>(10, num(3), false),
        Some("aggc") if num(2) == 10 => agg::<Falcon1024>(10, num(3), true),
        Some("keys") => keys(num(2), num(3), num(4)),
        _ => eprintln!("usage: agg <9|10> <N> | aggc 10 <N> | keys <G> <N> <stride>"),
    }
}
