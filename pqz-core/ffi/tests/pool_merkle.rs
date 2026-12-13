// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 13 `OP_POOL_MERKLE_HASH` (PQP-0054; the Merkle hash plan, Task 2): `APPEND` and `PATH` through the precompile's
//! one dispatch, against `pqzh`'s reference compression and tree (`compress`, `zeros`, `root_of`, `Tree`); the refusals,
//! each beside its positive control; a refusal hashes nothing (the test-hooks count of the optimised compression).
//! Both matrices. The C ABI's counted entry `pqz_precompile_bytes` (Task 3): the count of the bytes written, the
//! capacity status, the `MAX_INPUT` boundary. At the set without a pool every op 13 input is refused (controller call
//! 6). UNAUDITED.

/// a call through the one dispatch: the bytes the precompile answers
fn call(inp: &[u8]) -> Vec<u8> {
    pqz_ffi::precompile_bytes(inp).expect("op 13 answers within MAX_INPUT")
}

#[cfg(not(feature = "pqzh"))]
#[test]
fn no_pool_set_refuses() {
    let mut append = vec![13u8];
    append.extend([0u8; 95]);
    assert_eq!(call(&append), vec![0u8; 32], "the index-zero MDS APPEND");
    let mut path = vec![13u8, 0, 1];
    path.extend([0u8; 2141]);
    assert_eq!(call(&path), vec![0u8; 32], "a PATH");
}

#[cfg(feature = "pqzh")]
mod pool {
    use super::call;
    use pqzh_ligero::fq::{Fq, Q};
    use pqzh_ligero::pool::{compress, root_of, zeros, PoolMatrix, Tree, D8, DEPTH, OPT_CALLS};

    const BOTH: [(PoolMatrix, u8); 2] = [(PoolMatrix::Mds, 0), (PoolMatrix::P2, 1)];
    const APPEND: u8 = 0;
    const PATH: u8 = 1;

    fn enc(d: &D8) -> Vec<u8> {
        d.iter().flat_map(|w| w.0.to_be_bytes()).collect()
    }

    fn dec(b: &[u8]) -> D8 {
        std::array::from_fn(|i| Fq(u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap())))
    }

    fn header(mx: u8, mode: u8, idx: u32) -> Vec<u8> {
        let mut h = vec![13, mx, mode];
        h.extend([0u8; 25]);
        h.extend(idx.to_be_bytes());
        h
    }

    /// the `APPEND` input: the leaf, then the frontier node of each set bit of `idx`, ascending
    fn append_in(mx: u8, idx: u32, leaf: &D8, frontier: &[D8; DEPTH]) -> Vec<u8> {
        let mut b = header(mx, APPEND, idx);
        b.extend(enc(leaf));
        for (i, f) in frontier.iter().enumerate() {
            if (idx >> i) & 1 == 1 {
                b.extend(enc(f));
            }
        }
        b
    }

    fn path_in(mx: u8, idx: u32, leaf: &D8, sib: &[D8; DEPTH]) -> Vec<u8> {
        let mut b = header(mx, PATH, idx);
        b.extend(enc(leaf));
        sib.iter().for_each(|s| b.extend(enc(s)));
        b
    }

    /// splitmix64 words below q (fixed seeds)
    struct Rng(u64);
    impl Rng {
        fn fq(&mut self) -> Fq {
            loop {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                let v = z >> (Q - 1).leading_zeros();
                if v < Q {
                    return Fq(v);
                }
            }
        }
        fn d8(&mut self) -> D8 {
            std::array::from_fn(|_| self.fq())
        }
        fn d32(&mut self) -> [D8; DEPTH] {
            std::array::from_fn(|_| self.d8())
        }
    }

    /// the reference append from the stored frontier (PQP-0054 "Work"): the root and the node to store, `cur` before
    /// the step at the lowest zero bit of `idx`
    fn ref_append(m: PoolMatrix, idx: u32, leaf: &D8, fr: &[D8; DEPTH]) -> (D8, Option<D8>) {
        let z = zeros(m);
        let (mut cur, mut node) = (*leaf, None);
        for i in 0..DEPTH {
            if (idx >> i) & 1 == 1 {
                cur = compress(m, &fr[i], &cur);
            } else {
                node.get_or_insert(cur);
                cur = compress(m, &cur, &z[i]);
            }
        }
        (cur, node)
    }

    /// the reference path fold: the 32 values of `cur`, levels 1 to 32
    fn ref_path(m: PoolMatrix, idx: u32, leaf: &D8, sib: &[D8; DEPTH]) -> Vec<D8> {
        let mut cur = *leaf;
        (0..DEPTH)
            .map(|i| {
                cur = if (idx >> i) & 1 == 1 {
                    compress(m, &sib[i], &cur)
                } else {
                    compress(m, &cur, &sib[i])
                };
                cur
            })
            .collect()
    }

    fn check_append(m: PoolMatrix, mx: u8, idx: u32, leaf: &D8, fr: &[D8; DEPTH], tree_root: &D8) {
        let out = call(&append_in(mx, idx, leaf, fr));
        let (root, node) = ref_append(m, idx, leaf, fr);
        assert_eq!(
            &root, tree_root,
            "the reference append is the tree's ({m:?} {idx})"
        );
        assert_eq!(dec(&out[..64]), root, "{m:?} index {idx}: the root");
        match node {
            Some(n) => {
                assert_eq!(out.len(), 128, "{m:?} index {idx}");
                assert_eq!(dec(&out[64..]), n, "{m:?} index {idx}: the node to store");
            }
            None => assert_eq!(out.len(), 64, "{m:?} index {idx}"),
        }
    }

    /// an empty tree's first 64 inserts, then the indices `2^20 − 1` and `2^20` from a frontier: the root equals the
    /// reference `Tree`'s, the node equals `cur` before the lowest zero bit's step, recomputed with the reference
    #[test]
    fn append_matches_reference_tree() {
        for (m, mx) in BOTH {
            let z = zeros(m);
            let mut rng = Rng(11 + u64::from(mx));
            let mut tree = Tree::new(m);
            let mut fr: [D8; DEPTH] = std::array::from_fn(|i| z[i]);
            for k in 0..64u32 {
                let leaf = rng.d8();
                let prev = fr;
                tree.insert(leaf).unwrap();
                check_append(m, mx, k, &leaf, &prev, &tree.root());
                // the frontier after the insert, by the reference algorithm (Tree::insert's)
                let mut cur = leaf;
                for i in 0..DEPTH {
                    if (k >> i) & 1 == 0 {
                        fr[i] = cur;
                        cur = compress(m, &cur, &z[i]);
                    } else {
                        cur = compress(m, &fr[i], &cur);
                    }
                }
            }
            for idx in [(1u32 << 20) - 1, 1 << 20] {
                let fr = rng.d32();
                let leaf = rng.d8();
                let mut t = Tree::at(m, u64::from(idx), fr).unwrap();
                t.insert(leaf).unwrap();
                check_append(m, mx, idx, &leaf, &fr, &t.root());
            }
        }
    }

    /// `index = 2^32 − 1`: 2,144 bytes in, 64 out (the root alone, no zero bit)
    #[test]
    fn append_last_index_64_bytes() {
        for (m, mx) in BOTH {
            let mut rng = Rng(21 + u64::from(mx));
            let (fr, leaf) = (rng.d32(), rng.d8());
            let inp = append_in(mx, u32::MAX, &leaf, &fr);
            assert_eq!(inp.len(), 2144);
            let mut t = Tree::at(m, u64::from(u32::MAX), fr).unwrap();
            t.insert(leaf).unwrap();
            let out = call(&inp);
            assert_eq!(out.len(), 64, "{m:?}");
            assert_eq!(dec(&out), t.root(), "{m:?}");
        }
    }

    /// the accepted `APPEND` length is `96 + 64·popcount(index)`; one node fewer or more is refused
    #[test]
    fn append_input_length_follows_popcount() {
        for (m, mx) in BOTH {
            let mut rng = Rng(31 + u64::from(mx));
            for idx in [
                0u32,
                1,
                5,
                181,
                (1 << 20) - 1,
                1 << 20,
                (1 << 31) - 1,
                u32::MAX - 1,
                u32::MAX,
            ] {
                let (fr, leaf) = (rng.d32(), rng.d8());
                let inp = append_in(mx, idx, &leaf, &fr);
                assert_eq!(inp.len(), 96 + 64 * idx.count_ones() as usize);
                let out = call(&inp);
                assert_eq!(
                    out.len(),
                    if idx == u32::MAX { 64 } else { 128 },
                    "{m:?} {idx}"
                );
                assert_eq!(
                    dec(&out[..64]),
                    ref_append(m, idx, &leaf, &fr).0,
                    "{m:?} {idx}"
                );
                let mut more = inp.clone();
                more.extend(enc(&rng.d8()));
                assert_eq!(call(&more), vec![0u8; 32], "{m:?} {idx}: one node more");
                if idx != 0 {
                    assert_eq!(
                        call(&inp[..inp.len() - 64]),
                        vec![0u8; 32],
                        "{m:?} {idx}: one node fewer"
                    );
                }
            }
        }
    }

    /// the last node is `root_of`, every node the fold's value at its level; index 0, `2^32 − 1` and a mixed one
    #[test]
    fn path_matches_root_of() {
        for (m, mx) in BOTH {
            let mut rng = Rng(41 + u64::from(mx));
            for idx in [0u32, u32::MAX, 0x5a5a_a5a5] {
                let (sib, leaf) = (rng.d32(), rng.d8());
                let out = call(&path_in(mx, idx, &leaf, &sib));
                assert_eq!(out.len(), 2048, "{m:?} {idx}");
                let want = ref_path(m, idx, &leaf, &sib);
                for (l, w) in want.iter().enumerate() {
                    assert_eq!(
                        &dec(&out[64 * l..64 * l + 64]),
                        w,
                        "{m:?} {idx}: level {}",
                        l + 1
                    );
                }
                assert_eq!(
                    dec(&out[1984..]),
                    root_of(m, &leaf, idx, &sib),
                    "{m:?} {idx}: the root"
                );
            }
        }
    }

    /// one tree: every leaf's `PATH` root equals the root the last `APPEND` returned
    #[test]
    fn path_root_equals_append_root() {
        for (m, mx) in BOTH {
            let z = zeros(m);
            let mut rng = Rng(51 + u64::from(mx));
            let mut tree = Tree::new(m);
            let mut fr: [D8; DEPTH] = std::array::from_fn(|i| z[i]);
            let mut last = vec![];
            for k in 0..11u32 {
                let leaf = rng.d8();
                last = call(&append_in(mx, k, &leaf, &fr));
                tree.insert(leaf).unwrap();
                let mut cur = leaf;
                for i in 0..DEPTH {
                    if (k >> i) & 1 == 0 {
                        fr[i] = cur;
                        cur = compress(m, &cur, &z[i]);
                    } else {
                        cur = compress(m, &fr[i], &cur);
                    }
                }
            }
            assert_eq!(
                dec(&last[..64]),
                tree.root(),
                "the control: APPEND's root is the tree's"
            );
            for j in 0..11u32 {
                let out = call(&path_in(mx, j, &tree.leaf(j), &tree.path(j)));
                assert_eq!(out[1984..], last[..64], "{m:?} leaf {j}");
            }
        }
    }

    /// the valid controls the refusal tests change one thing of: `APPEND` at an index with several set bits, a `PATH`
    fn controls(mx: u8, rng: &mut Rng) -> [Vec<u8>; 2] {
        let (fr, leaf, sib) = (rng.d32(), rng.d8(), rng.d32());
        [
            append_in(mx, 181, &leaf, &fr),
            path_in(mx, 181, &leaf, &sib),
        ]
    }

    fn refused(ok: &[u8], bad: &[u8], what: &str) {
        assert_ne!(call(ok).len(), 32, "the positive control of {what}");
        assert_eq!(call(bad), vec![0u8; 32], "{what}");
    }

    #[test]
    fn refuses_wrong_length() {
        for (_, mx) in BOTH {
            for ok in controls(mx, &mut Rng(61)) {
                refused(&ok, &ok[..ok.len() - 1], "one byte short");
                let mut long = ok.clone();
                long.push(0);
                refused(&ok, &long, "one byte long");
                refused(&ok, &ok[..32], "the header alone");
            }
            // APPEND with one node too many for its index
            let ok = &controls(mx, &mut Rng(62))[0];
            let mut more = ok.clone();
            more.extend([0u8; 64]);
            refused(ok, &more, "one node too many");
        }
    }

    #[test]
    fn refuses_pad_byte() {
        for (_, mx) in BOTH {
            for ok in controls(mx, &mut Rng(71)) {
                for at in 3..28 {
                    let mut bad = ok.clone();
                    bad[at] = 1;
                    refused(&ok, &bad, &format!("pad byte {at}"));
                }
            }
        }
    }

    #[test]
    fn refuses_matrix_and_mode() {
        for (_, mx) in BOTH {
            for ok in controls(mx, &mut Rng(81)) {
                for v in [2u8, 255] {
                    let mut bad = ok.clone();
                    bad[1] = v;
                    refused(&ok, &bad, &format!("hashMatrix {v}"));
                    let mut bad = ok.clone();
                    bad[2] = v;
                    refused(&ok, &bad, &format!("mode {v}"));
                }
            }
        }
    }

    /// the one-change refusals of a word `>= q` (`q` and `2^64 − 1`, one lane at a time) in the leaf, the first, an
    /// interior and the last supplied node, both modes (`APPEND` at index 181: five nodes)
    fn noncanonical(ok: &[u8]) -> Vec<(String, Vec<u8>)> {
        let digests = (ok.len() - 32) / 64;
        let mut v = vec![];
        for (pos, d) in [
            ("leaf", 0),
            ("first node", 1),
            ("interior node", 3),
            ("last node", digests - 1),
        ] {
            for lane in 0..8 {
                for w in [Q, u64::MAX] {
                    let mut bad = ok.to_vec();
                    let at = 32 + 64 * d + 8 * lane;
                    bad[at..at + 8].copy_from_slice(&w.to_be_bytes());
                    v.push((format!("{pos} lane {lane} word {w}"), bad));
                }
            }
        }
        v
    }

    #[test]
    fn refuses_noncanonical_each_position() {
        for (_, mx) in BOTH {
            for ok in controls(mx, &mut Rng(91)) {
                // the control: q − 1 in every one of those positions is accepted
                let mut edge = ok.clone();
                edge[32..]
                    .chunks_mut(8)
                    .for_each(|c| c.copy_from_slice(&(Q - 1).to_be_bytes()));
                assert_ne!(call(&edge).len(), 32, "every word q − 1");
                for (what, bad) in noncanonical(&ok) {
                    refused(&ok, &bad, &what);
                }
            }
        }
    }

    fn opt_calls(inp: &[u8]) -> usize {
        OPT_CALLS.with(|c| c.set(0));
        call(inp);
        OPT_CALLS.with(|c| c.get())
    }

    /// with the tables ready (compile-time constants), a valid control runs 32 optimised compressions and each
    /// one-change refusal of the four tests above none
    #[test]
    fn refusal_hashes_nothing() {
        for (_, mx) in BOTH {
            for ok in controls(mx, &mut Rng(101)) {
                assert_eq!(opt_calls(&ok), 32, "the valid control");
                let mut bad: Vec<(String, Vec<u8>)> = noncanonical(&ok);
                bad.push(("one byte short".into(), ok[..ok.len() - 1].to_vec()));
                let mut long = ok.clone();
                long.push(0);
                bad.push(("one byte long".into(), long));
                for at in 3..28 {
                    let mut b = ok.clone();
                    b[at] = 1;
                    bad.push((format!("pad byte {at}"), b));
                }
                for (at, v) in [(1, 2u8), (2, 2)] {
                    let mut b = ok.clone();
                    b[at] = v;
                    bad.push((format!("byte {at} = {v}"), b));
                }
                for (what, b) in bad {
                    assert_eq!(opt_calls(&b), 0, "{what}");
                }
            }
        }
    }

    /// a refusal is the precompile's one zero word: 32 bytes, success
    #[test]
    fn refusal_is_32_zero_bytes() {
        for (_, mx) in BOTH {
            for ok in controls(mx, &mut Rng(111)) {
                let mut bad = ok.clone();
                bad[5] = 1;
                assert_eq!(pqz_ffi::precompile_bytes(&bad), Ok(vec![0u8; 32]));
                assert_eq!(
                    pqz_ffi::precompile(&bad),
                    Ok([0u8; 32]),
                    "the 32-byte entry"
                );
            }
        }
        for short in [&[13u8][..], &[13, 0], &[13, 0, 0]] {
            assert_eq!(
                pqz_ffi::precompile_bytes(short),
                Ok(vec![0u8; 32]),
                "{short:?}"
            );
        }
    }

    // ---- the native boundary (Task 3; PQP-0054 "The native boundary"): the C ABI's counted entry

    /// `pqz_precompile_bytes` with a capacity of `cap` bytes: (status, count, the destination and a 16-byte tail past
    /// the capacity); the destination, the tail and the count prefilled
    fn counted(inp: &[u8], cap: usize) -> (i32, usize, Vec<u8>) {
        let mut out = vec![0xEEu8; cap + 16];
        let mut n = usize::MAX;
        let rc = unsafe {
            pqz_ffi::pqz_precompile_bytes(inp.as_ptr(), inp.len(), out.as_mut_ptr(), cap, &mut n)
        };
        (rc, n, out)
    }

    /// the four result lengths with their inputs: a malformed `PATH` (one byte short: the 32-byte refusal), the
    /// last-index `APPEND` (64), an ordinary `APPEND` (128), a valid `PATH` (2,048)
    fn four(mx: u8) -> [(Vec<u8>, usize); 4] {
        let mut rng = Rng(300 + mx as u64);
        let (leaf, fr, sib) = (rng.d8(), rng.d32(), rng.d32());
        let path = path_in(mx, 0x5a5a_5a5a, &leaf, &sib);
        let mut malformed = path.clone();
        malformed.pop();
        [
            (malformed, 32),
            (append_in(mx, u32::MAX, &leaf, &fr), 64),
            (append_in(mx, 0x0123_4567, &leaf, &fr), 128),
            (path, 2048),
        ]
    }

    /// each result at a capacity of exactly its length: status 0, the count, the bytes of the one dispatch, nothing
    /// past them
    #[test]
    fn result_lengths() {
        for (_, mx) in BOTH {
            for (inp, len) in four(mx) {
                let want = call(&inp);
                assert_eq!(want.len(), len);
                let (rc, n, out) = counted(&inp, len);
                assert_eq!((rc, n), (pqz_ffi::PQZ_FFI_OK, len), "{len}-byte result");
                assert_eq!(&out[..len], &want[..], "{len}-byte result: the bytes");
                assert_eq!(
                    &out[len..],
                    &[0xEE; 16],
                    "{len}-byte result: past the capacity"
                );
            }
        }
    }

    /// a refused `PATH` given 2,048 bytes reports 32 and writes only them
    #[test]
    fn refused_path_is_32_bytes() {
        for (_, mx) in BOTH {
            let mut bad = four(mx)[3].0.clone();
            bad[3] = 1; // a pad byte
            let (rc, n, out) = counted(&bad, 2048);
            assert_eq!((rc, n), (pqz_ffi::PQZ_FFI_OK, 32));
            assert_eq!(&out[..32], &[0u8; 32]);
            assert!(
                out[32..].iter().all(|&b| b == 0xEE),
                "the bytes after the word untouched"
            );
        }
    }

    /// one byte short of each result: the capacity status, count 0, nothing written (the exact capacity the control)
    #[test]
    fn capacity_too_small_writes_nothing() {
        for (_, mx) in BOTH {
            for (inp, len) in four(mx) {
                assert_eq!(
                    counted(&inp, len).0,
                    pqz_ffi::PQZ_FFI_OK,
                    "{len}: the control"
                );
                let (rc, n, out) = counted(&inp, len - 1);
                assert_eq!((rc, n), (pqz_ffi::PQZ_FFI_CAPACITY, 0), "{len} - 1");
                assert!(out.iter().all(|&b| b == 0xEE), "{len} - 1: nothing written");
            }
        }
    }

    /// 524,288 bytes of op 13 input is a refusal (no mode's length), 524,289 the revert status with the zero word
    #[test]
    fn max_input_boundary() {
        assert_eq!(pqz_ffi::MAX_INPUT, 524_288);
        let mut inp = header(0, PATH, 0);
        inp.resize(pqz_ffi::MAX_INPUT, 0);
        let (rc, n, out) = counted(&inp, 32);
        assert_eq!((rc, n), (pqz_ffi::PQZ_FFI_OK, 32), "MAX_INPUT bytes");
        assert_eq!(&out[..32], &[0u8; 32]);
        inp.push(0);
        let (rc, n, out) = counted(&inp, 32);
        assert_eq!(
            (rc, n),
            (pqz_ffi::PQZ_FFI_REVERT, 32),
            "MAX_INPUT + 1 bytes"
        );
        assert_eq!(&out[..32], &[0u8; 32]);
        assert_eq!(&out[32..], &[0xEE; 16]);
    }
}
