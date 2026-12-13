// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Research spike (2026-12-07, UNAUDITED): the pool tree's depth-32 append as ONE batched precompile op with the same
//! hash (pqzh-ligero's `pool::compress`, PQP-10). The contract supplies the index, the leaf and the stored frontier nodes
//! the insert reads (the set bits of the index); the op returns the new root and the frontier node(s) to store.
//!   pool-insert-spike vectors <dir>            the forge differential test's records (sol/InsertSpike.t.sol), both matrices
//!   pool-insert-spike bench <calls> <batches>  native time of one op call, p50 / p99 per batch, both matrices, ref and opt
//!
//! Op input (all digests in the contract's packed storage form: two 32-byte words, `256 / LOG2Q` words in the first):
//!   word 0: byte 0 = OP_INSERT, byte 1 = hashMatrix (0 mds, 1 p2), byte 2 = mode (1 lazy, 0 eager), bytes 3..28 = 0,
//!           bytes 28..32 = the index (u32, big-endian; the contract refuses index 2^32 itself, TreeFull)
//!   leaf (64 B), then the stored node at each set bit i of the index, ascending (64 B each)
//! Op output: the new root (64 B), then lazy: the node at the lowest zero bit of the index (none at index 2^32 - 1);
//!   eager: the node at every zero bit, ascending (today's Solidity writes).
//! Refused (None): a wrong length, a nonzero pad byte, an unknown matrix or mode, a word >= q, a nonzero unused bit.

use pqzh_ligero::fq::{red, Fq, Q};
use pqzh_ligero::pool::hash::{mds, p2};
use pqzh_ligero::pool::{self, PoolMatrix, D8, DEPTH};
use std::hint::black_box;
use std::time::Instant;

type St = [Fq; 16];
type Node = [u8; 64];
pub type Compress = fn(PoolMatrix, &D8, &D8) -> D8;

/// bits per packed word, words in the first slot (the harness's `_bits()`, `256 / bits`)
const B: usize = pqz_stmt::LOG2Q as usize;
const W: usize = 256 / B;
/// a placeholder op byte (no op number is assigned)
pub const OP_INSERT: u8 = 0x20;

const SET: &str = if cfg!(feature = "set-n2560-kmax16384") {
    "n2560-kmax16384"
} else if cfg!(feature = "set-n2304-kmax4096") {
    "n2304-kmax4096"
} else {
    "n2048-kmax1024"
};

/// the harness's `_pack`: word i at bit `B (i mod W)` of slot `i / W` (big-endian 32-byte slots)
fn pack(d: &D8) -> Node {
    let mut out = [0u8; 64];
    for s in 0..2 {
        let mut l = [0u64; 4];
        for (i, x) in d.iter().enumerate().filter(|(i, _)| i / W == s) {
            let pos = B * (i % W);
            let (k, o) = (pos / 64, pos % 64);
            l[k] |= x.0 << o;
            if o + B > 64 {
                l[k + 1] |= x.0 >> (64 - o);
            }
        }
        for k in 0..4 {
            out[s * 32 + 8 * k..][..8].copy_from_slice(&l[3 - k].to_be_bytes());
        }
    }
    out
}

/// the inverse of `pack`, canonical only: every word < q and every unused bit zero (else None)
fn unpack(n: &[u8]) -> Option<D8> {
    let mut d = [Fq::ZERO; 8];
    for (i, x) in d.iter_mut().enumerate() {
        let (s, pos) = (i / W, B * (i % W));
        let (k, o) = (pos / 64, pos % 64);
        let limb =
            |k: usize| u64::from_be_bytes(n[s * 32 + 8 * (3 - k)..][..8].try_into().unwrap());
        let mut v = limb(k) >> o;
        if o + B > 64 {
            v |= limb(k + 1) << (64 - o);
        }
        v &= (1u64 << B) - 1;
        if v >= Q {
            return None;
        }
        *x = Fq(v);
    }
    (pack(&d)[..] == n[..64]).then_some(d)
}

/// the empty subtree roots per matrix (constants in a precompile)
pub struct Zeros {
    mds: [D8; DEPTH + 1],
    p2: [D8; DEPTH + 1],
}

impl Zeros {
    pub fn new() -> Zeros {
        Zeros {
            mds: pool::zeros(PoolMatrix::Mds),
            p2: pool::zeros(PoolMatrix::P2),
        }
    }
}

/// the batched insert op (module doc): None = refused
pub fn insert_op(c: Compress, z: &Zeros, input: &[u8]) -> Option<Vec<u8>> {
    let (h, rest) = input.split_at_checked(32)?;
    if h[0] != OP_INSERT || h[2] > 1 || h[3..28].iter().any(|&b| b != 0) {
        return None;
    }
    let m = match h[1] {
        0 => PoolMatrix::Mds,
        1 => PoolMatrix::P2,
        _ => return None,
    };
    let lazy = h[2] == 1;
    let idx = u32::from_be_bytes(h[28..32].try_into().ok()?);
    if rest.len() != 64 * (1 + idx.count_ones() as usize) {
        return None;
    }
    let mut nodes = rest.chunks_exact(64).map(unpack);
    let leaf = nodes.next()??;
    let mut front = [[Fq::ZERO; 8]; DEPTH];
    for (_, f) in front
        .iter_mut()
        .enumerate()
        .filter(|(i, _)| idx >> i & 1 == 1)
    {
        *f = nodes.next()??;
    }
    let zs = if m == PoolMatrix::Mds { &z.mds } else { &z.p2 };
    let mut out = Vec::with_capacity(64 * (DEPTH + 1));
    out.extend([0u8; 64]);
    let (mut cur, mut written) = (leaf, false);
    for i in 0..DEPTH {
        if (idx >> i) & 1 == 1 {
            cur = c(m, &front[i], &cur);
        } else {
            if !lazy || !written {
                out.extend(pack(&cur));
                written = true;
            }
            cur = c(m, &cur, &zs[i]);
        }
    }
    out[..64].copy_from_slice(&pack(&cur));
    Some(out)
}

/// the same permutation, the external matrix's 16 products summed lazily in u128 and reduced once (the reference reduces
/// every product): products < 2^(2 LOG2Q) <= 2^100, 16 of them < 2^104
struct K {
    rf: usize,
    rc_full: &'static [[u64; 16]],
    rc_part: &'static [u64],
    me: &'static [[u64; 16]; 16],
    mu: &'static [u64; 16],
}

fn k(m: PoolMatrix) -> K {
    match m {
        PoolMatrix::Mds => K {
            rf: mds::RF,
            rc_full: &mds::RC_FULL,
            rc_part: &mds::RC_PART,
            me: &mds::ME,
            mu: &mds::MU,
        },
        PoolMatrix::P2 => K {
            rf: p2::RF,
            rc_full: &p2::RC_FULL,
            rc_part: &p2::RC_PART,
            me: &p2::ME,
            mu: &p2::MU,
        },
    }
}

fn ext(me: &[[u64; 16]; 16], s: &St) -> St {
    std::array::from_fn(|i| {
        Fq(red(me[i]
            .iter()
            .zip(s)
            .map(|(&a, b)| a as u128 * b.0 as u128)
            .sum()))
    })
}

fn cube(x: Fq) -> Fq {
    x * x * x
}

fn permute_opt(c: &K, s: &mut St) {
    let full = |s: &mut St, r: usize| {
        for (x, &rc) in s.iter_mut().zip(&c.rc_full[r]) {
            *x = cube(*x + Fq(rc));
        }
        *s = ext(c.me, s);
    };
    *s = ext(c.me, s);
    for r in 0..c.rf / 2 {
        full(s, r);
    }
    for &rc in c.rc_part {
        s[0] = cube(s[0] + Fq(rc));
        let sum = s.iter().fold(Fq::ZERO, |a, &x| a + x);
        for (x, &mu) in s.iter_mut().zip(c.mu) {
            *x = Fq(mu) * *x + sum;
        }
    }
    for r in c.rf / 2..c.rf {
        full(s, r);
    }
}

pub fn compress_opt(m: PoolMatrix, l: &D8, r: &D8) -> D8 {
    let mut s: St = std::array::from_fn(|i| if i < 8 { l[i] } else { r[i - 8] });
    permute_opt(&k(m), &mut s);
    std::array::from_fn(|i| s[i] + l[i])
}

/// splitmix64 (vectors and bench inputs; no crate)
struct Rng(u64);

impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn d8(&mut self) -> D8 {
        std::array::from_fn(|_| loop {
            let v = self.u64() & ((1 << B) - 1);
            if v < Q {
                break Fq(v);
            }
        })
    }
}

/// the contract's side: the op input for `idx`, `leaf` and the stored frontier `front`
fn input(m: PoolMatrix, lazy: bool, idx: u32, leaf: &D8, front: &[D8; DEPTH]) -> Vec<u8> {
    let mut v = vec![0u8; 32];
    v[0] = OP_INSERT;
    v[1] = (m == PoolMatrix::P2) as u8;
    v[2] = lazy as u8;
    v[28..].copy_from_slice(&idx.to_be_bytes());
    v.extend(pack(leaf));
    for (i, f) in front.iter().enumerate() {
        if idx >> i & 1 == 1 {
            v.extend(pack(f));
        }
    }
    v
}

fn put(f: &mut Vec<u8>, b: &[u8]) {
    f.extend((b.len() as u16).to_be_bytes());
    f.extend(b);
}

/// one record per line, `0x` + hex (forge reads it with `vm.readLine`)
fn line(f: &mut String, r: &[u8]) {
    f.push_str("0x");
    r.iter().for_each(|b| f.push_str(&format!("{b:02x}")));
    f.push('\n');
}

/// records, one per line: `S` idx(u64) frontier(32 x 64) = set the state; `I` leaf(8 x u64) root(64) [in, out] lazy then eager (each
/// u16-length-prefixed) = one insert; `F` = the next insert reverts TreeFull
fn vectors(dir: &str) {
    let z = Zeros::new();
    for (m, tag) in [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")] {
        let mut rng = Rng(0x5eed_0000 + tag.len() as u64);
        let mut f = String::new();
        let mut front = [[Fq::ZERO; 8]; DEPTH];
        let mut tree = pool::Tree::new(m);
        let mut idx = 0u64;
        let ins = |f: &mut String, front: &mut [D8; DEPTH], idx: &mut u64, rng: &mut Rng| {
            let leaf = rng.d8();
            let i32_ = u32::try_from(*idx).expect("below 2^32");
            let (il, ie) = (
                input(m, true, i32_, &leaf, front),
                input(m, false, i32_, &leaf, front),
            );
            let ol = insert_op(pool::compress, &z, &il).expect("lazy op");
            let oe = insert_op(pool::compress, &z, &ie).expect("eager op");
            assert_eq!(
                ol,
                insert_op(compress_opt, &z, &il).unwrap(),
                "opt != ref (lazy)"
            );
            assert_eq!(
                oe,
                insert_op(compress_opt, &z, &ie).unwrap(),
                "opt != ref (eager)"
            );
            assert_eq!(ol[..64], oe[..64], "lazy and eager roots");
            let zero_bits: Vec<usize> = (0..DEPTH).filter(|i| *idx >> i & 1 == 0).collect();
            assert_eq!(oe.len(), 64 * (1 + zero_bits.len()));
            for (k, &i) in zero_bits.iter().enumerate() {
                front[i] = unpack(&oe[64 * (k + 1)..][..64]).unwrap();
            }
            match zero_bits.first() {
                Some(&t) => assert_eq!(
                    ol[64..],
                    pack(&front[t])[..],
                    "lazy node = eager node at the lowest zero bit"
                ),
                None => assert_eq!(ol.len(), 64),
            }
            let mut r = vec![b'I'];
            leaf.iter().for_each(|x| r.extend(x.0.to_be_bytes()));
            r.extend(&ol[..64]);
            [&il, &ol, &ie, &oe].iter().for_each(|b| put(&mut r, b));
            line(f, &r);
            *idx += 1;
            (leaf, unpack(&ol[..64]).unwrap())
        };
        // the sequential part also through pqzh-ligero's Tree: the same roots (NO_TREE_CHECK set: skipped, so the
        // mutants of mutants.py reach the forge differential test)
        let check = std::env::var_os("NO_TREE_CHECK").is_none();
        for _ in 0..1000 {
            let (leaf, root) = ins(&mut f, &mut front, &mut idx, &mut rng);
            tree.insert(leaf).unwrap();
            assert!(
                !check || root == tree.root(),
                "op root != Tree root at {}",
                idx - 1
            );
        }
        for (start, n) in [((1u64 << 20) - 5, 10), ((1u64 << 32) - 3, 3)] {
            idx = start;
            front = std::array::from_fn(|_| rng.d8());
            let mut r = vec![b'S'];
            r.extend(idx.to_be_bytes());
            front.iter().for_each(|d| r.extend(pack(d)));
            line(&mut f, &r);
            for _ in 0..n {
                ins(&mut f, &mut front, &mut idx, &mut rng);
            }
        }
        line(&mut f, b"F");
        let path = format!("{dir}/{SET}-{tag}.hex");
        std::fs::write(&path, &f).expect("write");
        println!("vectors: {path}: {} B, next index {idx}", f.len());
    }
}

fn load() -> f64 {
    let s = std::fs::read_to_string("/proc/loadavg").expect("/proc/loadavg");
    s.split_whitespace().next().unwrap().parse().unwrap()
}

fn bench(calls: usize, batches: usize) {
    let z = Zeros::new();
    for (name, c) in [
        ("ref", pool::compress as Compress),
        ("opt", compress_opt as Compress),
    ] {
        for (m, tag) in [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")] {
            let mut rng = Rng(7);
            let inputs: Vec<Vec<u8>> = (0..calls)
                .map(|_| {
                    let front = std::array::from_fn(|_| rng.d8());
                    input(m, true, rng.u64() as u32, &rng.d8(), &front)
                })
                .collect();
            for b in 0..batches {
                let l = load();
                if l >= 6.0 {
                    println!("bench {SET} {name} {tag} batch {b}: load {l:.2} >= 6, refused (rerun later)");
                    std::process::exit(3);
                }
                for inp in inputs.iter().take(100) {
                    black_box(insert_op(c, &z, black_box(inp)));
                }
                let mut t: Vec<f64> = inputs
                    .iter()
                    .map(|inp| {
                        let s = Instant::now();
                        black_box(insert_op(c, &z, black_box(inp)).expect("op"));
                        s.elapsed().as_secs_f64() * 1e6
                    })
                    .collect();
                t.sort_by(f64::total_cmp);
                let mean = t.iter().sum::<f64>() / t.len() as f64;
                println!(
                    "bench {SET} {name} {tag} batch {b}: load {l:.2} -> {:.2}, {calls} calls, p50 {:.1} us, p99 {:.1} us, mean {mean:.1} us, max {:.1} us",
                    load(),
                    t[calls / 2],
                    t[calls * 99 / 100],
                    t[calls - 1]
                );
            }
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("vectors") => vectors(&a[2]),
        Some("bench") => bench(a[2].parse().unwrap(), a[3].parse().unwrap()),
        _ => panic!("usage: pool-insert-spike vectors <dir> | bench <calls> <batches>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the op equals pqzh-ligero's Tree on a sequential run (roots), and opt equals ref
    #[test]
    fn op_matches_tree() {
        let z = Zeros::new();
        let mut rng = Rng(1);
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let mut t = pool::Tree::new(m);
            let mut front = [[Fq::ZERO; 8]; DEPTH];
            for idx in 0..40u32 {
                let leaf = rng.d8();
                let o =
                    insert_op(pool::compress, &z, &input(m, false, idx, &leaf, &front)).unwrap();
                assert_eq!(
                    o,
                    insert_op(compress_opt, &z, &input(m, false, idx, &leaf, &front)).unwrap()
                );
                let zb: Vec<usize> = (0..DEPTH).filter(|i| idx >> i & 1 == 0).collect();
                for (k, &i) in zb.iter().enumerate() {
                    front[i] = unpack(&o[64 * (k + 1)..][..64]).unwrap();
                }
                t.insert(leaf).unwrap();
                assert_eq!(
                    unpack(&o[..64]).unwrap(),
                    t.root(),
                    "root after insert {idx}"
                );
            }
        }
    }

    /// the canonical-input checks: each refusal with its positive control
    #[test]
    fn refuses_noncanonical() {
        let z = Zeros::new();
        let mut rng = Rng(2);
        let front: [D8; DEPTH] = std::array::from_fn(|_| rng.d8());
        let good = input(PoolMatrix::Mds, true, 5, &rng.d8(), &front);
        assert!(insert_op(pool::compress, &z, &good).is_some(), "control");
        let bad = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut v = good.clone();
            f(&mut v);
            insert_op(pool::compress, &z, &v).is_none()
        };
        assert!(bad(&|v| v[0] ^= 1), "op byte");
        assert!(bad(&|v| v[1] = 2), "matrix");
        assert!(bad(&|v| v[2] = 2), "mode");
        assert!(bad(&|v| v[10] = 1), "pad byte");
        assert!(bad(&|v| v.truncate(v.len() - 64)), "one node short");
        assert!(bad(&|v| v.extend([0u8; 64])), "one node long");
        assert!(bad(&|v| v[31] = 7), "index with more set bits than nodes");
        // a word = q (the leaf's word 0), and the first unused bit of each slot
        let mut leaf = [Fq::ZERO; 8];
        leaf[0] = Fq(Q - 1);
        let ok = input(PoolMatrix::Mds, true, 0, &leaf, &front);
        assert!(
            insert_op(pool::compress, &z, &ok).is_some(),
            "q - 1 accepted"
        );
        let mut v = ok.clone();
        let w =
            u64::from_be_bytes(v[32 + 24..32 + 32].try_into().unwrap()) & !((1u64 << B) - 1) | Q;
        v[32 + 24..32 + 32].copy_from_slice(&w.to_be_bytes());
        assert!(insert_op(pool::compress, &z, &v).is_none(), "a word = q");
        for (slot, used) in [(0, W * B), (1, (8 - W) * B)] {
            let mut v = ok.clone();
            v[32 + slot * 32 + 31 - used / 8] |= 1 << (used % 8);
            assert!(
                insert_op(pool::compress, &z, &v).is_none(),
                "unused bit of slot {slot}"
            );
        }
    }
}
