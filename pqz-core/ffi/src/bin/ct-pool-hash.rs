// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The constant-time check of `pqz_ffi::pool::hash` under valgrind memcheck (ctgrind; the PQZ L2 plan's Task 4b, review
//! E-1 / E-2; the method of `pqzh/ligero/runs/ct.sh`): at each of the three pool sets and both matrices, `compress`,
//! `tcompress` and `sponge` (every length 1..=19) run on operands marked secret (`pqzl::ct::secret`: `l`, `r`, `dom`,
//! the message), once all canonical and once with one word at or above q (the refusal). The answer (the result and the
//! output words) is marked public on return (a refusal must leave the output words 0); memcheck reports every branch
//! or address inside the export that depends on an operand. Exit 0: every verdict as expected (the report count is `runs/ct-pool-hash.sh`'s). Run by
//! `runs/ct-pool-hash.sh` (feature `ctgrind`, x86-64). Test only. UNAUDITED.
use core::hint::black_box;
use pqz_ffi::pool::hash::{compress, constants, sponge, tcompress, HashError, PoolMatrix, PoolSet};
use pqzl::ct::{public, secret};

type Out = Result<(), HashError>;

/// `x`, public from here on: marked through its address, read back from memory (a register copy stays secret)
fn declassify<T: Copy>(x: T) -> T {
    let y = x;
    public(&y);
    *black_box(&y)
}

fn main() {
    // through opaque pointers, so no call is inlined into this harness
    let c =
        black_box(compress as fn(PoolSet, PoolMatrix, &[u64; 8], &[u64; 8], &mut [u64; 8]) -> Out);
    let t = black_box(
        tcompress
            as fn(PoolSet, PoolMatrix, u64, &[u64; 6], &[u64; 8], &[u64; 8], &mut [u64; 8]) -> Out,
    );
    let h =
        black_box(sponge as fn(PoolSet, PoolMatrix, u64, &[u64; 6], &[u64], &mut [u64; 8]) -> Out);
    let mut o = [0u64; 8];
    let (mut calls, mut wrong, mut sum) = (0, 0, 0u64);
    for s in PoolSet::ALL {
        for m in PoolMatrix::BOTH {
            let q = constants(s, m).q;
            for bad in [None, Some(5usize)] {
                let mut l: [u64; 8] = std::array::from_fn(|i| q - 1 - 3 * i as u64);
                let r: [u64; 8] = std::array::from_fn(|i| (i as u64 + 1) * 0x1234_5678 % q);
                let dom: [u64; 6] = std::array::from_fn(|i| q - 2 - i as u64);
                let mut msg: Vec<u64> = (0..19).map(|i| q / 3 + i).collect();
                if let Some(i) = bad {
                    l[i] = q;
                    msg[i] = q + 1;
                }
                secret(&l);
                secret(&r);
                secret(&dom);
                secret(&msg[..]);
                let mut one = |r: Out, o: &[u64; 8], want: bool| {
                    let (r, o) = (declassify(r), declassify(*o));
                    calls += 1;
                    wrong += (r.is_ok() != want || (r.is_err() && o != [0; 8])) as u32;
                    sum = sum.wrapping_add(o[0]);
                };
                one(c(s, m, &l, &r, &mut o), &o, bad.is_none());
                one(t(s, m, 14, &dom, &l, &r, &mut o), &o, bad.is_none());
                for n in 1..=19 {
                    one(
                        h(s, m, 13, &dom, &msg[..n], &mut o),
                        &o,
                        bad.is_none_or(|i| n <= i),
                    );
                }
            }
        }
    }
    println!("ct-pool-hash: {calls} calls, {wrong} verdicts wrong, checksum {sum:016x}");
    std::process::exit((wrong != 0) as i32);
}
