// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The circuit cache's file reader over hand-made bytes (final L0 + L1 review A-4, E-3): a count that wraps a `usize` is
//! `FileFormat`, and a refused file leaves no form in the process. A process of its own: the forms are per process. UNAUDITED.
use pqz_stmt::pool::variants;
use pqzh_ligero::pool::circuit_cache::{deserialise, CircuitCacheError, MAGIC};
use pqzh_ligero::pool::cs::interned;

const ELL: usize = 1000;

/// a file whose forms table is `form` and whose first variant has `m` rows, `nv` virtual slots of form 0, one linear
/// constraint of form 0 and, if any, one scaled term of constraint `e`; every other variant absent
fn file(form: &[(u64, u64)], m: u64, nv: usize, e: Option<u64>) -> Vec<u8> {
    let mut o = MAGIC.to_vec();
    let u32le = |o: &mut Vec<u8>, x: usize| o.extend((x as u32).to_le_bytes());
    u32le(&mut o, ELL);
    u32le(&mut o, 2 * variants().count());
    u32le(&mut o, 1);
    u32le(&mut o, form.len());
    for (s, c) in form {
        o.extend(s.to_le_bytes());
        o.extend(c.to_le_bytes());
    }
    o.push(1);
    o.extend(m.to_le_bytes());
    u32le(&mut o, 0); // triples
    u32le(&mut o, nv);
    (0..nv).for_each(|_| u32le(&mut o, 0));
    u32le(&mut o, 1); // lin
    u32le(&mut o, 0);
    u32le(&mut o, e.iter().len()); // the first word that scales a form
    for x in e.iter().flat_map(|&e| [e, 0, 1]) {
        o.extend(x.to_le_bytes());
    }
    u32le(&mut o, 0); // the second
    u32le(&mut o, 0); // the third
    u32le(&mut o, 0); // rings
    o.extend(vec![0u8; 2 * variants().count() - 1]);
    o
}

#[test]
fn refused_files_wrap_nothing_and_leave_no_form() {
    let bad = Some(CircuitCacheError::FileFormat);
    let form = [(7, 12_345)];
    // m ell fits, m ell + nv wraps to 0 at 64 bits
    let m = u64::MAX / ELL as u64;
    let nv = (u64::MAX % ELL as u64) as usize + 1;
    assert_eq!(
        deserialise(&file(&[], m, nv, None), ELL).err(),
        bad,
        "the sum"
    );
    let n0 = interned().0;
    // refused after the forms table was read: cut at the end, and a row count of no usize product
    let ok = file(&form, 3, 2, Some(0));
    assert_eq!(
        deserialise(&ok[..ok.len() - 1], ELL).err(),
        Some(CircuitCacheError::FileLength)
    );
    assert_eq!(
        deserialise(&file(&form, u64::MAX, 2, Some(0)), ELL).err(),
        bad
    );
    // a constraint index past the one constraint, its low 32 bits 0
    assert_eq!(
        deserialise(&file(&form, 3, 2, Some(1 << 32)), ELL).err(),
        bad
    );
    assert_eq!(interned().0, n0, "a refused file leaves no form");
    // the positive control: the whole file, its one form kept
    let all = deserialise(&ok, ELL).expect("a valid file");
    let k = all[0][0].as_ref().expect("the first variant");
    assert_eq!((k.m, k.virt.len(), k.lin.len()), (3, 2, 1));
    assert_eq!(interned().0, n0 + 1, "an accepted file's form is kept");
    // a row count whose low 32 bits are a valid count and whose high word is not 0 (re-review X-6): refused where a
    // `usize` has 32 bits (wasm32; a truncating conversion would read 3 rows), its own count where it has 64
    let wide = deserialise(&file(&form, 1 << 32 | 3, 2, Some(0)), ELL);
    if usize::BITS == 32 {
        assert_eq!(wide.err(), bad, "a row count above usize");
    } else {
        let m = wide.expect("a valid file at 64 bits")[0][0]
            .as_ref()
            .map(|k| k.m);
        assert_eq!(m.map(|m| m as u64), Some(1 << 32 | 3));
    }
}
