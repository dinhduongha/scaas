// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Akita patch `0001-integer-min-entropy` (owner 2026-12-14, Task 2's floating-point stop): the catalog's challenge
//! families are checked against the 128-bit floor in integers, with the accept / refuse result of the float check it
//! replaces. The float `log2_support_bits` stays in Akita as the oracle these tests read.
use akita_challenges::SparseChallengeConfig;

fn cfg(count_pm1: usize, count_pm2: usize) -> SparseChallengeConfig {
    SparseChallengeConfig {
        count_pm1,
        count_pm2,
    }
}

/// (D, integer ok at `bits`, float log2 of the support) for any D the dispatch covers
fn both(d: usize, c: &SparseChallengeConfig, bits: u32) -> (bool, f64) {
    macro_rules! at {
        ($($dim:literal),+) => {
            match d {
                $($dim => (c.validate_min_entropy::<$dim>(bits).is_ok(), c.log2_support_bits::<$dim>()),)+
                _ => unreachable!("dimension {d}"),
            }
        };
    }
    at!(64, 128, 256, 512, 1024, 2048)
}

/// The nine families Aerie's catalog validation reaches (Task 2 inventory, the instrumented run), with their float value.
const CATALOG: [(usize, usize, usize, f64); 9] = [
    (512, 23, 0, 154.82373249765595),
    (256, 31, 0, 163.6054667565483),
    (1024, 23, 0, 178.18821821926798),
    (128, 31, 10, 183.13718003666844),
    (512, 31, 0, 195.999655111293),
    (1024, 31, 0, 227.67500328537437),
    (256, 31, 10, 229.65952991327856),
    (512, 31, 10, 273.17165592380275),
    (1024, 31, 10, 315.37485282358716),
];

#[test]
fn catalog_families_integer_equals_float() {
    for (d, p1, p2, v) in CATALOG {
        let c = cfg(p1, p2);
        let (ok, f) = both(d, &c, 128);
        assert_eq!(
            f.to_bits(),
            v.to_bits(),
            "float oracle moved for D={d} ({p1},{p2})"
        );
        assert!(ok, "D={d} ({p1},{p2}) refused by the integer check");
        assert_eq!(ok, f >= 128.0, "D={d} ({p1},{p2})");
        // bit length = floor(log2) + 1 (no value here is within 1e-9 of an integer)
        assert_eq!(
            c.support_bit_length(d),
            v.floor() as u64 + 1,
            "D={d} ({p1},{p2})"
        );
    }
}

#[test]
fn catalog_families_exact_boundary() {
    // at the family's own bit length: floor(log2) bits accepted, one more refused (D=512 (23,0): 154 / 155)
    for (d, p1, p2, v) in CATALOG {
        let c = cfg(p1, p2);
        let floor = v.floor() as u32;
        assert!(both(d, &c, floor).0, "D={d} ({p1},{p2}) at {floor}");
        assert!(
            !both(d, &c, floor + 1).0,
            "D={d} ({p1},{p2}) at {}",
            floor + 1
        );
    }
}

#[test]
fn boundary_rows_around_128_bits() {
    // just below: D=256 (6,13), log2 127.98448...; just above: D=128 (7,17), log2 128.04234...
    let (below_ok, below) = both(256, &cfg(6, 13), 128);
    assert!(below < 128.0 && below > 127.98);
    assert!(!below_ok, "127.98 bits must be refused");
    assert_eq!(cfg(6, 13).support_bit_length(256), 128);
    let (above_ok, above) = both(128, &cfg(7, 17), 128);
    assert!(above > 128.0 && above < 128.05);
    assert!(above_ok, "128.04 bits must be accepted (control)");
    assert_eq!(cfg(7, 17).support_bit_length(128), 129);
}

#[test]
fn production_ladder_floor_is_bit_length_minus_one() {
    // Akita's own table of floor(log2(support)) per production family
    for (d, p1, p2, floor) in [
        (64, 31, 10, 128),
        (128, 31, 0, 129),
        (256, 23, 0, 131),
        (512, 19, 0, 132),
        (1024, 16, 0, 131),
        (2048, 14, 0, 131),
    ] {
        assert_eq!(cfg(p1, p2).support_bit_length(d), floor + 1, "D={d}");
    }
}

#[test]
fn grid_integer_equals_float() {
    // every family of the grid, at 128 bits and at 0 bits: the two checks agree
    let mut n = 0;
    for d in [64usize, 128, 256, 512, 1024, 2048] {
        for p1 in 0..64 {
            for p2 in 0..24 {
                let c = cfg(p1, p2);
                for bits in [0u32, 128] {
                    let (ok, f) = both(d, &c, bits);
                    if bits == 128 {
                        assert!(
                            (f - 128.0).abs() > 1e-9,
                            "a float value on the floor: D={d} ({p1},{p2})"
                        );
                    }
                    assert_eq!(
                        ok,
                        f >= f64::from(bits),
                        "D={d} ({p1},{p2}) at {bits}: float {f}"
                    );
                    n += 1;
                }
            }
        }
    }
    assert_eq!(n, 6 * 64 * 24 * 2);
}

#[test]
fn weight_above_dimension_is_refused() {
    let c = cfg(40, 30);
    assert_eq!(c.support_bit_length(64), 0);
    assert!(
        !both(64, &c, 0).0,
        "no challenge at all: refused even at 0 bits"
    );
    assert!(
        both(64, &cfg(1, 0), 0).0,
        "control: one challenge family accepted at 0 bits"
    );
}
