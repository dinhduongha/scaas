// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's sink key in a release build (PQP-0005; verifier service VS-0018 step 7): `pqz_ffi::pool::sink_key` against the
//! `sink` rows of `smartcontracts/vectors/pqz-pool/<set>/derive.json`, which clientkeys' generator writes. No feature
//! required, so the test compiles only if the export stands without `test-hooks`. UNAUDITED.

use pqz_ffi::pool::{sink_key, sink_seed};

#[cfg(feature = "pqzh")]
mod with_a_pool {
    use super::*;
    use sha3::{Digest, Keccak256};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// the text after `"<key>":` of a one-line row, up to `end`
    fn field<'a>(row: &'a str, key: &str, end: char) -> &'a str {
        let at = format!("\"{key}\":");
        let v = &row[row.find(&at).unwrap_or_else(|| panic!("no {key}")) + at.len()..];
        &v[..v.find(end).unwrap()]
    }

    fn word(row: &str, key: &str) -> String {
        field(row, key, ',')
            .trim_matches(['"', '}'])
            .replace("0x", "")
    }

    fn coefficients(row: &str, key: &str) -> Vec<u64> {
        let v = field(row, key, ']').trim_start_matches('[');
        v.split(',')
            .map(|x| x.trim_matches('"').parse().unwrap())
            .collect()
    }

    #[test]
    fn sink_key_equals_derive_json() {
        let f = format!(
            "{}/../../smartcontracts/vectors/pqz-pool/{}/derive.json",
            env!("CARGO_MANIFEST_DIR"),
            pqz_stmt::SET
        );
        let text = std::fs::read_to_string(&f).unwrap();
        let rows: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("\"keyKeccak\""))
            .collect();
        assert_eq!(rows.len(), 2, "the file's sink rows");
        for row in rows {
            let uid: [u8; 32] = {
                let h = word(row, "chainUid");
                std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            };
            assert_eq!(
                hex(&sink_seed(&uid).unwrap()),
                word(row, "seed"),
                "the seed"
            );
            let key = sink_key(&uid).unwrap();
            assert_eq!(key.len(), pqz_stmt::PK_BYTES, "a stored key's length");
            assert_eq!(
                hex(&Keccak256::digest(&key)),
                word(row, "keyKeccak"),
                "the key"
            );
            let c: Vec<u64> = key
                .chunks(8)
                .map(|x| u64::from_be_bytes(x.try_into().unwrap()))
                .collect();
            assert_eq!(
                c[..4],
                coefficients(row, "first4"),
                "the first coefficients"
            );
            assert_eq!(
                c[c.len() - 4..],
                coefficients(row, "last4"),
                "the last ones"
            );
        }
    }

    #[test]
    fn sink_key_moves_with_chain_uid() {
        let (a, mut uid) = ([7u8; 32], [7u8; 32]);
        assert_eq!(sink_key(&a), sink_key(&uid), "the control");
        uid[31] ^= 1;
        assert_ne!(sink_seed(&a), sink_seed(&uid));
        assert_ne!(sink_key(&a), sink_key(&uid));
    }

    /// the symbol answers in the build a verifier service links: default features, no `test-hooks`
    #[cfg(not(feature = "test-hooks"))]
    #[test]
    fn release_build_exports_the_sink_key() {
        assert!(sink_key(&[0; 32]).is_ok());
    }
}

#[cfg(not(feature = "pqzh"))]
#[test]
fn sink_key_at_a_set_without_a_pool_refused() {
    assert_eq!(sink_key(&[7; 32]), Err(pqz_ffi::pool::NoPool));
    assert_eq!(sink_seed(&[7; 32]), Err(pqz_ffi::pool::NoPool));
}
