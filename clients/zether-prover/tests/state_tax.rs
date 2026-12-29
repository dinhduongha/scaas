// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The words of a transfer's record, of a credit and of a taxed payment (PFS-0001, PFS-0002, PFS-0008, ZTX-0023, ZPX-0012):
//! `state::TAX_LAYOUT` and `POOL_TAX_LAYOUT` are the pin of `namespaces.json`. The readers over them are tested in
//! `tests/state.rs` and, where the key is held, in `ua-rs`'s `tests/ztax_read.rs` and `tests/zpool_tax_read.rs`.
use serde_json::Value;
use zether_prover::state::{POOL_ROOT, POOL_TAX_LAYOUT, ROOT, TAX_LAYOUT};

#[test]
fn tax_layout_is_the_pin() {
    let p = format!(
        "{}/../../smartcontracts/evm/test/v2/layout/namespaces.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let j: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    for (name, root, rows) in [
        ("zether", ROOT, TAX_LAYOUT),
        ("zetherPool", POOL_ROOT, POOL_TAX_LAYOUT),
    ] {
        let l = &j[name];
        assert_eq!(
            l["root"].as_str().unwrap(),
            format!("0x{}", hex::encode(root))
        );
        let labels = l["labels"].as_array().unwrap();
        for (label, slot, inner, byte, width) in rows {
            let i = labels.iter().position(|x| x == label).unwrap();
            let at = |k: &str| l[k][i].as_u64().unwrap();
            assert_eq!(
                [at("slots"), at("inner"), at("bytes"), at("widths")],
                [*slot, *inner, *byte as u64, *width as u64],
                "{label}"
            );
        }
    }
}
