// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the pool's rule tests share: the committed vectors, their wallets and one handle of each tier. Test material only.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::door::{Handle, Token, W};
use super::viewkey::{self, ImportShown, Kept};
use scaas_ua::wallet::Wallet;
use serde_json::Value;

/// The build's set and its pool proof system under the MDS matrix (`PQZH_POOL_ID_MDS`).
const OF_SET: (&str, &str) = if cfg!(feature = "pqz-set-n2048-kmax1024") {
    (
        "n2048-kmax1024",
        "0x0c9f5cf33d6b320eddc384146762cea810712e982fd49898466ec306142c5c21",
    )
} else if cfg!(feature = "pqz-set-n2560-kmax16384") {
    (
        "n2560-kmax16384",
        "0xcbd4c9a71aa64c5975ceefd9bd923463dd66b14639e30bb9e11c280190e7f520",
    )
} else {
    (
        "n2304-kmax4096",
        "0x1ac4d8e7ad72df937e3bf584614f7dcefb44dbeaf05e02e9b0c3cafd46f17749",
    )
};
pub(super) const SET: &str = OF_SET.0;
pub(super) const CHAIN: W = [7; 32];
pub(super) const TOKEN: [u8; 20] = [0x11; 20];

pub(super) fn vectors(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
pub(super) fn arr<const N: usize>(v: &Value) -> [u8; N] {
    crate::text::unhex(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
pub(super) fn row<'a>(rows: &'a Value, name: &str) -> &'a Value {
    let mut r = rows.as_array().unwrap().iter();
    r.find(|r| r["name"] == name).unwrap()
}
/// Never dropped: a pool handle is revoked with its wallet.
pub(super) fn wallet(id: &str) -> &'static Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = vectors("ua/keys.json");
    let mut l = k["mnemonics"].as_array().unwrap().iter();
    let m = l.find(|m| m["id"] == id).unwrap();
    let words = m["words"].as_str().unwrap();
    let w = Wallet::from_mnemonic(words, m["passphrase"].as_str().unwrap());
    Box::leak(Box::new(w.unwrap()))
}
/// The token of the vectors, its hash instance as `entries-fixture.json` has it.
pub(super) fn token() -> Token {
    Token {
        pool: (CHAIN, TOKEN),
        set: SET.into(),
        hash_matrix: 0,
        pool_psid: arr(&OF_SET.1.into()),
    }
}
/// The UA of `viewkeys.json` and its registered payment KEM keys `(version, kemPkHash)`.
pub(super) fn watched() -> (W, Vec<(u64, W)>) {
    let v = vectors("pqz-pool/viewkeys.json");
    let r = v["kemRecords"].as_array().unwrap().iter();
    let l = r.map(|r| (r["version"].as_u64().unwrap(), arr(&r["kemPkHash"])));
    (arr(&v["ua"]), l.collect())
}
pub(super) fn spend() -> Handle {
    Handle::Spend(wallet("pq_kat").pqz_pool_spend(watched().0).unwrap())
}
/// The handle of `viewkeys.json`'s row `name`, imported over `records`.
pub(super) fn view(name: &str, records: &[(u64, W)]) -> (Handle, Kept, ImportShown) {
    let v = vectors("pqz-pool/viewkeys.json");
    let b = crate::text::unhex(row(&v["viewKeys"], name)["bytes"].as_str().unwrap()).unwrap();
    viewkey::import(wallet("pq_kat"), &b, &watched().0, &CHAIN, records, true).unwrap()
}
