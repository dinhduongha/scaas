// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! E-5: a wallet restored from its seed alone recovers a hidden withdraw from the chain: w from the stored ciphertext
//! and the seed-derived randomness, then the change note's value, which the change leaf in state confirms.
use pool_spike::rel::{self, fixture, Amount};

#[test]
fn hidden_withdraw_recovers_from_the_seed() {
    // the chain: the merged withdraw's statement (the ciphertext of w, the fee, the change leaf, the nullifier)
    let (s, w) = fixture::withdraw(false, 2);
    let ct = match &s.amount {
        Amount::Encrypted(c) => c,
        _ => unreachable!(),
    };
    // the seed: the note (v, label, nk, rho), the change's rho', and the ciphertext's (r, e1, e2), re-derived (the
    // fixture's deterministic generator stands for the seed)
    let (_, again) = fixture::withdraw(false, 2);
    let ctw = again.ct.expect("re-derived randomness");
    for leg in 0..ct.pks.len() {
        assert_eq!(rel::recover_amount(ct, leg, &ctw), w.w, "leg {leg}");
    }
    let change = w.note.v - rel::recover_amount(ct, 0, &ctw) - s.fee;
    assert_eq!(
        rel::leaf_of(
            &s.pool,
            change,
            &w.note.label,
            &again.change_a,
            &again.change_rho
        ),
        s.change,
        "the change leaf in state"
    );
}
