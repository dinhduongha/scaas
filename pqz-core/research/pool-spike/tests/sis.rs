// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The SIS tree path relation (extra (i)): an honest path verifies; a wrong sibling is refused.
use pool_spike::lig::Why;
use pool_spike::rel::{Mutant, Rel};
use pool_spike::run::roundtrip;
use pool_spike::sis::fixture;
use pqzh_ligero::fq::Fq;
use pqzh_ligero::Params;

#[test]
fn sis_path_negatives() {
    let p = Params::proven();
    let (s, w) = fixture::path(4);
    assert_eq!(s.build(&w, p.ell, None).check(), Ok(()));
    assert!(roundtrip(&s, &w, &p, None).is_ok(), "positive control");
    let mut w1 = w.clone();
    w1.path[2][7] += Fq::ONE;
    assert_eq!(
        roundtrip(&s, &w1, &p, None).err(),
        Some(Why::LinearSum),
        "wrong sibling accepted"
    );
    // mutant record: without the root binding the wrong sibling verifies (the test can fail)
    assert!(
        roundtrip(&s, &w1, &p, Some(Mutant::DropRoot)).is_ok(),
        "DropRoot does not free the root"
    );
    println!("mutant DropRoot: kills SIS wrong sibling");
}
