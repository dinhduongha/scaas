# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 19 (PQP-0036, PQP-0112, PQP-0009, PQP-0051; P-6, P-7): the checks before the auditor's key in poolLinkRead and in a pool
# payout's read from the pages, and the verifier's self-test, each killed by its named test, run alone (feature vectors), with
# that test's own failure text.
_L19 = f"{UA}/src/facade/pqz_pool/link.rs"


def _t19(name, target="pqz_pool_link"):
    return ua_test(f"--features vectors --test {target} -- --exact {name}")


TASKS["19"] = [
    (
        "link-skips-proof-on-offchain",
        [(_L19, "        verified(14, &stmt, proof)?;\n        let n = self.proven_link(&ct)", "        let _ = verified(14, &stmt, proof);\n        let n = self.proven_link(&ct)")],
        _t19("pool_link_read::link_crafted_uv_no_proof_refused", "no_oracle"),
        "a crafted (u, v) reached the key",
    ),
    (
        "link-epoch-auditor-unchecked",
        [(_L19, "            || a.ua_slot != auditor_slot(&a.mode, epoch)?\n", "            || auditor_slot(&a.mode, epoch).is_err()\n")],
        _t19("link_located_by_nullifier_key"),
        "a past epoch's record at the current slot",
    ),
    (
        "link-precompile-key-off-its-record",
        [(_L19, "        key_on_record(1, &self.pk(), None, record)?;\n", "")],
        _t19("pool_link_read::link_precompile_token_reads_words", "no_oracle"),
        "another key's record",
    ),
    (
        "payout-epoch-unchecked",
        [(f"{UA}/src/facade/pqz.rs", "        Some(at) => auditor_at(f, at),\n", "        Some(_) => f.word(\"auditorUA\"),\n")],
        _t19("payout_of_another_epoch_skipped_before_the_key"),
        "the key unused",
    ),
    (
        "verify-without-selftest",
        [(f"{UA}/src/facade/pqz_pool/verify.rs", "    self_test()?;\n", "    let _ = self_test;\n")],
        _t19("first_verification_in_a_fresh_process_succeeds"),
        "Err(InternalFault)",
    ),
]
