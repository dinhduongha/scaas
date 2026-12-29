# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the pqz-pool L3 pre-merge review's fixes: one per confirmed P2 (L3-1: the handoff checked before it is signed;
L3-2, L3-3: clientkeys refuses an empty authentication, a 17th slot and an integer over its type), S-1's, a disclosure whose
proof fails, and the fix check's N-3, the `requestSig` rows of `verifyWire` given their own class and id alone; record runs/2026-12-25-pqz-l3-review-mutants.txt (full output in the git-ignored .log beside it).
runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: python3 -I runs/2026-12-25-pqz-l3-review-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs"
_POOL = f"{UA}/src/facade/pqz_pool"
_JS = "clients/clientkeys/src/pqz-pool.js"


def _t(test, name):
    return (
        f"cd {UA} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors"
        f" --test {test} {name}"
    )


_SIGNED = "cd clients/clientkeys && ../../scripts/capped node --test test/pqz-pool-signed.test.js"
_OWN = "own_signature_requests_name_their_own_fields_and_are_never_signed"

MUTANTS = [
    (
        "handoff-signed-unchecked",
        [(f"{_POOL}/exit.rs", "    check_ragequit_handoff(a)?;\n", "    let _ = check_ragequit_handoff(a);\n")],
        _t("pqz_pool_withdraw", "handoff_with_other_keyversion_or_openingshash_refused"),
        "keyVersion",
    ),
    (
        "empty-authentication-by-json-text",
        [(_JS, "if (tuple(sig) === tuple(NO_SIG))", "if (JSON.stringify(sig) === JSON.stringify(NO_SIG))")],
        _SIGNED,
        "Missing expected exception: mtxConfidentialTransferSingle",
    ),
    (
        "slots-unbounded",
        [(_JS, "(slots && value.length > 16)", "(slots && value.length > 17)")],
        _SIGNED,
        "Missing expected exception",
    ),
    (
        "integer-width-unchecked",
        [(_JS, "if (n < 0n || n >> BigInt(bits)) refuse(", "if (n < 0n) refuse(")],
        _SIGNED,
        "Missing expected exception",
    ),
    (
        "disclosure-proof-false-accepted",
        [(f"{_POOL}/verify.rs", "Ok(Ok(false)) | Err(_) => Err(Error::Argument)", "Ok(Ok(false)) | Err(_) => Ok(())")],
        _t("pqz_pool_verify_request", "handed_proof_with_one_change_and_recomputed_hash_not_signed"),
        "a disclosure",
    ),
    (
        "link-request-of-another-class",
        [
            (
                f"{_POOL}/verdict.rs",
                'e("mtxPoolLink", out(14), ',
                'e("mtxPoolLink", Auth::Request(PqzPoolVerifyClass::NoteIn, 14), ',
            )
        ],
        _t("pqz_pool_verify_request", _OWN),
        "mtxPoolLink as poolNoteIn",
    ),
    (
        "request-id-not-recomputed",
        [(f"{_POOL}/verdict.rs", "if id != *request_id || class != p.class()?.0 {", "if class != p.class()?.0 {")],
        _t("pqz_pool_verify_request", _OWN),
        "mtxPoolDepositComplete as poolNoteIn: another id",
    ),
]

if __name__ == "__main__":
    main("review", MUTANTS, prefix="2026-12-25-pqz-l3")
