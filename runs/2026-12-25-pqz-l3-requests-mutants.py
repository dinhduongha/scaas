# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of ua-rs' verifier requests for the PQZ pool's SDK (VS-0002, VS-0003, VS-0007: `requestId` and the ABI form of
the entries the operation's own signature authenticates; PQP-0104: `HandoffMismatch`, `ProofNotValid`); record
runs/2026-12-25-pqz-l3-requests-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: python3 -I runs/2026-12-25-pqz-l3-requests-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs"
_V = f"{UA}/src/facade/pqz_pool/verdict.rs"


def _t(name):
    return (
        f"cd {UA} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors"
        f" --test pqz_pool_verify_request {name}"
    )


_ID = _t("own_signature_requests_have_an_id_and_an_abi_form")

MUTANTS = [
    (
        "request-binding-dropped",
        [(_V, '                named("binding", &zero),', "                &zero,")],
        _ID,
        "mtxConfidentialTransferSingle",
    ),
    (
        "abi-any-authentication-field",
        [(_V, "    if AUTH.iter().any(|n| *n != own && request.get(*n).is_some()) {", "    if false {")],
        _ID,
        "two",
    ),
    (
        "abi-signature-in-the-first-field",
        [(_V, "sig.filter(|_| name == self.of.auth.field())", "sig.filter(|_| name == AUTH[0])")],
        _ID,
        "mtxPoolRagequit",
    ),
    (
        "own-signature-entry-given-a-class",
        [(_V, "Auth::Pool => Err(Error::Argument)", "Auth::Pool => Ok((PqzPoolVerifyClass::NoteOut, 1))")],
        _t("own_signature_requests_name_their_own_fields_and_are_never_signed"),
        "as poolNoteOut",
    ),
    (
        "proof-refusal-named-as-the-statement",
        [(_V, "named(e, Error::ProofNotValid)", "named(e, Error::HandoffMismatch)")],
        _t("handed_proof_with_one_change_and_recomputed_hash_not_signed"),
        "ProofNotValid",
    ),
]

if __name__ == "__main__":
    main("mutants", MUTANTS, prefix="2026-12-25-pqz-l3-requests")
