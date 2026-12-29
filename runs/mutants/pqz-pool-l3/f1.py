# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Review row F-1 (owner 2026-12-24; PQP-0112): a received note on a token with openings is proved only after its line's step-1 credit
# passes the payee's check again. The mutant puts the reviewed behaviour back, in the one function every proving call takes.
TASKS["f1"] = [
    (
        "received-note-proved-without-its-credit",
        [(f"{UA}/src/facade/pqz_pool/sink.rs", "        if !opening || n.k == 0 {\n", "        if !opening || n.k == 0 || line.is_none() {\n")],
        ua_test("--features vectors --test pqz_pool_opening -- --exact received_note_proved_only_with_its_credit"),
        "no words, withdraw",
    ),
]
