# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fourth code review's fixes (scratchpad STATUS of 2026-12-23, rows 1 to 4 and the P3s with a behaviour): each mutant puts
the reviewed behaviour back behind the new types; its kill is the fix's red line."""

_TAX = f"{PC}/ffi/src/tax.rs"
_OPEN = f"{PC}/ffi/src/opening.rs"
_FAULT = ffi("tax_fault", "tax_faults_and_freed_secrets")
_GIVEN = ffi("tax_read", "a_ciphertext_the_seed_does_not_give_is_refused")
_PACK = "crate::opening::pack"
# row 3 bites only with overflow checks, which a release build does not have
_CHECKED = "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true " + ffi("tax_read", "recipient_check_refuses")

TASKS["R4"] = [
    # row 1 (OA-1, OS-1): the packed copies
    (
        "packed-copy-not-cleared",
        [(_OPEN, "        self.put(&p);\n        pl::clear(&mut p);\n", "        self.put(&p);\n")],
        _FAULT,
        "its ciphertexts",
    ),
    (
        "fingerprint-packs-a-copy",
        [(_TAX, "        h.packed(&c.v[j]);\n", f"        h.put(&{_PACK}(&c.v[j]));\n")],
        _FAULT,
        "its ciphertexts",
    ),
    (
        "aad-packs-a-copy",
        [
            (
                _TAX,
                "    vs.iter().for_each(|v| _ = h.packed(v));\n",
                f"    vs.iter().for_each(|v| _ = h.put(&{_PACK}(v)));\n",
            )
        ],
        _FAULT,
        "a refusal at the openings",
    ),
    (
        "op1-fingerprint-packs-a-copy",
        [(_OPEN, "        h.packed(&p.v[..]);\n", "        h.put(&pack(&p.v[..]));\n")],
        _FAULT,
        "op 1: a KEM key not of scheme 1",
    ),
    (
        "op1-aad-packs-a-copy",
        [
            (
                _OPEN,
                "    let h = Hasher::new().packed(&c.u[..]).packed(&p.v[..]).done();\n",
                "    let h = keccak(&[&pack(&c.u[..]), &pack(&p.v[..])]);\n",
            )
        ],
        _FAULT,
        "op 1: a KEM key not of scheme 1",
    ),
    # row 2 (OW-1): one result per leg
    (
        "one-bad-copy-blanks-the-group",
        [(_TAX, "        d: x.copy,\n", "        d: x.copy.filter(|_| legs.iter().all(|y| y.copy.is_some())),\n")],
        _GIVEN,
        "copy 0 of no digits",
    ),
    (
        "auditor-opening-not-required",
        [(_TAX, "    if !legs.iter().all(|x| x.auditor) {\n", "    if false {\n")],
        _GIVEN,
        "other coins, the auditor's",
    ),
    # row 3 (X1-1, X2-1, OS-2)
    (
        "number-evaluated-first",
        [(_TAX, ".then(|| 3 - n as u8)", ".then_some(3 - n as u8)")],
        _CHECKED,
        "subtract with overflow",
    ),
    # row 4 (X2-2): the answer is the same either way (encaps refuses the length); controls, not scored
    (
        "envelope-key-length-unchecked",
        [(_TAX, " || kem_pk.len() != KEM_PK || ", " || ")],
        ffi("tax_read", "the_sender_reads_its_own"),
        "a KEM key one byte short",
        "survives",
    ),
    (
        "opening-key-length-unchecked",
        [(_TAX, "            who.kem_pk.len() == KEM_PK\n                && ", "            ")],
        ffi("tax_read", "recipient_check_refuses"),
        "one byte short",
        "survives",
    ),
    # OW-2: the group's other leg
    (
        "no-other-leg",
        [(_TAX, "let other = other.and_then(|k| legs.get(k)).and_then(|y| y.own);", "let other = None::<[u8; 16]>;")],
        ffi("tax_read", "each_reader_reads_its_own"),
        "left: (None, None)",
    ),
    (
        "own-leg-as-the-other",
        [(_TAX, "[Some(1), Some(0)].get(i)", "[Some(0), Some(1)].get(i)")],
        ffi("tax_read", "each_reader_reads_its_own"),
        "right: (Some(100), Some(1000))",
    ),
    # X2-4: the seed recorded before the build ends
    (
        "tax-seed-recorded-early",
        [
            (
                _TAX,
                "        let key = self.admit(seed_enc, &fp)?;\n",
                "        let key = self.admit(seed_enc, &fp)?;\n        self.record(key, fp);\n",
            )
        ],
        _FAULT,
        "the seed stayed free",
    ),
    # X1-3: the plaintext's hash behind each envelope
    (
        "envelope-plain-dropped",
        [
            (
                _TAX,
                "        h.put(&keccak(&[e.kem_pk]));\n        plain.iter().for_each(|x| _ = h.put(x));\n",
                "        h.put(&keccak(&[e.kem_pk]));\n",
            )
        ],
        ffi("tax_guard", "guard_fingerprint_bytes_with_a_reference"),
        "(false, true, true)",
    ),
    # OK-2: the block's envHash the sealed bytes'
    (
        "fixture-env-hash-zero",
        [(f"{PC}/ffi/src/fixture.rs", "        env_hash: b.env_hash,\n", "        env_hash: [0; 32],\n")],
        ffi("ffi", "tax_every_rejection"),
        "(false, false, true)",
    ),
    # fable X1-3: the width before the lost fee, whatever amount is wide
    (
        "lost-fee-on-f-alone",
        [(f"{PC}/pqzl/rust/src/tax.rs", "let lost_fee = !wide & ", "let lost_fee = (amounts[2] < W) & ")],
        f"cd {PC}/pqzl && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --manifest-path rust/Cargo.toml --release --offline -j2"
        " --features test-hooks --test tax tax_rule_json",
        "a well-formed row",
    ),
]
