# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Every product prover entry draws from the operating system (ZAP-0068, CTR-PQZ-0019): each on fixed randomness, killed by two of its
# own proofs of one input. The ragequit's row is list ZPL3 18's rqb-product-seeded, the PQZ pool's PQZ L0's b-seed-fixed-in-release.
_RP = "clients/zether-prover/pool"
_RSI = f"{_RP}/src/sigma.rs"
_RUA = "clients/ua-rs/src"
_RFIXED = "&mut <rand_chacha::ChaCha20Rng as rand_chacha::rand_core::SeedableRng>::from_seed([7; 32])"
_RDRAW = "Draw::vectors([7; 32], None, Some([7; 16]), None)"
_ROWN = "Draw::vectors([7; 32], Some([7; 32]), None, None)"


def _rpool(test, name):
    return (
        f"cd {_RP} && CARGO_INCREMENTAL=0 ../../../scripts/capped cargo test --release --locked --offline -j2"
        f" --features test-hooks --test {test} {name}"
    )


def _rua(test, name):
    return (
        "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
        f" --features vectors --test {test} {name}"
    )


_RCALLS = _rpool("sigma", "calls_fresh_per_role")
_RPLAIN = _rpool("sigma", "plain_withdraw_blinded_anew")
_RTAX = _rpool("tax_memo", "tax_product_calls_share_nothing")
_RDEBITS = _rua("facade_zether_state", "two_debits_of_one_request_share_no_nonce")
_RHID = _rua("zether_pool_deposit_hidden", "two_product_deposits_share_nothing")
_RTWO = _rua("pqz3k", "two_proofs_of_one_debit_differ")
_RBURN = _rua("pqz3k", "burn_unwrap_and_refresh")
_RTOKEN = _rua("pqz3k", "a_token_key_without_the_opening")
_RMOVE = _rua("pqz3k", "rotation_with_pending_credits")
_RREG = _rua("pqz3k", "registration_state_only_registers")
_RPAY = _rua("tax_build", "tax_rebuild_after_change_fresh_salt")

TASKS["R"] = [
    # the Zether pool's own prover: one seed a call, not hedged with the statement
    ("deposit-seeded", [(_RSI, "Ok(deposit_call(pk, st, wit, s, &mut *os_seed()?,", "Ok(deposit_call(pk, st, wit, s, &mut [7; 32],")], _RCALLS, "role 1 (v): cCp repeated"),
    ("withdraw-seeded", [(_RSI, "    let mut seed = os_seed()?;\n    Ok(withdraw_call(", "    let mut seed = [7; 32];\n    Ok(withdraw_call(")], _RCALLS, "role 2 (w): cCpW repeated"),
    ("plain-withdraw-seeded", [(_RSI, "    let mut seed = os_seed()?;\n    Ok(withdraw_call(", "    let mut seed = [7; 32];\n    Ok(withdraw_call(")], _RPLAIN, "circuit 0: PLONK commitment 0 repeated"),
    ("blinding-seeded-beside-fresh-nonces", [(_RSI, "    Ok((plonk_rng, draws))", "    Ok((ChaCha20Rng::from_seed([7; 32]), draws))")], _RCALLS, "deposit: PLONK commitment 0 repeated"),
    ("nonces-seeded-beside-a-fresh-blinding", [(_RSI, "    Ok((plonk_rng, draws))", "    let _ = draws;\n    Ok((plonk_rng, ChaCha20Rng::from_seed([7; 32])))")], _RCALLS, "role 1 (v): cCp repeated"),
    ("taxed-withdraw-seeded", [(f"{_RP}/src/tax_ctx.rs", "    let mut seed = os_seed()?;\n    Ok(call(", "    let mut seed = [7; 32];\n    Ok(call(")], _RTAX, "a point of two product calls repeated: 0"),
    ("plain-prover-seeded", [(f"{_RP}/src/plonk/mod.rs", "    let mut rng = ChaCha20Rng::from_seed(*seed);\n    zeroize", "    let mut rng = ChaCha20Rng::from_seed([7; 32]);\n    zeroize")], _rpool("bench", "fresh_proofs_verify_from_bytes"), "two proofs from one blinding"),
    # the classical Zether prover: hedged with the statement, so its generator shows where the statement repeats
    ("zether-call-seeded", [(f"{_RUA}/facade/zether.rs", "self.run(cmd, request_json, &mut OsRng)", f"self.run(cmd, request_json, {_RFIXED})")], _RDEBITS, "proveTransfer: the salts of two debits"),
    ("zether-nonces-not-drawn", [("clients/zether-prover/src/nonce.rs", "        h.update(r);\n", "")], _RDEBITS, "proveBurn: part 0 of two proofs repeated"),
    ("zether-tax-seeded", [(f"{_RUA}/facade/zether_tax.rs", "tax_proof::prove_tax(&gens, k, &p, &mut OsRng)", f"tax_proof::prove_tax(&gens, k, &p, {_RFIXED})")], _rua("ztax_build", "ztax_two_proofs_of_one_payment"), "the salts of two payments"),
    ("hidden-deposit-seeded", [(f"{_RUA}/wallet/pool/hidden.rs", "self.deposit_hidden_with(zkey, keys, args, shown, &mut OsRng, &product_prover)", f"self.deposit_hidden_with(zkey, keys, args, shown, {_RFIXED}, &product_prover)")], _RHID, "the note's own salt"),
    ("hidden-deposit-proof-seeded", [(_RSI, "Ok(deposit_call(pk, st, wit, s, &mut *os_seed()?,", "Ok(deposit_call(pk, st, wit, s, &mut [7; 32],")], _rua("zether_pool_deposit_hidden", "no_nonce_from_caller"), "the Σ nonces"),
    # PQZ: the proof's randomness hedged with statement and witness; the salt or the seed makes the ciphertext new
    ("pqz-call-seeded", [(f"{_RUA}/facade/pqz.rs", "self.run(&c, &Draw::os()?)", "self.run(&c, &Draw::vectors([7; 32], None, Some([7; 16]), None))")], _rua("facade_pqz", "two_proofs_differ"), "rnd32 is not fixed"),
    ("token-key-call-seeded", [(f"{_RUA}/facade/pqz/token_key.rs", "self.accepted(accept)?.run(&c, &Draw::os()?)", f"self.accepted(accept)?.run(&c, &{_RDRAW})")], _RTOKEN, "two encryptions of one request"),
    ("token-key-tax-seeded", [(f"{_RUA}/facade/pqz/token_key.rs", ".prove_tax_drawn(debit, r, pay, mode, cache, &Draw::os()?)", f".prove_tax_drawn(debit, r, pay, mode, cache, &{_RDRAW})")], _rua("tax_build", "tax_payment_by_a_token_key"), "a token's key: the salt of two builds"),
    ("registry-key-tax-seeded", [(f"{_RUA}/facade/pqz/tax_build.rs", "self.prove_tax_drawn(debit, r, pay, mode, cache, &Draw::os()?)", f"self.prove_tax_drawn(debit, r, pay, mode, cache, &{_RDRAW})")], _RPAY, "the salts of a rebuild"),
    ("handle-tax-seeded", [(f"{_RUA}/pqz3k/handle/tax.rs", "let draw = Draw::os()?;\n        self.tax_payment(", f"let draw = {_RDRAW};\n        self.tax_payment(")], _RPAY, "a scoped handle: the salt of two builds"),
    ("handle-transfer-seeded", [(f"{_RUA}/pqz3k/handle/debit.rs", "            ));\n        }\n        let draw = Draw::os().map_err(Refused::Wallet)?;", f"            ));\n        }}\n        let draw = {_RDRAW};")], _RTWO, "the salts of two transfers"),
    ("handle-migration-seeded", [(f"{_RUA}/pqz3k/handle/debit.rs", "GroupWrite::Migration)?;\n        let draw = Draw::os().map_err(Refused::Wallet)?;", f"GroupWrite::Migration)?;\n        let draw = {_RDRAW};")], _RMOVE, "two migrations of one debit: the encryption"),
    ("handle-burn-seeded", [(f"{_RUA}/pqz3k/handle/debit.rs", "        let draw = Draw::os().map_err(Refused::Wallet)?;\n        let (p, mut h)", f"        let draw = {_ROWN};\n        let (p, mut h)")], _RBURN, "fresh randomness, never the counter's"),
    ("handle-registration-seeded", [(f"{_RUA}/pqz3k/handle.rs", "self.reg(proof_system_id, &rnd)", "self.reg(proof_system_id, &{ let _ = rnd; [7; 32] })")], _RREG, "two registration proofs of one key"),
]
