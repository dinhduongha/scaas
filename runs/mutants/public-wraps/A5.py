# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A5's mutants (plan 2026-12-04-public-wraps: `ua-rs` helpers, PWR-0015), loaded by
runs/2026-12-04-public-wraps-mutants.py. Each runs ua-rs's `tests/factory.rs` against
smartcontracts/vectors/factory/public_wraps.json; its expected text is the killing test's failure header. The bindings
(ua-c, ua-cxx, ua-qt, ua-dart-frb) call these functions and add no arithmetic. UNAUDITED tooling."""

UA = "clients/ua-rs/src/factory.rs"
CMD = '"$CAPPED" cargo test --locked --manifest-path clients/ua-rs/Cargo.toml --test factory'


def dies(test):
    return f"---- {test} stdout ----"


MUTANTS = [
    ("PW-A5-1-token-kind-swapped",
     [(UA, "            WrapKind::Zether => 3,\n            WrapKind::Pqz => 5,",
       "            WrapKind::Zether => 5,\n            WrapKind::Pqz => 3,")],
     CMD, dies("public_wraps_address_rows")),
    ("PW-A5-2-salt-without-d",
     [(UA, "Ok(keccak(&[&u, &word(u64::from(d))]))", "Ok(keccak(&[&u, &word(0)]))")],
     CMD, dies("public_wraps_address_rows")),
    ("PW-A5-3-six-places-permuted",
     [(UA, "let [z0, z2, z6, p0, p2, p6] = address_words::<6>(ret)?;",
       "let [p0, p2, p6, z0, z2, z6] = address_words::<6>(ret)?;")],
     CMD, dies("public_wraps_decoders")),
    ("PW-A5-4-calldata-token-kind",
     [(UA, "        &word(wrap_kind as u64),", "        &word(u64::from(wrap_kind.token_kind())),")],
     CMD, dies("public_wraps_calldata_rows")),
    ("PW-A5-5a-three-word-decoder-takes-192",
     [(UA, "let [d0, d2, d6] = address_words::<3>(ret)?;",
       "let [d0, d2, d6] = address_words::<3>(ret.get(..96).unwrap_or(ret))?;")],
     CMD, dies("public_wraps_decoders")),
    ("PW-A5-5b-three-places-permuted",
     [(UA, "Ok(PublicWrapPlaces { d0, d2, d6 })", "Ok(PublicWrapPlaces { d0: d2, d2: d0, d6 })")],
     CMD, dies("public_wraps_decoders")),
]
