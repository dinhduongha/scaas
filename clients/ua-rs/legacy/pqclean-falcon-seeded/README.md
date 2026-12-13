# PQClean Falcon, the native Falcon of `ua-rs` until 2026-11-29 (not built)

Backup of the code that built PQClean Falcon-padded-512 / -1024 (clean) into `ua-rs` natively (MD-8, ua-rs-sign T3b), from
ua-rs-sign T3b to the ARCH-POS-30 bump round. The owner ruling of 2026-11-28 (ARCH-POS-30) replaced it with falcon-rs 0.4.0,
feature `round3` (the re-exported falcon-rs 0.3.1), on native and wasm32 alike: one pure-Rust Falcon. Before the switch the
native gate ran falcon-rs 0.4.0 `round3` beside this code and found the same key pairs and signatures (the PQClean digests of
`tests/fndsa/sign.rs`, the key pairs of 1,000 seeds per degree; `runs/2026-11-29-deps-crypto-summary.txt`).

- `seeded.c`: PQClean's `pqclean.c` with the randomness passed in (was `vendor/pqclean-falcon-seeded.local/seeded.c`).
- `build.rs`: the build script that compiled it with `cc` and set `cfg(scaas_falcon)` (was `clients/ua-rs/build.rs`).
- `falcon.rs`: the FFI glue of `src/falcon.rs` as it was (PQClean natively, falcon-rs 0.3.1 on wasm32).
- `pqclean-falcon-seeded.VENDORED.md`: the record of the vendored sources (was `vendor/`).

The sources themselves were never committed after ARCH-POS-24: `scripts/vendor.sh` at commit `45bd7d47c` (pin row
`core|pqclean-falcon-seeded|pqclean|...|ae0932f272cdf58f2eefa9188b121e86abf32547`, function `pqclean`) rebuilds them from
`pqcrypto-falcon` 0.4.1 and `pqcrypto-internals` 0.2.11 at their sha256s. Not built, not maintained; UNAUDITED.
