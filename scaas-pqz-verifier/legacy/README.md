# legacy: reference only, not built

`links.rs` is the store of pool link proofs as it stood before a signer kept proofs and keys by default (VS-0027): an option,
`link_keep`, with a table of its own, a bound that refused a new item when full, and an age. `src/kept.rs` took its place, and the
three `link_keep*` settings are unknown names. Cargo builds only `src/` and `tests/`; nothing imports this directory.
