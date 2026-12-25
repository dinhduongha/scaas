### CTR-UA-0079 — The registry admits a KEM key by the public key check: FIPS 203 §7.2 and the X25519 rule
- old: — · status: current · owner: yes · date: 2026-12-25 · normative: contracts/accounts.md#CTR-UA-0079 · superseded-by: —

**Rule.** (Summary; normative [accounts.md](../contracts/accounts.md#CTR-UA-0079).) Where the EVM registry stores a
scheme-1 KEM key it runs the encapsulation key check of FIPS 203 §7.2 on the ML-KEM-1024 part: the length, and every
12-bit coefficient of the first 1,536 B below 3,329 (the owner's ruling). Controller calls (owner: no; the owner may
override):
- the registry takes the whole admission rule that the trees, clientkeys and `ua-rs` already held, so
  the X25519 part too (canonical, none of the five small-order values), as one function that the registry and the trees
  compile: `UAKinds.kemAdmissible`, which was `PqGroupTree._admissible`;
- "stores" is every write of a `KemKey`: the full key at registration, `setKemKey` (the version-0 fill included),
  `setPaymentKemKey` and the payment entries at registration, and the opening key of `setPqzScopedKey`;
- the refusal is one new error, `UAKemCheck()`, after the scheme and length refusals and before any signature;
- Soroban's `ua-registry` takes the same rule, refusal `KemCheck`, at `register` with the whole key and at `set_kem_key`
  (a version ≥ 1 and the version-0 fill), a relayer-checked record's write among them. The node's off-chain check of
  such a record stays, a relayer's earlier refusal and never the rule's guard. No other family in the tree stores a KEM
  record.

The empty key, the hash commit and the write-once rule of [CTR-UA-0032](CTR-UA-0032.md) stay as they are. Clients run the
same check before they sign a record that names a key and before they encapsulate to one.
**Status.** BUILT, UNAUDITED, on the EVM registry, on Soroban's `ua-registry` and in the clients. The trees, clientkeys,
`ua-rs` and the node hold the same rule on the TreeKEM path, BUILT, UNAUDITED.
**Why.** A key that fails the check is dead: every client refuses to encapsulate to it and a tree refuses it, yet the
registry stores it for ever and readers fetch it. With the ML-KEM part alone the registry would still admit keys the
clients and the trees refuse: two rules for one object.
**Cost if wrong.** Gas on each covered write and bytes in each registry library that compiles the check, both measured
by the build, with the pins that move; one error more in the interface; a UA that committed by hash to a key that fails
can never fill version 0. The check is a rule on public bytes: it proves neither that anyone holds the secret nor that
the key is the only one its secret opens.
**Source.** Owner 2026-12-25: the EVM `UARegistry` checks a KEM key by FIPS 203 §7.2 where a KEM key is registered. The
X25519 part comes from the earlier work item on KEM key well-formedness, which names both parts, and from
the trees' admission check ([CTR-CHAT-0027](CTR-CHAT-0027.md), C19 and C32); it is not in the ruling's words.
Change (2026-12-25, the build and its review on branch `contract-last`; controller calls, owner: no; status: BUILT on EVM and in the clients, UNAUDITED; Soroban SPECIFIED): the EVM registry and every client run the rule. A payment entry at registration is checked after the registration's PoP, with `setPaymentKemKey`'s other checks ([CTR-UA-0075](CTR-UA-0075.md): the entries are outside the PoP); every other covered write is checked before its signature. A record builder or verifier answers `UAKemCheck`, an encapsulation and a tree path `KemCheck`, also for an authentic registry record whose key fails ([CLI-PQC-0017](CLI-PQC-0017.md)). `zether-prover`'s encapsulator runs the whole rule; `encaps` of `pqz-core/ffi/src/opening.rs` relies on its caller's check, with no core edit.
Change (2026-12-26, the Soroban build on branch `soroban-kem-check`; controller calls, owner: no; status: BUILT, UNAUDITED): `ua-registry` runs the rule in `check_kem_pk`, refusal `KemCheck = 22`, the last of its errors, no code renumbered; its place is the EVM registry's, before the `pop`, the signature, the relayer's auth and the commit's hash. It has no payment KEM record and no scoped record, so its three writes are all it covers. A checked key costs 118,308 instructions, the Wasm grows 61,224 → 61,860 B, and every KEM write stays under 3 % of the instruction limit ([NET-SOR-0024](../networks/soroban.md#NET-SOR-0024)). The node names a registry refusal by the contract's error and keeps it final.
