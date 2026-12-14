### CTR-PQZ-0045 — `fndsa512-multi`: the statement of the aggregate proof
- old: — · status: current · owner: no · date: 2026-12-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0045 · superseded-by: —

**Rule.** (Summary; normative [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0045).) One 32-byte message, an ordered list of 1 to 512 `fndsa512` keys and one 40-byte salt per key. The proof shows that for each record a 666-byte round-3 signature exists that `Falcon.verify` of `FnDsa.sol` accepts: the ring equation with `c_i = HashToPoint(r_i ‖ m)`, the norm bound and the canonical encoding. The equivalence with `FnDsa.sol` is a required property, tested in both directions. The proof binds the message, the keys, their order and count; the bitmap and the threshold are L2's. Not zero knowledge.
**Status.** BUILT on branch `fndsa-multi-build` (`pqz-core/fndsa-multi`; its `tests/`, the vectors, `test/ua/FnDsaMultiVectors.t.sol`). UNAUDITED.
**Why.** The registry kind must accept exactly the signatures the single-signature kind accepts; a second notion of a valid signature would be a second kind.
**Cost if wrong.** An aggregate could prove signatures `FnDsa.sol` refuses, or refuse ones it accepts.
**Source.** [CTR-UA-0076](CTR-UA-0076.md) (owner 2026-12-12, 2026-12-13); [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) (controller calls 2, 3 and 5 of its §9). The rule is the spec's (Fable); the owner's rulings it follows are named here and carry `owner: yes` in their own entries.
