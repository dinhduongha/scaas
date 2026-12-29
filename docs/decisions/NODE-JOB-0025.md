### NODE-JOB-0025 — The contract kind service: a third-party service pull, its entries from operator config, equal to the contract's
- old: — · status: current · owner: yes · date: 2026-11-09 · normative: node/job-api.md#NODE-JOB-0025 · superseded-by: —

**Rule.** One generic node kind `service` (owner Q1 B): its rows come from operator config (`[[chains.services]] address, entries = [{entry, op_type}]`, EVM only, 1–32 entries, `op_type` at most 1,024 bytes and at most 16 fields of `address`, `bool`, `bytesN`, `uintN`, `bytes`, `string`, no array, no nested struct; `intN` refused at startup), checked at startup against the contract's `servicePullEntries()` and `eip712Domain()` in both directions (`SERVICE_ENTRIES_MISMATCH` stops the lane). An address has one kind, both ways. The job is a `ua_metatx` named entry `{entry, contract: "service", token: <S>, args: {op, pullToken, t, auth}}`, every value a named field; the node builds `<entry>(<Op>, UAMetaTransfer, UASig)` itself, checks the spec's §3.3 steps 1–4 (`SERVICE_PULL_SHAPE`), reads the pulled token from the contract (`SERVICE_TOKEN_MISMATCH`, `TOKEN_NOT_SERVED`), and with a fee in the pulled token on the pull's lane requires the fee's nonce to be the pull's + 1. No service is named in node code; the gateway is unchanged. **UNAUDITED.**

**Status.** BUILT (T79 `711f4f35`: `scaas-node/src/service.rs`, the guard's service rule, config; tests `service::tests`, `guard::tests::service_pull_through_the_guard`, `service_config_one_kind_per_address`, `submit::tests`; 8 node mutants killed). The `chain_contract` kind `service` of the store: SPECIFIED (the node reads `[[chains.services]]`).

**Why.** Owner 2026-11-09, Q1 B: a node is open, so a service pull must be relayable for any service without a node release, and the node still builds every call from named fields by a declared EIP-712 type under bounds.

**Cost if wrong.** A config row that differs from the contract would let the lane sign calls the service does not declare, or a second kind on one address would let one row's rule cover another's call.

**Source.** Owner 2026-11-09 (Q1–Q5 as recommended); spec `superpowers/specs/2026-11-09-service-pull.md` §8, §13; contract rule CTR-MTX-0032.
