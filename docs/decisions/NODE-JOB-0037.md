### NODE-JOB-0037 — Relay-fee settings per token in a fee file: an operator rate, never a market price
- old: — · status: current · owner: yes · date: 2026-12-04 · normative: node/job-api.md#NODE-JOB-0037 · superseded-by: —

**Rule.** (1) A relay fee is never tied to a market price of a token: the node keeps an operator-set rate per token
(`rate`: native base units per token base unit; one name on every family). (2) The old shape
`params.relay_fee.min_amount` / `min_wei_value[token]` / `min_ton_value` / `min_lamports_value` / `min_yocto_value` /
`min_microalgo_value` is refused at load by name (`RELAY_FEE_OLD_KEY`): every chain is test-only, there is no
compatibility. (3) The fee settings live in a separate fee file that `node.toml` names once (`fee_file`, relative to
`node.toml`'s directory): per chain key, `relay_fee."<token>"` tables keyed by the token's id on its family, a
`relay_fee.default` table for every token without its own, and `functions."<function>"` entries under either. Non-fee
settings stay in `node.toml` (`router`, `relay_bound_payee`, NEAR `executor`, `targets`, Algorand app ids, `l1_fee`).
Refused by name: fee tables in `node.toml` (`FEE_KEY_IN_NODE_TOML`), a missing named file (`FEE_FILE_MISSING`), a chain
key `node.toml` does not define (`FEE_FILE_UNKNOWN_CHAIN`), anything else in the file (`FEE_FILE_CONFIG`): a key that is
neither `default` nor a token id of the family, a `node.toml` key (`router`, `relay_bound_payee`, `executor`, `targets`, or
any key `node.toml` sets), and on a family with a static token list (all but EVM and Hedera, whose list is the client's,
refreshed at run time) a token the chain does not serve (review 2026-12-04 N-1, V-4). A fee file that is no TOML is
reported by its path and the error kind, never a line of it. (4) Each
table or function entry takes `enabled` (on/off as a fee token), `charge` (false = no fee required, any fee 0 included),
`convert` (on = fee × `rate` must reach the gas quote; off = no conversion and no gas check), `rate`, `min_amount` and
`amount` (the fixed fee of a call, a minimum like `min_amount`): three states, no fee, a fixed minimum, converted.
`convert = true` without `rate` is `RELAY_FEE_NO_RATE`; `convert = true` with `charge = false` and an unknown field or
malformed value are `RELAY_FEE_CONFIG`. A missing entry (no fee file, no table, no function entry) means
`charge = false`, `convert = false`: accepted with any fee. An unset field of a function entry takes its token's (or
`default`'s) value: under a converting token a free function writes `charge = false, convert = false`. (5) Function keys: EVM the canonical ABI signature of a
function of the node's ABI, checked at load (`FEE_FUNCTION_NOT_SIGNATURE` for a bare name or malformed signature,
`FEE_FUNCTION_UNKNOWN` for a signature no function has, naming its selector); Algorand an ARC-4 signature; the other
families a method name, not checked at load. A job is priced by its inner call's function. (6) Resolution: the
function's entry under the token, the token's table, the function's entry under `default`, `default`, the built-in
rule. A `rate` in `default` applies to every undeclared token's base unit; operators normally leave `convert = false`
there. `default`, `router`, `relay_bound_payee`, `executor`, `targets` and the six old key names are reserved; on NEAR an
account literally named one of them cannot have its own table (NEAR's id grammar admits these words; no other family's
does). (7) Framework only: the file, the shape, parsing and every refusal at load
are built; the only enforcement is today's conversion check, reading the token's rule (table, else `default`) where it
sets `convert = true` (EVM, Hedera, NEAR, TON, Solana first-use rent, Algorand; `convert = true` on Soroban, Cosmos, Sui, Aptos
is `RELAY_FEE_CONVERT_UNSUPPORTED`: they compute no quote). Enforcing `enabled`, `charge`, `min_amount`, `amount` and the
per-function entries is PLANNED; until then no relay-fee floor is applied (the old global `min_amount` is gone with the
old keys). (8) Owner rulings 2026-12-04, kept until per-job fee enforcement is built: on EVM and Hedera a relay-fee job
whose payer is derived (a UA, PQ kinds included) is accepted only when its token resolves (token table, else `default`)
to a `rate` and `convert = true`; otherwise (no fee file, no `rate`, or `convert = false`) it is refused
`RELAY_FEE_REFUSED`, the message naming which is missing. A native payer, and every other family, accept a token that
does not convert.

**Status.** BUILT (relay-fee-per-token: `scaas-node/src/config.rs` `RelayParams`, `FeeRule`, `TokenFee`, `fee_rule`,
`conversion`, `Config::load_fee_file`; the families' conversion reads `fees`; `node.fee.example.toml`); per-job enforcement
other than the conversion: PLANNED. **UNAUDITED.**

**Why.** Owner 2026-12-04: a per-family global price table keyed inside one key was not reasonable; one table per token
with all its settings, on/off, in one shape on every family, kept apart from `node.toml` so the fee policy can change
without touching node settings, and a fee is never tied to a market price.

**Cost if wrong.** A misread table could relay jobs below the lane's cost (the relayer loses gas), or a silently ignored
old key could leave an operator believing a floor holds that does not: hence the named refusals at load and the PLANNED
marks.

**Source.** Owner rulings 2026-12-04 (per-token tables and on/off; the conversion switch; per-function entries; the fee
file; `charge` and the defaults; framework only; the `default` section; the key name `rate`, one name on every family,
replacing `min_wei_value`, `min_yocto_value`, `min_microalgo_value` and the TON and Solana price keys, confirmed by the owner);
supersedes the price keys of
[CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027).

Change (owner: yes, 2026-12-25; status: SPECIFIED in [job-api.md](../node/job-api.md#pool-fee-rule)): for the pool entries the per-function entries and `enabled`, `charge`, `min_amount` and `amount` are enforced with the node's pool round, by [NODE-JOB-0030](NODE-JOB-0030.md)'s table: `enabled = false` on a pool entry means the entry is taken at fee 0 and refused with a fee above 0 (`POOL_FEE_NOT_TAKEN`). Every other job's enforcement stays PLANNED. Source: owner 2026-12-25 (open point 2 of the two pool node plans, reading (b)).

Change (2026-12-25, the build of the taxed payment's node part, PTX-0040; owner: no; status: BUILT on EVM, UNAUDITED, in [job-api.md](../node/job-api.md#taxed-payment-price)): a new fee setting `hidden_fee_ua` (EVM and Hedera; the operator's UA a taxed confidential payment's hidden fee is paid to), and the rule's first enforced function entry: a PQZ `mtxConfidentialPayWithTax` with a fee leg is priced from its public words (the envelope's fixed fee paid to this node, and `shieldScale()` times the hidden fee's public floor and the token's `confidentialFee()` when they go to `hidden_fee_ua`), never from a ciphertext, an opening or the verifier's fee; a fee leg that pays another UA is `RELAY_FEE_REFUSED`, `dead`.

Change (2026-12-26, the Zether plan's Task Z23, ZTX-0031; owner: no; status: BUILT on EVM, UNAUDITED, in [job-api.md](../node/job-api.md#taxed-payment-price)): the function entry of the Zether `mtxConfidentialPayWithTax` is enforced as the PQZ one, by the same sum and the same single conversion; its fee payee is the UA of the fee leg's key. The announce of `hidden_fee_ua` and the price of `mtxPoolPayWithTax` stay PLANNED with the node's pool intake.
