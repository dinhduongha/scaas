### NET-ICP-0003 — ICP: a release is a module hash, the catalogue a list of hashes; no factory in this round
- old: — · status: current · owner: no · date: 2026-12-03 · normative: networks/icp.md#NET-ICP-0003 · superseded-by: —

**Rule.** A release row is `{name, version, module_hash, candid_hash, build pins}` in `smartcontracts/icp/releases.json`, from a reproducible build; an instance's version is its certified module hash looked up in the catalogue, and the canister also answers `version()`. A new version is a new canister. `module_hash` is the SHA-256 of the wasm as installed (in chunks, not gzipped). The deployments book lists each canister with its release row, its `init` arguments and their hash under the chain keys `icp-mainnet` and `icp-local`. No factory canister in `ua-icp`; one that creates, installs and drops the controller in one call is PLANNED with token creation by users. Status: SPECIFIED.
**Why.** The protocol certifies a canister's module hash and assigns its id, so the two things the EVM factory provides (proof of what an instance runs, one address everywhere) are either given or impossible; a factory would only add custody of cycles.
**Cost if wrong.** Tokens are deployed by an operator's script until the factory round.
**Source.** `docs/superpowers/specs/2026-12-03-ua-icp-design.md` spec §3.
