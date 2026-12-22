<a id="ARCH-POS-0046"></a>
### ARCH-POS-0046 — An EVM chain without EIP-2537 refuses classical Zether; no software BLS12-381 verify is built for it
- old: — · status: current · owner: yes · date: 2026-12-21 · normative: decisions/ARCH-POS-0046.md#ARCH-POS-0046 · superseded-by: —

**Rule.** Classical Zether is BLS12-381 only ([CTR-ZTH-0032](../contracts/zether.md#CTR-ZTH-0032)) and verifies through
the EIP-2537 precompiles, an EVM precompile set. On an EVM chain without EIP-2537 it is refused: the UA kind
`zether-bls12381`, every Zether token kind and the Zether pool. No software BLS12-381 verify is built or planned for
it. This is the owner's explicit confirmation that [ARCH-POS-0018](ARCH-POS-0018.md) requires to disable a kind on a
chain, given for every EVM chain without EIP-2537 alike, so it splits no rule by chain. It says nothing of another
family: `zether-<family>` on that family's own BLS12-381 host functions (Soroban CAP-59) is that family's round.
The fork gate already makes EIP-2537 present on every EVM deploy target: the declared fork and the live check of
[NET-EVM-0006](../networks/evm.md#fork-live-gate)'s Change of 2026-12-21, whose `FORK_NO_EIP2537` refuses the whole
deploy. This entry is the Zether-specific name beside it, `ZETHER_NO_EIP2537`, for a deploy that still meets a
failing probe. It is derived from the live probe alone, with no list of chains and no chain profile field; the contracts'
own refusals stay the authority. The names and the places are
[zether.md](../contracts/zether.md#zether-no-eip2537).
**Status.** The contracts' refusals BUILT ([CTR-ZTH-0052](CTR-ZTH-0052.md), `test/zether/ZetherNoEip2537.t.sol`);
the named refusal BUILT on branch `pq-kind-path`, `1a14b4d1c` (`script/DeployBase.sol`, `test/ua/UADeploy.t.sol`'s
`test_kp17_zether_no_eip2537_named`; [spec](../superpowers/specs/2026-12-21-pq-kind-path.md) §7).
UNAUDITED.
**Why.** No Solidity BLS12-381 verifier of a Zether proof exists in the tree and none is measured, and the chains this
stack targets have EIP-2537: the Glamsterdam fork that every whole set needs carries it
([NET-EVM-0006](../networks/evm.md#NET-EVM-0006)). A named refusal tells an operator why.
**Cost if wrong.** An EVM chain without EIP-2537 has no classical Zether token; a customer chain that needs one must add
the precompiles.
**Source.** Owner 2026-12-21.
