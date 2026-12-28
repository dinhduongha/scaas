### NET-EVM-0022 — Two long-lived local chains: `scaas-testnet-pre` (22780), `scaas-testnet-noprecompile` (22781)
- old: — · status: current · owner: yes · date: 2026-12-17 · normative: networks/evm.md#NET-EVM-0022 · superseded-by: —

**Rule.** (Summary; normative [evm.md](../networks/evm.md#NET-EVM-0022).) Two local chains are kept on the machine.
`scaas-testnet-pre`, chain id **22780** (`0x58fc`): Nethermind with the PQZ and pool plugin, for the dry run before a
reset of the SCaaS testnet and for the `PRECOMPILE` runs. `scaas-testnet-noprecompile`, chain id **22781** (`0x58fd`):
the stock pinned Nethermind, for the software path of [ARCH-POS-0018](ARCH-POS-0018.md), for `OFFCHAIN` tokens and for
the node and the verifier service run together. Both are long-lived: their data stays between runs, on the machine's
home volume and outside every work tree; a run ends by stopping the chain and never by wiping it. Agents may reset
them: a reset is the restore of the state kept after the chain's first start, with the same genesis. Each is a test
row of `chain-uids.json` and carries the SCaaS testnet's genesis, the `RescueVault` of its `alloc` included. Each has
a chain id of its own, so nothing signed for one replays on the SCaaS testnet, on the SCaaS mainnet or on the other.
They replace the throwaway copies of the SCaaS testnet that a run built and removed. **Status.** SPECIFIED. The kit
(genesis, runner, deploy and run scripts, the chains' rows of `chain-uids.json`) is on branch `local-test-chains`
(`3e4789540`, no chain started yet); nothing is BUILT before it is in `dev`. **Why.** A copy built for one run and
removed costs its set-up at every run and loses the state a later run could start from; it also keeps the SCaaS
testnet's chain id, so only the genesis-hash binding ([NET-ALL-0022](../networks/README.md#NET-ALL-0022)) separates
what is signed for it from the live chain. A chain without the plugin is the only place where the software path and an
`OFFCHAIN` token run as on a customer's chain ([ARCH-POS-0018](ARCH-POS-0018.md)). 22780 and 22781 were free on
chainid.network on 2026-12-27. **Cost if wrong.** A run reads state an earlier run left and reports it as its own; a
reset of a chain another run is using loses that run. Required of the kit: it touches a chain's own containers, port
and data only, and has no command that wipes; a run names the chain and the state it starts from. **Source.** Owner
ruling 2026-12-17: two long-lived local chains, `scaas-testnet-pre` (22780, Nethermind with the PQZ and pool plugin)
and `scaas-testnet-noprecompile` (22781, the stock pinned Nethermind); data kept on the home volume, stopped and never
wiped at a run's end; agents may reset them; chain ids of their own; they replace the throwaway copies.

**Change (controller calls 2026-12-27; owner: no, the owner may override).** Each chain is a test row of
`chain-uids.json`. Both carry the `RescueVault` of the genesis `alloc`
([NET-EVM-0014](../networks/evm.md#NET-EVM-0014)). A reset is the restore of the kept clean state, the same genesis; a
new genesis is not needed for it. A run against one of the two broadcasts in a 3 GB memory scope, every other remote
target in 1 GB.