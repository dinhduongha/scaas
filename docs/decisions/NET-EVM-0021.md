<a id="NET-EVM-0021"></a>
### NET-EVM-0021 — SCaaS chain ids: the testnet 22779, the mainnet 22777
- old: — · status: current · owner: yes · date: 2026-11-26 · normative: decisions/NET-EVM-0021.md#NET-EVM-0021 · superseded-by: —

**Rule.** The SCaaS testnet (`scaas-testnet`) is chain id **22779** (`0x58fb`), from its full reset before the pre-freeze tag
(a new genesis, [NET-EVM-0002](../networks/evm.md#NET-EVM-0002)); the future SCaaS mainnet (`scaas-mainnet`) is chain id **22777** (`0x58f9`). The
ids 7622 (the testnet until that reset) and 22776 (the mainnet documented until now) are retired. Only documented ids and
chain profile entries change for the mainnet; nothing that touches a live network. In prose "SCaaS testnet" / "SCaaS mainnet", in
ids `scaas-testnet` / `scaas-mainnet`; a bare chain id only where it is the literal value.
**Status.** SPECIFIED: the repository is ready (chainspec, patch tool, genesis hash, chain profiles, node and client tests,
vectors); the testnet moves at the reset. Kept (owner 2026-11-26): the BIP-43 purpose `22776'` of the UA tree
([CLI-SGN-0030](../clients/signers-clientkeys.md#CLI-SGN-0030)) stays `22776'`; it is a derivation constant, not a chain id, and
moving it would re-derive every UA-tree key.
**Why.** Public chain lists give 22776 to MAP Protocol; 22777 and 22779 were free on ethereum-lists, chainid.network and
chainlist.org (2026-11-26; 22888 is Access Network). Replay protection is only as good as the chain id.
**Cost if wrong.** A signature or transaction made for one chain replays on a public chain with the same id where only the
genesis-hash binding stops it.
**Source.** Owner ruling 2026-11-26: the mainnet uses chain id 22777; the SCaaS testnet uses chain id 22779.
