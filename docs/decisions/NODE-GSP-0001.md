### NODE-GSP-0001 — Gossip required alongside the pull bus
- old: R112, UD:§6 · status: current · owner: yes · date: 2026-10-06 · normative: node/gossip.md#NODE-GSP-0001 · superseded-by: —

**Why.** The pull bus covers admitted partners; gossip reaches the open network. Both are needed. The open network uses libp2p gossipsub v1.1 instead of a home-grown protocol: it is the stack the ERC-4337 shared mempool mandates (`eth-infinitism/bundler-spec/p2p-specs/p2p-interface.md`), and its peer scoring is the network-layer anti-spam primitive; intents are validated before they are forwarded, so spam costs real money.
**Source.** [history/specs/2026-10-06-mesh-gossip-amendment.md](../history/specs/2026-10-06-mesh-gossip-amendment.md) line 73; [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) line 224.
