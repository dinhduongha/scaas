<a id="ARCH-POS-0003"></a>
### ARCH-POS-0003 — `scaas` names everywhere
- old: owner:2026-10-06:naming · status: current · owner: yes · date: 2026-10-06 · normative: decisions/ARCH-POS-0003.md#ARCH-POS-0003 · superseded-by: —

**Rule.** Every product name is a `scaas` name: the node `scaas-node`, the envelope `scaas-intent/1.2`, the pay-lane
label `scaas.pay.lane`, environment variables `SCAAS_*`, metrics `scaas_*`, HTTP headers `X-Scaas-*`, EIP-712 domain
names `"SCaaS …"`, tags `scaas.*`, `SCAAS-ZETHER-*`, `scaas/zether/…`. Clients read the domain a deployed contract
reports (`eip712Domain()`) instead of assuming a string.
**Why.** SCaaS is a standalone product; the first implementation carried the brand of its first client in node,
envelope, lane and environment names, which tied every operator and every other client to that brand. The rename has
landed in code.
**Cost if wrong.** A domain string assumed by a client breaks signatures against any deployment that kept an older
name; reading `eip712Domain()` avoids it.
**Source.** [history/SCaaS-2026-10-07.md](../history/SCaaS-2026-10-07.md) lines 93, 102.
