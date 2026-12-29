<a id="CTR-GOV-0026"></a>
### CTR-GOV-0026 — rescue on the chain singletons, to the constant dev address
- old: — · status: current · owner: yes · date: 2026-11-12 · normative: decisions/CTR-GOV-0026.md#CTR-GOV-0026 · superseded-by: —

**Rule.** `rescue(address asset)` on `UARegistry`, `OpenFactory`, `GovernanceRouter`, `RelayFeeRouter` and `PqChat` (the implementation and every instance): anyone, no signature, not an `mtx*`; the contract's whole balance of `asset` (an ERC-20 by `safeTransfer`; `address(0)`: the native coin by value, refused to an EIP-7702 designator, `RescueAssetInvalid(address(0))`) to the constant `RescueLib.SCAAS_DEV_RESCUE` ([CTR-GOV-0025](CTR-GOV-0025.md)), `IRescuable.Rescued`; the send is `RescueLib`'s, the tokens' own. None of the five holds anything by design (no `payable` entry; `RelayFeeRouter` holds an open-mode payment only inside `relay`, so its `rescue` runs under the same entry guard, `nonReentrant`); a stray there is stuck otherwise. No owner, no setter, no stored destination: `UARegistry` stays admin-free ([CTR-UA-0015](../contracts/accounts.md#CTR-UA-0015)). Not on wallets, verifiers or libraries. Selector audit: `PERMISSIONLESS` on each.
**Status.** BUILT on branch `ua-mtx-fix2-contracts`, UNAUDITED; tests `test/governance/SingletonRescue.t.sol`.
**Why.** Owner: the proposal of the 2026-11-12 brief, approved as proposed; a token or ERC-20 sent by mistake to a chain singleton is otherwise lost for good.
**Cost if wrong.** Strays go to the dev address, not back to their sender; refunds stay off chain.
**Source.** Owner 2026-11-12: agreed, as proposed; the proposal: `rescue(address asset)` on `UARegistry`, `OpenFactory`, `GovernanceRouter`, `RelayFeeRouter`, `PqChat`, anyone, always to `SCAAS_DEV_RESCUE`, the whole balance.
