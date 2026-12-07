### CTR-CHAT-0028 — The tree is app-agnostic: its labels and app scope are parameters, PqChat is one instance
- old: — · status: current · owner: yes · date: 2026-11-23 · normative: contracts/pqchat.md#CTR-CHAT-0028 · superseded-by: —

**Rule.** (Summary; normative [pqchat.md](../contracts/pqchat.md#CTR-CHAT-0028).) Owner 2026-11-23, as relayed by the controller: the TreeKEM tree is app-agnostic on both the contract and the client side. Its labels (`<prefix>/path`, `/node`, `/commit`, `/ct`, `/joiner`, `/epoch`, `/key`, `/wrap`, `/path-context`, `/context`) and the app's scope (the info label above `K`, the records' typed data, the UA purpose, the ids) are parameters; PqChat (`scaas/pqchat/v1/tree`, mode 0's info label, `DS_C`, `PURPOSE_PQCHAT`) is one instance, and another app takes the same tree under its own scope. Clients: clientkeys `treeScope(prefix, …)` with `PQCHAT_TREE`; `ua-rs` `wallet::tree::TreeScope` with `PQCHAT_TREE`, every derivation and the replay taking the scope.
**Status.** clientkeys BUILT (T1b); `ua-rs` BUILT (plan T2, branch `pqchat-treekem-t1b`); the contract's cold tree BUILT (plan T3a, `PqGroupTree`, branch `pqchat-treekem`), its commits SPECIFIED (T3b); UNAUDITED.
**Why.** One audited tree serves every app that needs a group key; an app's labels keep its secrets apart from another's.
**Cost if wrong.** A parameter where one value would do; or, without it, a second tree per app.
**Source.** owner 2026-11-23 (relayed by the controller with plan T2's brief); clientkeys `src/treekem.js`.
Change (2026-11-25, the path-less [delta spec](../superpowers/specs/2026-11-25-treekem-pathless-add.md); controller call; owner: no; status: SPECIFIED): the labels `next`, `add-joiner`, `confirm`, `add-nonce`.
