### CLI-UAL-0001 — `ua-rs` is the only signer; a secret leaves it only through a named export
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0001 · superseded-by: —

**Why.** One signer and crypto core instead of one per client; rulings 1 to 3 of CLI-UAL-0050. Clients over it never sign on their own and apps reach it through the bindings.
**Cost if wrong.** A flaw in `ua-rs` reaches every client; a vector row is the only cross-check, so clientkeys stays an independent writer.
**Status.** BUILT: T2 `b3e051a5`, T3a `82fbac3f`, T8 `1da36807`, T9 `6e092199`, T10 `b2c56d53`. UNAUDITED.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §1, §2, §8.4.

**Change (owner 2026-11-17: the rule that ua-rs is the only signer counts from scaas-sdk down; docs).** The rule's
scope is `scaas-sdk` and below: every SCaaS kind signs through `ua-rs`. An end-user app above it (scaas-app) may sign other
chains' native transactions with its own library and links `ua-rs` + `scaas-sdk` only behind a build option that turns on the
SCaaS features (owner: the `scaas` flag builds ua-rs and scaas-sdk). Why: the app must build and ship as a plain
multi-chain wallet without SCaaS. Cost if wrong: a native-chain signing flaw in such an app is outside the `ua-rs` audit; the
app carries its own cross-check of addresses and signed bytes between its backends.
