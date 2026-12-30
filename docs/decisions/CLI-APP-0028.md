### CLI-APP-0028 — The app is a layer that reads the chain for a confidential balance
- old: — · status: superseded · owner: yes · date: 2026-11-06 · normative: — · superseded-by: CLI-SDK-0010

**Why.** `config.json`'s `chains[].rpc` is an app default, which requirement 1 of CLI-UAL-0030 excludes, so it serves a decryption only once the holder has selected that node explicitly; until then the balance comes from the holder's sealed cache and no word from it is decrypted.
**Cost if wrong.** An app that decrypts words from its default endpoint is the key-recovery oracle of ARCH-POS-0013.
**Status.** SPECIFIED: the app's browser words commands wait for the browser binding (PLANNED).
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.2; ua-rs-sign T15j `c2992438`.

**Superseded 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The SDK is the reading layer under the seven requirements: [CLI-SDK-0010](CLI-SDK-0010.md). The text as it stood: [history](../history/specs/2026-12-30-app-console-and-dapp.md). The id is not reused.
