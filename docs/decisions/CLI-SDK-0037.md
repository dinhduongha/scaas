<a id="CLI-SDK-0037"></a>
### CLI-SDK-0037 — scaas-app in the browser: one signer, typed EOA messages only, the top frame, bridge mode first, the passkey residual accepted
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-SDK-0037.md#CLI-SDK-0037 · superseded-by: —

**Rule.** For scaas-app's web build and browser extension over the SDK's JS binding:
- **(I1) Re-open after suspension** on Firefox and Safari desktop: at unlock the key host draws a random 32-byte session key,
  seals the SDK's re-open state under it in IndexedDB and keeps the session key in `storage.session`; a restarted event page
  re-opens from them; the idle lock deletes both.
- **(I2) One browser signer: the SDK.** The SCaaS app SPA's clientkeys key worker is not a second signer in the web build or
  the extension.
- **(I3) dApp messages:** a native EOA signs a dApp's typed EIP-712 data only, with a decoded review; never `eth_sign` or
  `personal_sign`. A UA key never signs a message a dApp chose ([CLI-SGN-0029](../clients/signers-clientkeys.md#CLI-SGN-0029)).
- **(I4) The provider** is injected in the top frame only.
- **(I5) Bridge mode first:** the extension forwards requests to the installed native app by native messaging, keys in the
  native SDK; the wasm key host in the extension comes after it.
- **(I6) Accepted risk, documented.** A `webauthn-p256` UA key binds `rpIdHash` and no origin
  ([accounts](../contracts/accounts.md), "Passkey id without origin (decided)"), so any browser extension with host permissions
  over the `rpId`'s domain can ask the user's authenticator for an assertion over a challenge it chose, and the platform prompt
  shows the `rpId`, not the operation. Accepted for now; an origin-bound passkey kind may be revisited later.

Chat in the web build and the extension is [CLI-PQC-0019](CLI-PQC-0019.md)'s (G5); PqVault there is [CLI-PQV-0016](CLI-PQV-0016.md)'s (H10).
**Status.** PLANNED: neither the web build nor the extension is built; the SDK's JS binding is BUILT
([CLI-SDK-0012](../clients/scaas-sdk.md#CLI-SDK-0012)).
**Why.** One signer keeps one review and one key path; an untyped message is a blind signature; a subframe is another origin
the user did not choose; the native SDK holds keys with its own memory protection, which an extension's wasm cannot match.
**Cost if wrong.** A session key in browser memory outside the SDK (I1, stated); a dApp that phishes an assertion through
another extension (I6, stated).
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, I1 session key (as MetaMask), I2 the SDK only, I3 typed EIP-712 only, never `eth_sign`, UA keys never, I4 top frame only, I5 bridge first, I6 accept for now, document, revisit an origin-bound kind later; [web and extension note](../research/2026-11-27-web-extension-wallet.md) §1.1, §1.5, §2.3, §7.4, §7.6.
