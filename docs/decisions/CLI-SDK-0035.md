<a id="CLI-SDK-0035"></a>
### CLI-SDK-0035 — One `SignReview` model in the SDK, from descriptors compiled into it; third-party descriptors pinned by hash; simulation as supporting evidence only
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-SDK-0035.md#CLI-SDK-0035 · superseded-by: —

**Rule.**
- **(E1) One `SignReview` model, one source.** For every operation, record and app call the SDK emits one `SignReview`: typed rows
  (amounts with decimals and symbol, UAs with kind and book name, chains, times, durations, hashes and the length and sha256 of
  crypto bytes), each with its source (signed, request, derived, simulated) and visibility (public, encrypted on chain, local
  only); the steps (the "N transactions" line); the payer and the cost path; alternatives and deferred costs; and warnings
  with three severities (Info shown, Caution shown beside its rows, Block disables confirm) and stable codes, computed in the
  SDK. Today's flat list of every signed field ([CLI-SDK-0008](../clients/scaas-sdk.md#CLI-SDK-0008)) stays as the model's raw
  section, its rows still `ReviewField`. The model is built from **descriptors compiled into the SDK**, one per `(struct, domain kind)` of
  `smartcontracts/vectors/typed/typed_ops.json`, keyed by the pinned typehash; a test holds that every row has exactly one
  descriptor and that every field of the struct is in it. The contract a review names is bound through the chain profile's
  curated contracts, then the factory (`isRegisteredToken`, `versionOf`, `isTokenDeprecated`); a token of an unregistered
  release is a Block outside dev builds. **No descriptor is fetched at run time**, from a dApp, a node or a registry. Every
  front-end (scaas-app's four, the web build and the extension, `scaas-tui`) renders every section, row and warning, and passes
  one golden vector set of review JSON. The warnings of [CLI-APP-0009](../clients/app.md#CLI-APP-0009) become codes of this model.
  Descriptors are display only: no signed byte, typehash or contract changes.
- **(E2) A third party's descriptor** enters only as release data pinned by hash, reviewed like the token list, and is shown
  with its origin and a Caution; without one, the call is shown raw (its entry and the named arguments of the app core's ABI).
- **(E3) An ERC-7730 export** for outside signers, generated from the same descriptors: later, optional; nothing depends on it.
- **(E4) A pre-sign simulation** of opaque and inner calls (an `mtxExecute` inner call, an app call) is built, as supporting
  evidence only: its rows are marked simulated and carry their basis (one endpoint, or the strict majority of
  [ARCH-POS-0015](ARCH-POS-0015.md) with how many agreed of how many); nodes that disagree raise a Caution; a simulation never lowers
  a severity a descriptor set, and a discovered endpoint alone never clears a warning. First-party structs get none (the
  decoded struct is the effect); the post-sign simulation stays as built. No simulation vendor in the SDK. No review line is
  computed from decrypting a ciphertext someone else chose ([ARCH-POS-0013](ARCH-POS-0013.md)).

**Names** (owner 2026-11-27): the model is `scaas_sdk::SignReview` (never a bare "Review", which in this repository means a code or
spec review); a raw row stays `ReviewField`; a warning is `ReviewWarning` (stable code, severity Info / Caution / Block); a
descriptor is `SignDescriptor`, keyed by the typehash.

**Status.** SPECIFIED, nothing built; built after the pre-freeze tag, before the freeze, with scaas-app and the extension
(owner 2026-11-27); the model's field names are fixed by the SDK spec, not here. UNAUDITED.
**Why.** Six front-ends writing the warnings six times drift (CLI-APP-0009 already exists for one); a descriptor fetched at run
time adds a party the user must trust and lets whoever serves it change what the user is shown.
**Cost if wrong.** A front-end that omits a warning another shows; a display a registry or a node can alter.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, E1 one review model from SDK descriptors, no run-time fetch, the single source; E2 hash-pinned with a Caution; E3 later; E4 build it, as supporting evidence only, its majority basis shown; [clear-signing note](../research/2026-11-27-clear-signing.md) §4 to §8. Name (owner 2026-11-27): the model is `SignReview`, not "Review", to keep it apart from code and spec reviews; `ReviewField` keeps its name.
