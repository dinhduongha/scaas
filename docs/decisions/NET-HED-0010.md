### NET-HED-0010 — HashPack signMessage and KeyList are seams
- old: R6-4 · status: current · owner: no · date: 2026-10-03 · normative: networks/hedera.md#NET-HED-0010 · superseded-by: —

**Rule.** HashPack `signMessage` and threshold/KeyList accounts are seams.
**Why.** HashPack `signMessage` (HIP-820) signs a prefixed message, which `isAuthorizedRaw` (exactly 32 bytes) cannot check; checking it through `isAuthorized` needs a protobuf `SignatureMap` built in Solidity and a test on a real network, so it is deferred.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 295.
