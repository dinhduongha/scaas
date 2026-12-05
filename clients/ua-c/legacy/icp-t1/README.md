# legacy/icp-t1 — reference only, not built

The C header of ABI version 7 (`scaas_ua.v7.h`), as generated before ICP T1 (backup, not delete). ICP T1 (NET-ICP-05, the
native kind `icp-principal`, a principal of 1 to 29 bytes) moves the ABI to version 8: `ScaasUaKind.lengths` holds
`SCAAS_UA_KIND_LENGTHS_MAX` (29) lengths, not two; every other declaration is unchanged.
