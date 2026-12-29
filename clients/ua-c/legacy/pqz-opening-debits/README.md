# legacy/pqz-opening-debits — reference only, not built

The C header of ABI version 8 (`scaas_ua.v8.h`), as generated before the `msig` keys of opening tokens (backup, not delete). ABI
version 9: `scaas_ua_wallet_pqz_scoped_key` takes the holder's `kind` after `ua32` (MOK-0014: an `msig`'s is refused), and
`scaas_ua_pqz_share_reseal` and `scaas_ua_wallet_pqz_reconstruct` always refuse (`PQZ_BACKUP_NEEDS_READS`, MOK-0005); every other
declaration is unchanged.
