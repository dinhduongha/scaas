# Gnosis

Chain public thứ nhất. EIP-2537 ĐÃ ĐO LÀ SỐNG (`0x0b/0x0c/0x0f/0x10`).
Classical Zether chỉ dùng BLS12-381 (CTR-ZTH-0032) và không khoá theo chain id (owner ruling 2026-10-31, CTR-ZTH-0052): chain này
đủ điều kiện EIP-2537; bật kind là việc của registrar (`setTokenKindEnabled`). Ciphertext trên public chain là vĩnh viễn và
Zether chưa audit. Xem `docs/contracts/zether.md` (CTR-ZTH-0001, CTR-ZTH-0032, CTR-ZTH-0052).

**EVM tier** ([NET-EVM-0020](../../../../../docs/networks/evm.md#NET-EVM-0020), owner 2026-11-26): *Tier 3: not yet eligible.* Block gas limit not measured (controller classification, owner may move it).
