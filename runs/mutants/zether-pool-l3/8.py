# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 8 (ZAP-0053's derivations in the key worker, the spend handle): each mutant killed by its row of
# tests/zether_pool_derive.rs (feature vectors).
_DRV = f"{UA}/src/wallet/pool.rs"
_STORE = f"{UA}/src/wallet/store.rs"
_T = ua_test("--features vectors --test zether_pool_derive")
TASKS["8"] = [
    (
        "drv-pool-seed-from-kem-salt",
        [(_DRV, 'const POOL_SALT: &[u8] = b"scaas.zether-pool.v1";', 'const POOL_SALT: &[u8] = b"scaas.ua.kem.v1";')],
        _T,
        "derivation_rows",
    ),
    (
        "drv-chainuid-dropped-from-ask",
        [(_DRV, 'fs(ps, &[b"SCAAS-ZAP-ASK-V1", &self.chain_uid, &self.token])', 'fs(ps, &[b"SCAAS-ZAP-ASK-V1", &self.token])')],
        _T,
        "derivation_rows",
    ),
    (
        "rho-salt-reused",
        [(_DRV, "OsRng.try_fill_bytes(&mut salt)", "OsRng.try_fill_bytes(&mut [0u8; 16])")],
        _T,
        "rho_salt_fresh_per_build",
    ),
    (
        "handle-survives-lock",
        [
            (
                _STORE,
                "    pub(crate) fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R> {\n"
                "        let g = self.store.read();\n"
                "        if g.generation != self.generation {",
                "    pub(crate) fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R> {\n"
                "        let g = self.store.read();\n"
                "        if false {",
            )
        ],
        _T,
        "handle_revoked_on_lock",
    ),
    (
        "pool-spend-skips-unlock",
        [(_DRV, "    crate::facade::release_or_unlocked()?;\n", "")],
        _T,
        "spend_refused_before_unlock",
    ),
]
