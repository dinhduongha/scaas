# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 24 (ZAP-0076; plan review U-6; controller calls 12 and 13): the pool's command door
# (src/facade/zether_pool/cmd.rs; tests/zether_pool_cmd.rs) and the closed surface (tests/zether_pool_surface.rs).
_C = f"{UA}/src/facade/zether_pool/cmd.rs"
_T24C = ua_test("--features vectors --test zether_pool_cmd")
_T24S = ua_test("--features vectors --test zether_pool_surface")
TASKS["24"] = [
    (
        # one command's allow-list dropped
        "cmd-allowlist-dropped",
        [(_C, "    if !v.keys().all(|k| c.fields.contains(&k.as_str())) {",
          '    if c.name != "poolScan" && !v.keys().all(|k| c.fields.contains(&k.as_str())) {')],
        _T24C,
        "poolScan on door 2: transcript",
    ),
    (
        # a public accessor of a secret added to the spend handle
        "surface-extra-secret-getter",
        [(f"{UA}/src/wallet/pool.rs", "    fn ask(&self, ps: &[u8]) -> Result<Zeroizing<Word>> {",
          "    pub fn ask_of(&self, ps: &[u8]) -> Result<Zeroizing<Word>> {\n        self.ask(ps)\n    }\n\n"
          "    fn ask(&self, ps: &[u8]) -> Result<Zeroizing<Word>> {")],
        _T24S,
        "public items not in the surface table: [(\"wallet/pool.rs\", \"ask_of\")]",
    ),
    (
        # the run's page count bounded by the tree calls' RUN_MAX_PAGES, not POOL_RUN_PAGES
        "cmd-page-run-unbounded",
        [(_C, '    let f = of(v, PAGES)?;\n    let pages = leaf_pages(f.v("pages")?, POOL_RUN_PAGES)?;',
          '    let f = of(v, PAGES)?;\n    let pages = leaf_pages(f.v("pages")?, RUN_MAX_PAGES)?;'),
         (_C, '            let e = entries(f)?;\n            let pages = leaf_pages(f.v("pages")?, POOL_RUN_PAGES)?;',
          '            let e = entries(f)?;\n            let pages = leaf_pages(f.v("pages")?, RUN_MAX_PAGES)?;')],
        _T24C,
        "one page more not refused by the door's count",
    ),
    (
        # the door's entry count dropped (the wallet's bound behind it still refuses: the door's counter sees it)
        "cmd-entry-count-unbounded",
        [(_C, '    f.strings("entries", POOL_KEPT_MAX)', '    f.strings("entries", usize::MAX)')],
        _T24C,
        "one entry more not refused by the door's count",
    ),
    (
        # a pool struct accepted again by the generic route (a UA key still meets ua_sig's zether-pool refusal; a native
        # key signs the checked struct itself)
        "surface-generic-route-reopened",
        [(f"{UA}/src/wallet/policy.rs", '        "ZetherPoolDepositPublic"\n            | "ZetherPoolDepositHidden"',
          '        "ZetherPoolDepositHidden"')],
        _T24S,
        "ZetherPoolDepositPublic: the generic route, native key",
    ),
    (
        # a new public purpose-and-digest signing call outside the table
        "surface-signing-route-unlisted",
        [(f"{UA}/src/wallet/policy.rs", "pub(crate) fn pool_struct(td: &TypedData) -> bool {",
          "/// mutant\npub fn sign_purpose_digest(key: &dyn Signer, purpose: &[u8; 32], digest: &[u8; 32]) -> Result<Vec<u8>> {\n"
          "    let _ = (key, purpose, digest);\n    Err(Error::Argument)\n}\n\npub(crate) fn pool_struct(td: &TypedData) -> bool {")],
        _T24S,
        "signing routes not in the table: [(\"wallet/policy.rs\", \"sign_purpose_digest\")]",
    ),
]
