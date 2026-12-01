#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Self-test of chain_profile_rename_check.py (user-profiles plan W5): a planted old name fails in every scanned path, the
exemptions pass and their twins fail, and the committed tree has no hit."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chain_profile_rename_check as G  # noqa: E402


# one file under each path spec 2026-11-27-user-profiles §15 lists (its table and its list), held here apart from `SCAN`
COVERED = [
    "clients/scaas-sdk/src/lib.rs",
    "clients/scaas-sdk/tests/config.rs",
    "clients/scaas-sdk/bindings/go/generated/x.go",
    "clients/scaas-sdk/runs/2026-11-17-scaas-sdk-t22-mutants.py",
    "clients/scaas-cli/src/main.rs",
    "clients/scaas-rpc/src/evm.rs",
    "clients/scaas-rpc/runs/2026-11-22-evm-probes.py",
    "clients/pqchat-core/src/lib.rs",
    "clients/pqvault-core/src/lib.rs",
    "clients/clientkeys/src/evm.js",
    "clients/clientkeys/scripts/ua-wallet-vectors.mjs",
    "clients/ua-rs/src/wallet/policy.rs",
    "smartcontracts/evm/src/chains/base-mainnet/README.md",
    "smartcontracts/evm/src/ua/UARegistry.sol",
    "smartcontracts/evm/test/ua/UARegistry.t.sol",
    "smartcontracts/evm/script/forkcheck.py",
    "smartcontracts/evm/script/test_forkcheck.py",
    "smartcontracts/evm/script/deploy_pqchatstore.py",
    "smartcontracts/evm/script/test_deploy_pqchatstore.py",
    "smartcontracts/evm/script/onchain/verify.sh",
    "smartcontracts/evm/script/onchain/matrix.sh",
    "smartcontracts/evm/script/onchain/README.md",
    "smartcontracts/evm/README.md",
    "smartcontracts/evm/runs/2026-11-26-round-matrix.sh",
    "smartcontracts/scripts/deploy.sh",
    "smartcontracts/vectors/ua/sign.json",
    "runs/2026-11-21-avax-dot-arweave-review-mutants.py",
    "scaas-node/node.example.toml",
    "README.md",
    ".github/workflows/ci.yml",
    "scripts/check_test_features.py",
    "docs/README.md",
    "docs/architecture.md",
    "docs/clients/scaas-sdk.md",
    "docs/integration.md",
    "docs/decisions.md",
    "docs/networks/evm.md",
    "docs/audit/prompts/prompt-scaas-sdk.md",
    "docs/superpowers/specs/2026-11-17-scaas-sdk.md",
    "docs/superpowers/plans/2026-11-17-scaas-sdk.md",
    "docs/superpowers/specs/2026-11-27-scaas-cli.md",
]


class Gate(unittest.TestCase):
    def test_the_tree_has_no_hit(self):
        self.assertEqual(G.hits(G.tree()), [])

    def test_an_old_name_fails_in_every_scanned_path(self):
        for p in COVERED:
            for old in ("dev-profiles", "ProfileMismatch", "--profiles", "evm_profiles", "src/chains/k/profile.json"):
                with self.subTest(path=p, old=old):
                    self.assertEqual(len(G.hits({p: f"a {old} b\n"})), 1)

    def test_the_word_fails_and_chain_profile_passes(self):
        p = "clients/scaas-sdk/src/x.rs"
        self.assertEqual(len(G.hits({p: "/// the profile's registry\n"})), 1)
        self.assertEqual(
            G.hits({p: "/// the chain profile's registry, `c.chain_profile`, ChainProfile, chain-profile.json\n"}), []
        )
        self.assertEqual(G.hits({p: "/// on the chain\n/// profile's list\n"}), [])
        self.assertEqual(len(G.hits({p: "/// on the list\n/// profile's list\n"})), 1)

    def test_an_old_file_name_fails(self):
        self.assertEqual(
            G.hits({"smartcontracts/evm/src/chains/x-testnet/profile.json": "{}\n"}),
            ["smartcontracts/evm/src/chains/x-testnet/profile.json:0: file name"],
        )
        self.assertEqual(G.hits({"smartcontracts/evm/src/chains/x-testnet/chain-profile.json": "{}\n"}), [])

    def test_the_exemptions_pass_and_their_twins_fail(self):
        cargo = "clients/scaas-sdk/Cargo.toml"
        self.assertEqual(G.hits({cargo: "[profile.release]\n"}), [])
        self.assertEqual(len(G.hits({cargo: "# the profile\n"})), 1)
        # a user profile, the node's own field
        self.assertEqual(G.hits({"clients/scaas-sdk/src/lib.rs": "/// a user profile's `Sdk`\n"}), [])
        self.assertEqual(G.hits({"docs/architecture.md": "| **Public** (`profile = public`) |\n"}), [])
        self.assertEqual(len(G.hits({"docs/architecture.md": "| **Public** (profile public) |\n"})), 1)
        # a path exempt as a whole, and one not scanned at all (the node's mesh vectors keep `chain_profile`)
        self.assertEqual(G.hits({"TODO.md": "dev-profiles, the profile\n", "scaas-node/tests/x.rs": "profile\n"}), [])
        self.assertEqual(G.hits({"clients/scaas-sdk/src/user_profile/mod.rs": "the profile\n"}), [])
        # a user profile's keychain item names (`scaas.profile.<id>.<part>`) pass; in a chain-only path they fail
        kc = "mine = [n for n in kc.items if n.startswith(f\"scaas.profile.{work.id}.\")]\n"
        self.assertEqual(G.hits({"clients/scaas-sdk/bindings/python/test_smoke.py": kc}), [])
        self.assertEqual(len(G.hits({"clients/scaas-rpc/src/x.rs": kc})), 1)
        # the CLI's profile commands (plan W6): its flags, group and handle pass; the bare word beside them fails
        cli = "clients/scaas-cli/src/main.rs"
        self.assertEqual(G.hits({cli: '"--profile-passphrase-fd", "profile", cx.profiles.list()\n'}), [])
        self.assertEqual(G.hits({cli: "/// the commands that open no profile\n"}), [])
        self.assertEqual(len(G.hits({cli: "/// the profile's registry\n"})), 1)
        self.assertEqual(len(G.hits({"clients/scaas-sdk/src/x.rs": "/// open no profile\n"})), 1)

    def test_the_cli_and_user_profile_exemptions_stay_in_their_paths(self):
        # review F-10: the CLI's `cx.profile` / `"profiles"` and the user profiles' words exempt nothing in a chain-only path
        self.assertEqual(G.hits({"clients/scaas-cli/src/main.rs": 'let p = cx.profile; named("profiles", x)\n'}), [])
        self.assertEqual(len(G.hits({"clients/scaas-sdk/src/lib.rs": "let p = chain.profile;\n"})), 1)
        self.assertEqual(len(G.hits({"clients/clientkeys/src/evm.js": '{"profiles": []}\n'})), 1)
        rpc = "A profile lists endpoints. the default profile is used. `--profile` picks the profile: x\n"
        self.assertEqual(len(G.hits({"docs/clients/scaas-rpc.md": rpc})), 1)
        self.assertEqual(G.hits({"docs/clients/scaas-cli.md": rpc}), [])

    def test_a_user_profile_section_is_exempt_up_to_the_next_heading(self):
        text = "### CLI-UPR-01 — x\nthe profile\n#### a\nthe profile\n### CLI-SDK-01 — y\nthe profile\n"
        self.assertEqual(G.hits({"docs/decisions.md": text}), ["docs/decisions.md:6: the profile"])


if __name__ == "__main__":
    unittest.main()
