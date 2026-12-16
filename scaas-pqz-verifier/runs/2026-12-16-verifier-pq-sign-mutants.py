# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""verifier-pq-sign mutants (plan docs/superpowers/plans/2026-12-16-verifier-pq-sign.md; ARCH-POS-0023 through
scripts/mutant_guard.py, by runs/mutants_lib.py): one list per task, one mutant per refusal, each naming the test that must
kill it (its `expect` text). mutants_lib writes runs/2026-12-16-verifier-pq-sign-<task>-mutants.txt and a git-ignored .log.
  VPS_TASK=<task> python3 -I scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-mutants.py check | run [name...]"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "runs"))
from mutants_lib import main

CAP = "CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --offline --locked"
UA_SIGNER = f"cd clients/ua-rs && {CAP} --no-default-features --features wallet,vectors --test mldsa_signer"
M = "clients/ua-rs/src/wallet/mldsa_signer.rs"
SVC = f"cd scaas-pqz-verifier && {CAP.replace('../../', '../')} -j2"
PQ_KEY = f"{SVC} --test pq_key"
KEY = "scaas-pqz-verifier/src/key.rs"
LIB = "scaas-pqz-verifier/src/lib.rs"
SECRET = f"{SVC} --test secret_file"
SEEDF = f"{SVC} --test seed_file"
NORMAL = f"{SVC} --test normal_mode"
USABLE = f"{SVC} --test usable"
SDK_VERDICT = (
    f"cd clients/scaas-sdk && {CAP} -j2 --features pqz,pqz-set-n2304-kmax4096 --test confidential_pqz verdict_of_a_stored_key"
)
VERDICT = "clients/scaas-sdk/src/confidential/verdict.rs"
RPC_NODE = f"cd clients/scaas-rpc && {CAP} -j2 --test node verifier"
NODE = "clients/scaas-rpc/src/node.rs"
ANVIL_Q9 = f"export PATH=$HOME/.foundry/bin:$PATH && {SVC} --test anvil mldsa65_verdict_lands_on_anvil -- --ignored"
ANVIL_Q11 = (
    f"export PATH=$HOME/.foundry/bin:$PATH && {SVC} --test anvil verifier_ua_usable_before_it_serves -- --ignored"
)

TASKS = {
    "0a": [
        (
            "0a the source wallet's wipe removed",
            [(M, "        drop(w);\n", "        std::mem::forget(w);\n")],
            UA_SIGNER,
            "the source wallet's chunks released",
        ),
        (
            "0a the per-key store shares the wallet's",
            [
                (
                    M,
                    "let s = k.secret.with(|xi| Self::from_seed(kind, xi, purposes))??;",
                    (
                        "let s = Self { key: UaKey { kind, account, index, key_data: k.key_data.clone(), ua: k.ua, "
                        "secret: k.secret.dup(), imported: false }, purposes: purposes.to_vec() };"
                    ),
                )
            ],
            UA_SIGNER,
            "KeyRevoked",
        ),
        (
            "0a the kind ignored (the seed read as mldsa65)",
            [(M, "pqsign::keypair(kind, xi)?", "pqsign::keypair(0x0131, xi)?")],
            UA_SIGNER,
            "kind 0x0130 0/0",
        ),
        (
            "0a the derived path ignores the account",
            [(M, "w.ua_key(kind, account, index)?", "w.ua_key(kind, 0, index)?")],
            UA_SIGNER,
            "1/0",
        ),
        (
            "0a the derived path ignores the index",
            [(M, "w.ua_key(kind, account, index)?", "w.ua_key(kind, account, 0)?")],
            UA_SIGNER,
            "0/1",
        ),
        (
            "0a the purpose check removed",
            [(M, "if !self.purposes.contains(purpose) {", "if false {")],
            UA_SIGNER,
            "PolicyRefused",
        ),
    ],
    # Task 1: the seam. Not run: "the zeroing of the seed removed" (no test of the crate reads a buffer after the key is
    # built, today's key tests included: not testable, listed in the record).
    "1": [
        (
            "1 the PQ message's kind tag dropped before signing",
            [
                (
                    "clients/ua-rs/src/wallet/pqsign.rs",
                    "let m = signed_message(kind, ua_msg);",
                    "let m = ua_msg.to_vec();",
                )
            ],
            PQ_KEY,
            "mldsa65_from_the_keystore_signs_the_verdict",
        ),
        (
            "1 the secp256k1 key used when the configuration says mldsa65",
            [
                (
                    KEY,
                    (
                        "MLDSA44 | MLDSA65 => Box::new(PqVerdictKey::from_secret(\n"
                        "            kind,\n"
                        "            keystore_secret(path.as_ref(), password)?,\n"
                        "        )?),"
                    ),
                    "MLDSA44 | MLDSA65 => Box::new(VerdictKey::decrypt_keystore(path, password)?),",
                )
            ],
            PQ_KEY,
            "mldsa65_from_the_keystore_signs_the_verdict",
        ),
        (
            "1 keyData filled",
            [
                (
                    KEY,
                    "key_data: Bytes::new(),\n            signature: sig.into(),",
                    "key_data: self.key_data().into(),\n            signature: sig.into(),",
                )
            ],
            PQ_KEY,
            "mldsa65_from_the_keystore_signs_the_verdict",
        ),
        (
            "1 a signing failure answered with another key's signature",
            [
                (
                    LIB,
                    '.map_err(|e| refuse("VERIFIER_FAULT", format!("{e:#}")))?;',
                    ".unwrap_or_else(|_| WireSig { key_data: Bytes::new(), signature: vec![0x1b; 65].into(), members: vec![] });",
                )
            ],
            f"{SVC} --test service signing_failure_fails_closed",
            "signing_failure_fails_closed",
        ),
    ],
    # Task 1b (moved from the Docker plan's Task 1a): the keystore password from a secret file (P19, P20)
    "1b": [
        (
            "1b the both-forms refusal removed (the env value wins)",
            [
                (KEY, "(Some(_), Some(_)) => anyhow::bail!(", "(Some(_), Some(_)) if false => anyhow::bail!("),
                (KEY, "(Some(v), None) => Ok(", "(Some(v), _) => Ok("),
            ],
            SECRET,
            "both set: not refused",
        ),
        (
            "1b the bound removed",
            [
                (KEY, "if m.len() > SECRET_FILE_MAX as u64 {", "if false {"),
                (KEY, "if buf.len() > SECRET_FILE_MAX {", "if false {"),
            ],
            SECRET,
            "above: not refused",
        ),
        (
            "1b the empty-file refusal removed",
            [(KEY, "if m.len() == 0 {", "if false {"), (KEY, "if buf.is_empty() {", "if false {")],
            SECRET,
            "empty: not refused",
        ),
        (
            "1b the file's content put into the error text",
            [
                (
                    KEY,
                    '            return Err(bail(format!("above {SECRET_FILE_MAX} bytes")));',
                    (
                        '            return Err(bail(format!("above: {}", String::from_utf8_lossy('
                        "&std::fs::read(path).unwrap_or_default()))));"
                    ),
                )
            ],
            SECRET,
            "a secret in",
        ),
        (
            "1b the permission-bit refusal removed (P20)",
            [(KEY, "if mode & 0o077 != 0 {", "if false {")],
            SECRET,
            "group or other permission",
        ),
    ],
    # Task 2: the seed from a secret file (Q2 to Q5)
    "2": [
        (
            "2 the checksum check skipped (ua-rs)",
            [
                (
                    "clients/ua-rs/src/wallet/mod.rs",
                    "parse_in_normalized(bip39::Language::English, &joined)",
                    "parse_in_normalized_without_checksum_check(bip39::Language::English, &joined)",
                )
            ],
            SEEDF,
            "bad checksum: not refused",
        ),
        ("2 the word-count check removed", [(KEY, "if n != 24 {", "if false {")], SEEDF, "words, want 24"),
        (
            "2 both sources resolved by preference (the keystore wins)",
            [
                (LIB, "(Some(_), Some(_)) => anyhow::bail!(", "(Some(_), Some(_)) if false => anyhow::bail!("),
                (LIB, "(Some(ks), None) => {", "(Some(ks), _) => {"),
            ],
            SEEDF,
            "both named",
        ),
        (
            "2 the plain-variable seed accepted without the setting",
            # Task 3 moved the refusal under the setting (verdict_key's plain-variable branch)
            [(LIB, "            if !self.allow_seed_in_variable {\n", "            if false {\n")],
            SEEDF,
            "plain variable",
        ),
        (
            "2 a word of the seed put into a refusal's text",
            [
                (
                    KEY,
                    'anyhow::bail!("{what}: {n} words, want 24");',
                    'anyhow::bail!("{what}: {n} words, want 24: {text}");',
                )
            ],
            SEEDF,
            "a seed word in",
        ),
        (
            "2 the account ignored",
            [
                (
                    KEY,
                    "        account,\n        index,\n        &[crate::purpose",
                    "        0,\n        index,\n        &[crate::purpose",
                )
            ],
            SEEDF,
            "1/0",
        ),
        (
            "2 the index ignored",
            [
                (
                    KEY,
                    "        account,\n        index,\n        &[crate::purpose",
                    "        account,\n        0,\n        &[crate::purpose",
                )
            ],
            SEEDF,
            "0/1",
        ),
    ],
    # Task 3: normal mode (Q4, Q7, Q8)
    "3": [
        (
            "3 the refusal of a secp256k1 key removed",
            [(LIB, "== SECP256K1 && !c.allow_non_post_quantum_key {", "== SECP256K1 && false {")],
            NORMAL,
            "not post-quantum: not refused",
        ),
        (
            "3 the two settings merged into one",
            [
                (
                    LIB,
                    "== SECP256K1 && !c.allow_non_post_quantum_key {",
                    "== SECP256K1 && !(c.allow_non_post_quantum_key || c.allow_seed_in_variable) {",
                ),
                (
                    LIB,
                    "if !self.allow_seed_in_variable {",
                    "if !(self.allow_seed_in_variable || self.allow_non_post_quantum_key) {",
                ),
            ],
            NORMAL,
            "not post-quantum: not refused",
        ),
        (
            "3 the refusal moved after the listener binds",
            [
                (LIB, "== SECP256K1 && !c.allow_non_post_quantum_key {", "== SECP256K1 && false {"),
                (
                    "scaas-pqz-verifier/src/main.rs",
                    "let listener = tokio::net::TcpListener::bind(cfg.bind).await?;\n",
                    (
                        "let listener = tokio::net::TcpListener::bind(cfg.bind).await?;\n"
                        "    anyhow::ensure!(cfg.key_kind()? != scaas_pqz_verifier::SECP256K1 || "
                        'cfg.allow_non_post_quantum_key, "key_kind secp256k1: not post-quantum");\n'
                    ),
                ),
            ],
            NORMAL,
            "binary_refuses_before_it_binds",
        ),
        (
            "3 the start line silent about the setting",
            [(LIB, "if self.allow_non_post_quantum_key {", "if false {")],
            NORMAL,
            "kind secp256k1",
        ),
        (
            "3 the refusal of a kind without a signer removed",
            [(LIB, "k => anyhow::bail!(", "_k if true => return Ok(SECP256K1),\n            k => anyhow::bail!(")],
            NORMAL,
            "no signer",
        ),
    ],
    # Task 4: usable before it serves (Q11); "not registered" is killed on anvil (G-anvil), the others on the stub
    "4": [
        (
            "4 the not-registered refusal removed",
            [(LIB, "            k != 0,\n", "            true || k != 0,\n")],
            ANVIL_Q11,
            "not registered",
        ),
        (
            "4 the another-key refusal removed",
            [(LIB, "stored.as_ref() == signer.key_data().as_slice(),", "true || stored.is_empty(),")],
            USABLE,
            "another key",
        ),
        (
            "4 the no-cached-key refusal removed",
            [(LIB, "parts[..n].iter().all(|p| !p.is_zero()),", "true || parts.is_empty(),")],
            USABLE,
            "no cached expanded key",
        ),
        (
            "4 the another-kind refusal removed",
            [(LIB, "            k == kind,\n", "            true || k == kind,\n")],
            USABLE,
            "a record of kind 0x0130: not refused",
        ),
        (
            "4 the cached-key check asked on a chain with a precompile",
            [(LIB, "if no_precompile {", "if true || no_precompile {")],
            USABLE,
            "precompile_asks_no_cache",
        ),
        (
            "4 the UA id left out of the refusal",
            [
                (
                    LIB,
                    'let who = format!("the verifier UA {ua} (kind {kind:#06x})");',
                    'let who = format!("the verifier UA (kind {kind:#06x})");',
                )
            ],
            USABLE,
            "the UA id in",
        ),
    ],
    "4a": [
        (
            "4a the answer's keyData attached (the stored key)",
            [(VERDICT, '"sig": {"keyData": hex(&key_data), "signature"', '"sig": {"keyData": hex(&key), "signature"')],
            SDK_VERDICT,
            "attached with empty keyData",
        ),
        (
            "4a the empty-keyData check removed",
            [(VERDICT, "if !key_data.is_empty() {\n            return None;", "if false {\n            return None;")],
            SDK_VERDICT,
            "keyData filled",
        ),
        (
            "4a the stored key replaced by the answer's",
            [(VERDICT, "x.key_code.strip_prefix(&[0])?.to_vec()", "key_data.clone()")],
            SDK_VERDICT,
            "the stored key's verdict",
        ),
    ],
    "5": [
        (
            "5 Q9's negative left without its change (the test can fail)",
            [("scaas-pqz-verifier/tests/anvil.rs", "        sig[100] ^= 1;\n", "        sig[100] ^= 0;\n")],
            ANVIL_Q9,
            "Q9: one signature byte changed",
        ),
    ],
    "4b": [
        (
            "4b the signature put back into the compare",
            [(NODE, "        o.remove(\"validUntil\");\n    }\n    Some(c)\n", "        o.remove(\"validUntil\");\n    }\n    Some(serde_json::json!([c, v[\"pqzVerdictSig\"][\"signature\"]]))\n")],
            RPC_NODE,
            "two signatures, verdict: no majority",
        ),
        (
            "4b validUntil put back into the compare",
            [(NODE, "        o.remove(\"validUntil\");\n", "        let _ = o.get(\"validUntil\");\n")],
            RPC_NODE,
            "two clocks, verdict: no majority",
        ),
        (
            "4b the content left out of the compare",
            [(NODE, "let mut c = v[\"pqzVerdict\"].clone();", "let mut c = Value::Null;")],
            RPC_NODE,
            "another epoch, verdict: a majority",
        ),
        (
            "4b the well-formedness check removed",
            [(NODE, "    if !well_formed(v) {\n", "    if false && !well_formed(v) {\n")],
            RPC_NODE,
            "no pqzVerdict, verdict: a majority",
        ),
        (
            "4b the check cut to validUntil alone",
            [(NODE, "    hex(\"token\", 40)\n", "    uint(\"validUntil\", 64) || hex(\"token\", 40)\n")],
            RPC_NODE,
            "only validUntil, verdict: a majority",
        ),
        (
            "4b the first answer of the group returned, not the median",
            [(NODE, "group.get(k / 2)", "group.first()")],
            RPC_NODE,
            # killed first by the two-clock case (an even group's upper median), else by the three-clock one
            "the median",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("VPS_TASK", "")
    if task not in TASKS:
        sys.exit(f"VPS_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-16-verifier-pq-sign")
