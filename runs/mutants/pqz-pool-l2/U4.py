# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task U4's mutants (plan 2026-12-05-pqz-anonymity-l2, Part U; fndsa-precompile FP-9 "The chain step is a sender",
"Reads", re-review R2-1), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope (`L`, `forge`,
`node`, ...). The Python cases run one named case of script/test_pq_verifiers.py; sd-address-drift runs UADeploy.t.sol's
comparison through forge --ffi. UNAUDITED tooling."""

PV = "smartcontracts/evm/script/pq_verifiers.py"
PG = "smartcontracts/evm/script/pq_probe_gas.py"
UD = "test/ua/UADeploy.t.sol"


def py(case):
    return f"cd smartcontracts/evm && python3 -I script/test_pq_verifiers.py {case}"


FAILED = '    failed = [KINDS[k["j"]][1] for k in r["kinds"] if k["sim"] == REVERT]\n'
READ = "    r = read(nodes, agree, chain_read(E.SENDER, env, only_ml, fl, k142))\n"
ROW = "    row = deploybook.row(chain_id, block0)\n    if row is not None:\n        return row\n"

MUTANTS = [
    (
        "sd-send-before-all-simulated",
        [
            (
                PV,
                FAILED,
                FAILED
                + '    for i, k in enumerate(r["kinds"]):\n'
                + '        if k["sim"] == REVERT:\n'
                + "            break\n"
                + '        send(nodes, key, r["chainId"], r["nonce"] + i, wrapper_init(k["j"], own(k["j"]), CAPS[k["j"]]), "early")\n',
            )
        ],
        py("revert_refused_zero_sends"),
        "revert_refused_zero_sends",
    ),
    (
        "sd-0142-first",
        [
            (
                PV,
                READ,
                "    if k142 is not None:\n"
                + '        n0 = F.qty(E.rpc("eth_getTransactionCount", [E.SENDER, "latest"]))\n'
                + '        send(nodes, key, F.qty(E.rpc("eth_chainId")), n0, k142, "PqzKeyVerifier first")\n'
                + READ,
            )
        ],
        py("revert_refused_zero_sends"),
        "revert_refused_zero_sends",
    ),
    (
        "sd-sends-when-off",
        [(PV, "c = candidate(p, j) if fl[0 if j < 3 else 1] else None", "c = candidate(p, j)")],
        py("no_send_when_code_present_before_activation_unlisted_or_off"),
        "no_send_when_code_present_before_activation_unlisted_or_off",
    ),
    (
        "sd-read-failure-as-probe",
        [
            (
                PV,
                '    if not isinstance(err, dict) or err.get("transport"):\n        return False\n',
                "    if not isinstance(err, dict):\n        return False\n",
            ),
            (
                PV,
                '    return err.get("code") == 3 or REVERT in str(err.get("message", "")).lower()\n',
                "    return True\n",
            ),
        ],
        py("read_failure_not_probe_failed"),
        "read_failure_not_probe_failed",
    ),
    (
        "sd-latest",
        [(PV, '        tag = {"blockHash": head["hash"]}\n', '        tag = "latest"\n')],
        py("failover_mid_read_restarts"),
        "failover_mid_read_restarts",
    ),
    (
        "sd-failover-partial",
        [
            (
                PV,
                "        for n in nodes:\n"
                + "            try:\n"
                + "                return one(n, body, None)\n"
                + "            except NodeFail:\n"
                + "                continue\n",
                "        def multi(method, params):\n"
                + "            for x in nodes:\n"
                + "                a = x(method, params)\n"
                + '                if isinstance(a, dict) and "result" in a:\n'
                + "                    return a\n"
                + "            return a\n"
                + "\n"
                + "        return one(multi, body, None)\n",
            )
        ],
        py("failover_mid_read_restarts"),
        "failover_mid_read_restarts",
    ),
    (
        "sd-address-drift",
        [(PG, "    0x0130: 11_000,  # mldsa44", "    0x0130: 11_001,  # mldsa44")],
        forge(UD, "test_sender_address_equals_deploybase", "ua") + " --ffi",
        "test_sender_address_equals_deploybase",
    ),
    (
        "sd-profile-on-mainnet",
        [(PV, "    if not is_test_chain(chain_id):\n        return None\n", "")],
        py("sender_runtime_profile_confined"),
        "sender_runtime_profile_confined",
    ),
    (
        "sd-profile-overrides-listed",
        [
            (PV, ROW, "    row = deploybook.row(chain_id, block0)\n"),
            (
                PV,
                "    except (KeyError, TypeError, ValueError):\n        pass\n    return None\n",
                "    except (KeyError, TypeError, ValueError):\n        pass\n    return row\n",
            ),
        ],
        py("sender_runtime_profile_confined"),
        "sender_runtime_profile_confined",
    ),
    (
        "sd-profile-any-genesis",
        [
            (
                PV,
                '            and deploybook.chain_uid(p["genesisHash"], chain_id) == deploybook.chain_uid(block0, chain_id)\n',
                "            and True\n",
            )
        ],
        py("sender_runtime_profile_confined"),
        "sender_runtime_profile_confined",
    ),
]
