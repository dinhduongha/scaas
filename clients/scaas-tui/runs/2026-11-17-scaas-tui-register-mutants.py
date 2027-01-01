# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The registration, review first (plan 2026-12-28 S3; CLI-TUI-0009's Change of 2026-12-13): signed before the whole review's
confirm; "nothing was signed" said after its signatures; a write stored meanwhile drawn as a quote of 0; the next write
quoted before the one before it landed; a stop after the signatures sent back to the form; every write sent under one
confirm (t7's "merge the two registration steps", whose anchor the new flow took away). Each must turn the named test red.
Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
R = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --test review "
AP = "clients/scaas-tui/src/app.rs"
RG = "clients/scaas-tui/src/app/registration.rs"
UI = "clients/scaas-tui/src/ui/review.rs"
RU = "clients/scaas-tui/src/runner.rs"
MUTANTS = [
    ("signed before the whole review's confirm",
     [(RG, "                self.put_review(rv);\n            }\n            d => self.dialog = d,\n",
       "                let id = rv.prepared.id.clone();\n                self.put_review(rv);\n"
       "                return vec![Cmd::RegisterSign { id }];\n            }\n            d => self.dialog = d,\n")],
     R + "registration_reviewed_then_signed"),
    ("nothing was signed, said after the signatures",
     [(UI, "        if g.carries() {\n", "        if false {\n")],
     R + "registration_third_outcome"),
    ("a write stored meanwhile drawn as a quote of 0",
     [(RU, "        None => Msg::RegistryStored { id, serial },\n",
       "        None => Msg::Quoted {\n            id,\n            serial,\n            r: Ok(scaas_sdk::op::SubmitQuote {\n"
       "                path: scaas_sdk::op::SubmitPath::Gateway, payer: None, gas_limit: 0, regular_gas: 0, gas: None, gas_from: None,\n"
       "                max_fee_per_gas: \"0\".into(), max_priority_fee_per_gas: \"0\".into(), max_cost: \"0\".into(),\n"
       "                fee_to_relayer: \"0\".into(), gateways: vec![], tx_nonce: 0, tx_type: 2,\n            }),\n        },\n")],
     R + "registration_stored_meanwhile"),
    ("the next write quoted before the one before it landed",
     [(RG, "sent.is_none().then(|| quote(&mut rv))", "Some(quote(&mut rv))")],
     R + "registration_reviewed_then_signed"),
    ("a stop after the signatures goes back to the form",
     [(AP, "Action::Back if self.registration_writes() =>", "Action::Back if false && self.registration_writes() =>")],
     R + "registration_third_outcome"),
    ("every write sent under one confirm",
     [(AP, "        self.writes += 1;\n        vec![c]\n    }\n",
       "        let more: Vec<Cmd> = self.review().map_or(vec![], |r| {\n"
       "            r.reg.iter().flat_map(|g| g.signed.iter().skip(1)).filter_map(|s| Some(Cmd::OpSubmit { id: s.id.clone(), quote: Box::new(r.quote.clone()?) })).collect()\n"
       "        });\n        self.writes += 1;\n        let mut v = vec![c];\n        v.extend(more);\n        v\n    }\n")],
     R + "registration_reviewed_then_signed"),
]

if __name__ == "__main__":
    L.main("register", MUTANTS)
