# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T6's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): the plan's seven and one
for the palette; each must turn the named test red. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
E = T + "--test endpoints "
R = T + "--test errors "
VE = "clients/scaas-tui/src/vm/endpoints.rs"
CF = "clients/scaas-tui/src/config.rs"
AP = "clients/scaas-tui/src/app.rs"
MUTANTS = [
    ("draw the URL",
     [(VE, "                    .then(|| host(&e.url))\n", "                    .then(|| Some(e.url.clone()))\n")],
     E + "no_full_url_drawn"),
    ("keep userinfo",
     [(VE, "    url::Url::parse(url).ok()?.host_str().map(str::to_owned)\n",
       "    let u = url::Url::parse(url).ok()?;\n    Some(format!(\"{}:{}@{}\", u.username(), u.password()?, u.host_str()?))\n")],
     E + "no_full_url_drawn"),
    ("accept a token in the overlay (unknown fields of a profile let through)",
     [(CF, "#[derive(Deserialize, Default)]\n#[serde(deny_unknown_fields)]\nstruct OverlayProfile {\n",
       "#[derive(Deserialize, Default)]\nstruct OverlayProfile {\n")],
     E + "overlay_adds_named_only"),
    ("weaken a policy",
     [(CF, "                return Err(Refused::new(\"PolicyWeakened\", \"endpoints.toml rpc_policy\"))\n",
       "                p.rpc_policy = Policy::Failover\n")],
     E + "overlay_adds_named_only"),
    ("put an added endpoint first without first",
     [(CF, "        if e.first {\n            front.push(c);\n", "        if true {\n            front.push(c);\n")],
     E + "overlay_appends_unless_first"),
    ("show detail by default",
     [(AP, "                        detail: detail.as_deref().map(crate::ui::text::inert_detail),\n"
           "                        open: false,\n",
       "                        detail: detail.as_deref().map(crate::ui::text::inert_detail),\n"
       "                        open: true,\n")],
     R + "node_detail_on_request"),
    ("show an invalid node code",
     [(AP, "                        code: crate::ui::text::node_code(&code),\n",
       "                        code: crate::ui::text::inert_name(&code),\n")],
     R + "node_detail_on_request"),
    ("a palette entry not on the screen's action list",
     [(AP, "        self.screen_actions()\n            .into_iter()\n            .filter(|a| *a != Action::Palette",
       "        self.screen_actions()\n            .into_iter()\n            .chain([Action::Send])\n"
       "            .filter(|a| *a != Action::Palette")],
     T + "--test render palette_runs_screen_actions"),
]

if __name__ == "__main__":
    L.main("t6", MUTANTS)
