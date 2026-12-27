#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The bundle's tests (plan docs/superpowers/plans/2026-12-16-node-verifier-docker.md, ARCH-POS-0045), by kind:
  python3 docker/test_bundle.py static    the files only (and `docker compose config`): builds nothing; CI runs it
  python3 docker/test_bundle.py image     the images docker/build.sh built (docker image inspect, docker run)
Each test names the property of the plan it checks (P1 ... P21). Standard library only. UNAUDITED."""

import importlib.util
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "docker"
NM = ROOT / "pqz-core/nethermind/Dockerfile"
RUSTC = "rustc 1.100.1 (20ddd0171 2026-11-25)"
UID = {"scaas-node": 10001, "scaas-pqz-verifier": 10002}
SETS = ("n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536")


def text(p):
    return Path(p).read_text()


def instructions(src):
    """A Dockerfile's instructions as (KEYWORD, rest), comments dropped and continuation lines joined."""
    out, cur = [], ""
    for line in src.splitlines():
        s = line.strip()
        if not cur and (not s or s.startswith("#")):
            continue
        if s.startswith("#"):
            continue
        cur += (" " if cur else "") + s.rstrip("\\").strip()
        if not s.endswith("\\"):
            kw, _, rest = cur.partition(" ")
            out.append((kw.upper(), rest.strip()))
            cur = ""
    return out


def args_of(src):
    """Every ARG's default value by name (the first one that has a default)."""
    vals = {}
    for kw, rest in instructions(src):
        if kw == "ARG" and "=" in rest:
            k, _, v = rest.partition("=")
            vals.setdefault(k.strip(), v.strip())
    return vals


def ignore_lines(p):
    return [x.strip() for x in text(p).splitlines() if x.strip() and not x.strip().startswith("#")]


def copied_sources(src):
    """The context paths a Dockerfile's COPY lines read (COPY --from=<stage> excluded)."""
    out = []
    for kw, rest in instructions(src):
        if kw != "COPY" or "--from=" in rest:
            continue
        words = [w for w in rest.split() if not w.startswith("--")]
        out += words[:-1]
    return out


DENY_ROWS = ("**/target", "**/runs", "**/.env", "**/.env.*", "**/*.secret", "**/node_modules")


def vendor_core():
    """scripts/vendor.sh's core group: the directories of its PINS rows `core|<directory>|...`."""
    pins = re.search(r"^PINS='\n(.*?)^'", text(ROOT / "scripts/vendor.sh"), re.MULTILINE | re.DOTALL).group(1)
    return {r.split("|")[1] for r in pins.splitlines() if r.startswith("core|")}


def stage_lines(src, stage, keyword):
    """The `keyword` lines of one stage (FROM ... AS <stage> up to the next FROM)."""
    out, cur = [], None
    for kw, rest in instructions(src):
        if kw == "FROM":
            w = rest.split()
            cur = w[2] if len(w) == 3 and w[1].upper() == "AS" else None
        elif kw == keyword and cur == stage:
            out.append(rest)
    return out


def ffi_cargo_line(runs):
    """The `cargo build ...` command of pqz-core/ffi's library (up to the next `&&`)."""
    for r in runs:
        m = re.search(r"cd pqz-core/ffi && (cargo build[^&]*)", r)
        if m:
            return " ".join(m.group(1).split())
    return None


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=False, capture_output=True, text=True, **kw)


def dockerfile(name):
    return text(D / name / "Dockerfile")


class Common:
    """Shared static checks of one image's Dockerfile and ignore file (P3, P5, P8); `NAME` set by each subclass."""

    NAME = ""

    def df(self):
        return dockerfile(self.NAME)

    def test_p8_frontend_by_digest(self):
        first = self.df().splitlines()[0]
        self.assertRegex(
            first, r"^# syntax=docker/dockerfile:[0-9.]+@sha256:[0-9a-f]{64}$", "P8: the frontend by digest"
        )

    def test_p8_every_from_by_digest(self):
        src = self.df()
        a, stages = args_of(src), set()
        for kw, rest in instructions(src):
            if kw != "FROM":
                continue
            words = rest.split()
            img = words[0]
            m = re.fullmatch(r"\$\{(\w+)\}", img)
            if m:
                img = a.get(m.group(1), "")
            if img not in stages and img != "scratch":
                self.assertRegex(img, r"@sha256:[0-9a-f]{64}$", f"P8: FROM {words[0]} is not pinned by digest")
            if len(words) == 3 and words[1].upper() == "AS":
                stages.add(words[2])

    def test_p8_rust_digest_is_the_nethermind_images(self):
        self.assertEqual(args_of(self.df()).get("RUST"), args_of(text(NM))["RUST"], "P8: the Rust image digest")

    def test_p8_runtime_base_has_a_review_date(self):
        # review A-8: the runtime base is one digest in both images, with the date to review it by written beside it
        src = self.df()
        self.assertEqual(args_of(src).get("BASE"), args_of(dockerfile("scaas-node"))["BASE"], "A-8: one runtime base")
        head = src.split("\nARG BASE=", 1)[0].rsplit("\nARG ", 1)[-1]
        self.assertRegex(head, r"Review by\s+(#\s*)?\d{4}-\d{2}-\d{2}", "A-8: the runtime base's review date")

    def _runs(self):
        return [rest for kw, rest in instructions(self.df()) if kw == "RUN"]

    def _first(self, pred):
        return next((i for i, r in enumerate(self._runs()) if pred(r)), None)

    def test_p8_compiler_and_vendor_checked_before_cargo(self):
        src = self.df()
        env = " ".join(rest for kw, rest in instructions(src) if kw == "ENV")
        self.assertIn("RUSTUP_AUTO_INSTALL=0", env, "P8: rustup never downloads a toolchain")
        tc = re.search(r'^channel = "([^"]+)"', text(ROOT / "rust-toolchain.toml"), re.MULTILINE).group(1)
        self.assertIn(f"RUSTUP_TOOLCHAIN={tc}", env, "P8: the root rust-toolchain.toml's channel")
        cargo = self._first(lambda r: re.search(r"\bcargo (build|fetch|install)\b", r))
        self.assertIsNotNone(cargo, "a cargo build")
        rc = self._first(lambda r: "rustc --version" in r and RUSTC in r and "rust-toolchain.toml" in r)
        self.assertIsNotNone(rc, "P8: the compiler line compared with the root rust-toolchain.toml's")
        vc = self._first(lambda r: re.search(r"scripts/vendor\.sh check core\b", r))
        self.assertIsNotNone(vc, "P8: the vendor core group checked in the stage")
        self.assertLess(rc, cargo, "P8: the compiler check before cargo")
        self.assertLess(vc, cargo, "P8: the vendor check before cargo")

    def test_p8_p14_cargo_locked_two_jobs(self):
        builds = [r for r in self._runs() if re.search(r"\bcargo build\b", r)]
        self.assertTrue(builds)
        for r in builds:
            for c in re.findall(r"cargo build[^&;|]*", r):
                self.assertIn("--locked", c, "P8: cargo --locked")
                self.assertRegex(c, r"(^|\s)-j 2(\s|$)", "P14: at most two build jobs")

    def test_p5_fixed_numeric_user(self):
        users = [rest for kw, rest in instructions(self.df()) if kw == "USER"]
        self.assertTrue(users, "P5: a USER")
        self.assertEqual(users[-1], f"{UID[self.NAME]}:{UID[self.NAME]}", "P5: the fixed numeric non-zero uid")

    def test_p3_ignore_is_an_allowlist(self):
        ig = ignore_lines(D / self.NAME / "Dockerfile.dockerignore")
        self.assertEqual(ig[0], "*", "P3: the ignore file starts from *")
        admitted = [x[1:] for x in ig if x.startswith("!")]
        copies = copied_sources(self.df())
        for a in admitted:
            self.assertTrue(
                any(a == c or a.startswith(c.rstrip("/") + "/") for c in copies), f"P3: {a} re-admitted, never copied"
            )
        for c in copies:
            self.assertTrue(any(a == c or a.startswith(c.rstrip("/") + "/") for a in admitted), f"P3: {c} not admitted")
        for a in admitted:
            for bad in (".git", ".env", "scratchpad", "runs", "target"):
                self.assertFalse(
                    a == bad or a.startswith((bad + "/", ".env")) or f"/{bad}" in a, f"P3: {a} admits {bad}"
                )

    def test_p8_vendor_rows_are_vendor_sh_core_group(self):
        """The vendor packages the Dockerfile copies and its ignore file admits are scripts/vendor.sh's core rows, read
        from its PINS (review A-1: a package added to the group stops `check core` in the stage)."""
        core = vendor_core()
        self.assertTrue(core, "scripts/vendor.sh's core rows")
        copied = {c.split("/", 1)[1] for c in copied_sources(self.df()) if c.startswith("vendor/")}
        self.assertEqual(copied, core, "P8: the vendor packages copied = vendor.sh's core group")
        ig = ignore_lines(D / self.NAME / "Dockerfile.dockerignore")
        admitted = {x[len("!vendor/") :] for x in ig if x.startswith("!vendor/")}
        self.assertEqual(admitted, core, "P8: the vendor packages admitted = vendor.sh's core group")

    def test_p3_deny_rows_after_every_admitted_row(self):
        """Review A-3 / E-3: the rows that keep an operator's .env, a *.secret, run records and build output out of an
        admitted directory exist, after the last `!` row (a later `!` row would re-admit what they deny)."""
        ig = ignore_lines(D / self.NAME / "Dockerfile.dockerignore")
        last = max(i for i, x in enumerate(ig) if x.startswith("!"))
        for row in DENY_ROWS:
            self.assertIn(row, ig, f"P3: the deny row {row}")
            self.assertGreater(ig.index(row), last, f"P3: the deny row {row} after the last admitted row")

    def test_p15_no_push_in_the_scripts(self):
        for p in [D / "build.sh", D / self.NAME / "Dockerfile"]:
            self.assertNotRegex(text(p), r"docker (image )?push|buildx [^\n]*--push", f"P15: {p.name} pushes")


class NodeStatic(Common, unittest.TestCase):
    NAME = "scaas-node"


class VerifierStatic(Common, unittest.TestCase):
    NAME = "scaas-pqz-verifier"

    def _cargo(self, crate):
        runs = self._runs()
        return next((i for i, r in enumerate(runs) if f"cd {crate} && cargo build" in r), None), runs

    def test_p9_unknown_set_refused_before_any_compile(self):
        runs = self._runs()
        self.assertRegex(
            runs[0], r'case "\$\{PQZ_SET\}" in n2048-kmax1024 \| n2304-kmax4096 \| n2560-kmax16384 \| n2816-kmax65536\)'
        )
        self.assertIn("exit 1", runs[0], "P9: an unknown set fails")
        self.assertNotIn("PQZ_SET=", "".join(r for k, r in instructions(self.df()) if k == "ARG"), "P9: no default set")

    def test_p9_library_of_the_set_checked_before_the_service(self):
        lib, runs = self._cargo("pqz-core/ffi")
        svc, _ = self._cargo("scaas-pqz-verifier")
        self.assertIsNotNone(lib, "the library built in the Dockerfile")
        self.assertIn("--no-default-features --features pqzl-rust,set-${PQZ_SET}", runs[lib], "P9: the set's library")
        self.assertIn("--no-default-features --features set-${PQZ_SET}", runs[svc], "P9: the service at the set")
        chk = next((i for i, r in enumerate(runs) if "sha256sum -c" in r and "FFI_SHA256" in r), None)
        self.assertIsNotNone(chk, "P9: the Dockerfile compares the library with FFI_SHA256")
        self.assertTrue(lib < chk < svc, "P9: the library checked after its build and before the service's")
        st = next((i for i, r in enumerate(runs) if "selftest.json" in r and "SELFTEST" in r), None)
        self.assertTrue(st is not None and st < svc, "P9: the self-test label is the hash the binary embeds")

    def test_p9_library_is_the_nethermind_images(self):
        """Owner ruling 2026-12-17 (review A-1 / D-1 / F-2): the lib stage builds the library with the Nethermind image's own
        cargo line and from its inputs, read from pqz-core/nethermind/Dockerfile (not copied), and the service enables
        that line's features of pqz-ffi: the test compares build inputs and features. The library checked against
        SelfTest.cs is a sibling build under pqz-ffi's lock; the service resolves the same sources under its own lock, so
        the check covers sources and toolchain, not the binary's dependency graph (owner ruling 9; the binary's hash D5)."""
        nm = text(NM)
        want = ffi_cargo_line(stage_lines(nm, "ffi", "RUN"))
        self.assertTrue(want, "the Nethermind ffi stage's cargo line")
        self.assertEqual(ffi_cargo_line(self._runs()), want, "P9: the lib stage's cargo line = the Nethermind image's")
        # the inputs of the Nethermind image's library: its rust stage's copies from the context
        ins = [[x for x in r.split() if not x.startswith("--")][0].lstrip("/") for r in stage_lines(nm, "rust", "COPY")]
        self.assertIn("pqz-core/fndsa-multi", ins, "the Nethermind rust stage's inputs")
        copies = copied_sources(self.df())
        for i in ins:
            if i != "vendor":  # the packages, by test_p8_vendor_rows_are_vendor_sh_core_group
                self.assertIn(i, copies, f"P9: the Nethermind library's input {i} not in the lib stage")
        feats = set(re.search(r"--features (\S+)", want).group(1).split(",")) - {"set-${PQZ_SET}"}
        dep = re.search(
            r"^pqz-ffi = \{[^\n]*features = \[([^\]]*)\]", text(ROOT / "scaas-pqz-verifier/Cargo.toml"), re.M
        )
        self.assertTrue(dep, "scaas-pqz-verifier's pqz-ffi dependency")
        self.assertEqual(
            set(re.findall(r'"([^"]+)"', dep.group(1))),
            feats,
            "P9: the service links pqz-ffi with the library's features",
        )

    def test_p9_build_argument_is_the_pin(self):
        """Review A-5: the lib stage compares FFI_SHA256 with the set's row of SelfTest.cs (copied into the stage), so a
        direct `docker build --build-arg FFI_SHA256=<another hash>` fails too, not only build.sh's compare."""
        self.assertIn("pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs", copied_sources(self.df()), "A-5: SelfTest.cs")
        runs = stage_lines(self.df(), "lib", "RUN")
        self.assertTrue(
            any("SelfTest.cs" in r and "ExpectedLibrarySha256" in r and '"${FFI_SHA256}"' in r for r in runs),
            "P9: the lib stage compares FFI_SHA256 with SelfTest.cs's ExpectedLibrarySha256",
        )

    def test_p9_service_copied_after_the_library_check(self):
        """Review A-6: an edit of the service's crates reruns neither the library build nor its check."""
        ins = instructions(self.df())
        chk = next(i for i, (k, r) in enumerate(ins) if k == "RUN" and "sha256sum -c" in r)
        for c in ("scaas-pqz-verifier", "clients/ua-rs", "clients/scaas-rpc", "clients/scaas-ct"):
            at = next(i for i, (k, r) in enumerate(ins) if k == "COPY" and r.split()[0] == c)
            self.assertGreater(at, chk, f"A-6: {c} copied before the library check")

    def test_p9_labels_from_the_build_arguments(self):
        lab = " ".join(r for k, r in instructions(self.df()) if k == "LABEL")
        for k, v in (
            ("scaas.pqz.set", "PQZ_SET"),
            ("scaas.pqz.ffi.sha256", "FFI_SHA256"),
            ("scaas.pqz.selftest", "SELFTEST"),
        ):
            self.assertIn(f'{k}="${{{v}}}"', lab, f"P9: label {k}")

    def test_p9_script_reads_the_one_pin_and_compares(self):
        src = text(D / "build.sh")
        self.assertTrue("SELFTEST_CS=pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs" in src)
        self.assertTrue('ExpectedLibrarySha256 = "\\([0-9a-f]\\{64\\}\\)"' in src, "P9: the pin read from SelfTest.cs")
        self.assertTrue("--target ffi-export" in src, "P9: the Nethermind image's own library target")
        self.assertTrue('[ "$GOT" = "$EXP" ] || fail' in src, "P9: the script's own compare")
        self.assertRegex(src, r"PQZ_SET:\?", "P9: no default set in the script")


# split so that this file matches neither this pattern nor CI's temp-path grep nor `docs_check.py paths`
T, H = "/t" + "mp/", "/ho" + "me/"
OTHER = ("/Us" + "ers/", "/ro" + "ot/", "/var/fol" + "ders/", "/m" + "nt/")
MACHINE_PATH = re.compile(r"(?<![\w.$])(" + "|".join((T, H, *OTHER)) + r"|[A-Z]:\\\\)")
# P2: the only values docker/env.example may assign (names of profiles and sets, ports, file paths are written by the
# operator; every secret's value stays empty)
ENV_VALUE = re.compile(r"^$|^(node|verifier|node,verifier)$|^n\d{4}-kmax\d+$|^\d{1,5}$")


def env_assignments(src):
    return [ln.split("=", 1) for ln in src.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def tracked_docker_files():
    p = sh("git", "ls-files", "-co", "--exclude-standard", "docker", cwd=ROOT)
    return [ROOT / f for f in p.stdout.split()]


class SecretStatic(unittest.TestCase):
    """P2: no secret, machine path or temp path in a committed file under docker/."""

    def test_p2_no_machine_or_temp_path(self):
        files = tracked_docker_files()
        self.assertTrue(files)
        for f in files:
            m = MACHINE_PATH.search(text(f))
            self.assertIsNone(m, f"P2: {f.relative_to(ROOT)} holds a machine or temp path {m and m.group(0)!r}")

    def test_p2_env_example_names_only(self):
        p = D / "env.example"
        self.assertTrue(p.exists(), "docker/env.example (F9: not .env.example, which .gitignore holds)")
        rows = env_assignments(text(p))
        self.assertTrue(rows)
        for k, v in rows:
            self.assertRegex(k.strip(), r"^[A-Z][A-Z0-9_]*$", f"P2: {k}")
            self.assertRegex(v.strip(), ENV_VALUE, f"P2: {k} has a value off the fixed list")

    def test_p2_node_secret_variables_left_unset(self):
        """Review B-6: a docker/.env copied from the example leaves the node's three secret variables unset (the node
        then stops naming the variable), never set but empty (an empty value the node would use)."""
        src = text(D / "env.example")
        keys = {k.strip() for k, _ in env_assignments(src)}
        for var in ("SCAAS_GATEWAY_SECRET", "SCAAS_KEYSTORE_PASSPHRASE", "SCAAS_RELAY_API_KEY"):
            self.assertIn(f"# {var}=", src, f"B-6: env.example names {var}")
            self.assertNotIn(var, keys, f"B-6: env.example sets {var}")

    def test_p2_the_env_checks_own_controls(self):
        """The two checks above, on fixtures: each must refuse its bad row (a negative that can fail)."""
        self.assertIsNotNone(MACHINE_PATH.search("keystore = " + H + "someone/k.json"))
        self.assertIsNotNone(MACHINE_PATH.search("T=" + T + "x"))
        self.assertIsNone(MACHINE_PATH.search("file: ${X:-/dev/null} /run/secrets/a /etc/scaas-node/node.toml"))
        self.assertIsNone(ENV_VALUE.match("hunter2-secret"))
        for ok in ("", "node", "node,verifier", "n2304-kmax4096", "8547"):
            self.assertIsNotNone(ENV_VALUE.match(ok), ok)


COMPOSE = D / "docker-compose.yml"
SEED = D / "docker-compose.seed.yml"
FEE = D / "docker-compose.fee.yml"
SERVICES = {"node": "scaas-node", "verifier": "scaas-pqz-verifier"}


def compose_config(*profiles, env=None, extra=()):
    """`docker compose config --format json` of the bundle for these profiles (and the override files `extra`), with an
    empty env file (an operator's docker/.env is never read here) and no COMPOSE_* variable of the caller."""
    import tempfile

    e = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "SCAAS_", "PQZ_SET"))}
    e.update(env or {})
    with tempfile.NamedTemporaryFile("w", suffix=".env") as f:
        args = ["docker", "compose", "-f", str(COMPOSE)]
        for x in extra:
            args += ["-f", str(x)]
        args += ["--env-file", f.name]
        for p in profiles:
            args += ["--profile", p]
        p = sh(*args, "config", "--format", "json", env=e)
    if p.returncode:
        raise AssertionError(p.stderr[-800:])
    return json.loads(p.stdout)


CHOICES = ((), ("node",), ("verifier",), ("node", "verifier"))


class ComposeStatic(unittest.TestCase):
    """The compose file, evaluated for each of the three profile choices and for none (P2, P4 ... P7, P11 ... P13, P15
    ... P17, P20, P21)."""

    @classmethod
    def setUpClass(cls):
        # both profiles first: the other choices may not evaluate (compose refuses a depends_on on a service of a
        # profile that is off), which test_p16_each_choice_evaluates reports, so the rows below still run on `both`
        cls.cfg, cls.err = {}, {}
        for c in CHOICES:
            try:
                cls.cfg[c] = compose_config(*c)
            except AssertionError as e:
                cls.err[c] = str(e)
        cls.both = cls.cfg[("node", "verifier")]["services"]
        cls.raw = text(COMPOSE)

    def test_p16_each_choice_evaluates(self):
        self.assertEqual(self.err, {}, "P16: every profile choice evaluates on its own (a service needs the other?)")

    def test_p16_two_services_each_its_profile_none_without_one(self):
        self.assertEqual(self.err, {}, "P16: every profile choice evaluates")
        self.assertEqual(self.cfg[()].get("services", {}), {}, "P16: with no profile nothing starts")
        self.assertEqual(set(self.both), set(SERVICES.values()), "P16: exactly the two services")
        for prof, name in SERVICES.items():
            self.assertEqual(set(self.cfg[(prof,)]["services"]), {name}, f"P16: --profile {prof} starts {name} only")
            self.assertEqual(self.both[name].get("profiles"), [prof], f"P16: {name}'s own profile")

    def test_p16_neither_needs_the_other(self):
        n, v = self.both["scaas-node"], self.both["scaas-pqz-verifier"]
        for a in (n, v):
            self.assertNotIn("depends_on", a, "P16: no depends_on")
            self.assertEqual(list(a.get("networks", {})), ["bundle"], "P16: one bundle network")
        # /dev/null: an unset path variable's mount (empty, refused by the service), not a shared file
        vol = lambda s: {x.get("source") for x in s.get("volumes", [])} - {"/dev/null"}
        sec = lambda s: {x["source"] for x in s.get("secrets", [])}
        self.assertFalse(vol(n) & vol(v), "P4/P16: no volume shared")
        self.assertFalse(sec(n) & sec(v), "P4/P16: no secret shared")

    def test_p4_p21_verdict_key_reaches_the_verifier_only(self):
        n, v = self.both["scaas-node"], self.both["scaas-pqz-verifier"]
        vs = {x["source"] for x in v.get("secrets", [])}
        self.assertEqual(vs, {"verifier_keystore", "verifier_password"}, "P4: the verifier's two secret files")
        self.assertEqual({x["source"] for x in n.get("secrets", [])}, {"node_lane_keystore"}, "P4: the node's only")
        self.assertFalse(set(n.get("environment") or {}) & set(v.get("environment") or {}), "P4: no variable shared")
        env = v.get("environment") or {}
        self.assertEqual(
            set(env), {"SCAAS_PQZ_VERIFIER_PASSWORD_FILE"}, "P21: the verifier gets its secret files' paths only"
        )
        self.assertEqual(
            env["SCAAS_PQZ_VERIFIER_PASSWORD_FILE"], "/run/secrets/verifier_password", "P19: the file form"
        )
        for k in n.get("environment") or {}:
            self.assertFalse(k.startswith("SCAAS_PQZ_VERIFIER"), f"P4: the node gets {k}")
        files = {k: x["file"] for k, x in self.cfg[("node", "verifier")]["secrets"].items()}
        self.assertEqual(set(files), {"node_lane_keystore", "verifier_keystore", "verifier_password"})

    def test_p2_secrets_from_files_or_variables_by_name(self):
        n = self.both["scaas-node"]
        for k, v in (n.get("environment") or {}).items():
            self.assertIsNone(v, f"P2: {k} passed by name, never a literal or a ${{…}} turning unset into empty")
        for k, x in self.cfg[("node", "verifier")]["secrets"].items():
            self.assertEqual(set(x) - {"name"}, {"file"}, f"P2: secret {k} from a file only")
        lit = r"(?im)^[ \t]*-?[ \t]*\w*(SECRET|PASSPHRASE|PASSWORD|API_KEY|MNEMONIC)\w*[ \t]*[:=][ \t]*(?!/run/secrets/)\S"
        self.assertIsNone(re.search(lit, self.raw), "P2: a literal secret value in the compose file")
        self.assertIsNone(re.search(r"\$\{SCAAS_(GATEWAY_SECRET|KEYSTORE_PASSPHRASE|RELAY_API_KEY)", self.raw), "P2")

    def test_p5_hardened(self):
        for name, a in self.both.items():
            self.assertNotIn("user", a, f"P5: {name} runs as its image's uid (no override)")
            self.assertTrue(a.get("read_only"), f"P5: {name} read-only root")
            self.assertEqual(a.get("cap_drop"), ["ALL"], f"P5: {name} drops every capability")
            self.assertIn("no-new-privileges:true", a.get("security_opt", []), f"P5: {name} no-new-privileges")
        for name, store in (("scaas-node", "/var/lib/scaas"), ("scaas-pqz-verifier", "/var/lib/scaas-pqz-verifier")):
            vols = [x for x in self.both[name].get("volumes", []) if not x.get("read_only")]
            self.assertEqual(
                [(x["type"], x["target"]) for x in vols], [("volume", store)], f"P5: {name}: only its store rw"
            )

    def test_p6_limits_restart_logs(self):
        for name, a in self.both.items():
            self.assertTrue(int(a.get("mem_limit") or 0) > 0, f"P6: {name} memory limit")
            self.assertTrue(float(a.get("cpus") or 0) > 0, f"P6: {name} CPU limit")
            self.assertRegex(a.get("restart", ""), r"^on-failure:[1-9]\d?$", f"P6: {name} restart bounded")
            lg = a.get("logging", {})
            self.assertEqual(lg.get("driver"), "json-file", f"P6: {name} log driver")
            self.assertRegex(lg.get("options", {}).get("max-size", ""), r"^\d+m$", f"P6: {name} size-bounded log")
            self.assertTrue(lg.get("options", {}).get("max-file"), f"P6: {name} log files bounded")

    def test_p7_own_health_checks(self):
        # review B-2 / D-5: the listener others use is probed on the container's own address ($HOSTNAME, which
        # `compose config` prints escaped as $$HOSTNAME; the container's test reads $HOSTNAME), so a service whose
        # configuration binds loopback never turns healthy; the node's admin listener stays on its loopback
        want = {
            "scaas-node": ("/dev/tcp/127.0.0.1/9108", "/healthz", " 200 ", "/dev/tcp/$$HOSTNAME/8547"),
            "scaas-pqz-verifier": ("/dev/tcp/$$HOSTNAME/8547",),
        }
        for name, a in self.both.items():
            hc = a.get("healthcheck", {})
            t = " ".join(hc.get("test", []))
            self.assertFalse(hc.get("disable"), f"P7: {name} health check on")
            for w in want[name]:
                self.assertIn(w, t, f"P7: {name}'s health check probes {w}")
            self.assertNotRegex(t, r"(\|\||;)\s*(true|exit 0)|^CMD(-SHELL)? (true|exit 0)", f"P7: {name} always passes")
        self.assertNotIn("127.0.0.1/8547", " ".join(self.both["scaas-pqz-verifier"]["healthcheck"]["test"]), "B-2")

    def test_p6_init_reaps_and_forwards_signals(self):
        """Review B-5: each binary runs under Docker's init, so `stop` delivers SIGTERM (PID 1 of a namespace ignores a
        signal it has no handler for) instead of waiting the grace period and killing."""
        for name, a in self.both.items():
            self.assertIs(a.get("init"), True, f"B-5: {name} under init")

    def test_p6_cpus_from_variables(self):
        """Review B-8: the CPU limit of each service is a variable with a default (a one-CPU host refuses cpus: 2)."""
        for var, name in (("SCAAS_NODE_CPUS", "scaas-node"), ("SCAAS_PQZ_VERIFIER_CPUS", "scaas-pqz-verifier")):
            self.assertIn("${" + var + ":-", self.raw, f"B-8: {name}'s cpus from {var}")
            got = compose_config("node", "verifier", env={var: "1"})["services"][name]
            self.assertEqual(float(got["cpus"]), 1.0, f"B-8: {var}=1")
            self.assertIn(var + "=", text(D / "env.example"), f"B-8: env.example names {var}")

    def test_p7_binds_never_create_a_host_path(self):
        """Review B-7: a mistyped host path is an error of `up`, never an empty directory created and mounted; the fee
        override's bind too (review R1 D-10 moved it there)."""
        fee = compose_config("node", "verifier", env={"SCAAS_NODE_FEE_PATH": "/dev/null"}, extra=(FEE,))["services"]
        self.assertIn("/etc/scaas-node/node.fee.toml", [v["target"] for v in fee["scaas-node"]["volumes"]])
        for name, a in [*self.both.items(), *fee.items()]:
            for v in a.get("volumes", []):
                if v["type"] == "bind":
                    self.assertIs(v.get("bind", {}).get("create_host_path"), False, f"B-7: {name} {v['target']}")
                    self.assertTrue(v.get("read_only"), f"{name} {v['target']} read-only")

    def test_p4_fee_file_beside_the_nodes_configuration(self):
        """Review D-3 / R1 D-10: node.toml's `fee_file` is read beside it (relative to its directory). The fee file is
        opt-in, by docker/docker-compose.fee.yml: the bundle alone mounts nothing there, so a node.toml naming fee_file
        without the override stops at FEE_FILE_MISSING (never an empty /dev/null read as no fee table); with it, the file
        at /etc/scaas-node/node.fee.toml, read-only, the node only, from SCAAS_NODE_FEE_PATH, which must be set."""
        t = "/etc/scaas-node/node.fee.toml"
        for c, cfg in self.cfg.items():
            for name, a in cfg.get("services", {}).items():
                self.assertFalse(
                    [x for x in a.get("volumes", []) if x["target"] == t], f"D-10: {name} {c}: no fee mount"
                )
        self.assertNotIn("SCAAS_NODE_FEE_PATH", self.raw, "D-10: the bundle names no fee file")
        cfg = compose_config("node", "verifier", env={"SCAAS_NODE_FEE_PATH": "/dev/null"}, extra=(FEE,))
        n, v = cfg["services"]["scaas-node"], cfg["services"]["scaas-pqz-verifier"]
        fee = [x for x in n.get("volumes", []) if x["target"] == t]
        self.assertEqual(len(fee), 1, "D-3: the node's fee file mounted beside node.toml")
        self.assertTrue(fee[0].get("read_only"), "D-3: read-only")
        self.assertFalse([x for x in v.get("volumes", []) if "scaas-node" in x["target"]], "D-3: the node's only")
        with self.assertRaises(AssertionError, msg="D-10: the override with SCAAS_NODE_FEE_PATH unset evaluates"):
            compose_config("node", extra=(FEE,))
        self.assertIn("SCAAS_NODE_FEE_PATH=", text(D / "env.example"), "D-3: env.example names it")

    def test_p4_p21_seed_file_override(self):
        """Review D-2 / F-3: docker/docker-compose.seed.yml gives the verifier the seed-file source (VS-0014 (b)) in place
        of the keystore and its password: one secret of the verifier only, its one variable the file's path."""
        cfg = compose_config("node", "verifier", extra=(SEED,))
        n, v = cfg["services"]["scaas-node"], cfg["services"]["scaas-pqz-verifier"]
        self.assertEqual({x["source"] for x in v.get("secrets", [])}, {"verifier_seed"}, "D-2: the seed file only")
        self.assertEqual(
            v.get("environment"),
            {"SCAAS_PQZ_VERIFIER_MNEMONIC_FILE": "/run/secrets/verifier_seed"},
            "D-2, P21: the verifier's one variable is the seed file's path",
        )
        self.assertEqual({x["source"] for x in n.get("secrets", [])}, {"node_lane_keystore"}, "P4: the node's only")
        self.assertIn(
            "${SCAAS_PQZ_VERIFIER_SEED_PATH:-/dev/null}", text(SEED), "D-2: from SCAAS_PQZ_VERIFIER_SEED_PATH"
        )
        self.assertIn("SCAAS_PQZ_VERIFIER_SEED_PATH=", text(D / "env.example"), "D-2: env.example names it")

    def test_p11_lists_no_single_url_no_endpoint(self):
        for f in tracked_docker_files():
            if f.suffix in (".yml", ".example") or f.name == "env.example":
                t = text(f)
                self.assertNotRegex(t, r"\b\w*(RPC|_URL|ENDPOINT)\w*\s*[=:]", f"P11: a single-URL variable in {f.name}")
                self.assertNotRegex(t, r"https?://", f"P11: a default endpoint in {f.name}")

    def test_p12_only_the_two_binaries_no_log_raise(self):
        for name, a in self.both.items():
            self.assertIsNone(a.get("entrypoint"), f"P12: {name} runs its image's binary")
            self.assertFalse([k for k in (a.get("environment") or {}) if k.startswith("RUST_LOG")], f"P12: {name}")
        for f in tracked_docker_files():
            if f.name != "test_bundle.py":
                self.assertNotRegex(
                    text(f), r"RUST_LOG\s*[=:]\s*\S*(debug|trace)", f"P12: {f.name} raises the log level"
                )

    def test_p13_no_consumer_name(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import docs_check

        for f in tracked_docker_files():
            for n, line in enumerate(text(f).splitlines(), 1):
                m = docs_check.CONSUMER_NAME.search(docs_check.CONSUMER_WIRE.sub("", line))
                self.assertIsNone(m, f"P13: {f.relative_to(ROOT)}:{n} names a consumer of the node")

    def test_p15_local_images_never_built_or_pulled_here(self):
        tags = {"scaas-node": "scaas/scaas-node:local", "scaas-pqz-verifier": "scaas/scaas-pqz-verifier:n2304-kmax4096"}
        for name, a in self.both.items():
            self.assertNotIn("build", a, f"P15: {name} never built by up")
            self.assertEqual(a.get("pull_policy"), "never", f"P15: {name} never pulled")
            self.assertEqual(a.get("image"), tags[name], f"P15: {name} is docker/build.sh's tag")
        v = compose_config("verifier", env={"PQZ_SET": "n2560-kmax16384"})["services"]["scaas-pqz-verifier"]
        self.assertEqual(v["image"], "scaas/scaas-pqz-verifier:n2560-kmax16384", "PQZ_SET chooses the verifier's tag")

    def test_p17_loopback_ports(self):
        for name, a in self.both.items():
            self.assertTrue(a.get("ports"), f"P17: {name} publishes its listener")
            for p in a["ports"]:
                self.assertEqual(p.get("host_ip"), "127.0.0.1", f"P17: {name} port {p} on loopback only")

    def test_p21_no_weakening_setting_in_a_sample(self):
        bad = re.compile(r"allow_non_post_quantum_key|allow_seed_in_variable|\bSCAAS_PQZ_VERIFIER_MNEMONIC\b(?!_)")
        for f in tracked_docker_files():
            if f.name != "test_bundle.py" and "runs" not in f.parts:
                self.assertIsNone(bad.search(text(f)), f"P21: {f.relative_to(ROOT)} names a weakening setting")


class BuildStatic(unittest.TestCase):
    """P14: docker/build.sh caps every build, one at a time, never inside scripts/capped or timeout."""

    def test_p14_every_build_capped(self):
        src = text(D / "build.sh")
        builds = [
            x
            for x in src.splitlines()
            if re.search(r"\bdocker (buildx )?build\b", x) and not re.match(r"\s*(#|say |fail |echo )", x)
        ]
        self.assertTrue(builds, "a docker build")
        for b in builds:
            m = re.search(r"--resource memory=(\d+)g\b", b) or re.search(r"--resource memory=\$\{?MEM", b)
            self.assertTrue(m, f"P14: no memory cap on: {b.strip()}")
        mem = re.search(r"^MEM=(\d+)g$", src, re.MULTILINE)
        self.assertTrue(mem and int(mem.group(1)) <= 3, "P14: the cap at most 3g (scripts/capped's)")

    def test_p14_refuses_capped_and_timeout_one_at_a_time(self):
        src = text(D / "build.sh")
        self.assertIn("CAPPED_SCOPE", src, "P14: refuses inside scripts/capped")
        self.assertRegex(src, r"comm.*timeout|timeout.*comm", "P14: refuses inside timeout")
        self.assertRegex(src, r"\bflock\b", "P14: one build at a time")

    def test_p9_dirty_mark_covers_every_admitted_path(self):
        """Review A-2 / E-1: the commit label turns `-dirty` for a change under any path the image's context admits, here
        an untracked file under smartcontracts/vectors/pqz/ (a verifier input outside docker/, the crates, clients/ and
        pqz-core/), and stays clean for a run record; the control first: a clean tree gives the commit's own. In a
        throwaway repository holding build.sh and the ignore files, so a dirty work tree never skips it."""
        import shutil
        import tempfile

        tmp = Path(tempfile.mkdtemp(prefix="db-label-"))
        try:
            for f in ("build.sh", "scaas-node/Dockerfile.dockerignore", "scaas-pqz-verifier/Dockerfile.dockerignore"):
                (tmp / "docker" / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(D / f, tmp / "docker" / f)
            # the verifier's library build reads these two from the work tree, outside its context (review R1 A-2)
            nm = ("pqz-core/nethermind/Dockerfile", "pqz-core/nethermind/Dockerfile.dockerignore")
            for f in nm:
                (tmp / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / f, tmp / f)
            g = ("git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false")
            for c in (("init", "-q"), ("add", "-A"), ("commit", "-q", "-m", "t")):
                self.assertEqual(sh(*g, *c, cwd=tmp).returncode, 0, c)
            head = sh("git", "rev-parse", "HEAD", cwd=tmp).stdout.strip()

            def label():
                p = sh("sh", str(tmp / "docker/build.sh"), "commit", "scaas-pqz-verifier", cwd=tmp)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                return p.stdout.strip()

            self.assertEqual(label(), head, "the control: a clean tree's label is the commit")
            (tmp / "docker/runs").mkdir()
            (tmp / "docker/runs/build-x.txt").write_text("a record\n")
            self.assertEqual(label(), head, "A-2: a run record under runs/ leaves the label clean")
            (tmp / "smartcontracts/vectors/pqz").mkdir(parents=True)
            (tmp / "smartcontracts/vectors/pqz/selftest.json").write_text("{}\n")
            self.assertEqual(label(), head + "-dirty", "A-2: a change under an admitted path marks the image -dirty")
            # review R1 E-1: a configuration that hides untracked files from `git status` hides none from the label
            self.assertEqual(sh("git", "config", "status.showUntrackedFiles", "no", cwd=tmp).returncode, 0)
            self.assertEqual(label(), head + "-dirty", "R1 E-1: an untracked admitted file under showUntrackedFiles=no")
            (tmp / "smartcontracts/vectors/pqz/selftest.json").unlink()
            self.assertEqual(label(), head, "the control again: clean")
            for f in nm:
                orig = (tmp / f).read_bytes()
                (tmp / f).write_bytes(orig + b"# changed\n")
                self.assertEqual(label(), head + "-dirty", f"R1 A-2: a change to {f} marks the verifier -dirty")
                (tmp / f).write_bytes(orig)
        finally:
            shutil.rmtree(tmp)

    def test_p3_context_refuses_a_non_file_at_an_indexed_path(self):
        """Review R2 E-3: a tracked file replaced by a directory holding an untracked seed.words, or deleted, refuses the
        context (tar never recurses into an indexed path, an archive error fails the build); the control first: the clean
        tree's context holds the file. In a throwaway repository holding build.sh, a one-row ignore file and a stub
        scripts/vendor.sh, so no canary is ever planted in the work tree."""
        import shutil
        import tempfile

        tmp = Path(tempfile.mkdtemp(prefix="db-ctx-"))
        try:
            (tmp / "docker/scaas-node").mkdir(parents=True)
            shutil.copy2(D / "build.sh", tmp / "docker/build.sh")
            (tmp / "docker/scaas-node/Dockerfile.dockerignore").write_text("*\n!scaas-node\n")
            (tmp / "scripts").mkdir()
            (tmp / "scripts/vendor.sh").write_text("exit 0\n")
            (tmp / "scaas-node").mkdir()
            (tmp / "scaas-node/README.md").write_text("tracked\n")
            (tmp / "scaas-node/Cargo.toml").write_text("tracked\n")
            g = ("git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false")
            for c in (("init", "-q"), ("add", "-A"), ("commit", "-q", "-m", "t")):
                self.assertEqual(sh(*g, *c, cwd=tmp).returncode, 0, c)

            def context(n, prep=None):
                out = tmp / f"out{n}"
                out.mkdir()
                if prep:
                    prep(out)
                return sh("sh", str(tmp / "docker/build.sh"), "context", "scaas-node", str(out), cwd=tmp), out / "ctx"

            p, ctx = context(0)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertTrue((ctx / "scaas-node/README.md").is_file(), "the control: the clean tree's file is copied")
            (tmp / "scaas-node/README.md").unlink()
            (tmp / "scaas-node/README.md").mkdir()
            (tmp / "scaas-node/README.md/seed.words").write_text("canary\n")
            p, ctx = context(1)
            self.assertFalse((ctx / "scaas-node/README.md/seed.words").exists(), "R2 E-3: seed.words in the context")
            self.assertNotEqual(p.returncode, 0, "R2 E-3: a directory at an indexed file path must refuse the context")
            self.assertIn("scaas-node/README.md", p.stderr, "R2 E-3: the refusal names the path")
            shutil.rmtree(tmp / "scaas-node/README.md")
            p, _ = context(2)
            self.assertNotEqual(p.returncode, 0, "R2 E-3: a deleted indexed file (an archive error) must refuse it")
            self.assertIn("scaas-node/README.md", p.stderr, "R2 E-3: the refusal names the path")
            self.assertIn("not a file in the work tree", p.stderr, "R3 A-9: the path check refuses a deleted file")
            # R3 A-9: a clean tree passes the path check; the archive, then the extraction, made to fail on their own
            (tmp / "scaas-node/README.md").write_text("tracked\n")
            p, _ = context(3, lambda out: (out / "ctx.tar").mkdir())
            self.assertNotEqual(p.returncode, 0, "R3 A-9: an archive error must refuse the context")
            self.assertIn("FAIL the context archive", p.stderr, "R3 A-9: the archive's own refusal")
            p, _ = context(4, lambda out: ((out / "ctx").mkdir(), (out / "ctx/scaas-node").write_text("x\n")))
            self.assertNotEqual(p.returncode, 0, "R3 A-9: an extraction error must refuse the context")
            self.assertIn("FAIL the context extraction", p.stderr, "R3 A-9: the extraction's own refusal")
        finally:
            shutil.rmtree(tmp)

    def test_p3_context_archive_never_recurses(self):
        """Review R3 A-9: the context's archive line carries --no-recursion. Behind the path check (only regular files
        and links reach tar, and tar stores a link without following it) no fixture can hand tar a directory, so this
        defence in depth is checked on the line itself."""
        lines = [x for x in text(D / "build.sh").splitlines() if re.match(r"\s*tar -c\b", x)]
        self.assertEqual(len(lines), 1, "one archive line in context()")
        self.assertIn("--no-recursion", lines[0].split(), "R3 A-9: the context archive recurses")

    def test_p14_log_emptied_under_the_lock(self):
        """Review A-7: a second build waiting on the lock never empties the running build's log."""
        lines = text(D / "build.sh").splitlines()
        lock = next(i for i, x in enumerate(lines) if re.match(r"\s*flock\b", x))
        empty = [i for i, x in enumerate(lines) if re.match(r'\s*: >"\$LOG"', x)]
        self.assertTrue(empty, "the build log emptied once")
        self.assertGreater(min(empty), lock, "A-7: the log emptied before the lock is held")

    def test_p9_fail_on_stderr(self):
        """Review E-8: a FAIL inside a command substitution (`CTX=$(context ...)`) reaches the terminal."""
        self.assertRegex(text(D / "build.sh"), r'fail\(\) \{\n\s*say "FAIL \$\*" >&2\n', "E-8: fail writes to stderr")

    def test_p15_no_workflow_builds_an_image(self):
        for wf in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotRegex(text(wf), r"docker[/ ](build|buildx|push)|docker/build\.sh|build-push-action", wf.name)


class Image:
    """Image checks of one built image (P5, P15); `NAME` and `TAG` set by each subclass."""

    NAME = TAG = ""

    def inspect(self):
        p = sh("docker", "image", "inspect", self.TAG)
        if p.returncode:
            self.fail(f"no image {self.TAG}: docker/build.sh first")
        return json.loads(p.stdout)[0]

    def test_p5_user(self):
        u = self.inspect()["Config"]["User"]
        self.assertEqual(u, f"{UID[self.NAME]}:{UID[self.NAME]}", "P5: the image's user")

    def test_p15_never_pushed(self):
        self.assertEqual(self.inspect()["RepoDigests"], [], "P15: RepoDigests empty")

    def test_labels(self):
        lab = self.inspect()["Config"]["Labels"]
        self.assertRegex(lab.get("org.opencontainers.image.revision", ""), r"^[0-9a-f]{40}(-dirty)?$")
        self.assertEqual(lab.get("scaas.toolchain"), RUSTC)

    def test_binary_runs_and_refuses_without_configuration(self):
        """Neither binary has --version: with no configuration each prints its own refusal (its libraries load)."""
        p = sh("docker", "run", "--rm", "--network", "none", "--memory", "256m", "--cpus", "1", self.TAG)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn(self.REFUSAL, p.stdout + p.stderr)


def built_sets():
    return os.environ.get("PQZ_SETS", " ".join(SETS)).split()


def build_context(name, tmp):
    p = sh(str(D / "build.sh"), "context", name, tmp)
    if p.returncode:
        raise AssertionError(p.stdout + p.stderr)
    return p.stdout.strip().splitlines()[-1]


def selftest_pins(s):
    cs = text(ROOT / "pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs")
    m = re.search(rf'Set = "{s}", ExpectedHash = "([0-9a-f]{{64}})", ExpectedLibrarySha256 = "([0-9a-f]{{64}})"', cs)
    return m.group(1), m.group(2)


class VerifierImage(unittest.TestCase):
    """P9, P10 per built set (PQZ_SETS, default the four); P5, P15 as the node's."""

    NAME = "scaas-pqz-verifier"

    def each(self):
        for s in built_sets():
            with self.subTest(set=s):
                t = f"scaas/scaas-pqz-verifier:{s}"
                p = sh("docker", "image", "inspect", t)
                self.assertEqual(p.returncode, 0, f"no image {t}: PQZ_SET={s} docker/build.sh verifier first")
                yield s, t, json.loads(p.stdout)[0]

    def test_p5_p15_user_never_pushed(self):
        for _, _, i in self.each():
            self.assertEqual(i["Config"]["User"], "10002:10002", "P5")
            self.assertEqual(i["RepoDigests"], [], "P15")

    def test_p9_labels(self):
        for s, _, i in self.each():
            lab, (st, lib) = i["Config"]["Labels"], selftest_pins(s)
            self.assertEqual(lab.get("scaas.pqz.set"), s, "P9: the set")
            self.assertEqual(lab.get("scaas.pqz.ffi.sha256"), lib, "P9: the set's ExpectedLibrarySha256")
            self.assertEqual(lab.get("scaas.pqz.selftest"), st, "P9: the set's self-test hash")
            self.assertRegex(lab.get("org.opencontainers.image.revision", ""), r"^[0-9a-f]{40}(-dirty)?$")
            self.assertEqual(lab.get("scaas.toolchain"), RUSTC)

    def test_p10_binary_refuses_without_configuration_and_another_sets_release(self):
        import tempfile

        for s, t, _ in self.each():
            p = sh("docker", "run", "--rm", "--network", "none", "--memory", "256m", "--cpus", "1", t)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("reading /etc/scaas-pqz-verifier/pqz-verifier.toml", p.stdout + p.stderr)
            other = SETS[(SETS.index(s) + 1) % len(SETS)]
            for rel, want in ((other, f"this build verifies {s} only"), (s, None)):
                with tempfile.TemporaryDirectory() as d:
                    cfg = Path(d) / "c.toml"
                    cfg.write_text(
                        'bind = "0.0.0.0:8547"\nrpc_urls = ["http://127.0.0.1:1"]\nchain_id = 1337\n'
                        f'chain_uid = "0x{"24" * 32}"\nregistry = "0x5CA5000000000000000000000000000000000001"\n'
                        'registry_generation = 1\nkey_kind = "mldsa65"\nkeystore = "/nonexistent/k.json"\n'
                        'keystore_password_env = "P"\nvalid_minutes = 5\nconcurrency = 2\nqueue = 8\nrate_per_minute = 1\n'
                        'entries = ["mtxUnshield"]\nvalid_max_secs = 1200\nsig_max = 7856\n'
                        'record_store = "/var/lib/scaas-pqz-verifier/records.sqlite"\nkey_claims_max = 1000\nlist_max = 100\n'
                        f'[releases]\n"0x5CA5000000000000000000000000000000000002" = "{rel}"\n'
                    )
                    cfg.chmod(0o644)
                    os.chmod(d, 0o755)
                    p = sh(
                        "docker",
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "--memory",
                        "256m",
                        "--cpus",
                        "1",
                        "-v",
                        f"{cfg}:/etc/scaas-pqz-verifier/pqz-verifier.toml:ro",
                        t,
                    )
                    out = p.stdout + p.stderr
                    self.assertNotEqual(p.returncode, 0, out[-300:])
                    if want:
                        self.assertIn(want, out, "P10: a release of another set refused by name")
                    else:
                        self.assertNotIn("this build verifies", out, "P10: its own set's release is accepted")

    def test_p9_wrong_hash_fails_in_the_dockerfile(self):
        """The script's compare bypassed: docker build itself, the lib stage, a wrong FFI_SHA256 (the build cache keeps the
        library: only the check runs again)."""
        import tempfile

        s = built_sets()[0]
        with tempfile.TemporaryDirectory() as d:
            ctx = build_context(self.NAME, d)
            base = [
                "docker",
                "build",
                "--progress",
                "plain",
                "--resource",
                "memory=3g",
                "-f",
                str(D / self.NAME / "Dockerfile"),
                "--target",
                "lib",
            ]
            p = sh(*base, "--build-arg", f"PQZ_SET={s}", "--build-arg", "FFI_SHA256=" + "0" * 64, ctx)
            self.assertNotEqual(p.returncode, 0, "P9: a wrong library hash must fail the build")
            self.assertIn("is not the reviewed library", p.stdout + p.stderr)
            p = sh(*base[:-2], "--target", "rust", "--build-arg", "PQZ_SET=n9999-kmax1", ctx)
            self.assertNotEqual(p.returncode, 0, "P9: an unknown set must fail the build")
            self.assertIn("is not a parameter set", p.stdout + p.stderr)
            self.assertNotIn("Compiling", p.stdout + p.stderr, "P9: before any compile")


class Canary(unittest.TestCase):
    """P1: a canary in an untracked docker/.env, in a keystore-shaped file under scratchpad/ and in the builder's
    environment is in no layer, history line, label or configuration of either image. The positive control first: a
    throwaway Dockerfile that copies the two files and takes the environment's canary as a build argument must make the
    same scan find all three (else the scan proves nothing)."""

    def scan(self, tag, canaries):
        import tarfile
        import tempfile

        found = set()
        with tempfile.TemporaryDirectory() as d:
            tar = Path(d) / "i.tar"
            p = sh("docker", "image", "save", "-o", str(tar), tag)
            self.assertEqual(p.returncode, 0, p.stderr)
            blobs = [tar.read_bytes()]
            with tarfile.open(tar) as t:
                for m in t.getmembers():
                    if m.isfile():
                        b = t.extractfile(m).read()
                        blobs.append(b)
                        if b[:2] == b"\x1f\x8b":
                            import gzip

                            blobs.append(gzip.decompress(b))
                        else:
                            try:
                                with tarfile.open(fileobj=__import__("io").BytesIO(b)) as inner:
                                    for im in inner.getmembers():
                                        if im.isfile():
                                            blobs.append(inner.extractfile(im).read())
                            except tarfile.TarError:
                                pass
            blobs.append(sh("docker", "history", "--no-trunc", tag).stdout.encode())
            blobs.append(sh("docker", "image", "inspect", tag).stdout.encode())
        for c in canaries:
            if any(c.encode() in b for b in blobs):
                found.add(c)
        return found

    def test_p1_no_canary_in_either_image(self):
        import secrets
        import tempfile

        c = [f"canary{i}-{secrets.token_hex(12)}" for i in range(3)]
        env_file, sp = D / ".env", ROOT / "scratchpad" / "canary-docker-bundle"
        self.assertFalse(env_file.exists(), "docker/.env exists: this test does not overwrite an operator's file")
        made_sp = not (ROOT / "scratchpad").exists()
        try:
            env_file.write_text(f"SCAAS_CANARY={c[0]}\n")
            sp.mkdir(parents=True, exist_ok=True)
            (sp / "keystore.json").write_text(json.dumps({"crypto": {"ciphertext": c[1]}, "version": 3}))
            env = dict(os.environ, SCAAS_CANARY=c[2])
            # the positive control
            with tempfile.TemporaryDirectory() as d:
                df = Path(d) / "Dockerfile"
                df.write_text(
                    "FROM scratch\nCOPY docker/.env /a\nCOPY scratchpad/canary-docker-bundle/keystore.json /b\n"
                    "ARG C\nLABEL c=${C}\n"
                )
                (Path(d) / "Dockerfile.dockerignore").write_text(
                    "*\n!docker/.env\n!scratchpad/canary-docker-bundle/keystore.json\n"
                )
                tag = "scaas/canary-control:local"
                p = sh(
                    "docker",
                    "build",
                    "--resource",
                    "memory=256m",
                    "-f",
                    str(df),
                    "--build-arg",
                    f"C={c[2]}",
                    "-t",
                    tag,
                    str(ROOT),
                    env=env,
                )
                self.assertEqual(p.returncode, 0, p.stderr[-500:])
                try:
                    self.assertEqual(self.scan(tag, c), set(c), "P1 control: the scan must find every canary")
                finally:
                    sh("docker", "image", "rm", "-f", tag)
            builds = [("node", {}, "scaas/scaas-node:local")] + [
                ("verifier", {"PQZ_SET": s}, f"scaas/scaas-pqz-verifier:{s}") for s in built_sets()
            ]
            for what, extra, tag in builds:
                p = sh(str(D / "build.sh"), what, env=dict(env, **extra))
                self.assertEqual(p.returncode, 0, (p.stdout + p.stderr)[-800:])
                self.assertEqual(self.scan(tag, c), set(), f"P1: a canary in {tag}")
        finally:
            env_file.unlink(missing_ok=True)
            (sp / "keystore.json").unlink(missing_ok=True)
            sp.rmdir()
            if made_sp:
                (ROOT / "scratchpad").rmdir()


class Context(unittest.TestCase):
    """Review A-4 / E-3 / R1 E-3: every build's context is the copy of the admitted paths (one mode), and neither a
    git-ignored file under an admitted directory (an operator's .env, a *.secret) nor an untracked one that no ignore
    rule names (a seed.words, a verifier.password) is in it: the copy holds tracked files only. Needs vendor/
    (scripts/vendor.sh)."""

    def test_p3_context_is_a_copy_without_ignored_files(self):
        import tempfile

        planted = [
            ROOT / "scaas-node/.env",
            ROOT / "scaas-node/canary-docker-bundle.secret",
            ROOT / "scaas-node/seed.words",
            ROOT / "scaas-node/verifier.password",
        ]
        for f in planted:
            self.assertFalse(f.exists(), f"{f} exists: this test does not overwrite it")
        try:
            for f in planted:
                f.write_text("canary\n")
            # the control: the last two are untracked and ignored by no rule (R1 E-3), so only the copy keeps them out
            for f in planted[2:]:
                self.assertEqual(sh("git", "check-ignore", "-q", str(f), cwd=ROOT).returncode, 1, f"{f.name} ignored")
            with tempfile.TemporaryDirectory() as d:
                ctx = Path(build_context("scaas-node", d))
                self.assertNotEqual(ctx.resolve(), ROOT, "A-4: the context is a copy, never the work tree")
                self.assertTrue((ctx / "scaas-node/Cargo.toml").exists(), "the copy holds the crate")
                for f in planted:
                    self.assertFalse((ctx / f.relative_to(ROOT)).exists(), f"A-4: {f.name} in the context")
        finally:
            for f in planted:
                f.unlink(missing_ok=True)


class NodeImage(Image, unittest.TestCase):
    NAME, TAG = "scaas-node", "scaas/scaas-node:local"
    REFUSAL = "read /etc/scaas-node/node.toml"


class HarnessStatic(unittest.TestCase):
    """docker/e2e.py's own checks that a fixture can drive (plan Task 7 Step 4)."""

    def test_p18_signature_search_finds_one(self):
        # by path, under a name of its own: `e2e` is the on-chain scripts' module (smartcontracts/evm/script/pqz/e2e.py)
        spec = importlib.util.spec_from_file_location("bundle_e2e", ROOT / "docker" / "e2e.py")
        e2e = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(e2e)
        sig = "ab" * 3309  # an ML-DSA-65 signature's length
        self.assertTrue(e2e.holds_signature(f'INFO verdict signed sig="0x{sig}"'), "P18: a log holding a signature")
        self.assertTrue(e2e.holds_signature(f'{{"signature": "{sig}"}}'), "P18: an answer holding one without 0x")
        self.assertFalse(
            e2e.holds_signature('{"error": "NOT_THIS_VERIFIER", "detail": "token 0x' + "1" * 40 + '"}'),
            "P18: a refusal naming addresses and hashes only",
        )


KINDS = {
    "static": [NodeStatic, VerifierStatic, SecretStatic, ComposeStatic, BuildStatic, HarnessStatic],
    "image": [NodeImage, VerifierImage, Context, Canary],
}

if __name__ == "__main__":
    kind = sys.argv[1] if len(sys.argv) > 1 else ""
    if kind not in KINDS:
        sys.exit(f"usage: test_bundle.py {' | '.join(KINDS)} [test name part...]")
    os.chdir(ROOT)
    names = sys.argv[2:]  # optional: only the tests whose id holds one of these
    suite = unittest.TestSuite(
        t
        for c in KINDS[kind]
        for t in unittest.defaultTestLoader.loadTestsFromTestCase(c)
        if not names or any(n in t.id() for n in names)
    )
    r = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if r.wasSuccessful() else 1)
