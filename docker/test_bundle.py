#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The bundle's tests (plan docs/superpowers/plans/2026-12-16-node-verifier-docker.md, ARCH-POS-0045), by kind:
  python3 docker/test_bundle.py static    the files only (and `docker compose config`): builds nothing; CI runs it
  python3 docker/test_bundle.py image     the images docker/build.sh built (docker image inspect, docker run)
Each test names the property of the plan it checks (P1 ... P21). Standard library only. UNAUDITED."""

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


MACHINE_PATH = re.compile(r"(?<![\w.$])(/tmp/|/home/|/Users/|/root/|/var/folders/|/mnt/|[A-Z]:\\\\)")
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
        files = [f for f in tracked_docker_files() if f.name != "test_bundle.py"]  # its fixtures hold such paths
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

    def test_p2_the_env_checks_own_controls(self):
        """The two checks above, on fixtures: each must refuse its bad row (a negative that can fail)."""
        self.assertIsNotNone(MACHINE_PATH.search("keystore = /home/someone/k.json"))
        self.assertIsNotNone(MACHINE_PATH.search("T=/tmp/x"))
        self.assertIsNone(MACHINE_PATH.search("file: ${X:-/dev/null} /run/secrets/a /etc/scaas-node/node.toml"))
        self.assertIsNone(ENV_VALUE.match("hunter2-secret"))
        for ok in ("", "node", "node,verifier", "n2304-kmax4096", "8547"):
            self.assertIsNotNone(ENV_VALUE.match(ok), ok)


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


class NodeImage(Image, unittest.TestCase):
    NAME, TAG = "scaas-node", "scaas/scaas-node:local"
    REFUSAL = "read /etc/scaas-node/node.toml"


KINDS = {
    "static": [NodeStatic, VerifierStatic, SecretStatic, BuildStatic],
    "image": [NodeImage, VerifierImage, Canary],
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
