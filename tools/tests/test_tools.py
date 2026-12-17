"""Regression tests for tools/lock.py, tools/build-openfhe-worker.sh and tools/check-layering.py.

  python3 -I -m unittest discover -s tools/tests -v

stdlib only. The lock checks run against a copy of the files they read, mutated one way at a
time, so each test shows that one kind of drift is caught.
"""
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECKED = [
    "deploy/lock.toml",
    "tools/build-openfhe-worker.sh",
    "tools/dev/qdrant.sh",
    ".github/workflows/ci.yml",
    "workers/openfhe-ckks/CMakeLists.txt",
    "Cargo.toml",
    "deploy/qdrant-sec.example.toml",
    "deploy/docker/Dockerfile",
    "deploy/compose/compose.yaml",
]


def load_module(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lock = load_module("lock", "tools/lock.py")
layering = load_module("check_layering", "tools/check-layering.py")


class LockCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        for rel in CHECKED:
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, dst)

    def tearDown(self):
        self.tmp.cleanup()

    def edit(self, rel, old, new, count=1):
        p = self.root / rel
        text = p.read_text()
        self.assertIn(old, text, f"{rel} no longer contains {old!r}")
        p.write_text(text.replace(old, new, count))

    def problems(self):
        return lock.check(lock.load(self.root), self.root)

    def assertCaught(self, fragment):
        problems = self.problems()
        self.assertTrue(
            any(fragment in p for p in problems), f"{fragment!r} not reported in {problems}"
        )

    def test_repository_is_consistent(self):
        self.assertEqual(lock.check(lock.load(ROOT), ROOT), [])
        self.assertEqual(self.problems(), [])

    def test_missing_ci_openfhe_commit_fails(self):
        # Regression: a removed OPENFHE_COMMIT used to pass (`if m and ...`).
        text = (self.root / ".github/workflows/ci.yml").read_text()
        text = re.sub(r"^\s*OPENFHE_COMMIT:.*\n", "", text, flags=re.M)
        (self.root / ".github/workflows/ci.yml").write_text(text)
        self.assertCaught("OPENFHE_COMMIT is not set")

    def test_cmake_commit_drift_fails(self):
        # Regression: the commit hard-coded in the worker's CMakeLists.txt was never compared.
        self.edit(
            "workers/openfhe-ckks/CMakeLists.txt",
            'set(QSEC_OPENFHE_COMMIT "b59e',
            'set(QSEC_OPENFHE_COMMIT "0000',
        )
        self.assertCaught("QSEC_OPENFHE_COMMIT")

    def test_unpinned_action_fails(self):
        text = (self.root / ".github/workflows/ci.yml").read_text()
        text = re.sub(r"actions/checkout@[0-9a-f]{40}", "actions/checkout@v7", text, count=1)
        (self.root / ".github/workflows/ci.yml").write_text(text)
        self.assertCaught("actions/checkout@v7 is not pinned")

    def test_floating_toolchain_fails(self):
        self.edit(".github/workflows/ci.yml", "toolchain: 1.94.0", "toolchain: stable")
        self.assertCaught("toolchain stable")

    def test_example_worker_digest_must_be_the_reference(self):
        text = (self.root / "deploy/qdrant-sec.example.toml").read_text()
        text = re.sub(r'(worker_sha256\s*=\s*")[0-9a-f]{64}', r"\g<1>" + "0" * 64, text)
        (self.root / "deploy/qdrant-sec.example.toml").write_text(text)
        self.assertCaught("worker_sha256 is not [openfhe.reference_build].worker")

    def test_dockerfile_base_image_drift_fails(self):
        text = (self.root / "deploy/docker/Dockerfile").read_text()
        text = re.sub(r"^ARG BASE_IMAGE=\S+", "ARG BASE_IMAGE=ubuntu:24.04", text, flags=re.M)
        (self.root / "deploy/docker/Dockerfile").write_text(text)
        self.assertCaught("ARG BASE_IMAGE=ubuntu:24.04 differs")

    def test_compose_unpinned_qdrant_fails(self):
        text = (self.root / "deploy/compose/compose.yaml").read_text()
        text = re.sub(r"qdrant/qdrant:v1\.20\.2@sha256:[0-9a-f]{64}", "qdrant/qdrant:latest", text)
        (self.root / "deploy/compose/compose.yaml").write_text(text)
        self.assertCaught("qdrant/qdrant image")

    def test_unverified_provenance_is_a_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "lib").mkdir()
            for name in lock.LIBS:
                (d / "lib" / f"{name}_static.a").write_bytes(b"x")
            worker = d / "worker"
            worker.write_bytes(b"w")
            out = d / "record.json"
            self.assertEqual(lock.build_record(lock.load(ROOT), d, worker, out, "unverified"), 3)
            self.assertIn('"openfhe_provenance": "unverified"', out.read_text())


@unittest.skipUnless(shutil.which("c++"), "needs a C++ compiler (the stamp records it)")
class BuildScriptPrefixStamp(unittest.TestCase):
    """A reused OpenFHE prefix must carry a stamp with the locked commit and options."""

    def run_script(self, prefix):
        env = dict(os.environ, WORKER_BUILD=str(prefix / "worker-build"))
        return subprocess.run(
            [str(ROOT / "tools/build-openfhe-worker.sh"), "--skip-openfhe", "--openfhe-prefix", str(prefix)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def fake_prefix(self, d):
        cfg = d / "lib" / "OpenFHE"
        cfg.mkdir(parents=True)
        (cfg / "OpenFHEConfig.cmake").write_text("set(BASE_OPENFHE_VERSION 1.6.1)\n")
        return d

    def test_unstamped_prefix_is_refused(self):
        # Regression: any prefix with an OpenFHEConfig.cmake was used without a check.
        with tempfile.TemporaryDirectory() as d:
            r = self.run_script(self.fake_prefix(pathlib.Path(d)))
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("was not built by this script", r.stderr)
            self.assertFalse((pathlib.Path(d) / "worker-build").exists(), "cmake ran")

    def test_stamp_with_another_commit_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            prefix = self.fake_prefix(pathlib.Path(d))
            (prefix / ".qdrant-sec-openfhe.stamp").write_text("commit=5cc4cf3\n")
            r = self.run_script(prefix)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("commit=5cc4cf3", r.stderr)


class Layering(unittest.TestCase):
    def graph(self, **extra):
        graph = {c: {(d, "normal") for d in deps} for c, deps in layering.ALLOWED.items()}
        for crate, edges in extra.items():
            graph[crate.replace("_", "-")] |= set(edges)
        return graph

    def test_allowed_graph_passes(self):
        self.assertEqual(layering.check(self.graph(), {}), [])

    def test_client_must_not_link_server_crates(self):
        problems = layering.check(self.graph(sec_client={("sec-state", "normal")}), {})
        self.assertTrue(any("sec-client -> sec-state" in p for p in problems), problems)

    def test_testkit_only_as_dev_dependency(self):
        ok = layering.check(self.graph(sec_service={("sec-testkit", "dev")}), {})
        self.assertEqual(ok, [])
        bad = layering.check(self.graph(sec_service={("sec-testkit", "normal")}), {})
        self.assertTrue(any("sec-testkit" in p for p in bad), bad)

    def test_pure_crates_have_no_network_clients(self):
        problems = layering.check(self.graph(), {"sec-protocol": {"reqwest"}})
        self.assertTrue(any("sec-protocol depends on reqwest" in p for p in problems), problems)

    @unittest.skipUnless(shutil.which("cargo"), "needs cargo")
    def test_workspace_matches_the_table(self):
        graph, external = layering.edges(layering.metadata())
        self.assertEqual(layering.check(graph, external), [])


if __name__ == "__main__":
    unittest.main()
