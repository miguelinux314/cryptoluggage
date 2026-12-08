"""The container configs under container/ must work with podman and docker alike.

Cheap tests (always run): the migrate script picks an engine and passes it the right arguments, using a fake
engine on PATH, so no container is started.

Real-engine tests (opt-in, they pull a base image and install packages, so they need network and a few minutes):
    CL_TEST_CONTAINERS=1 python3 -m pytest test/test_container_configs.py
They run once per engine found on PATH (podman, docker).
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MIGRATE = REPO / "container" / "legacy-migrate" / "migrate-legacy.sh"
ENGINES = [e for e in ("podman", "docker") if shutil.which(e)]


def _fake_engine(directory: Path, name: str) -> Path:
    exe = directory / name
    exe.write_text('#!/bin/sh\necho "$0 $*" >> "$ENGINE_LOG"\n')
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    return exe


class TestMigrateScriptEngineChoice(unittest.TestCase):
    CONFIRM = ("I confirm this Luggage was created with cryptoluggage < 3.1.0, I am ENTIRELY SURE it has not been "
               "tampered with, and I understand that migrating it is unsafe otherwise")

    def _run(self, available, env_extra=None):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            # PATH holds only the fake engines plus the few tools the script calls: a real podman or docker
            # on this machine must never be reachable from here.
            for tool in ("dd", "touch", "dirname", "basename"):
                (bin_dir / tool).symlink_to(shutil.which(tool))
            for name in available:
                _fake_engine(bin_dir, name)
            lug = tmp / "x.lug"
            lug.write_bytes(b"x")
            log = tmp / "log"
            env = {"PATH": str(bin_dir), "ENGINE_LOG": str(log), "HOME": str(tmp)}
            env.update(env_extra or {})
            proc = subprocess.run([shutil.which("bash"), str(MIGRATE), str(lug)], input=self.CONFIRM + "\n", text=True,
                                  capture_output=True, env=env)
            return proc, (log.read_text() if log.exists() else "")

    def test_prefers_podman(self):
        proc, log = self._run(["podman", "docker"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("podman build", log)
        self.assertIn("podman run --rm -i --network none", log)
        self.assertNotIn("docker", log.replace("cryptoluggage", ""))

    def test_falls_back_to_docker(self):
        proc, log = self._run(["docker"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("docker build", log)
        self.assertIn("-f " + str(MIGRATE.parent / "Containerfile"), log)

    def test_container_variable_forces_the_engine(self):
        proc, log = self._run(["podman", "docker"], {"CONTAINER": "docker"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("docker run --rm -i --network none", log)

    def test_no_engine_is_a_clear_error(self):
        proc, _ = self._run([])
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("neither podman nor docker", proc.stderr)


class TestScriptsRunByNameGetTheirModeInTheImage(unittest.TestCase):
    """An image whose entry point is a script copied from the checkout starts only if the script is executable there,
    and a checkout can lose that (a synchronised folder, an unpacked archive): the COPY says the mode itself."""

    def test_every_copied_entry_point(self):
        seen = []
        for containerfile in sorted((REPO / "container").glob("*/Containerfile")):
            lines = containerfile.read_text().splitlines()
            entries = [json.loads(line.split(None, 1)[1])[0] for line in lines if line.startswith("ENTRYPOINT [")]
            for line in lines:
                words = line.split()
                if words[:1] == ["COPY"] and words[-1] in entries:
                    with self.subTest(containerfile.parent.name):
                        seen.append(containerfile.parent.name)
                        self.assertIn("--chmod=755", words)
        self.assertEqual(seen, ["appimage", "docs", "release"])


@unittest.skipUnless(os.environ.get("CL_TEST_CONTAINERS") == "1", "set CL_TEST_CONTAINERS=1 (needs network)")
class TestRealEngines(unittest.TestCase):
    def test_legacy_migrate_image_builds_and_runs_offline(self):
        if not ENGINES:
            self.skipTest("no container engine installed")
        for engine in ENGINES:
            with self.subTest(engine=engine):
                tag = f"cryptoluggage-test-legacy-{engine}"
                subprocess.run([engine, "build", "-q", "-f", str(REPO / "container/legacy-migrate/Containerfile"),
                                "-t", tag, str(REPO)], check=True, capture_output=True)
                try:
                    # No argument: migrate.py prints its usage and exits 2 - proves the entrypoint works
                    # with the network disabled.
                    proc = subprocess.run([engine, "run", "--rm", "--network", "none", tag],
                                          capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn("Usage", proc.stderr)
                finally:
                    subprocess.run([engine, "rmi", "-f", tag], capture_output=True)

    def test_manual_image_builds(self):
        if not ENGINES:
            self.skipTest("no container engine installed")
        for engine in ENGINES:
            with self.subTest(engine=engine):
                tag = f"cryptoluggage-test-docs-{engine}"
                subprocess.run([engine, "build", "-q", "-f", str(REPO / "container/docs/Containerfile"),
                                "-t", tag, str(REPO)], check=True, capture_output=True)
                subprocess.run([engine, "rmi", "-f", tag], capture_output=True)


if __name__ == "__main__":
    unittest.main()
