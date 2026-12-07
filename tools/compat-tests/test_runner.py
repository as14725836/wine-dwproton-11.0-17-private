#!/usr/bin/env python3
"""Lightweight regression checks for runner semantics, with no Wine build needed."""

import argparse
import contextlib
import ctypes
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
import runner


SHA = "f1248ee94d16f95fea7250a95eaa660929132729"


def fake_pe(path, arch):
    """Synthetic headers for manifest tests only; these files are never executed."""
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, runner.ARCHES[arch][0])
    struct.pack_into("<H", data, 0x98, runner.ARCHES[arch][1])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def summary(suite, tests=1, skipped=0, failures=0):
    return f"0010:{suite}:0.000 {tests} tests executed (0 marked as todo, 0 as flaky, {failures} failures), {skipped} skipped.\n"


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.build = self.root / "build"
        for arch, module, _ in runner.artifact_names():
            fake_pe(self.build / "dlls" / module / "tests" / f"{arch}-windows" / f"{module}_test.exe", arch)
        self.artifacts = self.root / "portable"
        with contextlib.redirect_stdout(io.StringIO()):
            runner.stage(argparse.Namespace(build_dir=self.build, artifacts=self.artifacts, source_sha=SHA))

    def arguments(self):
        return argparse.Namespace(mode="wine", source_sha=SHA, artifacts=self.artifacts,
                                  output=self.root / "output", build_dir=self.build,
                                  suite_timeout=3, setup_timeout=2)

    def test_manifest_integrity_source_and_machine(self):
        manifest = runner.verify_artifacts(self.artifacts, SHA)
        self.assertEqual(len(manifest["artifacts"]), 4)
        with self.assertRaisesRegex(ValueError, "commit"):
            runner.verify_artifacts(self.artifacts, "0" * 40)
        target = self.artifacts / "i386/ntdll_test.exe"
        target.write_bytes(target.read_bytes() + b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum"):
            runner.verify_artifacts(self.artifacts, SHA)
        with self.assertRaisesRegex(ValueError, "architecture"):
            runner.fingerprint(self.artifacts / "x86_64/ntdll_test.exe", "i386")

    def test_manifest_rejects_extra_or_traversing_paths(self):
        path = self.artifacts / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["artifacts"][0]["path"] = "../../outside.exe"
        runner.write_json(path, manifest)
        with self.assertRaisesRegex(ValueError, "exactly"):
            runner.verify_artifacts(self.artifacts, SHA)

    def test_real_exit_code_survives_logging(self):
        log = self.root / "failure.log"
        result = runner.execute([sys.executable, "-c", "print('visible failure'); raise SystemExit(7)"],
                                os.environ.copy(), log, 10)
        self.assertEqual(result["exit_code"], 7)
        self.assertFalse(runner.succeeded(result))
        self.assertIn("visible failure", log.read_text())

    def assert_process_stopped(self, pid):
        if os.name == "nt":
            from ctypes import wintypes as w
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
            kernel.OpenProcess.restype = w.HANDLE
            kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
            kernel.WaitForSingleObject.restype = w.DWORD
            kernel.CloseHandle.argtypes = [w.HANDLE]
            handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
            if handle:
                try:
                    self.assertEqual(kernel.WaitForSingleObject(handle, 1000), 0)
                finally:
                    kernel.CloseHandle(handle)
            else:
                self.assertEqual(ctypes.get_last_error(), 87)  # No process with that pid.
        else:
            # Signal delivery is asynchronous; allow the child one scheduling turn.
            # A killed orphan may remain a zombie until init reaps it.
            status = Path(f"/proc/{pid}/stat")
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    state = status.read_text().rsplit(") ", 1)[1][0]
                    if state == "Z":
                        return
                except FileNotFoundError:
                    return
                time.sleep(0.01)
            self.fail(f"Child {pid} is still running after process-tree cleanup")

    def check_process_tree_cleanup(self, timeout):
        log = self.root / f"tree-{timeout}.log"
        code = ("import subprocess,sys,time; "
                "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
                "print(child.pid,flush=True); " + ("time.sleep(60)" if timeout else "sys.exit(0)"))
        result = runner.execute([sys.executable, "-c", code], os.environ.copy(), log, 1 if timeout else 10)
        self.assertIsNone(result["error"])
        self.assertEqual(result["timed_out"], timeout)
        self.assertEqual(result["exit_code"], None if timeout else 0)
        self.assert_process_stopped(int(log.read_text().strip()))

    def test_timeout_stops_children(self):
        self.check_process_tree_cleanup(True)

    def test_normal_exit_also_stops_children(self):
        self.check_process_tree_cleanup(False)

    def test_summary_and_skip_evidence(self):
        log = self.root / "skip.log"
        log.write_text("virtual.c:7: Tests skipped: unavailable API\n" + summary("virtual", 0, 1))
        parsed = runner.parse_log(log, "virtual")
        self.assertEqual(parsed["summaries"][0]["skipped"], 1)
        self.assertEqual(parsed["skip_evidence_lines"], 1)
        self.assertEqual(runner.parse_log(log, "loader")["summaries"], [])

    @unittest.skipIf(os.name == "nt", "Wine-mode aggregation uses Unix paths; tested on the Ubuntu job")
    def test_all_suites_continue_after_failure_timeout_skip_and_missing_summary(self):
        (self.build / "wine").write_text("not executed")
        (self.build / "server").mkdir()
        (self.build / "server/wineserver").write_text("not executed")
        suite_count = 0

        def execute(command, env, log, timeout, cwd=None):
            nonlocal suite_count
            log.parent.mkdir(parents=True, exist_ok=True)
            result = {"command": command, "exit_code": 0, "timed_out": False, "error": None}
            if log.name == "suite.log":
                suite_count += 1
                if suite_count == 1:
                    result["exit_code"] = 7
                elif suite_count == 2:
                    result.update(exit_code=None, timed_out=True)
                log.write_text("Tests skipped: unavailable API\n" + summary(command[-1], 0, 1) if suite_count == 3
                               else "No completion summary\n" if suite_count == 4 else summary(command[-1]))
            else:
                log.write_text("Wine test version\n")
                if log.name == "wineserver-kill.log":
                    result["exit_code"] = 1  # Already stopped: must not mask the suite's status.
            return result

        with mock.patch.dict(os.environ, {"DISPLAY": ":123"}), mock.patch.object(runner, "execute", execute):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(runner.run(self.arguments()), 1)
        report = json.loads((self.root / "output/results.json").read_text())
        self.assertEqual(suite_count, 10)
        self.assertEqual(report["counts"], {"failed": 1, "timeout": 1, "skipped": 1, "error": 1, "passed": 6})
        self.assertEqual(report["results"][0]["process"]["exit_code"], 7)
        prefixes = [item["prefix"] for item in report["results"]]
        self.assertEqual(len(set(prefixes)), 10)
        self.assertFalse(report["success"])

    @unittest.skipIf(os.name == "nt", "Wine-mode aggregation uses Unix paths; tested on the Ubuntu job")
    def test_summary_failures_override_zero_exit_and_skip(self):
        (self.build / "wine").write_text("not executed")
        (self.build / "server").mkdir()
        (self.build / "server/wineserver").write_text("not executed")

        for tests, skipped, child_summary in ((1, 0, False), (0, 1, False), (1, 0, True)):
            with self.subTest(tests=tests, skipped=skipped, child_summary=child_summary):
                def execute(command, env, log, timeout, cwd=None):
                    log.parent.mkdir(parents=True, exist_ok=True)
                    text = "Wine test version\n"
                    if log.name == "suite.log":
                        text = summary(command[-1], tests, skipped, failures=1)
                        if child_summary:
                            text = summary(command[-1]) + text
                    log.write_text(text)
                    return {"command": command, "exit_code": 0, "timed_out": False, "error": None}

                args = self.arguments()
                args.output = self.root / f"output-{tests}-{skipped}-{child_summary}"
                with mock.patch.dict(os.environ, {"DISPLAY": ":123"}), mock.patch.object(runner, "execute", execute):
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(runner.run(args), 1)
                report = json.loads((args.output / "results.json").read_text())
                self.assertEqual(report["counts"], {"failed": 10})
                self.assertFalse(report["success"])
                self.assertTrue(all("summary reported failures" in item["reason"] for item in report["results"]))

    def test_preflight_error_reports_all_ten_blocked_suites(self):
        (self.artifacts / "i386/ntdll_test.exe").unlink()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.run(self.arguments()), 1)
        report = json.loads((self.root / "output/results.json").read_text())
        self.assertEqual(report["counts"], {"error": 10})
        self.assertTrue(report["preflight_error"])
        self.assertTrue(all("Blocked by preflight" in item["reason"] for item in report["results"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
