#!/usr/bin/env python3
"""Stage and run the same Wine PE tests on native new-WoW64 and Windows.

Only Python's standard library is required. See README.md for result semantics.
"""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone


ARCHES = {"i386": (0x014C, 0x010B), "x86_64": (0x8664, 0x020B)}
SUITES = (("kernel32", "loader"), ("ntdll", "virtual"), ("ntdll", "wow64"),
          ("ntdll", "exception"), ("ntdll", "threadctx"))
SUMMARY = re.compile(
    r"^[0-9a-fA-F]+:(?P<suite>[^:]+):.*? (?P<tests>\d+) tests executed "
    r"\((?P<todo>\d+) marked as todo, (?P<flaky>\d+) as flaky, "
    r"(?P<failures>\d+) failures?\), (?P<skipped>\d+) skipped\.$", re.MULTILINE)


def now():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def provenance(source_sha):
    keys = ("GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW",
            "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")
    result = {"source_sha": source_sha, "recorded_at": now(), "system": platform.system(),
              "release": platform.release(), "version": platform.version(),
              "machine": platform.machine(), "python": platform.python_version(),
              "runner": {key: os.environ[key] for key in keys if key in os.environ}}
    if os.name == "nt":
        result["windows_version"] = list(platform.win32_ver())
    elif Path("/etc/os-release").is_file():
        result["os_release"] = Path("/etc/os-release").read_text(encoding="utf-8")
    return result


def fingerprint(path, arch):
    data = path.read_bytes()
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError(f"Not a PE executable: {path}")
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset + 26 > len(data) or data[offset:offset + 4] != b"PE\0\0":
        raise ValueError(f"Invalid PE header: {path}")
    machine = struct.unpack_from("<H", data, offset + 4)[0]
    magic = struct.unpack_from("<H", data, offset + 24)[0]
    if (machine, magic) != ARCHES[arch]:
        raise ValueError(f"PE architecture mismatch for {path}: {machine:#06x}/{magic:#06x}")
    return {"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
            "machine": f"0x{machine:04x}", "optional_header_magic": f"0x{magic:04x}"}


def artifact_names():
    return [(arch, module, f"{arch}/{module}_test.exe")
            for arch in ARCHES for module in ("kernel32", "ntdll")]


def stage(args):
    build = args.build_dir.resolve()
    output = args.artifacts.resolve()
    if output.exists():
        raise ValueError(f"Artifact destination already exists: {output}")
    # Validate all inputs before creating the portable artifact directory.
    artifacts = []
    for arch, module, relative in artifact_names():
        source = build / "dlls" / module / "tests" / f"{arch}-windows" / f"{module}_test.exe"
        artifacts.append({"arch": arch, "module": module, "path": relative,
                          **fingerprint(source, arch)})
    for item in artifacts:
        source = build / "dlls" / item["module"] / "tests" / f'{item["arch"]}-windows' / f'{item["module"]}_test.exe'
        destination = output / item["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    manifest = {"schema_version": 1, "builder": provenance(args.source_sha), "artifacts": artifacts,
                "scope": "Portable PE API tests; no Wine runtime DLLs or external packed samples.",
                "wine_internal_checks": "Wine-only assertions remain platform-guarded in the test source; Windows does not validate Wine internals."}
    write_json(output / "manifest.json", manifest)
    verify_artifacts(output, args.source_sha)
    print(f"Staged and verified {len(artifacts)} PE executables from {args.source_sha}", flush=True)
    return 0


def verify_artifacts(directory, source_sha):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or manifest.get("builder", {}).get("source_sha") != source_sha:
        raise ValueError("Artifact schema/source commit does not match this checkout")
    expected = {(arch, module, name) for arch, module, name in artifact_names()}
    items = manifest.get("artifacts", [])
    actual = {(item["arch"], item["module"], item["path"]) for item in items}
    if actual != expected or len(items) != len(expected):
        raise ValueError("Artifact manifest must identify exactly the four required PE executables")
    for item in items:
        actual_fingerprint = fingerprint(directory / item["path"], item["arch"])
        if any(item.get(key) != value for key, value in actual_fingerprint.items()):
            raise ValueError(f'Artifact checksum/PE metadata mismatch: {item["path"]}')
    return manifest


class WindowsJob:
    """Kill the entire native Windows process tree when its job handle closes."""

    def __init__(self):
        from ctypes import wintypes as w

        class BasicLimits(ctypes.Structure):
            _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                        ("flags", w.DWORD), ("min_working_set", ctypes.c_size_t),
                        ("max_working_set", ctypes.c_size_t), ("active_process_limit", w.DWORD),
                        ("affinity", ctypes.c_size_t), ("priority_class", w.DWORD),
                        ("scheduling_class", w.DWORD)]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in
                        ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("basic", BasicLimits), ("io", IoCounters),
                        ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                        ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t)]

        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
        self.kernel.CreateJobObjectW.restype = w.HANDLE
        self.kernel.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
        self.kernel.SetInformationJobObject.restype = w.BOOL
        self.kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        self.kernel.AssignProcessToJobObject.restype = w.BOOL
        self.kernel.CloseHandle.argtypes = [w.HANDLE]
        self.kernel.CloseHandle.restype = w.BOOL
        self.handle = self.kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def attach_and_resume(self, process):
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise ctypes.WinError(ctypes.get_last_error())
        # Attach before any test code executes, so early children also belong to the job.
        resume = ctypes.WinDLL("ntdll").NtResumeProcess
        resume.argtypes = [ctypes.c_void_p]
        resume.restype = ctypes.c_long
        status = resume(int(process._handle))
        if status < 0:
            raise OSError(f"NtResumeProcess failed: {status & 0xffffffff:#x}")

    def close(self):
        if self.handle:
            if not self.kernel.CloseHandle(self.handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self.handle = None


def execute(command, env, log_path, timeout, cwd=None):
    """Preserve the real exit code and always stop descendants; never pipe to tee."""
    started = time.monotonic()
    result = {"command": [str(arg) for arg in command], "timeout_seconds": timeout,
              "log": str(log_path), "started_at": now(), "exit_code": None,
              "timed_out": False, "error": None}
    process = None
    job = None
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as log:
        try:
            options = {"start_new_session": True} if os.name != "nt" else {}
            if os.name == "nt":
                job = WindowsJob()
                options["creationflags"] = 0x00000004 | subprocess.CREATE_NO_WINDOW  # CREATE_SUSPENDED
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                       env=env, cwd=cwd, **options)
            if job:
                job.attach_and_resume(process)
            try:
                result["exit_code"] = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                result["timed_out"] = True
        except Exception as error:
            result["error"] = f"{type(error).__name__}: {error}"
        finally:
            try:
                if job:
                    job.close()
                elif process:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            except Exception as error:
                result["error"] = f"Process-tree cleanup failed: {error}"
            if process:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
                result["reaped_exit_code"] = process.returncode
    result["duration_seconds"] = round(time.monotonic() - started, 3)
    return result


def succeeded(result):
    return result["exit_code"] == 0 and not result["timed_out"] and not result["error"]


def parse_log(path, suite):
    text = path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n")
    summaries = []
    for match in SUMMARY.finditer(text):
        if match["suite"] == suite:
            summaries.append({key: int(value) for key, value in match.groupdict().items() if key != "suite"})
    skips = [line for line in text.splitlines() if "Tests skipped:" in line or "Test skipped:" in line]
    return {"summaries": summaries, "skip_evidence": skips[:200],
            "skip_evidence_lines": len(skips), "skip_evidence_truncated": len(skips) > 200}


def coverage_note(mode, suite):
    note = "Wine/new-WoW64 implementation assertions and portable API behavior." if mode == "wine" else (
        "Native Windows portable API reference only; Wine-internal assertions are platform-guarded and are not Windows coverage.")
    if suite == "threadctx":
        note += " threadctx is_pe_map() fake-kernel address checks apply only on Wine."
    return note


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    artifacts = args.artifacts.resolve()
    report = {"schema_version": 1, "mode": args.mode, "runner": provenance(args.source_sha),
              "started_at": now(), "suite_timeout_seconds": args.suite_timeout,
              "setup_timeout_seconds": args.setup_timeout, "results": [], "preflight_error": None}
    report_path = output / "results.json"
    environment = os.environ.copy()
    environment.update({"WINETEST_PLATFORM": "wine" if args.mode == "wine" else "windows",
                        "WINETEST_DEBUG": "1", "WINETEST_INTERACTIVE": "0", "WINETEST_COLOR": "0",
                        "WINETEST_TIME": "1", "WINETEST_REPORT_FLAKY": "1"})
    try:
        report["artifact_manifest"] = verify_artifacts(artifacts, args.source_sha)
        if args.mode == "windows" and os.name != "nt":
            raise ValueError("Windows baseline must execute natively on Windows")
        if args.mode == "wine":
            if os.name == "nt" or not args.build_dir:
                raise ValueError("Wine mode requires a native Unix build directory")
            build = args.build_dir.resolve()
            wine = build / "wine"
            server = build / "server" / "wineserver"
            if not wine.is_file() or not server.is_file():
                raise ValueError("Missing build-root wine launcher or server/wineserver")
            if not environment.get("DISPLAY"):
                raise ValueError("Wine suites require DISPLAY (run with xvfb-run)")
            report["wine_version"] = execute([str(wine), "--version"], environment, output / "wine-version.log", 20)
            if not succeeded(report["wine_version"]):
                raise ValueError("Wine launcher --version failed; see wine-version.log")
            report["wine_version"]["text"] = (output / "wine-version.log").read_text(encoding="utf-8", errors="replace").strip()
    except Exception as error:
        report["preflight_error"] = f"{type(error).__name__}: {error}"
    write_json(report_path, report)

    for arch in ARCHES:
        for module, suite in SUITES:
            label = f"{arch}-{module}-{suite}"
            case = {"architecture": arch, "module": module, "suite": suite,
                    "coverage_scope": coverage_note(args.mode, suite), "status": "error"}
            report["results"].append(case)
            print(f"Starting {label}", flush=True)
            if report["preflight_error"]:
                case["reason"] = f'Blocked by preflight: {report["preflight_error"]}'
                write_json(report_path, report)
                continue
            case_dir = output / label
            case_dir.mkdir(parents=True, exist_ok=True)
            case_env = environment.copy()
            prefix = None
            try:
                executable = artifacts / arch / f"{module}_test.exe"
                command = [str(executable), suite]
                if args.mode == "wine":
                    new_prefix = case_dir / "prefix"
                    if new_prefix.exists():
                        raise ValueError("Existing WINEPREFIX; choose a fresh output directory")
                    prefix = new_prefix
                    case_env.update({"WINEPREFIX": str(prefix), "WINEARCH": "win64", "WINEDEBUG": "-all",
                                     "WINEDLLOVERRIDES": "winemenubuilder.exe=d"})
                    case["prefix"] = str(prefix)
                    case["setup"] = execute([str(wine), "wineboot.exe", "--init"], case_env,
                                            case_dir / "wineboot.log", args.setup_timeout, case_dir)
                    if not succeeded(case["setup"]):
                        case["reason"] = "Wine prefix initialization failed or timed out"
                        continue
                    # Services may daemonize outside the launcher's process group.
                    case["setup_wait"] = execute([str(server), "-w"], case_env,
                                                 case_dir / "wineboot-wait.log", args.setup_timeout, case_dir)
                    if not succeeded(case["setup_wait"]):
                        case["reason"] = "Wine prefix services did not become idle within the setup timeout"
                        continue
                    command.insert(0, str(wine))
                log_path = case_dir / "suite.log"
                case["process"] = execute(command, case_env, log_path, args.suite_timeout, case_dir)
                case.update(parse_log(log_path, suite))
                if case["process"]["timed_out"]:
                    case["status"] = "timeout"
                    case["reason"] = "Suite exceeded its process-tree deadline"
                elif not succeeded(case["process"]):
                    case["status"] = "failed"
                    case["reason"] = "Nonzero real process exit code or execution/cleanup error"
                elif any(item["failures"] for item in case["summaries"]):
                    case["status"] = "failed"
                    case["reason"] = "Suite completion summary reported failures despite a zero process exit code"
                elif not case["summaries"]:
                    case["reason"] = "Exit code was zero but no suite completion summary was observed"
                elif not any(item["tests"] for item in case["summaries"]):
                    if any(item["skipped"] for item in case["summaries"]):
                        case["status"] = "skipped"
                        case["reason"] = "Suite reported only skipped checks; see skip evidence and raw log"
                    else:
                        case["reason"] = "Suite reported no executed checks and no skip explanation"
                else:
                    case["status"] = "passed"
            except Exception as error:
                case["status"] = "error"
                case["reason"] = f"{type(error).__name__}: {error}"
            finally:
                if prefix:
                    # A private server belongs to this prefix; stop it even after bootstrap failure.
                    try:
                        case["cleanup"] = execute([str(server), "-k"], case_env, case_dir / "wineserver-kill.log", 15, case_dir)
                        case["cleanup_wait"] = execute([str(server), "-w"], case_env, case_dir / "wineserver-wait.log", 15, case_dir)
                        # This tree's server/main.c returns 1 for -k when no server
                        # owns the lock. That is benign only if -w confirms it exited.
                        kill_result = case["cleanup"]
                        kill_ok = (kill_result["exit_code"] in (0, 1)
                                   and not kill_result["timed_out"] and not kill_result["error"])
                        if not kill_ok or not succeeded(case["cleanup_wait"]):
                            case["status"] = "error"
                            case["reason"] = "Private Wine server cleanup failed; inspect cleanup logs"
                    except Exception as error:
                        case["status"] = "error"
                        case["reason"] = f"Wine server cleanup error: {error}"
                write_json(report_path, report)
                print(f'{label}: {case["status"]} {case.get("reason", "")}', flush=True)

    report["completed_at"] = now()
    statuses = [case["status"] for case in report["results"]]
    report["counts"] = {status: statuses.count(status) for status in sorted(set(statuses))}
    report["success"] = not report["preflight_error"] and all(status in ("passed", "skipped") for status in statuses)
    write_json(report_path, report)
    print(json.dumps({"success": report["success"], "counts": report["counts"], "results": str(report_path)}), flush=True)
    return 0 if report["success"] else 1


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Timeout must be positive")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    staging = subparsers.add_parser("stage", help="Copy four PE artifacts and record verified provenance")
    staging.add_argument("--build-dir", type=Path, required=True)
    staging.add_argument("--artifacts", type=Path, required=True)
    running = subparsers.add_parser("run", help="Run all ten architecture/suite pairs independently")
    running.add_argument("--mode", choices=("wine", "windows"), required=True)
    running.add_argument("--build-dir", type=Path)
    running.add_argument("--artifacts", type=Path, required=True)
    running.add_argument("--output", type=Path, required=True)
    running.add_argument("--suite-timeout", type=positive, default=300)
    running.add_argument("--setup-timeout", type=positive, default=90)
    for subparser in (staging, running):
        subparser.add_argument("--source-sha", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F]{40}", args.source_sha):
        parser.error("--source-sha must be the full 40-character checkout commit")
    return stage(args) if args.action == "stage" else run(args)


if __name__ == "__main__":
    sys.exit(main())
