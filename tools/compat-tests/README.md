# Portable loader / new-WoW64 regression CI

`.github/workflows/compat-tests.yml` is independent of the release and Termux
packaging workflows. It runs manually or on pull requests to `master` and
`upgrade/dwproton-11.0-17`, with `contents: read` and no persisted checkout
credentials. It never publishes a release or executes external packed samples.

## What executes

Ubuntu 24.04 x86_64 builds the native Unix Wine runtime with
`--enable-archs=i386,x86_64`. This is new-WoW64: no 32-bit Unix runtime,
Termux launcher patching, or guessed `wine64` binary. The in-tree launcher is
`build-compat/wine`. A complete `make all` is intentional: the suites need
transitive runtime DLLs, services and auxiliary programs, not just their own
import libraries. Tests are enabled, so this also builds unrelated test binaries;
only the following suites execute here:

| PE architecture | Executable | Suite arguments |
| --- | --- | --- |
| i386 and x86_64 | `kernel32_test.exe` | `loader` |
| i386 and x86_64 | `ntdll_test.exe` | `virtual`, `wow64`, `exception`, `threadctx` |

The four PE files are staged before any Wine runtime test. The portable artifact
contains only those PEs and `manifest.json`, including source commit, SHA-256,
size, PE machine and PE32/PE32+ magic, builder architecture and runner versions.
Both runtime jobs verify the complete manifest before executing anything.

The Windows Server 2022 x64 runner downloads those **same PEs** and uses native
Windows DLLs. It does not rebuild or copy Wine runtime DLLs. It still runs when
Wine suites fail, provided the portable artifact was uploaded successfully.
Cancellation or a build/artifact failure can prevent that job from running; such
a job is not evidence that Windows tests passed. There is no global
`continue-on-error` or suppression of suite failures.

The added `kernel32:loader` fixtures use benign PE images named `version.dll`:
undersized images, nonmatching hooks, a matching hook with an out-of-bounds data
RVA, `DONT_RESOLVE_DLL_REFERENCES`, and failing `DllMain` with/without a hook.
They check ordinary load/reference/unload behavior without running a resolver.
Resolver success, exceptions, polling timeout and concurrent unload still need
separate runtime evidence; the polling count does not bound resolver execution.

The added `ntdll:wow64` transition checks apply only to the i386 executable on
Wine x86_64 new-WoW64. They inspect published syscall/Unix transition pointers,
committed executable mappings, and the current plus four newly created threads'
TEB transition and basic syscall behavior. Other configurations explicitly skip
these implementation assertions. PE64 suite coverage remains separate.

## Scope of the Windows comparison

Windows supplies an API behavior reference, not coverage of Wine implementation
internals. For example, `threadctx.c:is_pe_map()` returns true on Windows, so the
Wine fake-kernel address-range checks apply only to Wine. Existing platform guards
and missing-API skips in all suites are preserved, rather than declaring these
checks passed on Windows. `coverage_scope`, per-process summaries, raw skip
messages and full logs document this distinction. Running the full public suite
may reveal existing failures on either OS; CI reports them as failures.

## Isolation, deadlines and results

Every architecture/suite pair has its own working directory and, on Wine, a fresh
absolute `WINEPREFIX` with `WINEARCH=win64`. An existing prefix is an error, not
silently reused. Xvfb supplies a headless X server. Bootstrap and idle waits are
each bounded at 90 seconds; each suite at 300 seconds; cleanup at 15 seconds per
command. Jobs also have hard overall limits (150 minutes Ubuntu, 70 Windows).

Unix processes run in their own sessions; the process group is killed after
completion or timeout. Each private Wine server is additionally stopped and
waited for, including bootstrap failure paths. This source tree's `wineserver
-k` returns 1 when no server is running; that outcome is accepted only if the
bounded `-w` command also succeeds. Both raw statuses remain in the report.
Windows processes start suspended, join a kill-on-close Job Object, then resume;
children are terminated with the job on timeout and after normal parent exit.
Failure to create or attach a job is an execution failure, not an unbounded
fallback.

`WINETEST_PLATFORM` is `wine` or `windows` as appropriate. Summaries are enabled,
interactive prompts and colors disabled, and flaky failures included in Wine's
own exit code with `WINETEST_REPORT_FLAKY=1`. The runner redirects output directly
to files and records the actual child exit code. Build pipelines use `pipefail`.
It does not infer a process exit status by grepping logs.

Each runner writes `results.json` after every pair and at completion, with:

- Runner OS/build/image, machine architecture, Python version and source commit.
- The verified PE manifest, suite architecture, command, raw exit code, timeout,
  duration and individual setup/cleanup command outcomes.
- `passed`, `failed`, `timeout`, `error`, or `skipped` for each pair. `passed`
  means zero exit status and observed completion summaries with executed checks
  and no reported failures. A failure in any matching summary overrides a zero
  exit status, including child-process summaries. An all-skipped suite is
  `skipped`, not passed. A zero exit without a completion summary is an error.
  Raw summaries and skip evidence are retained; up to 200
  skip lines are copied into JSON and any truncation is explicit.
- `success` and status counts. Any failed, timed-out, blocked/missing or erroneous
  pair makes the runner exit 1 **after all remaining pairs run**. Genuine
  harness-reported skips do not fail the job, but do not count as executed checks.

Logs and JSON upload with `always()`, including on a failing suite. The portable
PE artifact is separate from Linux and Windows evidence artifacts. Prefix files
are intentionally excluded from uploaded evidence. A forcibly cancelled job may
have only the last incremental report, without a completion timestamp or final
success value.

## Local commands and validation

Use a completed native new-WoW64 build and the exact source commit:

```sh
python3 tools/compat-tests/runner.py stage \
  --build-dir build-compat --artifacts compat-portable \
  --source-sha "$(git rev-parse HEAD)"
xvfb-run -a python3 tools/compat-tests/runner.py run \
  --mode wine --build-dir build-compat --artifacts compat-portable \
  --output compat-logs/wine --source-sha "$(git rev-parse HEAD)"
```

On native Windows, after copying the same portable directory:

```powershell
python tools/compat-tests/runner.py run `
  --mode windows --artifacts compat-portable --output compat-logs/windows `
  --source-sha (git rev-parse HEAD)
exit $LASTEXITCODE
```

The standard-library-only self-tests do not need Wine, compilers, downloads or
package installation:

```sh
python3 tools/compat-tests/test_runner.py
```

They validate actual nonzero exit propagation through file logging, deadline and
normal-exit child cleanup, PE/source/hash validation, summary/skip extraction,
blocked preflight reporting, and continuing all ten pairs after injected
failures/timeouts/skips/missing summaries. They also reject zero-exit runs whose
summaries report failures, including all-skipped and child-summary cases.
Synthetic PE headers used in manifest
self-tests are never executed. Windows runs its native process-management tests
in its own CI job. These checks validate the runner, not the Wine implementation;
a successful full native build and real runtime suite results require Actions
or an equivalently provisioned native machine.
