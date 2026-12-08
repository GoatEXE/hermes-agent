# 001 — debug-event lifetime handles + existing Job containment

## Verdict: REFUSED — fixture-creation root passed; Bash semantics failed

**Native trial `48102714150` passed root under explicit `fixture-creation`, but
Bash exited 95 despite passing lifetime proof. The other seven cases did not run.
The diagnostic rerun `48104954388` resolved both executables and recorded the
standalone child exiting 23 but the pipeline exiting 1. The harness had supplied
invalid zero standard handles, not a NUL device. The candidate correction now
inherits one explicitly allowlisted, owned NUL handle for all three streams;
native confirmation of this correction is still pending.
The default exact-export root previously failed at `1527aaa4be2ee94b3dd03e4f9c2f8d551f1bf0d7`.
No feasibility, race repair,
Git Bash compatibility, or production-readiness claim is made.** This is a
throwaway CLI, not a production change. The existing fail-closed IOCP lifetime
implementation is untouched.

The diagnostic rerun `48099504848` identifies the refusal: trusted system ntdll
was known, but the first-chance initial-thread breakpoint was at neither the
exact export nor its next byte. This is an unsupported exact-export oracle,
not an unidentified-DLL finding. The explicit `fixture-creation` policy below
is a **trusted synthetic-fixture experiment only**, not generic production
approval or a repair of the separate production IOCP cleanup failure.

Question: can a dedicated debug creator/event-owner thread retain each process
object before userspace, then establish native completion after EXIT continuation,
without losing suspended admission or Git Bash behavior?

## Run on the parent's prepared native Windows runner

Use the checkout's already prepared Python (including its actual venv redirector),
existing dependencies, and PM-managed Git Bash. Do not install/provision anything
for this spike. `--work` must name a **new**, nonexistent directory beneath the
runner's scratch directory. The CLI creates fixed synthetic marker files and
isolated home/runtime/app-data/temp subdirectories there; it refuses directory
reuse. No fixture credentials, vault operations or deliveries are used.

From the checkout root, PowerShell example (parent supplies `$scratch`):

```powershell
$python = '.venv\Scripts\python.exe'
& $python spikes/001-windows-debug-lifetime/main.py --startup-policy fixture-creation --case root --work "$scratch\debug-root"
if ($LASTEXITCODE -ne 0) { throw 'root startup/admission failed; stop here' }
& $python spikes/001-windows-debug-lifetime/main.py --startup-policy fixture-creation --case bash --work "$scratch\debug-bash"
if ($LASTEXITCODE -ne 0) { throw 'Git Bash case failed; stop here' }
foreach ($case in @('deny', 'short', 'late', 'outstanding', 'suppressed', 'exception', 'breakpoint')) {
    & $python spikes/001-windows-debug-lifetime/main.py --startup-policy fixture-creation --case $case --work "$scratch\debug-$case"
    if ($LASTEXITCODE -ne 0) { throw 'native case failed; preserve first aggregate result' }
}
```

`--startup-policy` has only two fixed choices: `exact-export` (the unchanged
default) and `fixture-creation` (explicit opt-in). Every emitted aggregate JSON
includes the selected fixed `startup_policy` label, including setup/refusal
results. Omitting the option still uses the exact-export oracle that refused on
the native runner. There is no arbitrary command-input option: all nine cases
construct only the fixed fixture/Bash commands above.

Each invocation prints one aggregate JSON result. Harness exit **0** means its
specified positive proof or negative rejection was observed; **1** means native
case refusal/mismatched expectation; **2** means setup/non-Windows/owner deadline.
`status=expected_rejection` is **not** cleanup confirmation. A non-Windows invocation
prints `not_executed` and exits 2 before creating work files or importing Hermes.
Do not execute the fixture directly as a Windows acceptance test.

Run root and Bash first: they can kill the approach before the more elaborate
cases. Use new scratch subdirectories for repetitions; preserve the first failure.
Parent owns workflow edits, review, CI dispatch, staging, commits and publication.
The dispatch-only `.github/workflows/fork-debug-lifetime-probe.yml` runs this
sequence on a fresh Windows x64 VM and retains only the aggregate JSON outputs.

## Fixed cases (fixture-creation root passed; Bash refused; seven not run)

| Case | Experiment | Required observed outcome |
| --- | --- | --- |
| `root` | Native Python/venv executable startup | Native root exit 23; complete lifetime proof |
| `bash` | Real `pm.shell.bash()`; pipeline with `cat` and background native Python commands | Native Bash exit 23; all real redirectors/grandchildren counted |
| `deny` | Job admission but authorization denies resume | Real primary count 1 restored; never-ran marker absent; native root exit 1 |
| `short` | Fixture waits/reaps short child exit 7, writes marker, remains alive | Historical inactive member exists before job kill; root native exit 1; lifetime proof includes historical objects |
| `late` | Child-ready gate releases grandchild birth; grandchild-ready gates cancellation | Grandchild actually ran before job kill; root native exit 1; complete lifetime proof |
| `outstanding` | Same birth gate, but cancel while next descendant CREATE event is still outstanding | Event captured before kill and continued afterward; pump drains EXIT events; root native exit 1 |
| `suppressed` | Deliberately omit one descendant's handle duplication, while still observing/continuing its events | Nonempty Job lifetime exceeds retained count; root reaped; refusal exactly `proof`, not zero-count success |
| `exception` | Fixture raises synthetic 0xE0424242 through ctypes | First chance forwarded NOT_HANDLED; ctypes converts SEH to a Python exception; fixture handler returns actual root exit 94; no second chance forwarded |
| `breakpoint` | Application explicitly calls DebugBreak after OS startup | Application breakpoint first and second chances forwarded; actual native exit 0x80000003, not swallowed |

The suppressed-capture case is the required coverage-gap negative control. A
nested DEBUG_PROCESS debugger-chain fixture is **not implemented**; Microsoft
explicitly documents that nested chains break automatic debug inheritance.
The final Job lifetime count is intentionally mandatory even if every retained
handle signals. This is not universal descendant-debug coverage.

## Ownership, admission and completion contract

- `native.py` creates `_WindowsJob` unchanged and reuses `assign` and `close`.
  KILL_ON_JOB_CLOSE and no-breakaway policy remain intact. It never calls
  `track_completion`, `terminate_and_wait`, the IOCP receiver, PID enumeration,
  `OpenProcess`, process-tree discovery or psutil as its completion oracle.
- The SAME dedicated thread calls `_winapi.CreateProcess` with DEBUG_PROCESS,
  CREATE_SUSPENDED and CREATE_NO_WINDOW, owns WaitForDebugEvent and continues
  every delivered event. KILL_ON_DEBUGGER_EXIT is left at its default. No detach,
  privilege escalation, registry/IFEO or machine-global debugger settings.
- The original primary-thread handle is retained. After assignment, SuspendThread
  must return previous count **1** and ResumeThread must return **2**, restoring
  exactly 1. Only then does the main thread's bounded authorization handshake
  permit the actual ResumeThread, which must return **1**. The caller also checks
  that the synthetic root marker did not run before authorization. A zero-count
  or failed probe is refused and killed, not resumed into execution.
- Root startup never waits for a debug event before performing its authorized
  primary resume. CREATE debug-event suspension remains a separate OS barrier;
  process handles are duplicated before continuing CREATE.
- Every captured hProcess is duplicated into this process, non-inheritably, with
  only SYNCHRONIZE | QUERY_LIMITED_INFORMATION requested. Inheritance is checked
  and Job membership is checked on the exact object before event continuation.
  Retention has a fixed 128-process cap; duplicates prevent PID reuse until close.
- Event hProcess/hThread handles are Windows-owned until corresponding EXIT
  continuation, and are NOT manually closed by this pump. CREATE/LOAD image file
  handles are explicitly closed even on processing failure. Original CreateProcess
  process/thread handles and retained duplicates are separately caller-owned and
  closed. Root reaping is a real native wait + GetExitCodeProcess, cross-checked
  against its EXIT event; there is no Popen object or synthetic returncode.
- TerminateJobObject does not authorize completion. Cancellation continues pumping
  events; member waits are zero-time polling only after each relevant EXIT has
  been successfully continued. Never block the event owner waiting for a process
  that needs that owner to continue its EXIT.
- Success requires nonempty final `TotalProcesses == retained == EXIT-continued ==
  WAIT_OBJECT_0`, ActiveProcesses zero, no outstanding event, real root reaping,
  and no capture/pump/continue/wait/release failures. All observed creates must
  have EXIT continuation, including the deliberately unretained negative control.
- One 20-second execution deadline and one shared 10-second cleanup deadline;
  25ms debug waits, finite authorization wait and bounded outer owner wait/join.
  On a stranded owner the harness prints a fixed category and exits the process,
  retaining the default debugger-death kill policy. This is a fail-closed escape,
  not proof of successful cleanup.

## Exception recognition: explicit experimental policy, not production transparency

With default `exact-export`, the only swallowed exception is the once-per-process,
first-chance breakpoint on
that process's original thread at the **exact rebased ntdll!DbgBreakPoint export**.
The ntdll base is accepted only from a LOAD event whose owned file handle resolves
to the system ntdll path. The export RVA is resolved locally with GetProcAddress;
no target memory is read and there is no arbitrary-address or whole-module-range
fallback. All later breakpoints and all application exceptions are forwarded with
DBG_EXCEPTION_NOT_HANDLED. An unknown pre-startup exception additionally refuses.

**Microsoft does not guarantee this export as every OS version's startup site.**
Its Initial Breakpoint documentation places the creation breakpoint after the
main image/static DLLs load and **before any DLL initialization routines**, not
at a specified exported PC. The native diagnostic demonstrates the exact-site
assumption does not hold on this runner.

With explicit `--startup-policy fixture-creation`, the pump instead consumes
only one first-chance `EXCEPTION_BREAKPOINT` per observed process, on its initial
thread, while its startup window is still pending and trusted system ntdll
identity has already been established by the existing LOAD-file check. This
policy does **not** prove the exception PC belongs to ntdll; trusted identity is
a gate, not an address-range whitelist. Trust is limited to this harness's
fixed fixtures and isolated command pipeline. No new queries, access rights,
guessed RVAs, module-range allowlist or broad DBG_CONTINUE rule are added.

Consumption immediately closes that process's startup window: **all** later
breakpoints and first-/second-chance exceptions, including DLL-initialization
exceptions, are forwarded `DBG_EXCEPTION_NOT_HANDLED`. An unsupported earlier
code, chance, thread or module-identity gate refuses and permanently closes the
fixture-policy window; a later apparently valid breakpoint cannot rearm it.
An unobserved process has no startup permission. The default exact-export
policy and all completion/cancellation gates remain unchanged.

This opt-in is not a generic safe discriminator for arbitrary programs,
injected code or DLLs. Only same-bitness 64-bit layout is asserted here; WOW64,
mixed-bitness/ARM64 and alternate OS builds are not validated. Native Bash
must pass and all negative cases must still be executed before judging even the fixture
event-capture mechanism feasible. No production promotion is authorized.

`first_unknown_startup` in aggregate JSON is null unless an unknown startup
exception reaches the existing refusal boundary. Otherwise it records the first
such exception for the entire run, never the last: `code_class` is only
`breakpoint`, `wow64_breakpoint` or `other`; the five gates are booleans
(`first_chance`, `initial_thread`, `trusted_ntdll_identified`, `exact_export_site`,
`startup_already_seen`). `site_relation` is only `exact_export`, `next_byte`,
`other` or `unidentified`, comparing the already-read address privately to the
trusted rebased export and its next byte. No raw code, address, offset, ID, path
or payload is retained in this snapshot. This diagnostic adds no native queries
and changes no exception disposition, whitelist, capture, continuation, kill or
deadline behavior. A `next_byte` observation does not authorize swallowing it.

The pump never dereferences debug strings, target memory, target image names,
argv or environment. It does inspect owned LOAD image-file identity internally
for startup recognition; no native paths, IDs, addresses, strings, raw exceptions,
child stdout/stderr or environment values are emitted. Child standard handles
refer to the NUL device through an explicit inheritance allowlist; unrelated
parent handles are not inherited. There are no secret/output capture buffers, and child environment is a
fresh narrow OS-key whitelist plus scratch paths (not ambient credential keys).
Bash resolution reads only normal PM tool discovery after isolation is bound.
Its startup probe also runs only after replacing this standalone harness's
environment with the narrow scratch environment; ambient `BASH_ENV`, `ENV` and
other execution settings are not inherited by discovery. A real-Bash regression
demonstrates startup-file execution before sanitization and its absence afterward.

For `bash` only, after the owner completes, aggregate `bash_semantics` reports
`other_wait_status` and `pipeline_wait_status` as integers 0–255, and
`resolved_cat` / `resolved_python` as booleans. Missing or invalid metadata is
`unavailable`; it never changes acceptance/refusal. The generated script saves
each wait's `$?` before builtin `printf` writes a fixed private scratch file.
Builtin `command -v` probes discard stdout/stderr and add no diagnostic process.
The reader consumes at most five bytes per file and emits no file contents,
paths, arguments, environment or child stdout/stderr. Root has no Bash metadata.
This is observation only: the Bash command, PATH policy, wait predicates and
exit 23/95 semantics are unchanged. Native diagnostic run `48104954388` recorded
statuses 23/1 with both executables resolved; the NUL-device correction remains
pending native execution.

The custom `exception` case is **handled by ctypes**, not an unhandled native
exception. CPython v3.14.9 `_ctypes/callproc.c` wraps `ffi_call` in SEH and
converts non-breakpoint SEH to Python exceptions; the fixture's existing
`except Exception` then returns 94. It requires `forward_first >= 1` and
`forward_second == 0`. Conversely, ctypes explicitly continues searching for
`EXCEPTION_BREAKPOINT`, so the `breakpoint` case still requires native exit
`0x80000003` and both forwarded chance counters at least 1. The pump forwards
both kinds as NOT_HANDLED; their different application handlers determine
whether a second chance occurs. Neither case has native GREEN evidence yet.

## Verification performed locally

- Canonical `scripts/run_tests.sh` on this spike: **29 passed** (9 pure
  contract/schema tests, 9 portable exception-decision tests, 4 real CLI refusal
  tests, 1 real-Bash discovery test, 6 Bash semantics/metadata tests). The new
  generated-script regression first failed twice on the missing helper (RED),
  then passed on real Bash: synthetic exit 23 produces root 23 and wait statuses
  23/23; synthetic exit 7 produces root 95 and wait statuses 7/7. Both root
  outcomes are unchanged when diagnostic files cannot be written. Bounded-reader
  tests reject nonnumeric/oversized/out-of-range data without printing it.
  Portable event records exercise only
  `Pump.exception`; they do not call Windows APIs or simulate native lifecycle
  success. The new TDD slices first failed on the missing policy parameter,
  then on five actual rearm assertions (DBG_CONTINUE instead of NOT_HANDLED),
  and on the missing CLI flag/JSON label. All are now green. The original
  exact-export tests are retained unchanged. The custom-exception outcome test
  additionally failed its actual exit-94/one-chance assertion against the old
  extracted outcome predicate before correcting that oracle; the unhandled
  breakpoint outcome remained green. This is portable expectation validation,
  not execution of ctypes SEH on Windows.
- Existing `.venv/bin/python` is **3.14.9**, not Python 3.11. All nine Python files
  parse with `ast.parse(..., feature_version=(3, 11))`; no claim of execution in
  a real 3.11 interpreter.
- Ruff check, `scripts/check --base HEAD` (**22 checks, ok**) and diff
  whitespace checks passed. The actual
  non-Windows CLI subprocess returned exit **2** with fixed `not_executed` JSON.
  Portable fixture subprocesses returned actual exits **23** and **7**, with their
  expected markers; this does not exercise Windows lifecycle behavior.
- Parent native run `48097440056`, job `147587355440`, at `1527aaa4be2ee94b3dd03e4f9c2f8d551f1bf0d7`:
  **root REFUSED**, errors `proof` and `startup_exception`. There were 2 CREATE,
  2 EXIT, 1 exception and 8 LOAD events. Both retained handles had EXIT continued
  and signaled (`total=retained=continued=signaled=2`, `active=0`, root reaped).
  Suspension was verified and resume occurred; root native/event exit was 1
  after job kill, not the required 23. Completed handle cleanup is not a passing
  startup or production-safety proof. That run predates the first-exception
  diagnostic; the later diagnostic below resolves the failing gate.
- Parent native diagnostic run `48099504848`, downloaded `root.json`: **root
  REFUSED**, errors `proof` and `startup_exception`. `code_class=breakpoint`,
  `first_chance=true`, `initial_thread=true`, `trusted_ntdll_identified=true`,
  `startup_already_seen=false`, `exact_export_site=false`, `site_relation=other`.
  This rules out missing DLL identity and both exact-export/+1 hypotheses for
  that exception. After kill, all 2 retained members had EXIT continuation and
  native signaling; root native/event exit was 1, not 23. This is native RED for
  the exact-site assumption, **not** native GREEN for the new opt-in policy.
- Parent native `fixture-creation` trial `48102714150`, downloaded `root.json`
  and `bash.json`: **root PASSED**, native/event exit 23, 3 CREATE events and
  `total=retained=continued=signaled=3`. **Bash REFUSED on semantics**, native/event
  exit 95, 12 CREATE events and `total=retained=continued=signaled=12`. Both had
  active zero, root reaped, no outstanding event, verified suspension/resume,
  no errors and no unknown startup exception. Bash therefore passed the strict
  lifetime proof, not its required shell outcome. Exit 95 means at least one
  wait did not return 23; those individual statuses were not recorded in this
  trial. A missing `cat`/PATH issue remains only a hypothesis, not a diagnosis.
- **Seven native cases (`deny`, `short`, `late`, `outstanding`, `suppressed`,
  `exception`, `breakpoint`): NOT EXECUTED.** No production feasibility claim.

## Primary Microsoft references

- [Debugging Events](https://learn.microsoft.com/en-us/windows/win32/debug/debugging-events):
  pre-userspace CREATE event, owned image file handles, EXIT continuation before
  native process completion, and explicit duplicate-then-wait guidance.
- [WaitForDebugEvent](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-waitfordebugevent)
  and [ContinueDebugEvent](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-continuedebugevent):
  creator-thread affinity, managed process/thread handles and exception dispositions.
- [DEBUG_EVENT](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-debug_event):
  native union layout. Structure declarations use fixed DWORD widths and native pointers.
- [Process creation flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags)
  and [Process functions for debugging](https://learn.microsoft.com/en-us/windows/win32/debug/process-functions-for-debugging):
  suspended primary thread and nested debugging-chain inheritance limits.
- [Initial Breakpoint](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/initial-breakpoint):
  creation breakpoint follows main image/static DLL load and precedes DLL
  initialization; no exported-site guarantee.
- [CPython v3.14.9 `_ctypes/callproc.c`](https://github.com/python/cpython/blob/v3.14.9/Modules/_ctypes/callproc.c):
  `HandleException`, `_call_function_pointer` and `SetException` distinguish
  breakpoint CONTINUE_SEARCH from other SEH handled as Python exceptions.

## Real-build recommendation / remaining work

Do not transplant this pump into production based on portable tests. Parent must
review and rerun instrumented Bash first, preserve the fixed aggregate refusal, then
run deterministic cancellation/negative cases and repetitions on native Windows.
Popen integration, actual desktop/broker ownership, arbitrary shell workloads,
Job nesting policies, debugger crashes, malformed native events and native
release/download packaging remain outside this throwaway implementation.
