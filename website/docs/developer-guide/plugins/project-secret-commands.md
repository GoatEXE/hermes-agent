---
sidebar_label: "Project secret commands"
title: "Project secret command broker for plugins"
description: "Metadata and opt-in host commands through the published plugin context, without exposing vault values to plugin code"
---

# Project secret command broker

General plugins can consume project-granted credentials through two published context methods. The standalone `secure-commands` plugin is a consumer of this generic surface; the stock terminal and core tool schemas are unchanged. Plugins call `ctx`, not private vault modules. `PluginContext` is already published in the [public API manifest](./public-api.md); no broker implementation module is a public plugin import.

```python
metadata = ctx.list_project_secrets()
# metadata: {"success": bool, "items": [{"id": ..., "label": ..., "kind": ...}], "error"?: ..., "reason"?: ...}

result = ctx.run_secret_command(
    command,
    bindings,  # environment variable name -> opaque id from metadata, NOT a secret value
    workdir=None,
    timeout=30,
)
```

Both methods return plain dictionaries. A metadata refusal may include a fixed diagnostic `reason` identifying the failing authorization stage, never raw exception text or vault data. Execution returns `success: bool`, `exit_code: int | None`, `timed_out: bool`, `cancelled: bool`, `output_withheld: bool`, `stdout: str`, `stderr: str`, and optional `error`. A refusal has no output or reusable credentials. Never inspect a vault or retrieve a raw value in plugin code to prepare a binding.

## Authority is not an argument

The broker resolves the live local gateway session, project and profile server-side. Initial support requires a **native-local Desktop GUI creation stamp** in both the active and adapter-recorded policy. Remote-created GUI sessions, CLI, TUI-only and worker sessions fail closed; surface labels or absent forwarded environment are not locality proof. There are **no project/profile/session identity arguments**. The context wrapper first verifies that its owning manager's canonical profile home matches the current profile. A foreign, removed or repointed owner cannot borrow the calling turn's authority. This check uses the owner home, not the registry scope key (a transient manager's registry key can contain a suffix).

The broker owns project grants, source selection, unlock checks, normal command approval guards, revalidation, subprocess lifecycle and output filtering. Metadata includes only approved opaque IDs, labels and kinds; execution currently consumes granted login passwords. A successful metadata response does not establish permission to execute a command or validity against an external service.

## Explicit dangerous host opt-in

An operator must explicitly set `plugins.entries.<plugin_id>.settings.allow_host_execution: true` (default **false**). Installation, enabling the plugin or selecting its toolset alone does not authorize execution. The broker rechecks current configuration per call. `settings.require_sandbox: true` refuses execution because a sandbox executor is not currently implemented. Do not have an agent toggle either setting to bypass a refusal.

This capability runs **Bash on the local host**, not in a sandbox. macOS/Linux use `/bin/bash`; native Windows uses PM-resolved Git Bash and requires Python 3.13 or newer for the private-directory contract. Commands are not reinterpreted as PowerShell and Docker is not required. Native Windows execution uses per-command Job Objects and bounded in-memory pipe capture; revocation acknowledges only confirmed process-tree cleanup. Unconfirmed cleanup withholds output and blocks further admission instead of reporting success.

Credential injection plus best-effort output filtering is **not hard isolation**: commands can read credentials, transform them, write files and send network traffic. Approvals do not make arbitrary commands or dependencies safe. Never echo, encode, persist or exfiltrate secrets; never retry around withheld output to expose it. A passing macOS test run with Windows skips is not native Windows verification; release admission requires the native CI lane.

Both methods are listed in `HOST_UNSUPPORTED_CTX_METHODS`: under `plugins.isolation: host` they refuse with a live-local-broker reason. No remote forwarding or silent in-process fallback is allowed.

## Windows lifetime barrier and compatibility

The Windows launch preserves the caller's original Bash `-c` text, including
quotes, backslashes and newlines; it does not substitute a script file or stdin
wrapper. The executor pairs MSYS-specific argument serialization with an explicit
per-run `MSYS=glob` startup option. Every argument after argv0 is double-quoted,
with all backslashes doubled and embedded double quotes escaped; argv0 retains
its original backslashes, and Popen selects the executable explicitly. This
matches Git for Windows' MSYS parser rather than the Windows CRT parser and
prevents startup wildcard or `@response-file` expansion of command text. The
option is inherited by descendants and retains normal MSYS startup glob mode;
Bash's own wildcard and brace expansion remain enabled. The shared Windows
transport is also used by the stock terminal and inline-skill Bash consumers;
the parent environment and execution ownership/lifetime machinery remain unchanged.

Windows x64 commands run in a no-breakaway, kill-on-close Job Object under a
run-local debug owner. The same dedicated thread creates the suspended Popen
root, receives debug events and continues them. CPython retains its ordinary
DEVNULL/PIPE ownership and explicit stdio inheritance; the supervisor does not
replace global process creation. Creation, native primary-thread suspension
verification, assignment and resume acknowledgment remain inside caller-side
admission. Authority is checked again after creation and before authorizing
resume; the debug thread never calls the broker's authority callback.

Every CREATE_PROCESS debug event must yield a noninheritable, membership-verified
process-handle duplicate **before** continuation. The original root Popen handle
remains separately owned until its actual native exit/returncode. Debug event
process/thread handles belong to Windows; event image-file handles and retained
duplicates are explicitly released. Cleanup continues outstanding events while
terminating the Job and requires every lifetime's EXIT continuation followed by
WAIT_OBJECT_0, an actual root reap, no outstanding event and final Job accounting
whose total equals all retained/continued/signaled lifetimes and whose active
count is zero. Neither an inactive PID snapshot nor a second empty cleanup
attempt repairs missing history. History is bounded to 4096 lifetimes and the
strict cleanup budget remains 10 seconds; the command's separate timeout remains
at most 60 seconds. Missing captures, failed native operations, unobservable
nested debug chains and count gaps refuse cleanup acknowledgment and withhold
both streams. The ordinary router/server process spawner is unchanged.

This mechanism is **debugger-sensitive**, not universally debug-transparent.
It supports same-architecture native x64 Windows processes, not WOW64/mixed
architecture or ARM64 chains. An already-debugged owner refuses execution.
A deliberately narrow creation-phase policy consumes only the first first-chance
initial-thread breakpoint after positively identifying the system ntdll image,
once per process before DLL initialization. The exact DbgBreakPoint export RVA
is **not** a documented startup-site guarantee and is not used as one. An
unrecognized startup exception permanently closes that process's startup gate;
all subsequent application exceptions, including breakpoints and second-chance
exceptions, are forwarded to normal Windows handling. A missing/unverifiable
ntdll image handle has no permissive fallback. Programs relying on their own
debugger, nested debugger chains, unusual loader behavior or debug detection may
be unsupported and fail closed; do not bypass refusals with privilege changes,
global debugger settings or detach operations.

Git Bash discovery occurs inside the private per-run directory with a snapshot
of the clean child environment **before** credential deliveries are added. It
never clears or mutates the agent's environment. Pipe capture remains bounded to
1 MiB in memory, with both streams withheld on incomplete/overflow capture and
fixed errors instead of raw exception or process-creation diagnostics.

## Plugin tool wiring

Register optional tools together in one plugin toolset, returning JSON strings from handlers. A passive `check_fn` can probe explicit configuration opt-in only; it must not vary the tool surface with session identity, project, or client platform. Authorization stays in the broker. Do not register a new core tool or override `terminal`.

Ship a skill explaining metadata selection, opaque environment bindings, approval/refusal behavior and the output-filtering limitation. Tool schemas accept only command/bindings and optional workdir/timeout, never identity fields. Normal next-session tool/prompt activation rules apply.

Compatibility tests load a frozen native consumer through real discovery under a temporary `HERMES_HOME`, mock only the broker result for wrapper contracts, and verify foreign-profile and plugin-host refusals before forwarding. The standalone source is not a dependency of core tests.
