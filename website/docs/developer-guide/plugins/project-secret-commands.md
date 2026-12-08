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

## Plugin tool wiring

Register optional tools together in one plugin toolset, returning JSON strings from handlers. A passive `check_fn` can probe explicit configuration opt-in only; it must not vary the tool surface with session identity, project, or client platform. Authorization stays in the broker. Do not register a new core tool or override `terminal`.

Ship a skill explaining metadata selection, opaque environment bindings, approval/refusal behavior and the output-filtering limitation. Tool schemas accept only command/bindings and optional workdir/timeout, never identity fields. Normal next-session tool/prompt activation rules apply.

Compatibility tests load a frozen native consumer through real discovery under a temporary `HERMES_HOME`, mock only the broker result for wrapper contracts, and verify foreign-profile and plugin-host refusals before forwarding. The standalone source is not a dependency of core tests.
