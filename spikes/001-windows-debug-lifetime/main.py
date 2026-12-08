"""Run ONE native case in a fresh caller-supplied scratch directory."""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import shlex
import sys
import threading

from contract import STARTUP_POLICIES, case_outcome_matches, confirmed

CASES = ("root", "bash", "deny", "short", "late", "outstanding", "suppressed",
         "exception", "breakpoint")


def discover_bash(environment):
    # Discovery runs a startup probe before the debug Job exists. Sanitize the
    # standalone harness itself so BASH_ENV cannot execute ambient startup code.
    os.environ.clear()
    os.environ.update(environment)
    from pm.shell import bash

    return bash()


def build_bash_script(command, work):
    def quote(value):
        return shlex.quote(str(value).replace("\\", "/"))

    invocation = " ".join(quote(value) for value in command)
    # Builtins only: no diagnostic children or captured stdout/stderr. Wait
    # statuses are saved before printf can overwrite $?. Files stay private.
    probes = ""
    for name, executable in (("cat", "cat"), ("python", command[0])):
        probes += (f"if command -v {quote(executable)} >/dev/null 2>&1; then "
                   f"builtin printf '1\\n'; else builtin printf '0\\n'; fi "
                   f"> {quote(work / ('bash-resolved-' + name))}; ")
    return (
        "set -o pipefail; " + probes
        + f"({invocation} | cat) & pipeline=$!; ({invocation}) & other=$!; "
        + "wait \"$other\"; other_code=$?; "
        + f"builtin printf '%s\\n' \"$other_code\" > {quote(work / 'bash-other-status')}; "
        + "wait \"$pipeline\"; pipeline_code=$?; "
        + f"builtin printf '%s\\n' \"$pipeline_code\" > {quote(work / 'bash-pipeline-status')}; "
        + "test \"$other_code\" -eq 23 && test \"$pipeline_code\" -eq 23 || exit 95; exit 23"
    )


def read_bash_diagnostics(work):
    result = {}
    for key, filename, boolean in (
        ("other_wait_status", "bash-other-status", False),
        ("pipeline_wait_status", "bash-pipeline-status", False),
        ("resolved_cat", "bash-resolved-cat", True),
        ("resolved_python", "bash-resolved-python", True),
    ):
        result[key] = "unavailable"
        try:
            with (work / filename).open("rb") as source:
                payload = source.read(5)
        except OSError:
            continue
        digits = payload.removesuffix(b"\n")
        if not 1 <= len(digits) <= 3 or not digits.isdigit():
            continue
        value = int(digits)
        if value <= (1 if boolean else 255):
            result[key] = bool(value) if boolean else value
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", required=True, choices=CASES)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--startup-policy", choices=STARTUP_POLICIES, default="exact-export",
                        help="fixture-creation is experimental and only for these trusted fixtures")
    args = parser.parse_args()
    try:
        return run(args)
    except Exception:  # health: allow BLE001 -- setup failures emit a fixed category, never native exception payloads
        print(json.dumps({"status": "refused", "category": "harness_setup",
                          "startup_policy": args.startup_policy}))
        return 2


def run(args):
    if sys.platform != "win32":
        print(json.dumps({"status": "not_executed", "category": "native_windows_required",
                          "startup_policy": args.startup_policy}))
        return 2
    work = args.work.resolve()
    # Refuse reuse: stale gates cannot manufacture a passing scenario.
    work.mkdir(parents=True, exist_ok=False)
    for name in ("home", "runtime", "temp", "appdata", "localappdata"):
        (work / name).mkdir()
    os.environ["HERMES_HOME"] = str(work / "home")
    os.environ["HERMES_RUNTIME_DIR"] = str(work / "runtime")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    # Hermes imports occur only after binding scratch state.
    from native import Pump

    environment = {name: os.environ[name] for name in ("SystemRoot", "WINDIR", "PATH")
                   if name in os.environ}
    environment.update({
        "HERMES_HOME": str(work / "home"), "HERMES_RUNTIME_DIR": str(work / "runtime"),
        "HOME": str(work / "home"), "USERPROFILE": str(work / "home"),
        "APPDATA": str(work / "appdata"), "LOCALAPPDATA": str(work / "localappdata"),
        "TEMP": str(work / "temp"), "TMP": str(work / "temp"),
        "TMPDIR": str(work / "temp"), "PYTHONNOUSERSITE": "1",
    })
    roles = {"root": "root", "deny": "root", "short": "short", "suppressed": "short",
             "late": "late", "outstanding": "late", "exception": "exception",
             "breakpoint": "breakpoint", "bash": "root"}
    command = [sys.executable, str(Path(__file__).with_name("fixture.py").resolve()),
               "--work", str(work), "--role", roles[args.case]]
    if args.case == "bash":
        shell = discover_bash(environment)
        if shell is None:
            print(json.dumps({"status": "refused", "category": "git_bash_unavailable",
                              "startup_policy": args.startup_policy}))
            return 2
        script = build_bash_script(command, work)
        command = [shell, "--noprofile", "--norc", "-c", script]
        environment["PATH"] = str(Path(shell).parent) + os.pathsep + environment.get("PATH", "")
    pump = Pump(args.case, work, command, environment, startup_policy=args.startup_policy)
    # health: allow HX012 -- native creator/pump uses explicit scratch state, never profile lookups
    owner = threading.Thread(target=pump.run, name="spike-debug-owner", daemon=True)
    owner.start()
    if pump.ready.wait(8):
        if (work / "ran").exists() or not pump.suspend_verified or pump.done.is_set():
            pump.fail("admission")
        pump.authorize.set()
    else:
        pump.fail("admission_timeout")
        pump.authorize.set()
    if not pump.done.wait(35):
        print(json.dumps({"status": "refused", "category": "owner_deadline",
                          "startup_policy": args.startup_policy}), flush=True)
        # Default KILL_ON_DEBUGGER_EXIT remains enabled. A stranded owner cannot
        # keep the harness, debuggees, or CI alive indefinitely.
        os._exit(2)
    owner.join(timeout=1)
    if owner.is_alive():
        pump.fail("owner_join")
    if args.case == "suppressed":
        accepted = (pump.suppressed and pump.historical and pump.root_exit == 1
                    and pump.evidence.total > pump.evidence.retained
                    and pump.root_reaped and not confirmed(pump.evidence)
                    and pump.errors == {"proof"})
    else:
        accepted = (confirmed(pump.evidence) and not pump.errors
                    and case_outcome_matches(args.case, pump.root_exit,
                                             pump.forward_first, pump.forward_second))
        accepted = accepted and pump.suspend_verified and (pump.resumed != (args.case == "deny"))
        if args.case == "deny":
            accepted = accepted and not (work / "ran").exists()
        if args.case == "short":
            accepted = accepted and pump.historical
        if args.case in ("late", "outstanding"):
            accepted = accepted and pump.late_gate
        if args.case == "outstanding":
            accepted = accepted and pump.pending_cancel

    print(json.dumps({
        **({"bash_semantics": read_bash_diagnostics(work)}
           if args.case == "bash" and not owner.is_alive() else {}),
        "case": args.case, "status": "expected_rejection" if accepted and args.case == "suppressed"
        else "confirmed" if accepted else "refused", "accepted": accepted,
        "startup_policy": args.startup_policy,
        "proof": asdict(pump.evidence), "errors": sorted(pump.errors),
        "events": dict(zip(("exception", "thread_create", "process_create", "thread_exit",
                            "process_exit", "image_load", "image_unload", "debug_string", "rip"),
                           pump.events[1:])),
        "suspend_verified": pump.suspend_verified, "resumed": pump.resumed,
        "root_exit": pump.root_exit, "root_event_exit": pump.root_event_exit,
        "historical": pump.historical, "late_gate": pump.late_gate,
        "cancel_with_event": pump.pending_cancel,
        "forward_first": pump.forward_first, "forward_second": pump.forward_second,
        "first_unknown_startup": (asdict(pump.first_unknown_startup)
                                  if pump.first_unknown_startup is not None else None),
    }, sort_keys=True))
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
