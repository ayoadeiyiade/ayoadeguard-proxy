import argparse
import json
import os
import shutil
import stat
import sys

from . import policy

UNIX_SHIM_TEMPLATE = """#!/usr/bin/env bash
exec "{python}" -m ayoadeguard.shim "{command}" "$@"
"""

WINDOWS_SHIM_TEMPLATE = """@echo off
"{python}" -m ayoadeguard.shim "{command}" %*
"""

POWERSHELL_NAMES = {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}


def cmd_init(args):
    policy.ensure_dirs()
    pol = policy.load_policy()
    pol.setdefault("real_paths", {})
    pol.setdefault("rules", {})

    if args.preset == "balanced":
        pol["rules"] = dict(policy.PRESET_BALANCED)
        print("Applied 'balanced' preset (git/npm/pip allowed, risky commands ask, a few always denied).")
    else:
        for cmd in policy.GUARDED_COMMANDS:
            pol["rules"].setdefault(cmd, "deny")
        print("Applied strict preset (everything denied until explicitly allowed).")

    found, missing = [], []
    for cmd in policy.GUARDED_COMMANDS:
        real = shutil.which(cmd)
        if real:
            pol["real_paths"][cmd] = real
            found.append(cmd)
        else:
            missing.append(cmd)

    policy.save_policy(pol)
    _write_shims()

    print(f"\nGuarding {len(found)} commands: {', '.join(found)}")
    if missing:
        print(f"Not found on this system (skipped): {', '.join(missing)}")
    print(f"\nConfig, shims, and log live under {policy.HOME_DIR}")
    print("Run 'ayoadeguard status' to see current rules.")
    if policy.IS_WINDOWS:
        print(
            "\nNote: if you launch into PowerShell, AyoadeGuard redirects "
            "PowerShell's built-in rm/curl/wget/kill aliases to the guard, "
            "for whichever of those have a real program installed on this "
            "machine, so they route through the guard instead of PowerShell's "
            "own shortcuts."
        )


def _write_shims():
    policy.ensure_dirs()
    python = sys.executable
    pol = policy.load_policy()
    for cmd in pol.get("real_paths", {}):
        if policy.IS_WINDOWS:
            shim_path = policy.SHIM_DIR / f"{cmd}.bat"
            with open(shim_path, "w") as f:
                f.write(WINDOWS_SHIM_TEMPLATE.format(python=python, command=cmd))
        else:
            shim_path = policy.SHIM_DIR / cmd
            with open(shim_path, "w") as f:
                f.write(UNIX_SHIM_TEMPLATE.format(python=python, command=cmd))
            st = os.stat(shim_path)
            os.chmod(shim_path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def cmd_launch(args):
    if not policy.SHIM_DIR.exists():
        print("Run 'ayoadeguard init' first.", file=sys.stderr)
        sys.exit(1)

    command = args.command
    if command and command[0] == "--":
        command = command[1:]

    if not command:
        print("Usage: ayoadeguard launch -- <command> [args...]", file=sys.stderr)
        sys.exit(1)

    env = os.environ.copy()
    env["PATH"] = f"{policy.SHIM_DIR}{os.pathsep}{env.get('PATH', '')}"

    # PowerShell checks its own built-in aliases (rm, curl, wget, kill)
    # before ever consulting PATH, so a working shim still gets skipped
    # unless those aliases are cleared first in that session.
    if policy.IS_WINDOWS and command[0].lower() in POWERSHELL_NAMES:
        # PowerShell's built-in curl/wget/rm/kill aliases are marked
        # AllScope. Set-Alias with no -Option is treated as resetting
        # options to the default, which would strip AllScope, and
        # PowerShell refuses that outright even with -Force (confirmed by
        # the exact error it raises: "The AllScope option cannot be
        # removed"). Passing -Option AllScope explicitly keeps that flag
        # in place while still letting -Force override the read-only
        # protection on the value itself. This only works for guarded
        # commands that have a real shim file,
        # which requires a real underlying executable to exist on the
        # system. rm, wget, and kill typically have no native Windows
        # binary at all (unlike curl, which Windows ships by default), so
        # redirecting those aliases is skipped here rather than pointed at
        # a file that does not exist.
        pol = policy.load_policy()
        redirect_cmds = []
        skipped = []
        for alias in policy.POWERSHELL_BUILTIN_ALIASES:
            if alias in pol.get("real_paths", {}):
                shim_file = policy.SHIM_DIR / f"{alias}.bat"
                redirect_cmds.append(
                    f'Set-Alias -Name {alias} -Value "{shim_file}" -Option AllScope -Force'
                )
            else:
                skipped.append(alias)

        if redirect_cmds:
            redirect_cmd = "; ".join(redirect_cmds)
            command = [command[0], "-NoExit", "-Command", redirect_cmd]
            print(f"[AyoadeGuard] redirecting PowerShell's built-in aliases to the guard: {', '.join(a for a in policy.POWERSHELL_BUILTIN_ALIASES if a not in skipped)}")
        if skipped:
            print(f"[AyoadeGuard] no real executable found for: {', '.join(skipped)}, their PowerShell aliases are not guarded this session")

    print(f"[AyoadeGuard] launching with guarded PATH: {' '.join(command)}")

    target = shutil.which(command[0], path=env["PATH"])
    if not target:
        print(f"Could not find '{command[0]}' on PATH.", file=sys.stderr)
        sys.exit(1)

    os.execvpe(target, [target] + command[1:], env)


def cmd_allow(args):
    policy.set_rule(args.command, "allow")
    print(f"Allowed: {args.command}")


def cmd_deny(args):
    policy.set_rule(args.command, "deny")
    print(f"Denied: {args.command}")


def cmd_ask(args):
    policy.set_rule(args.command, "ask")
    print(f"Set to ask: {args.command} (live prompt each time)")


def cmd_status(args):
    pol = policy.load_policy()
    rules = pol.get("rules", {})
    if not rules:
        print("No rules set yet. Run 'ayoadeguard init' first.")
        return
    print(f"{'COMMAND':<12} RULE")
    for cmd, rule in sorted(rules.items()):
        print(f"{cmd:<12} {rule}")


def cmd_log(args):
    if not policy.LOG_FILE.exists():
        print("No activity logged yet.")
        return
    with open(policy.LOG_FILE) as f:
        lines = f.readlines()[-args.n:]
    for line in lines:
        entry = json.loads(line)
        marker = "OK " if entry["decision"].startswith("allowed") else "BLK"
        print(f"[{marker}] {entry['time']}  {entry['command']} {' '.join(entry.get('args', []))}  ({entry['decision']})")


def main():
    parser = argparse.ArgumentParser(prog="ayoadeguard")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Set up AyoadeGuard on this machine")
    p_init.add_argument("--preset", choices=["balanced", "strict"], default="balanced")
    p_init.set_defaults(func=cmd_init)

    p_launch = sub.add_parser("launch", help="Launch an agent with guarded PATH")
    p_launch.add_argument("command", nargs=argparse.REMAINDER)
    p_launch.set_defaults(func=cmd_launch)

    p_allow = sub.add_parser("allow", help="Allow a guarded command")
    p_allow.add_argument("command")
    p_allow.set_defaults(func=cmd_allow)

    p_deny = sub.add_parser("deny", help="Deny a guarded command")
    p_deny.add_argument("command")
    p_deny.set_defaults(func=cmd_deny)

    p_ask = sub.add_parser("ask", help="Prompt live each time a command runs")
    p_ask.add_argument("command")
    p_ask.set_defaults(func=cmd_ask)

    p_status = sub.add_parser("status", help="Show current rules")
    p_status.set_defaults(func=cmd_status)

    p_log = sub.add_parser("log", help="Show recent activity")
    p_log.add_argument("-n", type=int, default=20)
    p_log.set_defaults(func=cmd_log)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
