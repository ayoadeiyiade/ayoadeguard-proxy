"""AyoadeGuard shim gatekeeper.

Every stand-in command calls into this module with the real command name
and whatever arguments were passed. This decides whether to run the real
binary, and logs the decision either way.

Invoked as: python -m ayoadeguard.shim <command_name> [args...]
"""

import datetime
import json
import os
import subprocess
import sys

from . import policy

APPROVAL_TIMEOUT_SECONDS = 60


def log_entry(entry):
    policy.ensure_dirs()
    entry["time"] = datetime.datetime.now().isoformat()
    entry["cwd"] = os.getcwd()
    with open(policy.LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")


def _prompt_unix(message):
    import select
    try:
        tty = os.open("/dev/tty", os.O_RDWR)
    except OSError:
        return None  # no terminal attached, nobody to ask

    try:
        os.write(tty, message.encode())
        ready, _, _ = select.select([tty], [], [], APPROVAL_TIMEOUT_SECONDS)
        if not ready:
            os.write(tty, b"\n[AyoadeGuard] no response, denying.\n")
            return "timeout"
        return os.read(tty, 16).decode().strip().lower()
    finally:
        os.close(tty)


def _prompt_windows(message):
    # CONOUT$ is a direct line to the real console for output, separate
    # from whatever a parent process has redirected stdout to.
    #
    # For input, msvcrt reads keystrokes directly from the console one at a
    # time, the same low-level mechanism Windows itself uses for prompts
    # like "press any key to continue". Opening a second CONIN$ handle
    # alongside the console's own input tracking caused garbled, dropped
    # keystrokes, this avoids that by not opening a competing handle.
    import msvcrt
    import time

    try:
        console_out = open("CONOUT$", "w")
    except OSError:
        return None  # no console attached, nobody to ask

    try:
        console_out.write(message)
        console_out.flush()

        chars = []
        start = time.time()
        while True:
            if msvcrt.kbhit():
                ch = msvcrt.getwche()  # reads and echoes one character
                if ch in ("\r", "\n"):
                    console_out.write("\n")
                    console_out.flush()
                    break
                if ch == "\b":
                    if chars:
                        chars.pop()
                    continue
                chars.append(ch)

            if time.time() - start > APPROVAL_TIMEOUT_SECONDS:
                console_out.write("\n[AyoadeGuard] no response, denying.\n")
                console_out.flush()
                return "timeout"

            time.sleep(0.05)

        return "".join(chars).strip().lower()
    finally:
        console_out.close()


def prompt_via_console(command_name, args, cwd):
    """Ask the human directly, bypassing whatever the agent is doing with
    stdin/stdout. Returns 'once', 'always', or 'deny'.
    """
    message = (
        f"\n[AyoadeGuard] approval needed\n"
        f"  command: {command_name} {' '.join(args)}\n"
        f"  in:      {cwd}\n"
        f"  allow once (o) / always allow (a) / deny (d) "
        f"[{APPROVAL_TIMEOUT_SECONDS}s, defaults to deny]: "
    )

    if policy.IS_WINDOWS:
        answer = _prompt_windows(message)
    else:
        answer = _prompt_unix(message)

    if answer is None:
        return "deny"  # no terminal/console available, nobody to ask
    if answer == "timeout":
        return "timeout"
    if answer.startswith("a"):
        return "always"
    if answer.startswith("o"):
        return "once"
    return "deny"


def run_real(real_path, args):
    """Run the real command and exit with its exit code. Uses subprocess
    rather than os.execv so behavior is identical on Windows and Unix.
    """
    result = subprocess.run([real_path] + args)
    sys.exit(result.returncode)


def main():
    if len(sys.argv) < 2:
        print("ayoadeguard shim: missing command name", file=sys.stderr)
        sys.exit(1)

    command_name = sys.argv[1]
    args = sys.argv[2:]
    cwd = os.getcwd()

    pol = policy.load_policy()
    rule = policy.get_rule(pol, command_name)
    real_path = pol.get("real_paths", {}).get(command_name)

    if not real_path:
        log_entry({"command": command_name, "args": args, "decision": "blocked",
                    "reason": "unknown command"})
        print(f"[AyoadeGuard] blocked: {command_name} (not found on this system)",
              file=sys.stderr)
        sys.exit(126)

    if rule == "allow":
        log_entry({"command": command_name, "args": args, "decision": "allowed"})
        run_real(real_path, args)

    if rule == "ask":
        result = prompt_via_console(command_name, args, cwd)
        if result in ("once", "always"):
            if result == "always":
                policy.set_rule(command_name, "allow")
            log_entry({"command": command_name, "args": args,
                        "decision": f"allowed ({result})"})
            run_real(real_path, args)
        log_entry({"command": command_name, "args": args,
                    "decision": "blocked", "reason": result})
        print(f"[AyoadeGuard] blocked: {command_name} {' '.join(args)}",
              file=sys.stderr)
        sys.exit(126)

    # rule == "deny"
    log_entry({"command": command_name, "args": args, "decision": "blocked",
                "reason": "denied by policy"})
    print(
        f"[AyoadeGuard] blocked: {command_name} {' '.join(args)}\n"
        f"This command is denied. Run 'ayoadeguard allow {command_name}' "
        f"or 'ayoadeguard ask {command_name}' to change that.",
        file=sys.stderr,
    )
    sys.exit(126)


if __name__ == "__main__":
    main()
