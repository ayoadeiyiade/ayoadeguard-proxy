# AyoadeGuard dev proxy

[![tests](https://github.com/ayoadeiyiade/ayoadeguard-proxy/actions/workflows/tests.yml/badge.svg)](https://github.com/ayoadeiyiade/ayoadeguard-proxy/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

A local command allowlist for AI coding agents. Runs entirely on your
machine, no network calls, no accounts.

Coding agents such as Claude Code, Codex and Cursor run real shell commands
on your machine. Most of the time that's fine. Sometimes it's `rm -rf`,
`curl | bash` or `sudo` that you never meant to approve. AyoadeGuard puts a
human back in the loop for exactly those commands, without slowing down the
ones you trust.

```
$ ayoadeguard launch -- claude

[AyoadeGuard] approval needed
  command: rm -rf build/
  in:      /home/you/project
  allow once (o) / always allow (a) / deny (d) [60s, defaults to deny]:
```

AyoadeGuard is part of a small suite on keeping autonomous agents
accountable. The other piece, a Chrome extension that pauses agent-driven
checkout clicks for approval, is released separately.

## How it works

Coding agents run normal shell commands, the same way you would type them.
AyoadeGuard puts a folder of stand-in versions of risky commands (`rm`,
`sudo`, `curl`, `git`, `npm`, etc.) at the front of your PATH before
launching the agent. When the agent runs one of those commands, it hits
the stand-in first, which checks your policy, logs the attempt, and either
runs the real command, blocks it, or asks you live.

## Setup

```
pip install -e .
ayoadeguard init --preset balanced
```

`balanced` allows common development commands (`git`, `npm`, `pip`)
outright, sets genuinely risky but plausible commands (`rm`, `curl`,
`sudo`, `docker`, `chmod`, `kill`, and more) to ask before running, and
permanently denies commands with no real use for a coding agent
(`shutdown`, `reboot`, `mkfs`).

## Using it

```
ayoadeguard launch -- claude-code
```

Replace `claude-code` with whatever command starts your agent.

```
ayoadeguard status
ayoadeguard allow docker
ayoadeguard ask npm
ayoadeguard deny rm
ayoadeguard log
```

Everything lives under `~/.ayoadeguard/` (policy, shims, log file).

## Platform support

**macOS and Linux.** Fully supported. The stand-in commands are bash
scripts, and the live approval prompt uses `/dev/tty`, a direct line to
the terminal separate from whatever the agent itself is reading or
writing.

**Windows, native cmd or PowerShell.** Supported as of this version. The
stand-in commands are generated as `.bat` files instead of bash scripts,
since Windows cannot execute an extensionless shebang script. The live
approval prompt uses `CONIN$`/`CONOUT$`, the Windows equivalent of
`/dev/tty`.

PowerShell specifically has built-in shortcuts for `rm`, `curl`, `wget`,
and `kill` that it checks before ever consulting PATH, which would skip
the guard entirely. When you run `ayoadeguard launch -- powershell` (or
`pwsh`), AyoadeGuard automatically clears those four aliases for that
session before handing control back to you, so they route through the
guard like every other guarded command. This only affects the launched
session, your normal PowerShell sessions elsewhere are untouched.

**Windows, WSL.** Fully supported, behaves identically to Linux since
it's a real Linux environment.

## Honest limitations

- **Not a true sandbox.** This works by manipulating PATH (and, on
  PowerShell, clearing built-in aliases). A command invoked by its exact
  full file path instead of its usual name skips the stand-in entirely.
  This catches the overwhelming majority of real agent behavior, but a
  determined or malicious process could bypass it. Real isolation would
  mean running the agent inside a container or sandbox, a bigger build
  for a later version.
- **Only a curated list of commands is guarded.** Anything not on that
  list runs exactly as it would without AyoadeGuard.
- **The approval timeout is fixed at 60 seconds.** No response in that
  window is treated as deny, on every platform.
- **No queued review yet.** A command that times out is simply blocked,
  there's no way to review and approve it after the fact.

## Development

```
pip install -e ".[dev]"
pytest
```

The tests cover the policy store, both presets, shim generation, and every
decision path in the gatekeeper (allow, deny, ask with each possible answer,
missing binaries, and the headless fallback to deny). They point AyoadeGuard
at a temporary folder, so your real `~/.ayoadeguard` is never touched. CI
runs them on Linux, macOS and Windows.

## Roadmap

- Real sandboxing (container or OS-level isolation) for a true,
  unbypassable allowlist
- A queue for timed-out or missed approvals, reviewable later
- Optional hosted sync for policy and logs across a team, opt-in only,
  local enforcement stays the source of truth either way
- Packaged binary (no Python/pip required) via PyInstaller

## Author

Built by [Ayoade Victor Iyiade](https://ayoadeiyiade.vercel.app). Licensed
under MIT.
