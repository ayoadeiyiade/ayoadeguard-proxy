"""Policy storage for AyoadeGuard.

Everything lives under ~/.ayoadeguard/ so it is local first: no network
calls, no accounts, nothing leaves the machine.
"""

import json
import platform
import os
from pathlib import Path

HOME_DIR = Path.home() / ".ayoadeguard"
SHIM_DIR = HOME_DIR / "shims"
POLICY_FILE = HOME_DIR / "policy.json"
LOG_FILE = HOME_DIR / "log.jsonl"

IS_WINDOWS = platform.system() == "Windows"

# Commands AyoadeGuard knows how to guard. Anything not in this list is left
# completely alone (see README for why this is a curated list rather than a
# true whole-system allowlist).
GUARDED_COMMANDS = [
    "rm", "sudo", "dd", "mkfs", "shutdown", "reboot",
    "curl", "wget", "chmod", "chown", "kill", "pkill",
    "npm", "pip", "pip3", "git", "docker", "ssh", "scp",
    "crontab", "systemctl",
]

# PowerShell ships built-in aliases that shadow some of these names and get
# checked before PowerShell ever consults PATH, so a PATH-based shim never
# gets a chance to run. These need to be cleared at launch time when the
# target shell is PowerShell.
POWERSHELL_BUILTIN_ALIASES = ["rm", "curl", "wget", "kill"]

PRESET_BALANCED = {
    "git": "allow",
    "npm": "allow",
    "pip": "allow",
    "pip3": "allow",
    "curl": "ask",
    "wget": "ask",
    "rm": "ask",
    "sudo": "ask",
    "chmod": "ask",
    "chown": "ask",
    "kill": "ask",
    "pkill": "ask",
    "docker": "ask",
    "ssh": "ask",
    "scp": "ask",
    "dd": "deny",
    "mkfs": "deny",
    "shutdown": "deny",
    "reboot": "deny",
    "crontab": "deny",
    "systemctl": "deny",
}


def ensure_dirs():
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    SHIM_DIR.mkdir(parents=True, exist_ok=True)


def load_policy():
    if not POLICY_FILE.exists():
        return {"real_paths": {}, "rules": {}}
    with open(POLICY_FILE) as f:
        return json.load(f)


def save_policy(policy):
    ensure_dirs()
    with open(POLICY_FILE, "w") as f:
        json.dump(policy, f, indent=2)


def get_rule(policy, command):
    """Default is deny: this is meant to be an allowlist, not a blocklist."""
    return policy.get("rules", {}).get(command, "deny")


def set_rule(command, mode):
    policy = load_policy()
    policy.setdefault("rules", {})[command] = mode
    save_policy(policy)
