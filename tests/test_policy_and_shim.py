"""Tests for AyoadeGuard's policy store and shim gatekeeper.

Every test points AyoadeGuard's home folder at a temporary directory, so the
real ~/.ayoadeguard is never touched.
"""

import json
import sys

import pytest

from ayoadeguard import cli, policy, shim


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    home = tmp_path / ".ayoadeguard"
    monkeypatch.setattr(policy, "HOME_DIR", home)
    monkeypatch.setattr(policy, "SHIM_DIR", home / "shims")
    monkeypatch.setattr(policy, "POLICY_FILE", home / "policy.json")
    monkeypatch.setattr(policy, "LOG_FILE", home / "log.jsonl")
    return home


def read_log():
    with open(policy.LOG_FILE) as f:
        return [json.loads(line) for line in f]


# ---------- policy ----------

def test_unknown_command_defaults_to_deny():
    assert policy.get_rule({"rules": {}}, "rm") == "deny"


def test_set_rule_round_trips(isolated_home):
    policy.set_rule("docker", "ask")
    assert policy.get_rule(policy.load_policy(), "docker") == "ask"
    assert (isolated_home / "policy.json").exists()


def test_balanced_preset_shape():
    preset = policy.PRESET_BALANCED
    assert preset["git"] == "allow"
    assert preset["rm"] == "ask"
    assert preset["shutdown"] == "deny"
    assert set(preset.values()) <= {"allow", "ask", "deny"}
    assert set(preset) <= set(policy.GUARDED_COMMANDS)


# ---------- init ----------

def test_init_writes_policy_and_shims(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which",
                        lambda c, *a, **k: f"/usr/bin/{c}" if c in ("git", "rm") else None)
    cli.cmd_init(type("Args", (), {"preset": "balanced"})())

    pol = policy.load_policy()
    assert pol["real_paths"] == {"git": "/usr/bin/git", "rm": "/usr/bin/rm"}
    assert pol["rules"]["rm"] == "ask"

    shims = sorted(p.name for p in policy.SHIM_DIR.iterdir())
    expected = ["git.bat", "rm.bat"] if policy.IS_WINDOWS else ["git", "rm"]
    assert shims == expected


def test_strict_preset_denies_everything(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda c, *a, **k: None)
    cli.cmd_init(type("Args", (), {"preset": "strict"})())
    rules = policy.load_policy()["rules"]
    assert set(rules.values()) == {"deny"}
    assert set(rules) == set(policy.GUARDED_COMMANDS)


# ---------- shim decisions ----------

def run_shim(monkeypatch, command, *args):
    """Run the shim as if the stand-in for `command` was called. Returns the
    exit code and the argv the real command would have received (or None)."""
    called = {}

    def fake_run(argv):
        called["argv"] = argv
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(shim.subprocess, "run", fake_run)
    monkeypatch.setattr(sys, "argv", ["shim", command, *args])
    with pytest.raises(SystemExit) as exc:
        shim.main()
    return exc.value.code, called.get("argv")


def write_policy(rules, real_paths):
    policy.save_policy({"rules": rules, "real_paths": real_paths})


def test_allowed_command_runs_real_binary(monkeypatch):
    write_policy({"git": "allow"}, {"git": "/usr/bin/git"})
    code, argv = run_shim(monkeypatch, "git", "status")
    assert code == 0
    assert argv == ["/usr/bin/git", "status"]
    assert read_log()[-1]["decision"] == "allowed"


def test_denied_command_is_blocked(monkeypatch):
    write_policy({"shutdown": "deny"}, {"shutdown": "/sbin/shutdown"})
    code, argv = run_shim(monkeypatch, "shutdown", "-h", "now")
    assert code == 126
    assert argv is None
    entry = read_log()[-1]
    assert entry["decision"] == "blocked"
    assert entry["reason"] == "denied by policy"


def test_command_without_real_binary_is_blocked(monkeypatch):
    write_policy({"rm": "allow"}, {})
    code, argv = run_shim(monkeypatch, "rm", "-rf", "build")
    assert code == 126
    assert argv is None
    assert read_log()[-1]["reason"] == "unknown command"


@pytest.mark.parametrize("answer, expect_run", [
    ("once", True),
    ("always", True),
    ("deny", False),
    ("timeout", False),
])
def test_ask_respects_human_answer(monkeypatch, answer, expect_run):
    write_policy({"rm": "ask"}, {"rm": "/bin/rm"})
    monkeypatch.setattr(shim, "prompt_via_console", lambda *a: answer)
    code, argv = run_shim(monkeypatch, "rm", "old.log")
    assert (argv is not None) == expect_run
    assert code == (0 if expect_run else 126)


def test_always_allow_updates_policy(monkeypatch):
    write_policy({"docker": "ask"}, {"docker": "/usr/bin/docker"})
    monkeypatch.setattr(shim, "prompt_via_console", lambda *a: "always")
    run_shim(monkeypatch, "docker", "ps")
    assert policy.get_rule(policy.load_policy(), "docker") == "allow"


def test_no_terminal_means_deny(monkeypatch):
    """Headless runs (CI, background agents) have nobody to ask, so the
    answer must fall back to deny rather than silently allowing."""
    monkeypatch.setattr(shim, "_prompt_unix", lambda m: None)
    monkeypatch.setattr(shim, "_prompt_windows", lambda m: None)
    assert shim.prompt_via_console("rm", ["-rf", "/"], "/tmp") == "deny"


@pytest.mark.parametrize("typed, expected", [
    ("o", "once"), ("once", "once"), ("a", "always"),
    ("d", "deny"), ("", "deny"), ("yes", "deny"),
])
def test_prompt_answer_parsing(monkeypatch, typed, expected):
    monkeypatch.setattr(shim, "_prompt_unix", lambda m: typed)
    monkeypatch.setattr(shim, "_prompt_windows", lambda m: typed)
    assert shim.prompt_via_console("rm", [], "/tmp") == expected
