"""Clipboard guard: clears only the saved key, only if still there. Never touches the real clipboard."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import clipboard_guard as cg  # noqa: E402

KEY = "sk-ant-api03-" + "z" * 40


def fake_board(monkeypatch, content):
    board = {"v": content, "cleared": 0}
    monkeypatch.setattr(cg, "read", lambda: board["v"])

    def clear():
        board["v"], board["cleared"] = "", board["cleared"] + 1
        return True
    monkeypatch.setattr(cg, "clear", clear)
    return board


def test_clears_when_key_still_there(monkeypatch):
    b = fake_board(monkeypatch, KEY + "\n")
    assert cg.clear_if_unchanged(KEY) and b["cleared"] == 1 and b["v"] == ""


def test_leaves_something_you_copied_since(monkeypatch):
    b = fake_board(monkeypatch, "my shopping list")
    assert not cg.clear_if_unchanged(KEY) and b["cleared"] == 0


def test_unreadable_clipboard_does_nothing(monkeypatch):
    b = fake_board(monkeypatch, None)
    assert not cg.clear_if_unchanged(KEY) and b["cleared"] == 0


def test_timer_fires_after_delay(monkeypatch):
    b = fake_board(monkeypatch, KEY)
    monkeypatch.setattr(cg, "supported", lambda: True)
    t = cg.schedule_clear(KEY, seconds=0.05)
    t.join(2)
    assert b["cleared"] == 1


def test_key_never_on_a_command_line(monkeypatch):
    calls = []
    monkeypatch.setattr(cg.subprocess, "run", lambda cmd, **kw: calls.append((cmd, kw)) or
                        type("R", (), {"returncode": 0, "stdout": KEY.encode()})())
    for plat in ("darwin", "win32"):
        monkeypatch.setattr(cg.sys, "platform", plat)
        cg.clear_if_unchanged(KEY)
    assert calls and all(KEY not in " ".join(c) for c, _ in calls)
