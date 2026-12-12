"""Tests for the one-click desktop launcher and its packaged-app paths."""
import socket
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import launcher  # noqa: E402


def fake_streamlit(monkeypatch):
    seen = {}

    def main():
        seen["argv"] = list(sys.argv)
        return 0

    package = types.ModuleType("streamlit")
    web = types.ModuleType("streamlit.web")
    cli = types.ModuleType("streamlit.web.cli")
    cli.main = main
    web.cli = cli
    package.web = web
    monkeypatch.setitem(sys.modules, "streamlit", package)
    monkeypatch.setitem(sys.modules, "streamlit.web", web)
    monkeypatch.setitem(sys.modules, "streamlit.web.cli", cli)
    return seen


def test_app_script_is_the_streamlit_app():
    assert launcher.app_script() == ROOT / "keyvault_app.py"
    assert launcher.app_script().is_file()


def test_bundle_dir_uses_pyinstaller_extraction_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert launcher.bundle_dir() == tmp_path
    assert launcher.app_script() == tmp_path / "keyvault_app.py"


def test_streamlit_command_stays_local_and_headless():
    command = launcher.streamlit_command(9123)
    assert command[:2] == ["streamlit", "run"]
    assert command[2].endswith("keyvault_app.py")
    assert "--server.address" in command and command[command.index("--server.address") + 1] == "127.0.0.1"
    assert command[command.index("--server.port") + 1] == "9123"
    assert command[command.index("--server.headless") + 1] == "true"
    assert command[command.index("--browser.gatherUsageStats") + 1] == "false"
    assert command[command.index("--global.developmentMode") + 1] == "false"


def test_find_free_port_skips_a_busy_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        taken = busy.getsockname()[1]
        assert launcher.find_free_port(taken) != taken


def test_configure_data_dir_does_nothing_for_a_source_checkout(monkeypatch):
    monkeypatch.delenv("API_COLLECTOR_DIR", raising=False)
    monkeypatch.setattr(launcher, "is_frozen", lambda: False)
    assert launcher.configure_data_dir() is None
    assert "API_COLLECTOR_DIR" not in launcher.os.environ


def test_configure_data_dir_persists_for_a_packaged_app(monkeypatch, tmp_path):
    monkeypatch.delenv("API_COLLECTOR_DIR", raising=False)
    monkeypatch.setattr(launcher, "is_frozen", lambda: True)
    monkeypatch.setattr(launcher, "user_data_dir", lambda: tmp_path / "KeyScout")
    data = launcher.configure_data_dir()
    assert data == tmp_path / "KeyScout"
    assert data.is_dir()
    assert launcher.os.environ["API_COLLECTOR_DIR"] == str(data)


def test_explicit_data_dir_wins(monkeypatch, tmp_path):
    explicit = tmp_path / "custom"
    monkeypatch.setenv("API_COLLECTOR_DIR", str(explicit))
    monkeypatch.setattr(launcher, "is_frozen", lambda: True)
    assert launcher.configure_data_dir() is None
    assert launcher.os.environ["API_COLLECTOR_DIR"] == str(explicit)


def test_user_data_dir_uses_platform_locations(monkeypatch, tmp_path):
    monkeypatch.delenv("API_COLLECTOR_DIR", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))
    assert launcher.user_data_dir() == tmp_path / "AppData" / "KeyScout"

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(launcher.Path, "home", lambda: tmp_path)
    assert launcher.user_data_dir() == tmp_path / "Library" / "Application Support" / "KeyScout"

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert launcher.user_data_dir() == tmp_path / "xdg" / "KeyScout"


def test_main_starts_streamlit_without_opening_a_browser(monkeypatch):
    seen = fake_streamlit(monkeypatch)
    monkeypatch.setattr(launcher, "find_free_port", lambda preferred: 9123)
    monkeypatch.setattr(launcher, "configure_data_dir", lambda: None)
    monkeypatch.setattr(launcher.os, "chdir", lambda path: None)
    monkeypatch.setattr(launcher, "open_browser_when_ready", lambda *a, **k: pytest.fail("browser opened"))

    assert launcher.main(["--no-browser", "--port", "9123"]) == 0
    assert seen["argv"] == launcher.streamlit_command(9123)


def test_main_reports_a_missing_app(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(launcher, "app_script", lambda: tmp_path / "missing.py")
    assert launcher.main(["--no-browser"]) == 1
    assert "cannot find" in capsys.readouterr().err
