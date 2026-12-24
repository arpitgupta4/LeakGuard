import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.cli import main

ROOT = Path(__file__).resolve().parents[1]
FAKE = "AKIA" + "IOSFODNN7EXAMPLE"


def git(*args, check=True):
    return subprocess.run(["git", *args], check=check, text=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    git("config", "user.name", "Demo")
    git("config", "user.email", "demo@example.invalid")
    git("config", "commit.gpgsign", "false")
    return tmp_path


def test_file_output_is_masked(repo, capsys):
    Path("demo.env").write_text("APP=demo\nID=" + FAKE)
    assert main(["demo.env"]) == 1
    text = capsys.readouterr().out
    assert FAKE not in text and ":2 CRITICAL" in text and "AKI*" in text
    assert not Path("leakguard.db").exists()
    assert main(["missing.txt"]) == 2


def test_noncritical_is_advisory(repo, capsys):
    Path("data.txt").write_text("abcdefghijklmnopqrstuvwx")
    assert main(["data.txt"]) == 0
    assert "MEDIUM" in capsys.readouterr().out


def test_staged_ignore_is_scoped(repo, capsys):
    Path(".leakguardignore").write_text("# Synthetic cases\nfixtures/*.txt\n")
    Path("fixtures").mkdir()
    Path("fixtures/example.txt").write_text(FAKE)
    git("add", ".")
    assert main(["--staged"]) == 0
    assert "skipped 1" in capsys.readouterr().out
    Path("real file.env").write_text(FAKE)
    git("add", "real file.env")
    Path(".leakguardignore").write_text("*\n")
    assert main(["--staged"]) == 1
    assert "real file.env" in capsys.readouterr().out


def test_hook_checks_index_instead_of_worktree(repo, monkeypatch):
    shutil.copytree(ROOT / ".githooks", repo / ".githooks")
    git("config", "core.hooksPath", ".githooks")
    monkeypatch.setenv("PYTHONPATH", str(ROOT))
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    path = Path("file with spaces.env")
    path.write_text(FAKE)
    git("add", str(path))
    path.write_text("clean")
    blocked = git("commit", "-m", "must fail", check=False)
    assert blocked.returncode != 0 and "CRITICAL" in blocked.stderr
    assert FAKE not in blocked.stdout + blocked.stderr
    git("add", str(path))
    path.write_text(FAKE)
    git("commit", "-m", "only clean text staged")
    assert git("show", "HEAD:" + str(path)).stdout == "clean"
    git("rm", "--cached", str(path))
    assert main(["--staged"]) == 0


def test_skips_binary_and_no_changes(repo):
    assert main(["--staged"]) == 0
    Path("blob.bin").write_bytes(b"\0" + FAKE.encode())
    git("add", "blob.bin")
    assert main(["--staged"]) == 0
