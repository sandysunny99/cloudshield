"""Offline workflow regression tests. Docker and all remote calls are replaced."""

from pathlib import Path
import subprocess
from unittest.mock import Mock

import pytest

from scripts import scheduled_scan as job


def test_temporary_pull_failure_uses_isolated_config(monkeypatch):
    run = Mock(side_effect=[Mock(returncode=1), Mock(returncode=0)])
    monkeypatch.setattr(job.subprocess, "run", run)
    pause = Mock()
    monkeypatch.setattr(job.time, "sleep", pause)
    assert job.pull_public("python:3.11-slim")
    command = run.call_args.args[0]
    assert command[:2] == ["docker", "--config"]
    assert command[3:] == ["pull", "python:3.11-slim"]
    assert not Path(command[2]).exists()
    pause.assert_called_once_with(5)


def test_failed_pull_keeps_evidence_and_runs_next_image(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("IMAGES", "one:1, two:2")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))
    monkeypatch.setattr(job.time, "sleep", Mock())
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[-1] == "one:1":
            return Mock(returncode=1)
        if "--out" in cmd:
            (Path(cmd[-1]) / "summary.md").write_text("verified", encoding="utf-8")
        return Mock(returncode=0)

    monkeypatch.setattr(job.subprocess, "run", run)
    assert job.main() == 1
    assert sum(cmd[-1] == "one:1" for cmd in calls) == 3
    assert "pull" in Path("results/1/summary.md").read_text()
    assert "verified" in Path("summary").read_text()
    assert calls[-1][:3] == ["docker", "rm", "-f"]


@pytest.mark.parametrize("failed_step", ["start", "verify", None])
def test_cleanup_and_status_on_each_path(tmp_path, monkeypatch, failed_step):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    monkeypatch.setattr(job, "pull_public", lambda _: True)
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if (cmd[1] == "run" and failed_step == "start") or ("--out" in cmd and failed_step == "verify"):
            raise subprocess.CalledProcessError(1, cmd)
        if "--out" in cmd:
            (Path(cmd[-1]) / "summary.md").write_text("verified", encoding="utf-8")

    monkeypatch.setattr(job.subprocess, "run", run)
    assert job.scan("test:1", tmp_path / "1") == (failed_step is None)
    assert calls[-1] == ["docker", "rm", "-f", calls[0][4]]
    assert "--read-only" in calls[0] and "--pull=never" in calls[0]
    assert calls[0][calls[0].index("--network") + 1] == "none"
