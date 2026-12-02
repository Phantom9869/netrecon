"""Atomic report writes and refusal of a directory output path."""
from pathlib import Path

import pytest

from netrecon.models import ReconReport
from netrecon.report import html_report, json_report
from netrecon.report.io import atomic_write_text


def test_json_and_html_saves_are_atomic(tmp_path, capsys):
    report = ReconReport(target="example.com")
    json_path = tmp_path / "report.json"
    html_path = tmp_path / "report.html"

    json_report.save(report, str(json_path))
    html_report.save(report, str(html_path))
    capsys.readouterr()

    assert json_path.is_file()
    assert "example.com" in json_path.read_text(encoding="utf-8")
    assert html_path.is_file()
    assert "example.com" in html_path.read_text(encoding="utf-8")
    assert list(tmp_path.glob(".netrecon-*.tmp")) == []

    json_report.save(report, str(json_path))
    assert list(tmp_path.glob(".netrecon-*.tmp")) == []


def test_save_refuses_a_directory(tmp_path, capsys):
    report = ReconReport(target="example.com")
    dest = tmp_path / "outdir"
    dest.mkdir()

    with pytest.raises(OSError, match="directory"):
        json_report.save(report, str(dest))
    with pytest.raises(OSError, match="directory"):
        html_report.save(report, str(dest))

    assert dest.is_dir()
    assert list(dest.iterdir()) == []
    assert list(tmp_path.glob(".netrecon-*.tmp")) == []
    capsys.readouterr()


def test_atomic_write_refuses_missing_parent(tmp_path):
    missing = tmp_path / "no-such-dir" / "report.json"
    with pytest.raises(OSError, match="No such directory"):
        atomic_write_text(str(missing), "{}")
    assert not missing.exists()


def test_main_reports_a_directory_output_as_an_error(tmp_path, monkeypatch, capsys):
    import netrecon.cli as cli
    import netrecon.modules.dns_enum as dns_enum

    dest = tmp_path / "outdir"
    dest.mkdir()

    def write_then_save(_target):
        cli._save_report(ReconReport(target="example.com"), str(dest), "json")

    monkeypatch.setattr(dns_enum, "run", write_then_save)
    with pytest.raises(SystemExit) as exc:
        cli.main(["dns", "example.com"])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "Error:" in err
    assert "directory" in err.lower()
    assert "Traceback" not in err
    assert dest.is_dir()
    assert list(dest.iterdir()) == []
