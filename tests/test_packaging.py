"""Packaging: bundled wordlist and console script entry."""
from pathlib import Path

from netrecon.modules import subdomains


def test_default_wordlist_is_bundled_in_the_package():
    path = subdomains.DEFAULT_WORDLIST
    assert path.is_file()
    # Prefer the package copy so `pip install` still finds the list.
    package_copy = Path(subdomains.__file__).resolve().parent.parent / "wordlists" / "common.txt"
    assert package_copy.is_file()
    assert path.resolve() == package_copy.resolve()
    words = [line.strip() for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")]
    assert "www" in words
    assert "mail" in words


def test_help_does_not_print_the_banner(capsys):
    import pytest

    from netrecon.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "usage:" in out
    assert "_ __" not in out
    assert "Network reconnaissance toolkit" in out


def test_ctrl_c_exits_130(monkeypatch, capsys):
    import pytest

    import netrecon.cli as cli
    import netrecon.modules.dns_enum as dns_enum

    def boom(_target):
        raise KeyboardInterrupt

    monkeypatch.setattr(dns_enum, "run", boom)
    with pytest.raises(SystemExit) as exc:
        cli.main(["dns", "example.com"])
    assert exc.value.code == 130
    captured = capsys.readouterr()
    assert "Interrupted" in captured.err
    assert "Traceback" not in captured.err
    assert "Traceback" not in captured.out

