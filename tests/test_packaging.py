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
