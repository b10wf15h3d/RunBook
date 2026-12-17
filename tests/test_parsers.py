"""Parser tests using saved sample output, including malformed samples to prove the 'parse failed' path."""
import shutil

import pytest

from conftest import FIXTURES
from modules.base import ParseError
from modules.feroxbuster import module as ferox
from modules.nikto import module as nikto
from modules.nmap import module as nmap
from modules.whatweb import module as whatweb


def stage(tmp_path, fixture, name):
    shutil.copy(FIXTURES / fixture, tmp_path / name)
    return tmp_path


def test_nmap(tmp_path):
    result = nmap.parse(stage(tmp_path, "nmap.xml", "nmap.xml"), "portal.example.test")
    assert result.status == "ok"
    urls = sorted(s.url for s in result.services if s.url)
    assert urls == ["http://portal.example.test", "https://portal.example.test",
                    "https://portal.example.test:8443"]
    assert len(result.services) == 5
    assert "5 open port(s), 3 web service(s)" in result.summary
    assert all(f.raw_file == "nmap.txt" for f in result.findings)
    ssh = next(s for s in result.services if s.port == 22)
    assert ssh.product == "OpenSSH" and not ssh.url


@pytest.mark.parametrize("fixture", ["nmap_malformed.xml", "nmap_incomplete.xml"])
def test_nmap_bad(tmp_path, fixture):
    with pytest.raises(ParseError):
        nmap.parse(stage(tmp_path, fixture, "nmap.xml"), "x")


def test_missing_output(tmp_path):
    with pytest.raises(ParseError, match="was not created"):
        nmap.parse(tmp_path, "x")


def test_whatweb(tmp_path):
    result = whatweb.parse(stage(tmp_path, "whatweb.json", "whatweb.json"), "https://portal.example.test")
    assert result.status == "ok"
    titles = [f.title for f in result.findings]
    assert titles[0].startswith("Technologies detected (11)")
    assert "Version disclosed: nginx 1.24.0" in titles
    assert "Version disclosed: JQuery 3.6.0" in titles


def test_whatweb_empty_is_not_clean(tmp_path):
    result = whatweb.parse(stage(tmp_path, "whatweb_empty.json", "whatweb.json"), "x")
    assert result.status == "empty"


def test_whatweb_malformed(tmp_path):
    with pytest.raises(ParseError):
        whatweb.parse(stage(tmp_path, "whatweb_malformed.json", "whatweb.json"), "x")


def test_nikto(tmp_path):
    result = nikto.parse(stage(tmp_path, "nikto.json", "nikto.json"), "https://portal.example.test")
    assert result.status == "ok"
    assert len(result.findings) == 3
    assert all(f.severity == "unrated" for f in result.findings)
    assert "Nikto ID 006682" in result.findings[2].detail


def test_nikto_malformed(tmp_path):
    with pytest.raises(ParseError):
        nikto.parse(stage(tmp_path, "nikto_malformed.json", "nikto.json"), "x")


def test_ferox(tmp_path):
    result = ferox.parse(stage(tmp_path, "ferox.json", "ferox.json"), "https://portal.example.test")
    assert result.status == "ok"
    assert result.findings[0].title == "4 path(s) discovered"
    sensitive = sorted(f.title for f in result.findings[1:])
    assert sensitive == ["Potentially sensitive path: /.git/HEAD", "Potentially sensitive path: /admin"]
    assert "2 potentially sensitive" in result.summary


def test_ferox_malformed(tmp_path):
    with pytest.raises(ParseError):
        ferox.parse(stage(tmp_path, "ferox_malformed.json", "ferox.json"), "x")


def test_ferox_empty_is_not_clean(tmp_path):
    result = ferox.parse(stage(tmp_path, "ferox_empty.json", "ferox.json"), "x")
    assert result.status == "empty"
    assert "may not have completed" in result.summary
