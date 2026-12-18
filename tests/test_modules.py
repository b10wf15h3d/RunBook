import pytest

from modules.base import Context
from modules.feroxbuster import module as ferox
from modules.nikto import module as nikto
from modules.nmap import module as nmap
from modules.whatweb import module as whatweb


def test_nmap_command_defaults():
    opts = nmap.resolve_options({}, production=False)
    cmd = nmap.build_command("portal.example.test", opts, Context())
    assert cmd == ["nmap", "-sT", "-sV", "-sC", "-Pn", "-T3", "--top-ports", "1000", "--open",
                   "-oX", "nmap.xml", "-oN", "nmap.txt", "portal.example.test"]
    # Default scripts are on for production targets too
    assert nmap.resolve_options({}, production=True)["scripts"] == "on"
    off = nmap.resolve_options({"scripts": "off"}, production=False)
    assert "-sC" not in nmap.build_command("portal.example.test", off, Context())


def test_production_defaults_are_gentler():
    assert nmap.resolve_options({}, production=True)["timing"] == "T2"
    assert nikto.resolve_options({}, production=True)["pause"] == "1"
    prod = ferox.resolve_options({}, production=True)
    assert prod["rate"] == "10" and prod["depth"] == "1"


def test_explicit_choice_beats_default_unless_reset():
    assert nmap.resolve_options({"timing": "T4"}, production=True)["timing"] == "T4"
    assert nmap.resolve_options({"timing": "T4"}, production=True, use_defaults=True)["timing"] == "T2"


@pytest.mark.parametrize("module,name,value", [
    (nmap, "timing", "T5"),
    (nmap, "ports", "1-65535; rm -rf /"),
    (ferox, "wordlist", "/etc/shadow"),
    (whatweb, "aggression", "4"),
])
def test_values_outside_choices_are_refused(module, name, value):
    with pytest.raises(ValueError):
        module.resolve_options({name: value}, production=False)


def test_proxy_flags():
    ctx = Context(proxy="http://127.0.0.1:8080")
    assert whatweb.build_command("https://a.test", whatweb.resolve_options({}, False), ctx)[-3:] == \
        ["--proxy", "127.0.0.1:8080", "https://a.test"]
    assert nikto.build_command("https://a.test", nikto.resolve_options({}, False), ctx)[-2:] == \
        ["-useproxy", "http://127.0.0.1:8080"]
    assert ferox.build_command("https://a.test", ferox.resolve_options({}, False), ctx)[-2:] == \
        ["-p", "http://127.0.0.1:8080"]
    assert not nmap.supports_proxy


def test_ferox_command_and_wordlist():
    opts = ferox.resolve_options({}, production=False)
    assert opts["wordlist"].endswith("raft-medium-directories.txt")
    cmd = ferox.build_command("https://a.test", opts, Context())
    assert cmd[:3] == ["feroxbuster", "-u", "https://a.test"]
    assert cmd[cmd.index("-s") + 1:cmd.index("-s") + 3] == ["200", "204"]
    assert "-k" in cmd and "--json" in cmd


def test_testssl_command():
    from modules.testssl import module as testssl
    opts = testssl.resolve_options({}, production=False)
    cmd = testssl.build_command("https://portal.example.test:8443/app", opts, Context())
    assert cmd == ["testssl", "--jsonfile", "testssl.json", "--warnings", "batch", "portal.example.test:8443"]
    prod = testssl.resolve_options({"profile": "vulns"}, production=True)
    cmd = testssl.build_command("https://portal.example.test", prod, Context(proxy="http://127.0.0.1:8080"))
    assert cmd[5:] == ["-U", "--ip", "one", "--proxy", "127.0.0.1:8080", "portal.example.test:443"]
    assert testssl.accepts_target("https://a.test") and not testssl.accepts_target("http://a.test")


def test_nuclei_command_safe_defaults():
    from modules.nuclei import module as nuclei
    opts = nuclei.resolve_options({}, production=True)
    cmd = nuclei.build_command("https://a.test", opts, Context(proxy="http://127.0.0.1:8080"))
    assert cmd == ["nuclei", "-u", "https://a.test", "-etags", "dos,intrusive,fuzz", "-rl", "10", "-ni",
                   "-proxy", "http://127.0.0.1:8080", "-duc", "-jle", "nuclei.jsonl"]
    opts = nuclei.resolve_options({"templates": "cve", "severity": "medium", "oob": "on", "intrusive": "include"},
                                  production=False)
    cmd = nuclei.build_command("https://a.test", opts, Context())
    assert cmd == ["nuclei", "-u", "https://a.test", "-tags", "cve", "-s", "medium,high,critical,unknown",
                   "-rl", "50", "-duc", "-jle", "nuclei.jsonl"]


def test_katana_stays_on_target():
    import re
    from modules.katana import crawl_scope_regex, module as katana
    opts = katana.resolve_options({}, production=True)
    cmd = katana.build_command("https://shop.example.test/app", opts, Context(proxy="http://127.0.0.1:8080"))
    assert cmd[:7] == ["katana", "-u", "https://shop.example.test/app", "-d", "3", "-fs", "fqdn"]
    assert "-aff" not in cmd and "-rl" in cmd and cmd[cmd.index("-rl") + 1] == "10"
    assert cmd[-6:] == ["-proxy", "http://127.0.0.1:8080", "-duc", "-j", "-o", "katana.jsonl"]
    scope = re.compile(crawl_scope_regex("https://shop.example.test/app"))
    for url in ("https://shop.example.test/app", "https://shop.example.test/app/cart?id=1",
                "https://shop.example.test/app?x=1"):
        assert scope.match(url), url
    for url in ("https://shop.example.test/application", "https://shop.example.test/",
                "http://shop.example.test/app", "https://shop.example.test:8443/app",
                "https://shop.example.test.evil.test/app", "https://shopXexample.test/app"):
        assert not scope.match(url), url


def test_ffuf_command():
    from modules.ffuf import module as ffuf
    opts = ffuf.resolve_options({}, production=False)
    cmd = ffuf.build_command("https://shop.example.test/app/", opts, Context(proxy="http://127.0.0.1:8080"))
    assert cmd[:3] == ["ffuf", "-u", "https://shop.example.test/app/FUZZ"]
    assert opts["wordlist"].endswith("raft-medium-directories.txt")
    assert "-ac" in cmd and cmd[cmd.index("-recursion-depth") + 1] == "1"
    assert cmd[cmd.index("-x") + 1] == "http://127.0.0.1:8080"
    assert cmd[-4:] == ["-of", "json", "-o", "ffuf.json"]

    prod = ffuf.resolve_options({"proxy_mode": "matches", "extensions": "backup"}, production=True)
    cmd = ffuf.build_command("https://shop.example.test", prod, Context(proxy="http://127.0.0.1:8080"))
    assert "-recursion" not in cmd and cmd[cmd.index("-rate") + 1] == "10"
    assert cmd[cmd.index("-replay-proxy") + 1] == "http://127.0.0.1:8080" and "-x" not in cmd
    assert cmd[cmd.index("-e") + 1] == ".bak,.old,.zip,.tar.gz"
    no_proxy = ffuf.build_command("https://shop.example.test", prod, Context())
    assert "-x" not in no_proxy and "-replay-proxy" not in no_proxy


def test_shcheck_command():
    from modules.shcheck import module as shcheck
    opts = shcheck.resolve_options({}, production=True)
    cmd = shcheck.build_command("https://a.test", opts, Context(proxy="http://127.0.0.1:8080"))
    assert cmd == ["shcheck.py", "-j", "-m", "GET", "-i", "-x", "--colours=none", "-d",
                   "--proxy", "http://127.0.0.1:8080", "https://a.test"]
    opts = shcheck.resolve_options({"method": "HEAD", "redirects": "nofollow", "deprecated": "show",
                                    "tls": "verify"}, production=False)
    assert shcheck.build_command("https://a.test", opts, Context()) == [
        "shcheck.py", "-j", "-m", "HEAD", "-i", "-x", "--colours=none", "--no-follow", "-k", "https://a.test"]


def test_wafw00f_command():
    from modules.wafw00f import module as wafw00f
    opts = wafw00f.resolve_options({}, production=True)
    assert wafw00f.build_command("https://a.test", opts, Context(proxy="http://127.0.0.1:8080")) == [
        "wafw00f", "-o", "wafw00f.json", "-f", "json", "-p", "http://127.0.0.1:8080", "https://a.test"]
    opts = wafw00f.resolve_options({"findall": "all", "redirects": "nofollow"}, production=False)
    assert wafw00f.build_command("https://a.test", opts, Context()) == [
        "wafw00f", "-o", "wafw00f.json", "-f", "json", "-a", "-r", "https://a.test"]


def test_httpx_command_uses_discovered_services_or_ports():
    from modules.httpx import COMMON_PORTS, module as httpx
    opts = httpx.resolve_options({}, production=True)
    ctx = Context(web_services=["https://a.test", "http://a.test:8080"])
    cmd = httpx.build_command("a.test", opts, ctx)
    assert cmd[:3] == ["httpx-toolkit", "-u", "https://a.test,http://a.test:8080"] and "-p" not in cmd
    assert "-probe" in cmd and cmd[cmd.index("-rl") + 1] == "10" and cmd[-3:] == ["-j", "-o", "httpx.jsonl"]
    # No services yet, or common ports chosen: probe the host on common web ports
    assert httpx.build_command("a.test", opts, Context())[:5] == ["httpx-toolkit", "-u", "a.test", "-p", COMMON_PORTS]
    ports = httpx.resolve_options({"inputs": "ports"}, production=False)
    assert httpx.build_command("a.test", ports, ctx)[:5] == ["httpx-toolkit", "-u", "a.test", "-p", COMMON_PORTS]
