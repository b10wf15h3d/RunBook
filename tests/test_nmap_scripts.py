"""Nmap's default scripts (-sC).

Real output, Nmap 7.94 against local servers: tests/fixtures/nmap_scripts.xml (-sT -sV -sC: anonymous
FTP, SSH, SMTP, and HTTP and HTTPS servers exposing a .git folder, with a TLS certificate) and
nmap_udp_scripts.xml (-sU -sV -sC against a DNS server, run as a normal user with capabilities).
The SMB, DNS recursion, known-key and expired-certificate samples are built from the scripts'
source (their output strings), because those servers couldn't be run here; each test says so.
"""
import re
import shutil
from datetime import date
from pathlib import Path

from modules.nmap import SCRIPT_ISSUES, module as nmap, script_issues
from modules.nmap_udp import module as nmap_udp

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def parse(tmp_path, fixture, module=nmap, text=None):
    path = tmp_path / module.xml_file
    if text is None:
        shutil.copy(FIXTURES / fixture, path)
    else:
        path.write_text(text)
    return module.parse(tmp_path, "127.0.0.1")


def test_script_output_and_issues_from_real_scan(tmp_path):
    r = parse(tmp_path, "nmap_scripts.xml")
    assert r.summary == "1 host(s) up, 5 open port(s), 2 web service(s), 3 issue(s) from scripts"
    unrated = [f.title for f in r.findings if f.severity == "unrated"]
    assert unrated == ["Anonymous FTP login allowed (2121/tcp)", "Git repository exposed over HTTP (.git) (8080/tcp)",
                       "Git repository exposed over HTTP (.git) (8443/tcp)"]
    ftp = next(f for f in r.findings if f.title == "Anonymous FTP login allowed (2121/tcp)")
    assert "Nmap script ftp-anon:" in ftp.detail and "readme.txt" in ftp.detail and ftp.raw_file == "nmap.txt"
    https = next(f for f in r.findings if f.title == "Open port 8443/tcp: http (web)")
    assert "ssl-cert:\n  Subject: commonName=mail.example.test" in https.detail and "http-title:\n  Portal" in https.detail
    smtp = next(f for f in r.findings if f.title == "Open port 2525/tcp: smtp")
    # -sV's raw fingerprint dump for an unrecognised service isn't a script
    assert "smtp-commands:" in smtp.detail and "fingerprint-strings" not in smtp.detail
    ssh = next(f for f in r.findings if f.title == "Open port 2222/tcp: ssh")
    assert "ssh-hostkey:" in ssh.detail and "(ED25519)" in ssh.detail


def test_udp_scan_with_scripts(tmp_path):
    r = parse(tmp_path, "nmap_udp_scripts.xml", nmap_udp)
    assert r.summary == "1 host(s) up, 1 open port(s), 0 web service(s)"
    dns = next(f for f in r.findings if f.title.startswith("Open port 53/udp"))
    assert "fingerprint-strings" not in dns.detail and "Scripts:" not in dns.detail


def test_scans_without_scripts_unchanged(tmp_path):
    r = parse(tmp_path, "nmap.xml")
    assert "issue(s)" not in r.summary and all("Scripts:" not in f.detail for f in r.findings)


def test_issue_rules_from_script_source():
    """Output strings copied from the scripts' source in Nmap 7.94."""
    assert script_issues("dns-recursion", "Recursion appears to be enabled") == ["DNS recursion enabled (open resolver)"]
    assert script_issues("smb2-security-mode", "3:1:1: \n  Message signing enabled but not required") == [
        "SMB signing not required"]
    assert script_issues("smb2-security-mode", "3:1:1: \n  Message signing enabled and required") == []
    assert script_issues("smb-security-mode", "account_used: guest\n  message_signing: disabled (dangerous, but default)") \
        == ["SMB signing disabled (SMBv1)"]
    assert script_issues("ssl-known-key", "Found in Little Black Box 0.1 (SHA-1: 0028 e7d4)") == [
        "TLS certificate uses a publicly known private key"]
    assert script_issues("http-title", "Anonymous FTP login allowed") == []   # only the named script counts


def test_host_scripts_and_expired_certificate(tmp_path):
    """Built from the real capture: an smb2-security-mode host script (output string from its source)
    is added, and the certificate's dates are moved into the past and the future."""
    text = (FIXTURES / "nmap_scripts.xml").read_text()
    text = text.replace("</ports>", '</ports><hostscript><script id="smb2-security-mode" output="&#xa;  3:1:1: '
                                    '&#xa;    Message signing enabled but not required"/></hostscript>', 1)
    year = date.today().year
    text = re.sub(r"Not valid after:  \d{4}-\d{2}-\d{2}", f"Not valid after:  {year - 1}-01-17", text)
    r = parse(tmp_path, None, text=text)
    titles = [f.title for f in r.findings if f.severity == "unrated"]
    assert "SMB signing not required" in titles and f"TLS certificate expired ({year - 1}-01-17) (8443/tcp)" in titles
    host = next(f for f in r.findings if f.title == "Nmap host scripts: smb2-security-mode")
    assert "Message signing enabled but not required" in host.detail
    future = re.sub(r"Not valid before: \d{4}", f"Not valid before: {year + 1}", (FIXTURES / "nmap_scripts.xml").read_text())
    r = parse(tmp_path, None, text=future)
    assert any(f.title.startswith(f"TLS certificate not valid yet (from {year + 1}") for f in r.findings)


# --- SCRIPT_ISSUES is a fragile exact-substring match: pin every rule (see the note in modules/nmap.py).
# Captured against Nmap 7.94/7.95 script output. If a future Nmap rewords any of these strings, the
# matching silently stops flagging the issue; these tests are what turns that into a visible failure.

EXPECTED_SCRIPT_ISSUE_TITLES = {
    "Anonymous FTP login allowed",
    "Git repository exposed over HTTP (.git)",
    "DNS recursion enabled (open resolver)",
    "SMB signing not required",
    "SMB signing disabled",
    "SMB signing disabled (SMBv1)",
    "TLS certificate uses a publicly known private key",
}


def test_script_issue_rules_are_pinned():
    """Every SCRIPT_ISSUES entry fires on its own trigger string, and the full set hasn't drifted."""
    assert {title for _, _, title in SCRIPT_ISSUES} == EXPECTED_SCRIPT_ISSUE_TITLES
    for script_id, trigger, title in SCRIPT_ISSUES:
        assert title in script_issues(script_id, trigger), f"{script_id} no longer flags {title!r}"


def test_script_issue_rules_are_specific():
    """Benign script output flags nothing, and a reworded trigger stops matching (the known fragility)."""
    for script_id, trigger, _ in SCRIPT_ISSUES:
        assert script_issues(script_id, "clean host, nothing of note") == []
        # Drop a word from the trigger: an exact-substring match no longer fires.
        reworded = trigger.replace(trigger.split()[0], "", 1).strip()
        assert all(t not in script_issues(script_id, reworded) for _, _, t in SCRIPT_ISSUES
                   if (script_id, reworded) not in {(s, x) for s, x, _ in SCRIPT_ISSUES})


def test_script_issue_sid_must_match():
    """A trigger string under the wrong script id is ignored (the id is part of the match)."""
    assert script_issues("http-title", "Anonymous FTP login allowed") == []
    assert script_issues("banner", "Recursion appears to be enabled") == []
