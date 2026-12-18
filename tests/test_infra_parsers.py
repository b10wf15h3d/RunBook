"""Parsers and commands of the infrastructure modules (ssh-audit, SMTP, mail DNS) and testssl.sh on
non-web TLS services.

Unless marked otherwise, the samples in tests/fixtures are real output, captured from:
- ssh-audit 3.9.0 against OpenSSH 9.6p1 (default settings, and with legacy algorithms enabled)
- Nmap 7.94 smtp-commands, smtp-open-relay and smtp-enum-users against SMTP servers (an open relay,
  a relay-refusing server, one with STARTTLS and AUTH, one with TLS from the start)
- dig 9.18 against a DNS server serving test records (and an unreachable resolver)
"""
import shutil
from pathlib import Path

import pytest

from app.scope import check_target, parse_target
from modules.base import Context, ParseError
from modules.mail_dns import COMMON_SELECTORS, module as mail_dns, txt_value
from modules.smtp import module as smtp
from modules.ssh_audit import cvss2_severity, module as ssh_audit
from modules.testssl import module as testssl

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def folder_with(tmp_path, fixture, name, command=""):
    shutil.copy(FIXTURES / fixture, tmp_path / name)
    if command:
        (tmp_path / "command.txt").write_text(command + "\n")
    return tmp_path


def titles(result):
    return [(f.severity, f.title) for f in result.findings]


# --- service targets ---------------------------------------------------------------

def test_service_targets_parse_and_scope():
    assert str(parse_target("Mail.Example.com:25")) == "mail.example.com:25"
    assert str(parse_target("[2001:DB8::1]:22")) == "[2001:db8::1]:22"
    with pytest.raises(ValueError):
        parse_target("host:70000")

    class Entry:
        def __init__(self, value, production=False):
            self.value, self.production = value, production

    class Eng:
        from datetime import date, timedelta
        start_date, end_date = date.today() - timedelta(days=1), date.today() + timedelta(days=1)

    assert check_target(Eng, [Entry("mail.example.com")], "mail.example.com:25").allowed
    assert check_target(Eng, [Entry("192.0.2.0/28", True)], "192.0.2.5:22").production
    # A URL entry doesn't allow other services on its host
    assert not check_target(Eng, [Entry("https://mail.example.com")], "mail.example.com:25").allowed


# --- ssh-audit ---------------------------------------------------------------------

def test_ssh_audit_command():
    prod = ssh_audit.resolve_options({}, production=True)
    nonprod = ssh_audit.resolve_options({}, production=False)
    assert ssh_audit.build_command("192.0.2.5:2222", prod, Context()) == [
        "ssh-audit", "-j", "-t", "5", "--skip-rate-test", "-p", "2222", "192.0.2.5"]
    assert "--skip-rate-test" not in ssh_audit.build_command("[2001:db8::1]:22", nonprod, Context())
    assert ssh_audit.build_command("[2001:db8::1]:22", nonprod, Context())[-1] == "2001:db8::1"
    with pytest.raises(ValueError):
        ssh_audit.build_command("192.0.2.5", nonprod, Context())


def test_ssh_audit_groups_notes_by_weakness(tmp_path):
    r = ssh_audit.parse(folder_with(tmp_path, "ssh_audit_weak.out", "ssh-audit.out"), "127.0.0.1:2223")
    assert r.status == "ok" and r.summary == "OpenSSH_9.6p1: 3 fail and 7 warn note(s)"
    sha1 = next(f for f in r.findings if f.title == "ssh-audit FAIL: using broken SHA-1 hash algorithm")
    assert sha1.severity == "unrated" and sha1.raw_file == "ssh-audit.out"
    for alg in ("key exchange: diffie-hellman-group14-sha1", "host key: ssh-rsa (2048-bit)", "MAC: hmac-sha1-96"):
        assert alg in sha1.detail
    assert ("info", "ssh-audit WARN: using weak cipher mode") in titles(r)
    assert ("unrated", "ssh-audit: possible DHEat exposure (CVE-2002-20001), weak connection throttling") in titles(r)
    server = next(f for f in r.findings if f.title == "SSH server: OpenSSH_9.6p1")
    assert "SHA256" in server.detail and "SSH-2.0-OpenSSH_9.6p1" in server.detail
    # Fails come first, so they sort ahead of warnings within the engagement's findings
    assert r.findings[0].severity == "unrated"


def test_ssh_audit_default_config_and_terminal_output(tmp_path):
    # The rate test was skipped for this capture, so there's no DHEat note. The job runner saves
    # terminal output, so lines end in \r\n; colour codes may surround it.
    text = (FIXTURES / "ssh_audit_default.out").read_text().replace("\n", "\r\n")
    (tmp_path / "ssh-audit.out").write_text("\x1b[0m" + text + "\x1b[0m")
    r = ssh_audit.parse(tmp_path, "127.0.0.1:2222")
    assert r.status == "ok" and "DHEat" not in str(titles(r))
    assert any(t.startswith("ssh-audit FAIL: using elliptic curves") for _, t in titles(r))


def test_ssh_audit_connection_refused_is_not_clean(tmp_path):
    r = ssh_audit.parse(folder_with(tmp_path, "ssh_audit_refused.out", "ssh-audit.out"), "127.0.0.1:2299")
    assert r.status == "empty" and "cannot connect to 127.0.0.1 port 2299" in r.summary and not r.findings


def test_ssh_audit_truncated_output_fails_parse(tmp_path):
    with pytest.raises(ParseError):
        ssh_audit.parse(folder_with(tmp_path, "ssh_audit_truncated.out", "ssh-audit.out"), "127.0.0.1:2223")
    (tmp_path / "ssh-audit.out").write_text('{"target": "x"}')
    with pytest.raises(ParseError):
        ssh_audit.parse(tmp_path, "127.0.0.1:2223")


def test_ssh_audit_cves_from_older_versions(tmp_path):
    """Built from ssh-audit's source, not captured: versions before 3.x listed CVEs as name, cvssv2,
    description (3.9 always returns an empty list)."""
    text = (FIXTURES / "ssh_audit_default.out").read_text().replace(
        '"cves": []', '"cves": [{"name": "CVE-2021-41617", "cvssv2": 7.0, "description": "privilege escalation"}]')
    (tmp_path / "ssh-audit.out").write_text(text)
    r = ssh_audit.parse(tmp_path, "127.0.0.1:2222")
    assert ("high", "CVE-2021-41617: OpenSSH_9.6p1") in titles(r) and "1 CVE(s)" in r.summary
    assert [cvss2_severity(v) for v in (2.1, 4.0, 6.9, 7.0, None)] == ["low", "medium", "medium", "high", "unrated"]


# --- SMTP ----------------------------------------------------------------------------

ALL_SCRIPTS = "nmap -sT -Pn -T3 -p 25 --script +smtp-commands,+smtp-open-relay,+smtp-enum-users -oX smtp.xml"


def test_smtp_command():
    prod = smtp.resolve_options({}, production=True)
    assert smtp.build_command("mail.example.test:2525", prod, Context()) == [
        "nmap", "-sT", "-Pn", "-T2", "-p", "2525", "--script", "+smtp-commands,+smtp-open-relay",
        "-oX", "smtp.xml", "-oN", "smtp.txt", "mail.example.test"]
    nonprod = smtp.resolve_options({}, production=False)
    assert "+smtp-commands,+smtp-open-relay,+smtp-enum-users" in smtp.build_command("h:25", nonprod, Context())


def test_smtp_open_relay(tmp_path):
    r = smtp.parse(folder_with(tmp_path, "smtp_relay.xml", "smtp.xml", ALL_SCRIPTS.replace("25", "2525")),
                   "127.0.0.1:2525")
    assert r.status == "ok"
    assert ("unrated", "Open mail relay: 14 of 16 relay tests accepted") in titles(r)
    # Every name is "found" because the relay accepts any recipient: reported, but not as accounts
    enum = next(f for f in r.findings if "user enumeration" in f.title)
    assert enum.severity == "info" and "not reliable" in enum.title and "administrator" in enum.detail
    assert ("unrated", "STARTTLS not advertised") in titles(r)
    assert r.summary == "open relay; 10 name(s) accepted by user enumeration; no STARTTLS"


def test_smtp_not_a_relay_and_inconclusive_enumeration(tmp_path):
    r = smtp.parse(folder_with(tmp_path, "smtp_closed_relay.xml", "smtp.xml", ALL_SCRIPTS), "127.0.0.1:2526")
    assert ("info", "Not an open relay (all 16 relay tests refused)") in titles(r)
    assert ("info", "SMTP user enumeration inconclusive") in titles(r)
    assert "inconclusive: user enumeration (check raw output)" in r.summary


def test_smtp_starttls_and_auth(tmp_path):
    r = smtp.parse(folder_with(tmp_path, "smtp_starttls.xml", "smtp.xml", ALL_SCRIPTS), "127.0.0.1:2587")
    assert "STARTTLS offered" in r.summary and "STARTTLS not advertised" not in str(titles(r))
    assert ("info", "SMTP authentication offered: AUTH LOGIN PLAIN") in titles(r)
    assert ("info", "SMTP server mail.example.test: 6 EHLO extension(s)") in titles(r)


def test_smtp_implicit_tls(tmp_path):
    """The scripts negotiate TLS themselves on a port that uses TLS from the start."""
    r = smtp.parse(folder_with(tmp_path, "smtp_implicit_tls.xml", "smtp.xml", ALL_SCRIPTS), "127.0.0.1:2465")
    assert ("info", "SMTP server smtps.example.test: 4 EHLO extension(s)") in titles(r)
    starttls = next(f for f in r.findings if f.title == "STARTTLS not advertised")
    assert "usually 465" in starttls.detail


def test_smtp_closed_port_and_broken_output(tmp_path):
    r = smtp.parse(folder_with(tmp_path, "smtp_port_closed.xml", "smtp.xml", ALL_SCRIPTS), "127.0.0.1:2599")
    assert r.status == "empty" and "closed (conn-refused)" in r.summary
    with pytest.raises(ParseError):
        smtp.parse(folder_with(tmp_path, "smtp_incomplete.xml", "smtp.xml"), "127.0.0.1:2525")
    (tmp_path / "smtp.xml").write_text("<nmaprun><runstats><finished/></runstats>"
                                       "<host><ports><port protocol='tcp' portid='25'><state state='open'/></port>"
                                       "</ports></host></nmaprun>")
    r = smtp.parse(tmp_path, "mail.example.test:25")   # the scripts produced nothing
    assert r.status == "empty" and "didn't run" in r.summary


def test_smtp_only_reports_the_checks_that_ran(tmp_path):
    folder = folder_with(tmp_path, "smtp_starttls.xml", "smtp.xml", "nmap --script +smtp-commands -oX smtp.xml")
    r = smtp.parse(folder, "127.0.0.1:2587")
    assert "relay" not in r.summary and "enumeration" not in r.summary and r.summary == "STARTTLS offered"


# --- mail DNS ------------------------------------------------------------------------

def dig_folder(tmp_path, fixture, domain, selectors=("google", "selector1")):
    names = [f"{domain} MX", f"{domain} TXT", f"_dmarc.{domain} TXT"] + [f"{s}._domainkey.{domain} TXT"
                                                                          for s in selectors]
    return folder_with(tmp_path, fixture, "dig.txt", "dig +nocmd +noall @127.0.0.1 " + " ".join(names))


def test_mail_dns_command_and_targets():
    cmd = mail_dns.build_command("example.com", {"resolver": "quad9", "dkim": "common"}, Context())
    assert cmd[:9] == ["dig", "+nocmd", "+noall", "+comments", "+question", "+answer", "+timeout=5", "+tries=2",
                       "@9.9.9.9"]
    assert cmd[9:15] == ["example.com", "MX", "example.com", "TXT", "_dmarc.example.com", "TXT"]
    assert len(cmd) == 15 + 2 * len(COMMON_SELECTORS)
    assert "@" not in " ".join(mail_dns.build_command("example.com", {"resolver": "system", "dkim": "none"}, Context()))
    assert mail_dns.accepts_target("example.com")
    assert not mail_dns.accepts_target("192.0.2.1") and not mail_dns.accepts_target("192.0.2.0/28")
    assert not mail_dns.accepts_target("2001:db8::1")


def test_mail_dns_well_configured_domain(tmp_path):
    r = mail_dns.parse(dig_folder(tmp_path, "dig_good.txt", "good.test"), "good.test")
    assert r.summary == "2 MX; SPF -all; DMARC p=reject; DKIM selector(s) google"
    assert ("info", "SPF rejects other servers (-all)") in titles(r)
    dkim = next(f for f in r.findings if f.title == "DKIM key published for selector google")
    assert "IDAQAB" in dkim.detail and '" "' not in dkim.detail    # the key's two TXT strings are joined


def test_mail_dns_weak_and_missing_records(tmp_path):
    r = mail_dns.parse(dig_folder(tmp_path, "dig_weak.txt", "weak.test"), "weak.test")
    assert ("unrated", "2 SPF records (SPF fails with a permanent error)") in titles(r)
    dmarc = next(f for f in r.findings if f.title == "DMARC policy p=none (monitoring only)")
    assert dmarc.severity == "unrated" and "pct=50" in dmarc.detail and "No rua=" in dmarc.detail
    nodkim = next(f for f in r.findings if f.title.startswith("No DKIM key at the 2 common selectors"))
    assert "doesn't show the domain has no DKIM" in nodkim.detail

    r = mail_dns.parse(dig_folder(tmp_path, "dig_none.txt", "none.test"), "none.test")
    assert {("unrated", "No SPF record"), ("unrated", "No DMARC record"), ("info", "No MX records")} <= set(titles(r))


def test_mail_dns_servfail_is_inconclusive_not_missing(tmp_path):
    r = mail_dns.parse(dig_folder(tmp_path, "dig_servfail.txt", "servfail.test"), "servfail.test")
    assert "No SPF record" not in str(titles(r)) and "No MX records" not in str(titles(r))
    assert "inconclusive: MX, SPF" in r.summary


def test_mail_dns_unreachable_resolver_and_nxdomain(tmp_path):
    r = mail_dns.parse(dig_folder(tmp_path, "dig_unreachable.txt", "good.test"), "good.test")
    assert r.status == "empty" and "connection refused" in r.summary and not r.findings
    r = mail_dns.parse(dig_folder(tmp_path, "dig_nxdomain.txt", "missing.test", selectors=()), "missing.test")
    assert r.summary == "missing.test doesn't exist in DNS (NXDOMAIN)"


def test_mail_dns_rejects_unexpected_or_broken_output(tmp_path):
    with pytest.raises(ParseError):   # answers for another domain than the one asked
        mail_dns.parse(dig_folder(tmp_path, "dig_good.txt", "other.test"), "other.test")
    (tmp_path / "dig.txt").write_text(";; Got answer:\n;; flags: qr\n")
    with pytest.raises(ParseError):
        mail_dns.parse(tmp_path, "good.test")


def test_txt_value_joins_strings_and_unescapes():
    assert txt_value('"v=spf1 " "-all"') == "v=spf1 -all"
    assert txt_value(r'"a\"b\059c"') == 'a"b;c'


# --- testssl.sh on non-web TLS services ------------------------------------------------

def test_testssl_starttls_and_implicit_tls_services():
    opts = testssl.resolve_options({}, production=False)
    cmd = testssl.build_command("mail.example.test:25", opts, Context(proxy="http://127.0.0.1:8080",
                                                                     service_name="smtp"))
    assert cmd[-3:] == ["--starttls", "smtp", "mail.example.test:25"] and "--proxy" not in cmd
    cmd = testssl.build_command("mail.example.test:993", opts, Context(service_name="imaps", service_tls=True))
    assert "--starttls" not in cmd and cmd[-1] == "mail.example.test:993"
    cmd = testssl.build_command("mail.example.test:465", opts, Context(service_name="smtp", service_tls=True))
    assert "--starttls" not in cmd
    assert "--proxy" in testssl.build_command("https://a.example.test", opts, Context(proxy="http://127.0.0.1:8080"))
    assert testssl.accepts_service("submission", False) and testssl.accepts_service("lbm", True)
    assert not testssl.accepts_service("ssh", False)
