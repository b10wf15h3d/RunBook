"""SMTP: Nmap's SMTP scripts against one mail service: EHLO extensions (smtp-commands), open relay
(smtp-open-relay) and user enumeration (smtp-enum-users).

Offered the services Nmap identified as smtp, smtps or submission. The scripts are prefixed with "+"
so they run on the identified port whatever its number (their own port rules only cover 25, 465
and 587). They try TLS themselves, so implicit TLS (usually 465) works too.

smtp-open-relay sends MAIL FROM and RCPT TO combinations, with external addresses at
nmap.scanme.org, and stops before DATA, so no message is sent. smtp-enum-users tries Nmap's
built-in list of common account names with RCPT, VRFY and EXPN; it's off by default on production
targets.

Every check reports one of three outcomes: a result, a confirmed negative, or "inconclusive" when
the script didn't run, errored or gave an answer RunBook doesn't recognise. Inconclusive is never
shown as a clean result.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from app.scope import ScopeError, parse_target
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

RELAY = "smtp-open-relay"
ENUM = "smtp-enum-users"
COMMANDS = "smtp-commands"


class SmtpModule(Module):
    id = "smtp"
    name = "SMTP"
    description = "Nmap's SMTP scripts: EHLO extensions and STARTTLS, open relay, user enumeration."
    binary = "nmap"
    apt_package = "nmap"
    target_type = "service"
    group = "infra"
    service_names = ("smtp", "smtps", "submission")
    service_label = "SMTP"
    family = "mail"
    order = 45
    expected_flags = ("-sT", "-Pn", "-p", "--script", "-oX", "-oN")

    def options(self) -> list[Option]:
        return [
            Option("checks", "Checks", [
                Choice("all", "Extensions, open relay and user enumeration"),
                Choice("relay", "Extensions and open relay"),
                Choice("commands", "Extensions only"),
            ], default="all", production_default="relay",
               help="User enumeration tries common account names with RCPT, VRFY and EXPN"),
            Option("timing", "Timing", [
                Choice("T2", "Polite (-T2)"),
                Choice("T3", "Normal (-T3)"),
            ], default="T3", production_default="T2"),
        ]

    @staticmethod
    def scripts(checks: str) -> list[str]:
        return {"all": [COMMANDS, RELAY, ENUM], "relay": [COMMANDS, RELAY], "commands": [COMMANDS]}[checks]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        try:
            t = parse_target(target)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc
        if t.kind != "service":
            raise ValueError("The SMTP module needs a host:port service target")
        scripts = ",".join("+" + s for s in self.scripts(opts["checks"]))
        return ["nmap", "-sT", "-Pn", f"-{opts['timing']}", "-p", str(t.port), "--script", scripts,
                "-oX", "smtp.xml", "-oN", "smtp.txt", t.host]

    def version_command(self) -> list[str]:
        return ["nmap", "--version"]

    def help_command(self) -> list[str]:
        return ["nmap", "-h"]

    # --- parsing ----------------------------------------------------------------
    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "smtp.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"smtp.xml is not valid XML ({exc})") from exc
        if root.tag != "nmaprun":
            raise ParseError("smtp.xml is not Nmap XML output")
        if root.find("runstats/finished") is None:
            raise ParseError("smtp.xml is incomplete (the scan did not finish)")
        try:
            port_number = parse_target(target).port
        except ScopeError:
            port_number = None
        port = next((p for p in root.iter("port") if p.get("portid") == str(port_number)), None)
        if port is None:
            return ParseResult("empty", f"Nmap didn't report port {port_number}: nothing was tested. Check the raw output.")
        state = port.find("state")
        if state is None or state.get("state") != "open":
            how = f"{state.get('state')} ({state.get('reason')})" if state is not None else "not open"
            return ParseResult("empty", f"Port {port_number} is {how}: nothing was tested.")
        command = (folder / "command.txt").read_text() if (folder / "command.txt").exists() else ""
        requested = [s for s in (COMMANDS, RELAY, ENUM) if s in command] or [COMMANDS, RELAY, ENUM]
        outputs = {s.get("id"): (s.get("output") or "").strip() for s in port.findall("script")}

        findings: list[FindingData] = []
        parts: list[str] = []
        inconclusive: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, target, detail, "smtp.txt"))

        relay_open = False
        if RELAY in requested:
            out = outputs.get(RELAY)
            if out is None:
                inconclusive.append("open relay")
            elif out.startswith("Server is an open relay"):
                relay_open = True
                counts = re.search(r"\((\d+)/(\d+) tests\)", out)
                add("Open mail relay" + (f": {counts[1]} of {counts[2]} relay tests accepted" if counts else ""),
                    "unrated",
                    f"smtp-open-relay: {out}\nThe server accepted mail from an external sender to an external "
                    "recipient. Nmap stops before DATA, so no message was sent. Confirm manually.")
                parts.append("open relay")
            elif out.startswith("Server doesn't seem to be an open relay") or "authentication needed" in out:
                add("Not an open relay" + (": authentication required" if "authentication" in out else
                                           " (all 16 relay tests refused)"), "info", f"smtp-open-relay: {out}")
                parts.append("not an open relay")
            else:
                inconclusive.append("open relay")
                add("Open relay test inconclusive", "info", f"smtp-open-relay: {out}")

        if ENUM in requested:
            out = outputs.get(ENUM)
            lines = [l.strip() for l in (out or "").splitlines() if l.strip()]
            notes = [l for l in lines if l.startswith(("Method ", "Couldn't", "Failed", "Invalid"))]
            users = [l.split(", ", 1)[-1] for l in lines if l not in notes]
            if out is None:
                inconclusive.append("user enumeration")
            elif users:
                caution = ("\nThe server accepts any recipient (it's an open relay), so every name looks valid: "
                           "these aren't evidence of real accounts." if relay_open else
                           "\nA server that accepts every recipient makes every name look valid. Confirm manually.")
                add(f"SMTP user enumeration: {len(users)} account name(s) accepted"
                    + (" (not reliable: the server accepts any recipient)" if relay_open else ""),
                    "info" if relay_open else "unrated",
                    "smtp-enum-users accepted:\n" + "\n".join(f"  {u}" for u in users)
                    + ("\n" + "\n".join(notes) if notes else "") + caution)
                parts.append(f"{len(users)} name(s) accepted by user enumeration")
            elif lines == ["Couldn't find any accounts"]:
                add("SMTP user enumeration found no accounts", "info", f"smtp-enum-users: {out}")
                parts.append("no accounts enumerated")
            elif any("authentication needed" in l for l in lines):
                add("SMTP user enumeration needs authentication", "info", f"smtp-enum-users: {out}")
                parts.append("user enumeration needs authentication")
            else:
                inconclusive.append("user enumeration")
                add("SMTP user enumeration inconclusive", "info", f"smtp-enum-users:\n{out}")

        out = outputs.get(COMMANDS)
        if out is None or out.startswith(("Couldn't", "Failed")) or "," not in out:
            inconclusive.append("EHLO extensions")
            if out:
                add("SMTP EHLO extensions inconclusive", "info", f"smtp-commands: {out}")
        else:
            banner_name, *extensions = [e.strip() for e in out.split(",")]
            upper = [e.upper() for e in extensions]
            add(f"SMTP server {banner_name}: {len(extensions)} EHLO extension(s)", "info",
                "smtp-commands:\n" + "\n".join(f"  {e}" for e in extensions))
            auth = [e for e in extensions if e.upper().startswith("AUTH")]
            if auth:
                add(f"SMTP authentication offered: {', '.join(auth)}", "info",
                    "Check whether these mechanisms are offered before STARTTLS on a plain-text connection, "
                    "and whether PLAIN or LOGIN is accepted without TLS.")
            if "STARTTLS" in upper:
                parts.append("STARTTLS offered")
            else:
                add("STARTTLS not advertised", "unrated",
                    f"EHLO extensions: {', '.join(extensions) or 'none'}\nMail to this service can't be encrypted "
                    "with STARTTLS. On a port that uses TLS from the start (usually 465), this is expected.")
                parts.append("no STARTTLS")

        if len(inconclusive) == len(requested):
            return ParseResult("empty", "No SMTP results: the scripts didn't run or gave no answer. Check the raw output.",
                               findings)
        summary = "; ".join(parts)
        if inconclusive:
            summary += ("; " if summary else "") + f"inconclusive: {', '.join(inconclusive)} (check raw output)"
        return ParseResult("ok", summary, findings)


module = SmtpModule()
