"""Mail DNS records: MX, SPF, DMARC and DKIM for a mail domain, looked up with dig.

Offered the hostnames in scope (a mail domain is a hostname such as example.com). It sends DNS
queries to a resolver, not traffic to the client's servers.

One dig command asks every question (dig accepts several queries in one run) and prints, for
each, the response status and the answers. dig has no output-file option, so RunBook saves its
raw output, untouched, as dig.txt and reads it from there.

DKIM keys can only be found by selector, which isn't published anywhere. RunBook tries a list of
common selectors; not finding one doesn't show the domain has no DKIM. Find the real selector in
the DKIM-Signature header (s=) of a message from the domain.

A query that got no response, or SERVFAIL, makes that check inconclusive: never a "no record".
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

from app.scope import ScopeError, normalise
from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult

COMMON_SELECTORS = ("default", "selector1", "selector2", "google", "k1", "k2", "s1", "s2", "dkim", "mail",
                    "smtp", "mxvault", "everlytickey1", "everlytickey2", "mandrill", "pm", "fm1", "fm2", "fm3",
                    "protonmail", "zendesk1", "zendesk2")
RESOLVERS = {"system": "", "cloudflare": "1.1.1.1", "google": "8.8.8.8", "quad9": "9.9.9.9"}
_HEADER_RE = re.compile(r"status: ([A-Z]+)")
_TXT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def txt_value(data: str) -> str:
    """Join a TXT record's quoted strings (a long record is split into 255-byte strings)."""
    parts = _TXT_RE.findall(data)
    if not parts:
        return data.strip()
    joined = "".join(parts)
    joined = re.sub(r"\\(\d{3})", lambda m: chr(int(m[1])), joined)
    return re.sub(r"\\(.)", r"\1", joined)


def tag_value(record: str, tag: str) -> str | None:
    """Value of a tag in a DMARC or DKIM record (tag=value; ...)."""
    for part in record.split(";"):
        key, _, value = part.strip().partition("=")
        if key.strip().lower() == tag:
            return value.strip()
    return None


class MailDnsModule(Module):
    id = "mail-dns"
    name = "Mail DNS records"
    description = "MX, SPF, DMARC and DKIM records for a mail domain, looked up with dig."
    binary = "dig"
    apt_package = "bind9-dnsutils"
    target_type = "host"
    group = "infra"
    family = "mail"
    order = 50
    stdout_file = "dig.txt"
    # As dig's help lists them: +[no]cmd covers +nocmd, and so on.
    expected_flags = ("+[no]cmd", "+[no]all", "+[no]comments", "+[no]question", "+[no]answer", "+timeout", "+tries")
    no_targets_text = "No hostnames in scope. Add the mail domain (for example example.com) to scope as a hostname."

    def accepts_target(self, target: str) -> bool:
        """Hostnames only: a mail domain, not an IP address or network."""
        try:
            return normalise(target).kind == "host"
        except ScopeError:
            return False

    def options(self) -> list[Option]:
        return [
            Option("resolver", "Resolver", [
                Choice("system", "This machine's resolver"),
                Choice("cloudflare", "Cloudflare (1.1.1.1)"),
                Choice("google", "Google (8.8.8.8)"),
                Choice("quad9", "Quad9 (9.9.9.9)"),
            ], default="system"),
            Option("dkim", "DKIM selectors", [
                Choice("common", f"{len(COMMON_SELECTORS)} common selectors"),
                Choice("none", "Don't check DKIM"),
            ], default="common"),
        ]

    @staticmethod
    def queries(domain: str, dkim: str) -> list[tuple[str, str]]:
        names = [(domain, "MX"), (domain, "TXT"), (f"_dmarc.{domain}", "TXT")]
        if dkim == "common":
            names += [(f"{s}._domainkey.{domain}", "TXT") for s in COMMON_SELECTORS]
        return names

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        cmd = ["dig", "+nocmd", "+noall", "+comments", "+question", "+answer", "+timeout=5", "+tries=2"]
        if RESOLVERS[opts["resolver"]]:
            cmd.append("@" + RESOLVERS[opts["resolver"]])
        for name, qtype in self.queries(target, opts["dkim"]):
            cmd += [name, qtype]
        return cmd

    def version_command(self) -> list[str]:
        return ["dig", "-v"]

    def help_command(self) -> list[str]:
        return ["dig", "-h"]

    # --- parsing ----------------------------------------------------------------
    @staticmethod
    def expected(folder: Path) -> list[tuple[str, str]]:
        """The (name, type) queries in the command that ran, from command.txt."""
        path = folder / "command.txt"
        if not path.exists():
            return []
        args = shlex.split(path.read_text())
        return [(args[i].lower().rstrip("."), args[i + 1].upper()) for i in range(1, len(args) - 1)
                if not args[i].startswith(("+", "@", "-")) and args[i + 1].upper() in ("MX", "TXT")]

    @staticmethod
    def responses(text: str) -> dict[tuple[str, str], tuple[str, list[str]]]:
        """(name, type) -> (status, answer data) for every query dig got a response to."""
        results = {}
        for block in text.split(";; Got answer:")[1:]:
            status = _HEADER_RE.search(block)
            question = re.search(r"^;([^\s;]\S*)\s+IN\s+([A-Z]+)\s*$", block, re.M)
            if not status or not question:
                raise ParseError("a dig response is missing its header or question")
            name, qtype = question[1].lower().rstrip("."), question[2]
            answers = []
            for line in block.splitlines():
                fields = line.split(None, 4)
                if len(fields) == 5 and not line.startswith(";") and fields[2] == "IN" and fields[3] == qtype:
                    answers.append(fields[4].strip())
            results[(name, qtype)] = (status[1], answers)
        return results

    def parse(self, folder: Path, target: str) -> ParseResult:
        text = self.read_text(folder, self.stdout_file).replace("\r\n", "\n")
        domain = target.lower().rstrip(".")
        responses = self.responses(text)
        expected = self.expected(folder) or self.queries(domain, "common")
        if not responses:
            error = next((l.strip(";; ").strip() for l in text.splitlines() if "error" in l or "no servers" in l), "")
            return ParseResult("empty", "No answers from the resolver" + (f": {error}" if error else "")
                               + ". Nothing was checked; check the raw output.")
        unknown = [q for q in responses if q not in expected]
        if unknown:
            raise ParseError(f"dig answered a question RunBook didn't ask: {unknown[0][0]} {unknown[0][1]}")

        findings: list[FindingData] = []
        parts: list[str] = []
        inconclusive: list[str] = []

        def add(title: str, severity: str, detail: str) -> None:
            findings.append(FindingData(title, severity, domain, detail, self.stdout_file))

        def answer(name: str, qtype: str):
            """(status, data) or None if there was no usable response."""
            got = responses.get((name, qtype))
            if got is None or got[0] not in ("NOERROR", "NXDOMAIN"):
                return None
            return got

        # MX
        mx = answer(domain, "MX")
        if mx is None:
            inconclusive.append("MX")
        elif mx[0] == "NXDOMAIN":
            add(f"{domain} doesn't exist in DNS (NXDOMAIN)", "info",
                "The resolver says the domain doesn't exist, so it has no mail records.")
            return ParseResult("ok", f"{domain} doesn't exist in DNS (NXDOMAIN)", findings)
        elif not mx[1]:
            add("No MX records", "info", "The domain publishes no MX records, so mail is delivered to its A/AAAA "
                                         "address, if any.")
            parts.append("no MX")
        elif mx[1] == ["0 ."]:
            add("Null MX: the domain accepts no mail", "info", "MX 0 . (RFC 7505): the domain says it receives no mail.")
            parts.append("null MX")
        else:
            add(f"{len(mx[1])} MX record(s)", "info", "\n".join(f"  {r}" for r in mx[1]))
            parts.append(f"{len(mx[1])} MX")

        # SPF
        txt = answer(domain, "TXT")
        if txt is None:
            inconclusive.append("SPF")
        else:
            spf = [txt_value(r) for r in txt[1] if txt_value(r).lower().startswith("v=spf1")]
            if not spf:
                add("No SPF record", "unrated", "No TXT record at the domain starts with v=spf1, so receivers can't "
                                                "check which servers may send its mail.")
                parts.append("no SPF")
            elif len(spf) > 1:
                add(f"{len(spf)} SPF records (SPF fails with a permanent error)", "unrated",
                    "RFC 7208 allows one SPF record per domain; with more, SPF checks return permerror.\n"
                    + "\n".join(f"  {r}" for r in spf))
                parts.append("multiple SPF records")
            else:
                record = spf[0]
                terms = record.split()[1:]
                all_term = next((t for t in terms if t.lower().lstrip("+-~?") == "all"), None)
                includes = sum(1 for t in terms if t.lower().split(":")[0].lstrip("+-~?") in
                               ("include", "a", "mx", "ptr", "exists", "redirect") or t.lower().startswith("redirect="))
                detail = f"{record}\nMechanisms that cause DNS lookups: {includes} (SPF allows at most 10, "\
                         "counting nested includes)."
                if all_term is None:
                    if any(t.lower().startswith("redirect=") for t in terms):
                        add("SPF delegates its policy with redirect=", "info", detail)
                        parts.append("SPF redirect")
                    else:
                        add("SPF record has no 'all' mechanism (defaults to neutral)", "unrated", detail)
                        parts.append("SPF without all")
                else:
                    qualifier = all_term[0] if all_term[0] in "+-~?" else "+"
                    meaning = {"+": ("SPF allows any server to send as the domain (+all)", "unrated"),
                               "?": ("SPF is neutral for other servers (?all)", "unrated"),
                               "~": ("SPF soft-fails other servers (~all)", "info"),
                               "-": ("SPF rejects other servers (-all)", "info")}[qualifier]
                    add(meaning[0], meaning[1], detail)
                    parts.append(f"SPF {qualifier}all")

        # DMARC
        dmarc_name = f"_dmarc.{domain}"
        if (dmarc_name, "TXT") in expected:
            got = answer(dmarc_name, "TXT")
            if got is None:
                inconclusive.append("DMARC")
            else:
                records = [txt_value(r) for r in got[1] if txt_value(r).lower().startswith("v=dmarc1")]
                if not records:
                    add("No DMARC record", "unrated", f"No v=DMARC1 TXT record at {dmarc_name}, so receivers get no "
                                                      "policy for mail that fails SPF and DKIM.")
                    parts.append("no DMARC")
                elif len(records) > 1:
                    add(f"{len(records)} DMARC records (receivers ignore DMARC)", "unrated",
                        "\n".join(f"  {r}" for r in records))
                    parts.append("multiple DMARC records")
                else:
                    record = records[0]
                    policy = (tag_value(record, "p") or "").lower()
                    pct = tag_value(record, "pct")
                    notes = [record]
                    if pct and pct != "100":
                        notes.append(f"pct={pct}: the policy applies to only {pct}% of failing mail.")
                    if not tag_value(record, "rua"):
                        notes.append("No rua= address, so the domain gets no aggregate reports.")
                    sp = tag_value(record, "sp")
                    if sp:
                        notes.append(f"Subdomain policy sp={sp}.")
                    if policy in ("quarantine", "reject"):
                        add(f"DMARC policy p={policy}" + (f" (pct={pct})" if pct and pct != "100" else ""), "info",
                            "\n".join(notes))
                    elif policy == "none":
                        add("DMARC policy p=none (monitoring only)", "unrated",
                            "\n".join(notes + ["p=none asks receivers to take no action on mail that fails DMARC."]))
                    else:
                        add("DMARC record has no valid policy (p=)", "unrated", "\n".join(notes))
                    parts.append(f"DMARC p={policy or 'missing'}")

        # DKIM
        selectors = [n for n, t in expected if n.endswith(f"._domainkey.{domain}")]
        if selectors:
            found, unanswered = [], []
            for name in selectors:
                got = answer(name, "TXT")
                if got is None:
                    unanswered.append(name)
                    continue
                for record in (txt_value(r) for r in got[1]):
                    if "p=" in record.lower() or record.lower().startswith("v=dkim1"):
                        found.append((name.split("._domainkey.", 1)[0], record))
            for selector, record in found:
                key = tag_value(record, "p")
                revoked = key == ""
                add(f"DKIM key {'revoked' if revoked else 'published'} for selector {selector}", "info",
                    f"{selector}._domainkey.{domain}:\n{record}")
            if found:
                parts.append(f"DKIM selector(s) {', '.join(s for s, _ in found)}")
            elif not unanswered:
                add(f"No DKIM key at the {len(selectors)} common selectors checked", "info",
                    "This doesn't show the domain has no DKIM: selectors aren't published. Find the selector in the "
                    "DKIM-Signature header (s=) of a message from the domain and check "
                    f"<selector>._domainkey.{domain}.\nSelectors checked: "
                    + ", ".join(n.split("._domainkey.", 1)[0] for n in selectors))
                parts.append("no DKIM at common selectors")
            if unanswered:
                inconclusive.append(f"DKIM ({len(unanswered)} selector queries unanswered)")

        if not parts:
            return ParseResult("empty", "No usable answers from the resolver: "
                               f"{', '.join(inconclusive)} inconclusive. Check the raw output.", findings)
        summary = "; ".join(parts)
        if inconclusive:
            summary += f"; inconclusive: {', '.join(inconclusive)} (check raw output)"
        return ParseResult("ok", summary, findings)


module = MailDnsModule()
