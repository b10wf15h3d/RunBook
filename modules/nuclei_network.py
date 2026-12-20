"""Nuclei (network): Nuclei's network, JavaScript and SSL templates against the non-web services Nmap
identified, on infrastructure engagements.

It sits at the top of the Infrastructure group and is offered "All N discovered non-web services"
(core.SWEEP_TARGET) as well as each service. The sweep is one job with every service in the command
(nuclei -u host:port,host:port,...), so the preview is exactly what runs and command.txt records
the list. Every service is checked against scope when the job is queued and again when it starts.

- JavaScript templates speak the service's protocol (SMB, RDP, SSH, databases); some try logins.
  Templates tagged brute or default-login are left out by default, and always on production targets.
- Templates tagged dos, intrusive or fuzz are always left out.
- The "code" template type (which runs programs on this machine) is never used: -code is never passed.
- Out-of-band testing (interactsh) is off by default (-ni), as for the web Nuclei module.
- Results are the same JSONL as the web module, read by the same parser; each finding's target is
  the host:port it matched, so findings land on the right service.
"""
from __future__ import annotations

from modules.base import Choice, Context, Option
from modules.nuclei import NucleiModule

TYPES = {
    "all": "tcp,javascript,ssl",
    "tcp": "tcp",
    "javascript": "javascript",
    "ssl": "ssl",
}
SEVERITY = {
    "all": [],
    "low": ["-s", "low,medium,high,critical,unknown"],
    "medium": ["-s", "medium,high,critical,unknown"],
}
ALWAYS_EXCLUDED = "dos,intrusive,fuzz"
CREDENTIAL_TAGS = "brute,default-login"


class NucleiNetworkModule(NucleiModule):
    id = "nuclei-network"
    name = "Nuclei (network)"
    web_family = ""        # an infrastructure tool, never in the Web sections
    description = ("Nuclei's network, JavaScript and SSL templates against every non-web service Nmap identified, "
                   "or one of them.")
    target_type = "service"
    group = "infra"
    engagement_types = ("infra",)
    family = "sweep"
    sweep = True
    skip_web_services = True
    supports_proxy = False          # these are not HTTP: nothing to send through Burp
    order = 90                      # after the dedicated tools in lists such as the Map's
    service_label = "non-web"
    expected_flags = ("-u", "-type", "-s", "-etags", "-rl", "-ni", "-duc", "-jle")
    no_targets_text = ("Run Nmap with service detection on first. Nuclei (network) is offered every in-scope "
                       "non-web service Nmap identifies, and all of them at once.")

    def accepts_service(self, name: str, tls: bool) -> bool:
        return bool(name)            # any identified service; web services are left out (skip_web_services)

    def options(self) -> list[Option]:
        return [
            Option("types", "Templates", [
                Choice("all", "Network checks (-type tcp,javascript,ssl)"),
                Choice("tcp", "Raw network only (-type tcp)"),
                Choice("javascript", "Protocol-aware only (-type javascript)"),
                Choice("ssl", "TLS only (-type ssl)"),
            ], default="all"),
            Option("severity", "Severities", [
                Choice("low", "Low and above"),
                Choice("all", "All (info and above)"),
                Choice("medium", "Medium and above"),
            ], default="low"),
            Option("credentials", "Credential checks", [
                Choice("exclude", "Leave out (brute, default-login)"),
                Choice("include", "Include (never on production targets)"),
            ], default="exclude", production_default="exclude",
                help="Some templates try default or common credentials. They can lock accounts, so they're "
                     "left out on production targets whatever this says."),
            Option("rate", "Request rate", [
                Choice("10", "10 req/s"),
                Choice("50", "50 req/s"),
                Choice("150", "150 req/s (Nuclei default)"),
            ], default="50", production_default="10"),
            Option("oob", "Out-of-band (interactsh)", [
                Choice("off", "Off (-ni)"),
                Choice("on", "On: sends data to an interactsh server"),
            ], default="off"),
        ]

    def build_command(self, target: str, opts: dict[str, str], ctx: Context) -> list[str]:
        targets = ",".join(ctx.sweep_targets) if ctx.sweep_targets else target
        excluded = ALWAYS_EXCLUDED
        if opts["credentials"] != "include" or ctx.production:
            excluded = f"{CREDENTIAL_TAGS},{ALWAYS_EXCLUDED}"
        cmd = ["nuclei", "-u", targets, "-type", TYPES[opts["types"]]]
        cmd += SEVERITY[opts["severity"]]
        cmd += ["-etags", excluded, "-rl", opts["rate"]]
        if opts["oob"] == "off":
            cmd.append("-ni")
        return cmd + ["-duc", "-jle", "nuclei.jsonl"]


module = NucleiNetworkModule()
