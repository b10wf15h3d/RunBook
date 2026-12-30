# Modules

Each tool is one Python file in this folder. RunBook finds it automatically when it starts and gives it its own panel on the engagement page. You don't need to change any core code.

A module file defines a subclass of `Module` (from `base.py`) and ends with `module = YourModule()`.

| Part | What it does |
|---|---|
| `id`, `name`, `description` | Identify the module and label its panel |
| `binary` | The command it runs; the panel warns if it isn't installed |
| `group` | The heading its panel appears under: `"discovery"`, `"web"` (the default) or `"infra"`. The engagement type decides which groups are offered |
| `service_names`, `service_label` | For service modules (`target_type = "service"`): the Nmap service names the module handles, and a label such as "SSH" for messages and the "Run on all" button. The module is offered `host:port` for each in-scope service Nmap identified with one of these names |
| `protocols` | For service modules: `("tcp",)` (the default), `("udp",)` or both. UDP services come from Nmap UDP. Start a UDP Nmap command with `udp_scan_command()` and return `udp_blocked()` from `blocked()` (both in `modules/nmap.py`), so it runs without root |
| `accepts_guessed` | Also offer ports Nmap only named from the port number. Only for a tool whose first request is what identifies the service, such as ike-scan |
| `needs_domain` | Adds a *Domain* option (`opts["domain"]`) listing the hostnames in scope. Return the domain from `command_targets()`, so a queued job is refused if it leaves the scope |
| `family` | Which section of the Infrastructure group the panel goes in on infrastructure engagements: `remote`, `mail`, `tls`, `databases`, `management`, `voip`, `printers`, `names`, `vpn`, `files`, `directory` or `containers` (see `app/sections.py`). Empty puts it in an "Other tools" section |
| `web_family` | Which section of the Web group the panel goes in: `fingerprint`, `crawl`, `headers` (shown as "Configuration") or `vuln` (see `app/sections.py`). CMS scanners (`cms` set) go in the CMS section automatically. Empty puts it in an "Other tools" section |
| `sweep`, `skip_web_services` | `sweep`: a service module also offered one "all services" target (`core.SWEEP_TARGET`), run as one job with every service in the command; `ctx.sweep_targets` lists them for `build_command()`, and each is checked against scope when queued and when the job starts. `skip_web_services`: leave web services out of a service module's targets |
| `cms` | For CMS scanners: the CMSs the module handles, as WhatWeb or httpx name them, in lower case, e.g. `("wordpress",)`. The module is then offered only the in-scope web targets where one of them was detected, and `ctx.detected_cms` tells `build_command()` which one was |
| `engagement_types` | Limit the module to some engagement types, e.g. `("infra",)`. Empty means every type its group is shown on |
| `blocked()` | Reasons the job can't run yet with the chosen options, such as missing privileges. The panel shows them, Run is disabled and the server refuses the job |
| `apt_package`, `pipx_package`, `pipx_inject` | How the Tool check page installs the tool: a Kali package, or a Python package with pipx. `pipx_inject` lists extra packages pipx adds to the tool's own environment after installing it |
| `stdout_file`, `version_pattern` | For tools with no output-file option or no version flag: the file the raw terminal output is saved as, and a regex picking the version line out of the help text |
| `target_type` | `"url"` for web tools, `"host"` for host or network tools such as Nmap, `"service"` for tools that test one discovered service (`host:port`) |
| `supports_proxy` | Whether it can send traffic through the engagement's proxy |
| `ok_exit_codes` | Exit codes that count as success |
| `partial_reason()` | Called after `parse()`: why the tool didn't finish its work (its own time limit, too many errors), so the job is marked *Partial*. `self.console(folder)`, `self.run_seconds(folder)` and `self.cut_off(folder, name)` help. Empty means it finished |
| `environment()`, `tidy()` | Extra environment variables for the tool, and a step after it ends that removes working files that aren't evidence. NetExec uses both to keep its own folder inside the job's |
| `options()` | The dropdowns. Only these values are ever accepted. `default` is what's selected first, so make it a gentle value that's safe on a live system. Every choice must build a different command (there's a test) |
| `build_command()` | Returns the command as a list of arguments. Used for both the preview and the real run. Write output files with relative names: jobs run inside their evidence folder |
| `parse()` | Reads the tool's output and returns a `ParseResult`. Raise `ParseError` if the output can't be read, so the job shows "parse failed" instead of a clean result. Use the status `ok` only when the tool tested the target and you understood its output: `empty` if it tested nothing or gave no answer, `partial` if it stopped part way. Only `ok` gets a tick. Never infer "not vulnerable" from silence. Read XML with `self.read_text`: it leaves out Nmap scripts that crashed, and RunBook marks such a job *Partial* and names them |
| `version_command()` | Records the tool version in `versions.txt` |
| `input_files()` | Files the job reads, such as wordlists. Their SHA-256 hash goes in `versions.txt` |
| `auth_header_flag`, `auth_headers_joined` | The option that adds a request header (e.g. `"-H"`), so the panel offers authentication profiles. RunBook puts the headers after the program name, with placeholders, and fills in the real values only when the tool starts. Set `auth_headers_joined` for tools that take every header in one argument, separated by `; ` (WPScan) |
| `excludes_paths`, `exclude_args()` | The tool can skip a profile's "never request" paths: return the arguments from `exclude_args()`, or read `ctx.exclude_paths` in `build_command()` |
| `FindingData.found_at` | When the tool reported a finding (`parse_timestamp()` reads ISO 8601). With it, findings reported after a session expired are marked |
| `wants_crawl` | Give `build_command()` the latest finished Katana crawl that covers the target: `ctx.crawl_file` (its `katana.jsonl`) and `ctx.crawl_job` |
| `command_targets()` | Anything the command touches besides the job's target, such as Web checks' `http://` URL for the redirect check. Each is checked against scope and the engagement dates when the job is queued and when it starts. Use `ctx.allowed(url)` in `build_command()` to leave out what isn't allowed |
| `notes()` | Notes shown under the command preview, such as which pages the job will cover or which check is skipped |

## Example: adding sslscan

Save this as `modules/sslscan.py` and restart RunBook:

```python
from pathlib import Path
import xml.etree.ElementTree as ET

from modules.base import Choice, Context, FindingData, Module, Option, ParseError, ParseResult


class SslscanModule(Module):
    id = "sslscan"
    name = "SSLScan"
    description = "Quick TLS protocol and cipher check."
    binary = "sslscan"
    target_type = "url"
    order = 50

    def options(self):
        return [Option("checks", "Checks", [
            Choice("default", "Default"),
            Choice("nociphers", "Protocols only"),
        ], default="default")]

    def build_command(self, target, opts, ctx: Context):
        host = target.split("://", 1)[1]
        cmd = ["sslscan", "--xml=sslscan.xml"]
        if opts["checks"] == "nociphers":
            cmd.append("--no-ciphersuites")
        return cmd + [host]

    def version_command(self):
        return ["sslscan", "--version"]

    def parse(self, folder: Path, target: str) -> ParseResult:
        try:
            root = ET.fromstring(self.read_text(folder, "sslscan.xml"))
        except ET.ParseError as exc:
            raise ParseError(f"sslscan.xml is not valid XML ({exc})") from exc
        findings = [
            FindingData(f"{p.get('type', '').upper()} {p.get('version')} enabled", "unrated", target,
                        raw_file="sslscan.xml")
            for p in root.iter("protocol")
            if p.get("enabled") == "1" and (p.get("type") == "ssl" or p.get("version") in ("1.0", "1.1"))
        ]
        return ParseResult("ok", f"{len(findings)} legacy protocol(s) enabled", findings)


module = SslscanModule()
```

Then add a sample output to `tests/fixtures/` and a test in `tests/test_parsers.py`, including a malformed sample, so you know the parser fails safely.
