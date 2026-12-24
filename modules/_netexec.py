"""Shared helpers for the NetExec (nxc) modules.

NetExec prints one line per check, each prefixed with the protocol, host, port and hostname:

    SMB   10.0.0.5   445   DC01   [+] corp.local\\:

strip_prefix() returns just the message after that prefix. The line formats these helpers read
were confirmed against NetExec's real output and checked against its source from v1.3.0 through
the current main branch (the display strings are unchanged across those versions).

All five NetExec modules share a version check here so that the Tool check page shows their
version and runs the flag-compatibility test on them, like every other tool.
"""
from __future__ import annotations

import re

# PROTOCOL  HOST  PORT  HOSTNAME  <message>.  The protocol may carry a suffix (WINRM-SSL) or be a
# truncated module name (PRINTNIG...); the host is an address, the port digits, the hostname a word.
_PREFIX = re.compile(r"^\S+\s+\S+\s+\d+\s+\S+\s+")


def strip_prefix(line: str) -> str:
    """The message after NetExec's protocol/host/port/hostname prefix."""
    return _PREFIX.sub("", line, count=1).strip()


def banner_fields(message: str) -> dict[str, str]:
    """The (key:value) pairs in a NetExec host banner, keys lower-cased.

    e.g. "[*] Windows ... (name:DC01) (domain:corp.local) (signing:False) (Null Auth:True)"
    """
    return {m.group(1).strip().lower(): m.group(2).strip()
            for m in re.finditer(r"\(([\w ]+):([^)]*)\)", message)}


def version_command() -> list[str]:
    return ["nxc", "--version"]
