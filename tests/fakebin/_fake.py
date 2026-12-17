"""Stand-in tools used only by the test suite. They print some coloured output and copy a
sample output file from tests/fixtures to wherever the real tool would have written it."""
import os
import shutil
import sys
import time
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
TOOLS = {
    # tool: (version flag, output flag, fixture)
    "nmap": ("--version", "-oX", "nmap.xml"),
    "whatweb": ("--version", "--log-json=", "whatweb.json"),
    "nikto": ("-Version", "-output", "nikto.json"),
    "feroxbuster": ("--version", "-o", "ferox.json"),
    "testssl": ("--version", "--jsonfile", "testssl.json"),
    "nuclei": ("-version", "-jle", "nuclei.jsonl"),
    "katana": ("-version", "-o", "katana.jsonl"),
    "ffuf": ("-V", "-o", "ffuf.json"),
}


def main(tool: str) -> int:
    version_flag, out_flag, fixture = TOOLS[tool]
    args = sys.argv[1:]
    if version_flag in args:
        print(f"{tool} 0.0-fake (RunBook test stand-in)")
        return 0
    out = None
    for i, arg in enumerate(args):
        if out_flag.endswith("=") and arg.startswith(out_flag):
            out = arg[len(out_flag):]
        elif arg == out_flag and i + 1 < len(args):
            out = args[i + 1]
    fixture = os.environ.get(f"FAKE_{tool.upper()}_FIXTURE", fixture)
    delay = float(os.environ.get("FAKE_DELAY", "0.05"))
    lines = int(os.environ.get("FAKE_LINES", "5"))
    print(f"\x1b[1m{tool}\x1b[0m stand-in starting: {' '.join(args)}", flush=True)
    for n in range(lines):
        print(f"\x1b[32m[+]\x1b[0m line {n + 1} of {lines}", flush=True)
        time.sleep(delay)
    if out:
        shutil.copy(FIXTURES / fixture, out)
        if tool == "nmap" and "-oN" in args:
            Path(args[args.index("-oN") + 1]).write_text("Nmap stand-in normal output\n")
    print("done", flush=True)
    return int(os.environ.get("FAKE_EXIT", "0"))
