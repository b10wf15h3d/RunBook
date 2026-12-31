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
    "wafw00f": ("-V", "-o", "wafw00f.json"),
    "httpx-toolkit": ("-version", "-o", "httpx.jsonl"),
    "wpscan": ("--version", "--output", "wpscan.json"),
}


# Help text listing every flag the modules use, so the tool check's flag test passes.
HELP = """stand-in help
  -sS/sT/sA/sW/sM: TCP SYN/Connect()/ACK/Window/Maimon scans
-sU -sV -sC -Pn --top-ports --open -oX -oN --privileged --version-light
-a, --aggression=LEVEL  --log-json=FILE  --proxy <host:port>
--jsonfile <file> --warnings <batch|off> --ip <ip> --starttls <protocol> -p, --protocols -U, --vulnerable -S, --server-defaults
-host+ -Tuning -Pause -maxtime -Format -output -ask -nointeractive -useproxy
-u -tags -as -s -etags -rl -ni -proxy -duc -jle
-d -fs -cs -jc -kf -hl -ct -j -o
-w -k -p --rate-limit --json --no-state --quiet
-mc -e -ac -recursion -recursion-depth -rate -x -replay-proxy -c -noninteractive -of
-j, --json-output -m, --use-method -i -x -k -d --colours --no-follow
-a, --findall -r, --noredirect -f, --format -V, --version
-sc -title -server -cl -location -ip -probe -td -fr -fhr -proxy, -http-proxy -ss -system-chrome -esb -ehb -srd
--script -j, --json -t, --timeout --skip-rate-test # ssh-audit v0.0-fake
+[no]cmd +[no]all +[no]comments +[no]question +[no]answer +timeout=### +tries=###
--url --format --output --enumerate --detection-mode --plugins-detection --themes-detection --throttle --disable-tls-checks --proxy
--number --threads --hide-progressbar --no-report --enumerate-components --random-agent
-type, -pt
-H -cos --dont-scan -Add-header --header --headers --cookie-string
-silent -all -nc
-v -A -As -oJ -R -G -P -O
"""


def tiny_png() -> bytes:
    """A valid 1x1 PNG, standing in for a screenshot."""
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\x00\x18\x5f\xa5")) + chunk(b"IEND", b""))


def write_screenshots(fixture: Path, store_dir: str) -> None:
    """Like httpx -ss: <store dir>/screenshot/<host>/<hash>.png for each result that has one."""
    import json
    for line in fixture.read_text().splitlines():
        rel = json.loads(line).get("screenshot_path_rel")
        if rel:
            path = Path(store_dir) / "screenshot" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(tiny_png())


def main(tool: str) -> int:
    version_flag, out_flag, fixture = TOOLS[tool]
    args = sys.argv[1:]
    if args in (["-h"], ["--help"], ["-Help"], ["--hh"]):
        print(os.environ.get("FAKE_HELP", HELP))
        return 0
    if version_flag in args:
        time.sleep(float(os.environ.get("FAKE_VERSION_DELAY", "0")))
        print(f"{tool} 0.0-fake (RunBook test stand-in)")
        return 0
    out = None
    for i, arg in enumerate(args):
        if out_flag.endswith("=") and arg.startswith(out_flag):
            out = arg[len(out_flag):]
        elif arg == out_flag and i + 1 < len(args):
            out = args[i + 1]
    if tool == "nmap" and any("smtp-" in a for a in args):   # the SMTP module's script scan
        fixture = os.environ.get("FAKE_SMTP_FIXTURE", "smtp_relay.xml")
    elif tool == "nmap" and any("ntp-" in a or "ipmi-" in a for a in args):   # the NTP and IPMI modules
        fixture = "ntp.xml" if any("ntp-" in a for a in args) else "ipmi.xml"
    elif tool == "nmap" and "-sU" in args:                    # the Nmap UDP module
        fixture = os.environ.get("FAKE_NMAP_UDP_FIXTURE", "nmap_udp.xml")
    elif tool == "httpx-toolkit" and "-ss" in args:           # screenshots
        fixture = "httpx_screenshot.jsonl"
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
        if tool == "httpx-toolkit" and "-ss" in args:
            write_screenshots(FIXTURES / fixture, args[args.index("-srd") + 1] if "-srd" in args else "output")
    print("done", flush=True)
    return int(os.environ.get("FAKE_EXIT", "0"))
