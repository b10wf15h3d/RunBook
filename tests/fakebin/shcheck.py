#!/usr/bin/env python3
"""Stand-in shcheck.py for the tests: prints a saved real shcheck result (it has no output-file option)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _fake import FIXTURES, HELP  # noqa: E402

if sys.argv[1:] in (["-h"], ["--help"]):
    print(os.environ.get("FAKE_HELP", HELP))
    sys.exit(0)
fixture = os.environ.get("FAKE_SHCHECK_FIXTURE", "shcheck.out")
print("shcheck stand-in starting:", " ".join(sys.argv[1:]), file=sys.stderr, flush=True)
sys.stdout.write((FIXTURES / fixture).read_text())
sys.exit(0)
