"""Test setup: an isolated database, results folder and wordlist folder, and stand-in tools on PATH.

This runs before any app module is imported, so the settings pick up the test config.
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_tmp = Path(tempfile.mkdtemp(prefix="runbook-test-"))
(_tmp / "wordlists").mkdir()
(_tmp / "wordlists" / "raft-medium-directories.txt").write_text("admin\nimages\n.git/HEAD\nlogin\n")
(_tmp / "wordlists" / "common.txt").write_text("index\n")
(_tmp / "config.toml").write_text(
    f'bind = "127.0.0.1"\nport = 8000\nresults_dir = "{_tmp / "results"}"\n'
    f'database = "{_tmp / "test.db"}"\nlogs_dir = "{_tmp / "logs"}"\n'
    f'wordlist_dirs = ["{_tmp / "wordlists"}"]\n'
    f'backup_dir = "{_tmp / "backups"}"\n'
)
os.environ["RUNBOOK_CONFIG"] = str(_tmp / "config.toml")
for _tool in (ROOT / "tests" / "fakebin").iterdir():
    if not _tool.name.startswith("_"):
        _tool.chmod(0o755)
(_tmp / "bin").mkdir()
os.environ["FAKE_INSTALL_DIR"] = str(_tmp / "bin")   # where the stand-in apt-get "installs" packages
os.environ["PATH"] = os.pathsep.join([str(ROOT / "tests" / "fakebin"), str(_tmp / "bin"), os.environ.get("PATH", "")])

# WPScan refuses to scan without its database (or --update). Give the tests one, where newer WPScans keep it.
os.environ["XDG_CACHE_HOME"] = str(_tmp / "cache")
(_tmp / "cache" / "wpscan" / "db").mkdir(parents=True)
(_tmp / "cache" / "wpscan" / "db" / "metadata.json").write_text("{}")

FIXTURES = ROOT / "tests" / "fixtures"
TMP = _tmp
