"""An Nmap script that crashes tested nothing: its message isn't a result, and the job isn't a full check."""
from xml.sax.saxutils import quoteattr

from sqlmodel import select

from app.db import session_scope
from app.models import Job, Service
from app.registry import all_modules, load_modules
from modules.base import Context, Module
from tests.test_app import client, make_engagement, wait_for  # noqa: F401

CRASH = "ERROR: Script execution failed (use -d to debug)"
# Statements about the target that only a script that ran can support
CLAIMS = ("no auth", "auth required", "denied", "not vulnerable", "disabled", "unauthenticated",
          "empty password", "anonymous")


def report(scripts, port, proto="tcp", output=CRASH):
    tags = "".join(f"<script id={quoteattr(s)} output={quoteattr(output)}/>" for s in scripts)
    return ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.120" addrtype="ipv4"/>'
            f'<ports><port protocol="{proto}" portid="{port}"><state state="open" reason="syn-ack"/>'
            f'<service name="x" method="probed"/>{tags}</port></ports><hostscript>{tags}</hostscript></host>'
            '<runstats><finished/><hosts up="1" total="1"/></runstats></nmaprun>')


def nmap_script_modules():
    """Every module that runs Nmap scripts, with the command it runs with everything turned on."""
    load_modules()
    for module in all_modules():
        if module.target_type == "url":
            continue
        opts = {o.name: o.default for o in module.options()}
        for option in module.options():
            if any(c.value == "all" for c in option.choices):
                opts[option.name] = "all"
        try:
            command = module.build_command("192.0.2.120:21", opts, Context())
        except Exception:
            continue
        if command and command[0].endswith("nmap") and "--script" in command:
            scripts = [s.lstrip("+").rsplit("/", 1)[-1].removesuffix(".nse")
                       for s in command[command.index("--script") + 1].split(",")]
            yield module, command, scripts


def test_no_parser_reads_a_crash_as_a_result(tmp_path):
    seen = []
    for module, command, scripts in nmap_script_modules():
        folder = tmp_path / module.id
        folder.mkdir()
        proto = "udp" if "-sU" in command else "tcp"
        xml = report(scripts, 21, proto)
        (folder / command[command.index("-oX") + 1]).write_text(xml)
        assert module.crashed_scripts(folder) == sorted(scripts), module.id
        result = module.parse(folder, "192.0.2.120:21")
        said = " ".join([result.summary, *(f"{f.title} {f.detail}" for f in result.findings)])
        assert "Script execution failed" not in said, module.id
        # What may still be reported is that the port is open, never what a script would have found
        assert not [f for f in result.findings if f.severity in ("critical", "high", "medium")], module.id
        assert not [c for c in CLAIMS if c in result.summary.lower()], (module.id, result.summary)
        seen.append(module.id)
    assert len(seen) >= 25 and {"ftp", "mssql", "ntp", "redis", "memcached", "cassandra"} <= set(seen)


def test_only_the_crash_message_is_left_out(tmp_path):
    (tmp_path / "a.xml").write_text(report(["banner"], 21, output="220 ERROR: Script execution failed"))
    assert Module.crashed_scripts(tmp_path) == [] and "banner" in Module.read_text(tmp_path, "a.xml")
    # A report cut off part way still loses the crash message, and the raw file is left as Nmap wrote it
    cut = report(["banner"], 21).split("<hostscript>")[0]
    (tmp_path / "a.xml").write_text(cut)
    assert "banner" not in Module.read_text(tmp_path, "a.xml") and (tmp_path / "a.xml").read_text() == cut


def scan(ports, crash=False):
    """A port scan of TCP 1-10000 that found these ports, by (number, service name)."""
    script = f'<script id="banner" output={quoteattr(CRASH)}/>' if crash else ""     # quoted as Nmap does
    listed = "".join(f'<port protocol="tcp" portid="{n}"><state state="open" reason="syn-ack"/>'
                     f'<service name="{name}" method="probed"/>{script}</port>' for n, name in ports)
    return ('<?xml version="1.0"?><nmaprun><scaninfo type="connect" protocol="tcp" services="1-10000"/>'
            '<host><status state="up"/><address addr="192.0.2.120" addrtype="ipv4"/>'
            f'<ports>{listed}</ports></host><runstats><finished/><hosts up="1" down="0" total="1"/></runstats></nmaprun>')


def test_the_job_says_what_crashed(client, monkeypatch, tmp_path):
    eid = make_engagement(client, name="Crashes", scope="192.0.2.120", kind="infra")
    fixture = tmp_path / "nmap.xml"
    monkeypatch.setenv("FAKE_NMAP_FIXTURE", str(fixture))

    def run(module, target, xml):
        fixture.write_text(xml)
        reply = client.post(f"/engagements/{eid}/modules/{module}/run", data={"target": target}).json()
        wait_for(client, reply["job_id"])
        with session_scope() as session:
            return session.get(Job, reply["job_id"])

    run("nmap", "192.0.2.120", scan([(21, "ftp"), (6379, "redis")]))
    for module, port, script in [("redis", 6379, "redis-info"), ("ftp", 21, "ftp-anon")]:
        done = run(module, f"192.0.2.120:{port}", report([script], port))
        assert (done.status, done.parse_status) == ("finished", "partial"), done.summary
        assert done.summary.startswith(f"Not fully checked: Nmap's script {script} crashed"), done.summary

    # A port scan with a crashed script isn't a full check either, but the ports it covered still count
    done = run("nmap", "192.0.2.120", scan([(21, "ftp")], crash=True))
    assert done.parse_status == "partial" and "banner crashed" in done.summary, done.summary
    with session_scope() as session:
        gone = {s.port for s in session.exec(select(Service).where(Service.engagement_id == eid)) if s.gone_job}
    assert gone == {6379}
