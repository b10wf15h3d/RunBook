"""The Jobs tab's "Needs check" list, and running those jobs again."""
import json

from sqlmodel import select

from app.core import SWEEP_TARGET
from app.db import session_scope
from app.models import Job
from app.sections import needs_check
from tests.test_app import client, make_engagement, wait_for  # noqa: F401


def J(id, parse_status, target="a", module="nmap", options="{}", status="finished"):
    return Job(id=id, engagement_id=0, module=module, target=target, options=options, status=status,
               parse_status=parse_status, command="[]")


def test_the_list_holds_what_still_needs_checking():
    jobs = [J(1, "empty"), J(2, "partial"),                 # the same check twice: the latest of them
            J(3, "failed", target="b"), J(4, "ok", target="b"),   # since run again with a full result
            J(5, "empty", target="c"), J(6, "ok", target="c", options='{"ports": "x"}'),   # a different check
            J(7, "empty", target="d", status="stopped"), J(8, "ok", target="e")]
    assert [j.id for j in needs_check(jobs)] == [5, 2]


def test_a_sweep_only_clears_what_it_covered():
    def sweep(id, parse_status, *members):
        job = J(id, parse_status, target=SWEEP_TARGET, module="nuclei-network")
        job.command = json.dumps(["nuclei", "-u", ",".join(members)])
        return job
    partial = sweep(1, "partial", "a:22", "b:22")
    assert [j.id for j in needs_check([partial, sweep(2, "ok", "c:22")])] == [1]
    assert needs_check([partial, sweep(2, "ok", "a:22", "b:22", "c:22")]) == []
    assert [j.id for j in needs_check([partial, sweep(2, "partial", "c:22")])] == [2, 1]
    assert [j.id for j in needs_check([partial, sweep(2, "partial", "a:22", "b:22")])] == [2]


def run(client, eid, target):
    job = client.post(f"/engagements/{eid}/modules/nmap/run", data={"target": target}).json()["job_id"]
    wait_for(client, job)
    return job


def test_run_these_again(client, monkeypatch, tmp_path):
    eid = make_engagement(client, name="Check again", scope="192.0.2.110\n192.0.2.111")
    empty = tmp_path / "empty.xml"
    empty.write_text('<?xml version="1.0"?><nmaprun><runstats><finished/><hosts up="0" total="1"/></runstats></nmaprun>')
    monkeypatch.setenv("FAKE_NMAP_FIXTURE", str(empty))
    first, second = run(client, eid, "192.0.2.110"), run(client, eid, "192.0.2.111")
    monkeypatch.delenv("FAKE_NMAP_FIXTURE")
    page = client.get(f"/engagements/{eid}/jobs?jobs=check").text
    assert "Needs check</a>" not in page and "Needs check (2)" in page and f'data-ids="{second} {first}"' in page

    # One has since left the scope: it's reported, not queued.
    client.post(f"/engagements/{eid}", data={"name": "Check again", "client": "ACME", "kind": "web",
                                             "start_date": "2020-01-01", "end_date": "2099-01-01",
                                             "scope": "192.0.2.110"})
    reply = client.post(f"/engagements/{eid}/jobs/run-check-again", data={"ids": f"{first} {second}"}).json()
    assert reply["count"] == 1 and len(reply["skipped"]) == 1 and "192.0.2.111" in reply["skipped"][0]
    wait_for(client, reply["job_ids"][0])
    with session_scope() as session:
        jobs = {j.id: j for j in session.exec(select(Job).where(Job.engagement_id == eid))}
    again = jobs[reply["job_ids"][0]]
    assert (again.target, json.loads(again.options)) == ("192.0.2.110", json.loads(jobs[first].options))
    page = client.get(f"/engagements/{eid}/jobs?jobs=check").text
    assert "Needs check (1)" in page and f'data-ids="{second}"' in page

    # Only what was listed on the page is queued.
    assert client.post(f"/engagements/{eid}/jobs/run-check-again", data={"ids": ""}).json()["count"] == 0
