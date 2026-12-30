"""Bulk triage of everything the Findings filters match, not only the page on screen."""
from sqlmodel import col, select

from app.db import session_scope
from app.models import Finding
from app.views import PER_PAGE
from tests.test_app import client, make_engagement  # noqa: F401


def add(eid, n, severity, host):
    with session_scope() as session:
        session.add_all([Finding(engagement_id=eid, job_id=0, module="nuclei", target=f"{host}:80",
                                 title=f"{severity} thing {i}", severity=severity) for i in range(n)])
        session.commit()


def test_every_match_on_every_page_and_nothing_else(client):
    eid = make_engagement(client, name="Bulk", scope="192.0.2.0/28", kind="infra")
    add(eid, PER_PAGE + 30, "low", "192.0.2.1")
    add(eid, 5, "high", "192.0.2.1")
    add(eid, 4, "low", "192.0.2.2")
    other = make_engagement(client, name="Other", scope="192.0.2.0/28", kind="infra")
    add(other, 3, "low", "192.0.2.1")

    query = "sev=low&host=192.0.2.1&merge=1"
    page = client.get(f"/engagements/{eid}/findings?{query}").text
    assert page.count('class="pick"') == PER_PAGE and f"Select all {PER_PAGE + 30} that match" in page
    reply = client.get(f"/engagements/{eid}/findings/matching?{query}&page=2").json()
    assert reply["issues"] == len(reply["ids"]) == PER_PAGE + 30

    done = client.post(f"/engagements/{eid}/findings/bulk",
                       data={"ids": ",".join(map(str, reply["ids"])), "triage": "false_positive"}).json()
    assert done["changed"] == PER_PAGE + 30
    with session_scope() as session:
        changed = list(session.exec(select(Finding).where(col(Finding.engagement_id).in_([eid, other]),
                                                          Finding.triage == "false_positive")))
    assert len(changed) == PER_PAGE + 30
    assert {(f.engagement_id, f.severity, f.target) for f in changed} == {(eid, "low", "192.0.2.1:80")}

    # One page of matches: no such button
    assert 'id="bulk-all"' not in client.get(f"/engagements/{eid}/findings?sev=high").text
