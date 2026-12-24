"""Scope is one list of targets, with one set of tool defaults."""
from sqlalchemy import text

from app.db import session_scope
from tests.test_app import client, make_engagement  # noqa: F401


def test_one_scope_box_and_no_labels(client):
    form = client.get("/engagements/new").text
    assert form.count('name="scope"') == 1 and "Scope / Targets" in form
    eid = make_engagement(client, name="One list", scope="https://a.example.test\n192.0.2.0/28")
    for path in ("", "/edit", "/services", "/map", "/jobs", "/activity"):
        page = client.get(f"/engagements/{eid}{path}").text.lower()
        assert "production" not in page and "non-prod" not in page and "(prod)" not in page, path


def test_targets_saved_with_the_old_labels_are_all_kept(client):
    """Engagements from before scope was one list keep every target, and saving them changes nothing."""
    eid = make_engagement(client, name="Old labels", scope="https://live.example.test\nstaging.example.test")
    with session_scope() as session:
        session.connection().execute(text("UPDATE scopeentry SET production = 1 WHERE engagement_id = :e "
                                          "AND value LIKE '%live%'"), {"e": eid})
        session.commit()
    edit = client.get(f"/engagements/{eid}/edit").text
    assert "https://live.example.test\nstaging.example.test</textarea>" in edit
    for target in ("https://live.example.test", "http://staging.example.test"):
        result = client.get(f"/engagements/{eid}/modules/nikto/preview", params={"target": target}).json()
        assert result["allowed"] and "-Pause 1" in result["command"]      # the same defaults for both
    before = client.get(f"/engagements/{eid}/activity").text.count("scope changed")
    saved = client.post(f"/engagements/{eid}", follow_redirects=False,
                        data={"name": "Old labels", "start_date": "2000-01-01", "end_date": "2999-01-01", "kind": "web",
                              "scope": "https://live.example.test\nstaging.example.test"})
    assert saved.status_code == 303
    assert client.get(f"/engagements/{eid}/activity").text.count("scope changed") == before


def test_repeated_target_is_refused(client):
    res = client.post("/engagements", data={"name": "Twice", "start_date": "2000-01-01", "end_date": "2999-01-01",
                                            "kind": "web", "scope": "a.example.test\nA.example.test"})
    assert "a.example.test is listed more than once" in res.text
