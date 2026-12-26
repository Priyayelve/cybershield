import csv
import io
import os
import time

import jwt
import pytest

import app
from simulation import record


@pytest.fixture
def client():
    application = app.create_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": os.getenv("TEST_DATABASE_URL", "sqlite://"),
        }
    )
    with application.test_client() as c:
        yield c


def login(client, role="Security Analyst", mode="sandbox"):
    r = client.post("/api/session", json={"mode": mode, "role": role})
    assert r.status_code == 200
    return {"Authorization": "Bearer " + r.json["token"]}


def state(client, headers):
    r = client.get("/api/state", headers=headers)
    assert r.status_code == 200
    return r.json


def test_auth(client):
    assert client.get("/health").json == {"status": "ok"}
    assert client.get("/api/state").status_code == 401
    assert (
        client.post("/api/session", json={"mode": "demo", "role": "Admin"}).status_code
        == 403
    )
    assert (
        client.post(
            "/api/session", json={"mode": "sandbox", "role": "owner"}
        ).status_code
        == 400
    )
    for secret, exp in [
        ("wrong" * 10, time.time() + 60),
        (client.application.secret_key, 0),
    ]:
        token = jwt.encode(
            {"sub": "demo", "role": "Viewer", "iat": 0, "exp": exp},
            secret,
            algorithm="HS256",
        )
        assert (
            client.get(
                "/api/state", headers={"Authorization": "Bearer " + token}
            ).status_code
            == 401
        )


@pytest.mark.parametrize("mode", ["demo", "sandbox"])
def test_viewer(client, mode):
    h = login(client, "Viewer", mode)
    data = state(client, h)
    assert {a["severity"] for a in data["alerts"]} == {
        "Critical",
        "High",
        "Medium",
        "Low",
    }
    for path in ["simulate", "incidents", "reset"]:
        assert client.post("/api/" + path, headers=h, json={}).status_code == 403
    assert client.patch("/api/incidents/INC-501", headers=h, json={}).status_code == 403
    assert client.get("/api/export/logs", headers=h).status_code == 200


def test_isolation(client):
    a, b = login(client), login(client, "Admin")
    before = state(client, b)
    alert = state(client, a)["alerts"][0]["id"]

    def create():
        return client.post("/api/incidents", headers=a, json={"alert": alert})

    first = create()
    assert first.status_code == 201
    assert create().status_code == 409
    path = "/api/incidents/" + first.json["target"]
    changes = {"owner": "Maya Chen", "status": "Resolved", "note": ""}
    assert client.patch(path, json=changes, headers=a).status_code == 400
    changes["note"] = "Verified training event"
    assert client.patch(path, json=changes, headers=b).status_code == 404
    assert client.patch(path, json=changes, headers=a).status_code == 200
    updated = state(client, a)
    assert updated["alerts"][0]["status"] == "Resolved"
    assert changes["note"] in updated["incidents"][0]["history"][-1]["action"]
    assert state(client, b)["incidents"] == before["incidents"]
    assert client.post("/api/reset", json={}, headers=a).status_code == 403
    assert client.post("/api/reset", json={}, headers=b).status_code == 200
    assert state(client, b)["audit"][0]["action"] == "Reset simulation"
    assert changes["note"] in client.get("/api/export/audit", headers=a).text
    assert changes["note"] not in client.get("/api/export/audit", headers=b).text


@pytest.mark.parametrize(
    "scenario,extra,severity",
    [("Login", 1, "Critical"), ("Failures", 5, "High"), ("Normal", 1, None)],
)
def test_simulation(client, scenario, extra, severity):
    h = login(client)
    start = state(client, h)
    assert (
        client.post("/api/simulate", headers=h, json={"scenario": scenario}).status_code
        == 200
    )
    end = state(client, h)
    assert len(end["logs"]) == len(start["logs"]) + extra
    assert len(end["alerts"]) == len(start["alerts"]) + bool(severity)
    if severity:
        a = end["alerts"][0]
        assert a["severity"] == severity
        assert client.get("/api/assistant/" + a["id"], headers=h).json["advice"]
    rows = list(
        csv.DictReader(io.StringIO(client.get("/api/export/logs", headers=h).text))
    )
    assert len(rows) == len(end["logs"])


def test_window():
    s = {"logs": [], "alerts": []}
    for t in [0, 301, 302, 303, 304, 305, 306]:
        record(
            s,
            {
                "time": t,
                "event": "Login failure",
                "source": "192.0.2.1",
                "account": "demo",
            },
        )
        assert len(s["alerts"]) == int(t >= 305)


@pytest.mark.parametrize(
    "bad",
    [
        [],
        {"scenario": "Unknown"},
        {"scenario": "Login", "role": "Admin"},
        {"scenario": 5},
    ],
)
def test_validation(client, bad):
    assert (
        client.post("/api/simulate", json=bad, headers=login(client)).status_code == 400
    )


def test_integrity(tmp_path, monkeypatch):
    assert all(f["status"] == "Verified" for f in app.integrity())
    monkeypatch.setattr(app, "BASE", tmp_path)
    folder = tmp_path / "samples"
    folder.mkdir()
    (folder / "agent.conf").write_text("modified")
    (folder / "policy.conf").symlink_to(folder / "agent.conf")
    (folder / "other").write_text("excluded")
    rows = app.integrity()
    assert len(rows) == 2 and rows[1]["actual"] == "Unavailable"
    assert all(f["status"] != "Verified" for f in rows)


def test_expired_workspace(client):
    h = login(client)
    with client.application.app_context():
        sid = jwt.decode(
            h["Authorization"][7:], client.application.secret_key, algorithms=["HS256"]
        )["sub"]
        app.db.session.get(app.Workspace, sid).expires = 0
        app.db.session.commit()
    assert client.get("/api/state", headers=h).status_code == 401


def test_threshold_duplicate_and_account_separation(client):
    h = login(client)
    before = state(client, h)
    for _ in range(2):
        assert (
            client.post(
                "/api/simulate", headers=h, json={"scenario": "Failures"}
            ).status_code
            == 200
        )
    after = state(client, h)
    assert len(after["alerts"]) == len(before["alerts"]) + 1
    assert len(after["logs"]) == len(before["logs"]) + 10
    assert after["alerts"][0]["evidence"] == after["logs"][5]["id"]
    assert after["audit"][0]["action"] == "Failures simulation"
    s = {"logs": [], "alerts": []}
    for account, source in [("a", "192.0.2.1")] * 4 + [
        ("b", "192.0.2.1"),
        ("a", "192.0.2.2"),
    ]:
        record(
            s,
            {
                "time": 100,
                "account": account,
                "source": source,
                "event": "Login failure",
            },
        )
    assert not s["alerts"]


@pytest.mark.parametrize("source,new", [("203.0.113.42", False), ("192.0.2.9", True)])
def test_independent_login_rules(source, new):
    s = {"logs": [], "alerts": []}
    record(
        s,
        {
            "time": 100,
            "event": "Login success",
            "account": "demo",
            "source": source,
            "new_device": new,
        },
    )
    assert [a["severity"] for a in s["alerts"]] == ["Critical"]


@pytest.mark.parametrize("table", ["logs", "alerts", "incidents", "audit"])
def test_csv_contents(client, table):
    h = login(client, "Viewer", "demo")
    data = state(client, h)[table]
    response = client.get("/api/export/" + table, headers=h)
    assert response.mimetype == "text/csv"
    assert (
        response.headers["Content-Disposition"]
        == "attachment; filename=" + table + ".csv"
    )
    assert list(csv.DictReader(io.StringIO(response.text))) == [
        {key: str(value) for key, value in row.items() if key != "history"}
        for row in data
    ]


def test_session_lifetime_cleanup_and_headers(client):
    h = login(client)
    claims = jwt.decode(
        h["Authorization"][7:], client.application.secret_key, algorithms=["HS256"]
    )
    assert claims["exp"] - claims["iat"] == 3600
    r = client.get("/api/state", headers=h)
    assert r.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    with client.application.app_context():
        app.db.session.get(app.Workspace, claims["sub"]).expires = 0
        app.db.session.commit()
    login(client, "Viewer", "demo")
    with client.application.app_context():
        assert app.db.session.get(app.Workspace, claims["sub"]) is None
    assert client.get("/api/export/audit", headers=h).status_code == 401
    assert client.post("/api/reset", headers=h, json={}).status_code == 401


def test_render_requires_secret(monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    for value in ("", "short"):
        monkeypatch.setenv("JWT_SECRET", value)
        with pytest.raises(RuntimeError, match="JWT_SECRET"):
            app.create_app({"SQLALCHEMY_DATABASE_URI": "sqlite://"})


def test_log_limit_atomic(client):
    h = login(client)
    sid = jwt.decode(
        h["Authorization"][7:], client.application.secret_key, algorithms=["HS256"]
    )["sub"]
    with client.application.app_context():
        w = app.db.session.get(app.Workspace, sid)
        w.data = {**w.data, "logs": [w.data["logs"][0]] * 1999}
        app.db.session.commit()
    for scenario, status in [("Failures", 409), ("Normal", 200), ("Normal", 409)]:
        assert (
            client.post(
                "/api/simulate", headers=h, json={"scenario": scenario}
            ).status_code
            == status
        )
    assert len(state(client, h)["logs"]) == 2000


def test_incident_history_and_reopening(client):
    h = login(client, "Admin")
    aid = state(client, h)["alerts"][0]["id"]
    cid = client.post("/api/incidents", headers=h, json={"alert": aid}).json["target"]
    path = "/api/incidents/" + cid
    for status, note in [
        ("Investigating", "Checked logs"),
        ("Resolved", 'Reviewed, "approved"'),
        ("Open", "Review again"),
    ]:
        body = {"owner": "Maya Chen", "status": status, "note": note}
        result = client.patch(path, headers=h, json=body)
        s = state(client, h)
        assert result.json == s["audit"][0]
        assert result.json["target"] == cid
        assert result.json["action"] == s["incidents"][0]["history"][-1]["action"]
        assert s["incidents"][0]["owner"] == "Maya Chen"
        assert s["alerts"][0]["status"] == (
            "Resolved" if status == "Resolved" else "Investigating"
        )
    for bad in ["a\x00b", "\ud800", "x" * 501]:
        assert (
            client.patch(path, headers=h, json={**body, "note": bad}).status_code == 400
        )
    assert state(client, h)["audit"] == s["audit"]


def test_sample_directory_symlink(tmp_path, monkeypatch):
    (tmp_path / "samples").symlink_to(app.BASE / "samples", target_is_directory=True)
    monkeypatch.setattr(app, "BASE", tmp_path)
    assert all(row["actual"] == "Unavailable" for row in app.integrity())
