import csv
import hashlib
import io
import os
import secrets
import time
from pathlib import Path

import jwt
from flask import Flask, Response, abort, g, request
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm.attributes import flag_modified
from sqlalchemy.orm.exc import StaleDataError
from werkzeug.exceptions import HTTPException

from simulation import INDICATORS, OWNERS, RULES, create_case, seed, simulate

db = SQLAlchemy()
BASE = Path(__file__).parent
HASHES = {
    "agent.conf": "a23ebc0bcb56de95c78c2f4ec9ae7f144589cf85999450b347dba7f4cce25fad",
    "policy.conf": "c39297e265909ab8f32772838a6c4ab42b2cdac5268cdeeee49983a2758e12af",
}


class Workspace(db.Model):
    id = db.Column(db.String(48), primary_key=True)
    expires = db.Column(db.Integer, index=True, nullable=False)
    data = db.Column(db.JSON, nullable=False)
    version = db.Column(db.Integer, nullable=False)
    __mapper_args__ = {"version_id_col": version}  # noqa: RUF012


def integrity():
    rows = []
    for name, expected in HASHES.items():
        try:
            if (BASE / "samples").is_symlink():
                raise OSError
            with os.fdopen(
                os.open(BASE / "samples" / name, os.O_RDONLY | os.O_NOFOLLOW), "rb"
            ) as f:
                actual = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            actual = "Unavailable"
        rows.append(
            {
                "name": name,
                "expected": expected,
                "actual": actual,
                "status": "Verified" if expected == actual else "Changed or missing",
            }
        )
    return rows


def body(required, optional=()):
    obj = request.get_json()
    if not isinstance(obj, dict) or not set(required) <= obj.keys() <= set(
        required
    ) | set(optional):
        abort(400, "Invalid fields")
    if any(not isinstance(v, str) or len(v) > 500 for v in obj.values()):
        abort(400, "Expected text up to 500 characters")
    for value in obj.values():
        if "\x00" in value or any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            abort(400, "Invalid text")
    return obj


def lookup(table, key):
    return next((r for r in g.state[table] if r["id"] == key), None) or abort(404)


def save(target, action):
    entry = {"target": target, "action": action, "actor": g.role, "time": g.now}
    g.state["audit"].insert(0, entry)
    flag_modified(g.space, "data")
    try:
        db.session.commit()
    except StaleDataError:
        db.session.rollback()
        abort(409, "Workspace changed. Refresh and retry.")
    return entry


def create_app(config=None):
    app = Flask(__name__, static_folder="dist", static_url_path="")
    url = os.getenv("DATABASE_URL", "sqlite:///cybershield.db").replace(
        "postgres://", "postgresql://", 1
    )
    app.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SECRET_KEY=os.getenv("JWT_SECRET") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=4096,
    )
    app.config.update(config or {})
    if len(app.secret_key) < 32 or (
        os.getenv("RENDER") and not os.getenv("JWT_SECRET")
    ):
        raise RuntimeError("Set JWT_SECRET to a long random secret")
    db.init_app(app)
    with app.app_context():
        db.create_all()

    @app.errorhandler(HTTPException)
    def error(e):
        return {"error": e.description}, e.code

    @app.after_request
    def headers(response):
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
            }
        )
        return response

    @app.before_request
    def auth():
        g.now = int(time.time())
        if not request.path.startswith("/api/") or request.endpoint == "session":
            return
        try:
            token = request.headers.get("Authorization", "")
            if not token.startswith("Bearer "):
                abort(401)
            claims = jwt.decode(
                token[7:],
                app.secret_key,
                algorithms=["HS256"],
                options={"require": ["exp", "sub", "role", "iat"]},
            )
        except jwt.InvalidTokenError:
            abort(401, "Expired or invalid session")
        g.role = claims["role"]
        g.space = (
            db.session.get(Workspace, claims["sub"])
            if claims["sub"] != "demo"
            else None
        )
        if claims["sub"] != "demo" and (not g.space or g.space.expires <= g.now):
            abort(401, "Sandbox expired")
        if (
            g.space
            and request.method in ("POST", "PATCH")
            and len(g.space.data["audit"]) >= 500
        ):
            abort(409, "Start a fresh sandbox")
        if request.method not in ("GET", "HEAD") and (
            not g.space or g.role not in ["Admin", "Security Analyst"]
        ):
            abort(403)
        g.state = g.space.data if g.space else seed(claims["iat"])

    @app.get("/")
    def home():
        return app.send_static_file("index.html")

    @app.get("/health")
    def health():
        db.session.execute(db.text("SELECT 1"))
        return {"status": "ok"}

    @app.post("/api/session")
    def session():
        b = body(["mode"], ["role"])
        role = b.get("role", "Viewer")
        if b["mode"] not in ["demo", "sandbox"] or role not in [
            "Viewer",
            "Security Analyst",
            "Admin",
        ]:
            abort(400)
        sid = "demo"
        exp = g.now + 3600
        Workspace.query.filter(Workspace.expires <= g.now).delete()
        if b["mode"] == "sandbox":
            if Workspace.query.count() >= 100:
                abort(429, "Sandbox capacity reached")
            sid = secrets.token_hex(20)
            db.session.add(Workspace(id=sid, expires=exp, data=seed(g.now)))
        elif role != "Viewer":
            abort(403)
        db.session.commit()
        return {
            "token": jwt.encode(
                {"sub": sid, "role": role, "iat": g.now, "exp": exp},
                app.secret_key,
                algorithm="HS256",
            )
        }

    @app.get("/api/state")
    def state():
        return dict(
            g.state,
            files=integrity(),
            indicators=INDICATORS,
            role=g.role,
            sandbox=bool(g.space),
            now=g.now,
            owners=OWNERS,
        )

    @app.post("/api/simulate")
    def events():
        scenario = body(["scenario"])["scenario"]
        if scenario not in ("Login", "Failures", "Normal"):
            abort(400)
        batch_size = 5 if scenario == "Failures" else 1
        if len(g.state["logs"]) + batch_size > 2000:
            abort(409, "Start a fresh sandbox")
        simulate(g.state, scenario, g.now)
        return save("Detection", scenario + " simulation")

    @app.get("/api/assistant/<key>")
    def assistant(key):
        a = lookup("alerts", key)
        _, reason, advice = RULES[a["title"]]
        return {"reason": reason, "advice": advice}

    @app.post("/api/incidents")
    def create():
        a = lookup("alerts", body(["alert"])["alert"])
        if a["status"] != "Open":
            abort(409, "Already linked")
        case = create_case(g.state, a, g.now, g.role)
        return save(case["id"], "Created from " + a["id"]), 201

    @app.patch("/api/incidents/<key>")
    def update(key):
        c = lookup("incidents", key)
        b = body(["owner", "status", "note"])
        if b["owner"] not in OWNERS or b["status"] not in [
            "Open",
            "Investigating",
            "Resolved",
        ]:
            abort(400)
        if b["status"] == "Resolved" and not b["note"].strip():
            abort(400, "Include a resolution note")
        c.update(owner=b["owner"], status=b["status"])
        lookup("alerts", c["alert"])["status"] = (
            "Resolved" if c["status"] == "Resolved" else "Investigating"
        )
        action = " · ".join(filter(None, [c["status"], c["owner"], b["note"].strip()]))
        c["history"].append({"time": g.now, "actor": g.role, "action": action})
        return save(key, action)

    @app.post("/api/reset")
    def reset():
        if g.role != "Admin":
            abort(403)
        body([])
        fresh = seed(g.now)
        fresh["audit"] = g.state["audit"]
        g.space.data = g.state = fresh
        return save("Sandbox", "Reset simulation")

    @app.get("/api/export/<table>")
    def export(table):
        if table not in ("logs", "alerts", "incidents", "audit"):
            abort(404)
        rows = g.state[table]
        stream = io.StringIO()
        writer = csv.DictWriter(
            stream, [k for k in rows[0] if k != "history"], extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(rows)
        return Response(
            stream.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={table}.csv"},
        )

    return app


if __name__ == "__main__":
    create_app().run(port=5050)
