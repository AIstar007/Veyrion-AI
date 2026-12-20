"""VEYRION local replay console. Only Python's standard library is required."""

import json
import os
import secrets
import storage
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from analysis_engine import analytics, catalog_summary, coordinate, narrate, provider
from evaluate import evaluate
from replay import ROOT, TEAMS, build, changes, digest, sbom

BASE = Path(__file__).resolve().parent
DB = Path(os.environ.get("VEYRION_DB", BASE / "workspace.sqlite"))
PIN = secrets.token_hex(4)
ROLES = {secrets.token_hex(18): role for role in ("Analyst", "Viewer", "Approver")}
LOCK = threading.Lock()
FLOW = {
    "Open": ["Triaged"],
    "Triaged": ["Assigned"],
    "Assigned": ["Remediated"],
    "Remediated": [],
    "Accepted": [],
    "Closed": [],
}


def init():
    with storage.connection(DB, initialize=True):
        pass


def dispatch(token, op, payload):
    role = ROLES.get(token, "Guest")
    with LOCK, storage.connection(DB) as db:
        code, result = process(db, role, op, payload)
    if op == "assistant" and code == 200:
        result = narrate(result)
    return code, result


def process(db, role, op, payload):
    n, raw, stale, rev = db.execute(
        "select snapshot,patch,stale,revision from config"
    ).fetchone()
    patch = json.loads(raw)

    def log(event, detail):
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db.execute(
            "insert into events(stamp,role,action,detail,revision) values(?,?,?,?,?)",
            (stamp, role, event, detail, rev),
        )

    def reject(message, code=400):
        log("Blocked", message)
        return code, {"error": message}

    if op == "session":
        mode = payload.get("role")
        if (
            type(mode) != str
            or mode not in ROLES.values()
            or (
                mode == "Approver"
                and not secrets.compare_digest(
                    str(payload.get("pin")).encode(), PIN.encode()
                )
            )
        ):
            return reject("Invalid local access code", 403)
        log("Session", mode)
        return 200, dict(token=next(k for k, v in ROLES.items() if v == mode))
    if role not in ROLES.values():
        return 401, dict(error="Session expired. Reload the page.")
    if op not in (
        "state",
        "assistant",
        "export",
        "refresh",
        "review",
        "import",
        "catalog",
    ):
        return reject("Unknown operation", 404)
    write = op in ("refresh", "review", "import", "catalog")
    if write:
        if role == "Viewer":
            return reject("Viewer access is read-only", 403)
        if payload.get("revision") != rev:
            return reject(
                "The workspace changed. Reload to review current evidence.", 409
            )
    if op == "catalog":
        if stale:
            return reject("Reload a valid snapshot before importing")
        try:
            summary = catalog_summary(payload.get("document"))
        except (ValueError, TypeError):
            return reject(
                "Expected a KEV-style file with matching count, unique IDs and valid dates"
            )
        db.execute(
            "insert into catalog(id,summary) values(1,?) on conflict(id) do update set summary=excluded.summary",
            (json.dumps(summary),),
        )
        log(
            "Catalog summary",
            str(summary["count"]) + " entries · " + summary["digest"][:12],
        )
    if op in ("refresh", "import"):
        if (
            set(payload)
            - {
                "scope",
                "source",
                "revision",
                ("snapshot" if op == "refresh" else "document"),
            }
            or payload.get("scope") != ROOT
            or payload.get("source") != "fixture"
        ):
            return reject("Outside the lab scope. No network request was made.", 403)
        if op == "refresh":
            mode = payload.get("snapshot")
            if mode == "failure":
                stale = 1
                log("Feed unavailable", "Preserved last successful inventory")
            elif type(mode) == int and mode in (1, 2, 3):
                n, patch, stale = mode, {}, 0
                log("Replay", f"Snapshot 0{n} loaded from lab fixtures")
            else:
                return reject("Unknown fixture")
        else:
            if stale:
                return reject("Reload a valid snapshot before importing")
            try:
                update = sbom(payload.get("document"))
            except ValueError as e:
                return reject(str(e))
            patch.update(update)
            log("SBOM overlay", json.dumps(update, sort_keys=True))
    data = build(n, patch)
    data["changes"] = changes(build(n - 1), data) if n > 1 else []
    data["overlayChanges"] = changes(build(n), data) if patch else []
    if patch:
        for f in data["findings"]:
            if "C" + f["id"][1:] in patch:
                f["refs"][1] = "IMPORT-" + digest(patch)[:10]
    if op == "review":
        f = next((x for x in data["findings"] if x["id"] == payload.get("id")), None)
        if not f or f["proof"] != payload.get("proof") or stale:
            return reject("Evidence unavailable or stale", 409)
        current = db.execute(
            "select state from reviews where proof=?", (f["proof"],)
        ).fetchone()
        prior = current[0] if current else "Open"
        target, owner, reason = (payload.get(k) for k in ["state", "owner", "reason"])
        if target in ("Accepted", "Closed"):
            if role != "Approver" or prior not in (
                ["Remediated"] if target == "Closed" else ["Triaged", "Assigned"]
            ):
                return reject("Requires an approver and an eligible review stage", 403)
        elif target not in FLOW[prior]:
            return reject("Invalid transition")
        if (
            owner not in TEAMS
            or not isinstance(reason, str)
            or not 5 <= len(reason.strip()) <= 300
        ):
            return reject("Choose an owner and enter a reason of 5–300 characters")
        db.execute(
            "insert into reviews values(?,?,?) on conflict(proof) do update set state=excluded.state,owner=excluded.owner",
            (f["proof"], target, owner),
        )
        log(
            "Review",
            f"{f['id']} · {prior} → {target} · {owner} · {reason.strip()} · {f['proof'][:12]}",
        )
    if write:
        rev += 1
        db.execute(
            "update config set snapshot=?,patch=?,stale=?,revision=? where id=1",
            (n, json.dumps(patch), stale, rev),
        )
    reviews = {r[0]: r[1:] for r in db.execute("select * from reviews")}
    for f in data["findings"]:
        if f["proof"] in reviews:
            f["state"], f["owner"] = reviews[f["proof"]]
        f["next"] = FLOW[f["state"]].copy()
        if role == "Approver":
            if f["state"] == "Remediated":
                f["next"].append("Closed")
            if f["state"] in ("Triaged", "Assigned"):
                f["next"].append("Accepted")
        if stale or role == "Viewer":
            f["next"] = []
    if op == "assistant":
        if payload.get("revision") != rev:
            return reject("The snapshot changed. Reload the page.", 409)
        q = payload.get("question")
        if not isinstance(q, str) or not 1 <= len(q) <= 300:
            return reject("Use a short question")
        data["overlay"] = patch
        response = coordinate(data, q)
        log("Assistant", ", ".join(response["refs"]) or "Abstained")
        response.update(stale=bool(stale), revision=rev)
        if stale:
            response["answer"] = "Stale snapshot. " + response["answer"]
        return 200, response
    catalog = db.execute("select summary from catalog where id=1").fetchone()
    data.update(
        analytics=analytics(data),
        storage=storage.engine(),
        provider=provider(),
        catalog=json.loads(catalog[0]) if catalog else None,
    )
    if op == "export":
        log("Export", f"Synthetic snapshot 0{n}, policy " + data["policy"])
    data.update(
        metrics=evaluate(),
        role=role,
        teams=TEAMS,
        stale=bool(stale),
        revision=rev,
        scope=ROOT,
        overlay=patch,
        synthetic=True,
    )
    rows = db.execute(
        "select * from events order by id desc"
        + ("" if op == "export" else " limit 100")
    )
    data["events"] = [
        dict(zip(["id", "stamp", "role", "action", "detail", "revision"], r))
        for r in rows
    ]
    return 200, data


FILES = {
    "/": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/ui.js": ("ui.js", "text/javascript"),
}
MAX_BODY = 8 * 1024 * 1024
CSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def parse_body(body):
    obj = json.loads(body)
    if type(obj) != dict:
        raise ValueError()
    json.dumps(obj, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return obj


class Handler(BaseHTTPRequestHandler):
    def send(self, code, obj, mime="application/json"):
        content = (
            obj
            if isinstance(obj, bytes)
            else json.dumps(obj, ensure_ascii=False).encode()
        )
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(content)

    def local(self):
        return self.headers.get("Host") in {
            f"{h}:{self.server.server_port}" for h in ["localhost", "127.0.0.1"]
        }

    def do_GET(self):
        path = urlsplit(self.path).path
        files = FILES
        if not self.local() or path not in files:
            return self.send(404, {})
        name, mime = files[path]
        self.send(200, (BASE / "web" / name).read_bytes(), mime)

    def do_POST(self):
        if (
            not self.local()
            or self.headers.get("Origin") != "http://" + self.headers["Host"]
            or self.headers.get("Content-Type") != "application/json"
            or not self.path.startswith("/api/")
        ):
            return self.send(403, {"error": "Local requests only"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= (MAX_BODY if self.path == "/api/catalog" else 262144):
                return self.send(413, {"error": "Invalid payload length"})
            payload = parse_body(self.rfile.read(length))
        except (ValueError, RecursionError):
            return self.send(400, {"error": "Invalid JSON"})
        self.send(*dispatch(self.headers.get("X-Session"), self.path[5:], payload))


if __name__ == "__main__":
    init()
    server = ThreadingHTTPServer(("127.0.0.1", int(os.getenv("PORT", "8765"))), Handler)
    url = f"http://127.0.0.1:{server.server_port}/"
    print(
        "VEYRION  |  Synthetic lab  | ", url, "\nLocal approver code:", PIN, flush=True
    )
    if not os.getenv("NO_BROWSER"):
        threading.Timer(0.35, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
