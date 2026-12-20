#!/usr/bin/env python3
"""Astrarinth server: accounts + saved projects. Python standard library only."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from base64 import b64decode, b64encode
from contextlib import closing
from http.cookies import SimpleCookie
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE, "blockhub.db"))
INDEX = os.path.join(BASE, "static", "index.html")
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"
FORCE_SECURE = os.environ.get("FORCE_SECURE_COOKIE") == "1"

COOKIE = "bh_session"
SESSION_DAYS = 30
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,24}$")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MIN_PASSWORD = 8
MAX_FAVS = 500
MAX_BODY = 16 * 1024
ITEM_KEYS = ("id", "tab", "type", "slug", "title", "author", "desc", "icon",
             "downloads", "follows", "updated", "cats", "loaders", "env", "link")


# ---------- database ----------
def db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def init_db():
    with closing(db()) as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            username_lower TEXT NOT NULL UNIQUE,
            pw TEXT NOT NULL,
            created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS favorites(
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            project_id TEXT NOT NULL,
            data TEXT NOT NULL,
            created INTEGER NOT NULL,
            PRIMARY KEY(user_id, project_id));
        """)
        con.execute("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
        con.commit()


# ---------- passwords ----------
def hash_password(password):
    salt = os.urandom(16)
    try:
        h = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return "scrypt$%s$%s" % (b64encode(salt).decode(), b64encode(h).decode())
    except (AttributeError, ValueError):
        h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, 32)
        return "pbkdf2$%s$%s" % (b64encode(salt).decode(), b64encode(h).decode())


def verify_password(password, stored):
    try:
        algo, salt_b, hash_b = stored.split("$")
        salt, want = b64decode(salt_b), b64decode(hash_b)
        if algo == "scrypt":
            got = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
        else:
            got = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, 32)
        return hmac.compare_digest(got, want)
    except Exception:
        return False


DUMMY_HASH = hash_password("dummy-password-for-timing")


# ---------- rate limiting (in memory) ----------
_events, _lock = {}, threading.Lock()


def too_many(key, limit, window):
    now = time.time()
    with _lock:
        recent = [t for t in _events.get(key, []) if now - t < window]
        _events[key] = recent
        return len(recent) >= limit


def record(key):
    with _lock:
        _events.setdefault(key, []).append(time.time())


# ---------- helpers ----------
class Request:
    def __init__(self, environ):
        self.environ = environ
        self.method = environ["REQUEST_METHOD"].upper()
        self.path = environ.get("PATH_INFO", "/")
        self.headers = {k[5:].replace("_", "-").lower(): v for k, v in environ.items() if k.startswith("HTTP_")}
        fwd = self.headers.get("x-forwarded-for", "")
        self.ip = (fwd.split(",")[0].strip() if TRUST_PROXY and fwd else environ.get("REMOTE_ADDR", "?"))    
        proto = self.headers.get("x-forwarded-proto", "") if TRUST_PROXY else ""
        self.secure = FORCE_SECURE or environ.get("wsgi.url_scheme") == "https" or proto == "https"
        self.cookies = SimpleCookie(environ.get("HTTP_COOKIE", ""))
        self._json = None

    def json(self):
        if self._json is None:
            try:
                length = int(self.environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                length = 0
            if length > MAX_BODY:
                raise ApiError(413, "Request too large.")
            raw = self.environ["wsgi.input"].read(length) if length else b""
            try:
                data = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                raise ApiError(400, "Invalid JSON.")
            if not isinstance(data, dict):
                raise ApiError(400, "Invalid JSON.")
            self._json = data
        return self._json


class ApiError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def session_cookie(token, secure, max_age):
    parts = ["%s=%s" % (COOKIE, token), "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=%d" % max_age]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def current_user(req, con):
    morsel = req.cookies.get(COOKIE)
    if not morsel:
        return None
    token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
    return con.execute(
        "SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires > ?", (token_hash, int(time.time()))).fetchone()


def require_user(req, con):
    user = current_user(req, con)
    if not user:
        raise ApiError(401, "Please log in.")
    return user


def start_session(con, user_id, req):
    token = secrets.token_urlsafe(32)
    con.execute("INSERT INTO sessions(token_hash, user_id, expires) VALUES(?,?,?)",
                (hashlib.sha256(token.encode()).hexdigest(), user_id, int(time.time()) + SESSION_DAYS * 86400))
    con.commit()
    return session_cookie(token, req.secure, SESSION_DAYS * 86400)


def clean_item(project_id, item):
    if not isinstance(item, dict) or str(item.get("id")) != project_id:
        raise ApiError(400, "Invalid item.")
    out = {k: item.get(k) for k in ITEM_KEYS if k in item}
    for k in ("title", "desc", "author", "slug", "tab", "type", "env", "updated"):
        if out.get(k) is not None:
            out[k] = str(out[k])[:600]
    link = str(out.get("link") or "")
    if not link.startswith("https://"):
        raise ApiError(400, "Invalid link.")
    icon = out.get("icon")
    if icon is not None and not str(icon).startswith("https://"):
        out["icon"] = None
    for k in ("cats", "loaders"):
        v = out.get(k)
        out[k] = [str(x)[:40] for x in v][:10] if isinstance(v, list) else []
    for k in ("downloads", "follows"):
        if not isinstance(out.get(k), int):
            out[k] = None
    out["id"] = project_id
    text = json.dumps(out, separators=(",", ":"))
    if len(text) > 6000:
        raise ApiError(400, "Item too large.")
    return text


# ---------- routes ----------
def api_me(req, con):
    user = require_user(req, con)
    return 200, {"username": user["username"]}, []


def api_register(req, con):
    body = req.json()
    username, password = str(body.get("username", "")).strip(), str(body.get("password", ""))
    if not USERNAME_RE.match(username):
        raise ApiError(400, "Username must be 3-24 characters: letters, numbers, _ . -")
    if len(password) < MIN_PASSWORD:
        raise ApiError(400, "Password must be at least %d characters." % MIN_PASSWORD)
    if len(password) > 200:
        raise ApiError(400, "Password is too long.")
    key = "reg:" + req.ip
    if too_many(key, 10, 3600):
        raise ApiError(429, "Too many sign-ups from your network. Try again later.")
    record(key)
    try:
        con.execute("INSERT INTO users(username, username_lower, pw, created) VALUES(?,?,?,?)",
                    (username, username.lower(), hash_password(password), int(time.time())))
        con.commit()
    except sqlite3.IntegrityError:
        raise ApiError(409, "That username is already taken.")
    return 201, {"ok": True}, []


def api_login(req, con):
    body = req.json()
    username, password = str(body.get("username", "")).strip(), str(body.get("password", ""))
    key = "login:%s:%s" % (req.ip, username.lower())
    if too_many(key, 8, 900):
        raise ApiError(429, "Too many attempts. Try again in 15 minutes.")
    row = con.execute("SELECT id, username, pw FROM users WHERE username_lower = ?", (username.lower(),)).fetchone()
    ok = verify_password(password, row["pw"] if row else DUMMY_HASH)
    if not (row and ok):
        record(key)
        raise ApiError(401, "Wrong username or password.")
    cookie = start_session(con, row["id"], req)
    return 200, {"username": row["username"]}, [("Set-Cookie", cookie)]


def api_logout(req, con):
    morsel = req.cookies.get(COOKIE)
    if morsel:
        con.execute("DELETE FROM sessions WHERE token_hash = ?", (hashlib.sha256(morsel.value.encode()).hexdigest(),))
        con.commit()
    return 200, {"ok": True}, [("Set-Cookie", session_cookie("", req.secure, 0))]


def api_favs_list(req, con):
    user = require_user(req, con)
    rows = con.execute("SELECT data FROM favorites WHERE user_id = ? ORDER BY created DESC", (user["id"],)).fetchall()
    return 200, {"items": [json.loads(r["data"]) for r in rows]}, []


def api_fav_put(req, con, project_id):
    user = require_user(req, con)
    text = clean_item(project_id, req.json())
    count = con.execute("SELECT COUNT(*) FROM favorites WHERE user_id = ?", (user["id"],)).fetchone()[0]
    exists = con.execute("SELECT 1 FROM favorites WHERE user_id = ? AND project_id = ?", (user["id"], project_id)).fetchone()
    if not exists and count >= MAX_FAVS:
        raise ApiError(400, "You reached the limit of %d saved projects." % MAX_FAVS)
    con.execute("INSERT OR REPLACE INTO favorites(user_id, project_id, data, created) VALUES(?,?,?,?)",
                (user["id"], project_id, text, int(time.time())))
    con.commit()
    return 200, {"ok": True}, []


def api_fav_delete(req, con, project_id):
    user = require_user(req, con)
    con.execute("DELETE FROM favorites WHERE user_id = ? AND project_id = ?", (user["id"], project_id))
    con.commit()
    return 200, {"ok": True}, []


SECURITY_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "same-origin"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy",
     "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
     "img-src 'self' https://cdn.modrinth.com data:; connect-src 'self' https://api.modrinth.com; "
     "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
]


def application(environ, start_response):
    req = Request(environ)

    def reply(status, body, headers, ctype):
        phrases = {200: "OK", 201: "Created", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found",
                   405: "Method Not Allowed", 409: "Conflict", 413: "Payload Too Large", 429: "Too Many Requests",
                   500: "Internal Server Error"}
        start_response("%d %s" % (status, phrases.get(status, "OK")),
                       [("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-store")]
                       + SECURITY_HEADERS + headers)
        return [body]

    def as_json(status, payload, headers=()):
        return reply(status, json.dumps(payload).encode(), list(headers), "application/json; charset=utf-8")

    if req.path in ("/", "/index.html") and req.method == "GET":
        with open(INDEX, "rb") as f:
            return reply(200, f.read(), [], "text/html; charset=utf-8")
    if req.path == "/healthz":
        return as_json(200, {"ok": True})
    if not req.path.startswith("/api/"):
        return as_json(404, {"error": "Not found."})

    if req.method in ("POST", "PUT", "DELETE") and req.headers.get("x-requested-with") != "blockhub":
        return as_json(400, {"error": "Missing request header."})

    try:
        with closing(db()) as con:
            p, m = req.path, req.method
            if p == "/api/me" and m == "GET":
                result = api_me(req, con)
            elif p == "/api/register" and m == "POST":
                result = api_register(req, con)
            elif p == "/api/login" and m == "POST":
                result = api_login(req, con)
            elif p == "/api/logout" and m == "POST":
                result = api_logout(req, con)
            elif p == "/api/favs" and m == "GET":
                result = api_favs_list(req, con)
            elif p.startswith("/api/favs/") and m in ("PUT", "DELETE"):
                pid = p[len("/api/favs/"):]
                if not ID_RE.match(pid):
                    raise ApiError(400, "Invalid id.")
                result = api_fav_put(req, con, pid) if m == "PUT" else api_fav_delete(req, con, pid)
            else:
                raise ApiError(404, "Not found.")
        status, payload, headers = result
        return as_json(status, payload, headers)
    except ApiError as e:
        return as_json(e.status, {"error": e.message})
    except Exception as e:  # never leak internals
        print("Server error:", repr(e))
        return as_json(500, {"error": "Server error."})


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class QuietHandler(WSGIRequestHandler):
    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0")
    with make_server(host, port, application, server_class=ThreadedServer, handler_class=QuietHandler) as srv:
        print("Astrarinth running on http://localhost:%d  (Ctrl+C to stop)" % port)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
