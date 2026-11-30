"""SQLite-хранилище роутеров MikroTik + шифрование секретов (Fernet)."""
import os
import base64
import hashlib
import sqlite3
import threading
from contextlib import contextmanager
from cryptography.fernet import Fernet, InvalidToken

DB_PATH = os.environ.get("DB_PATH", "/data/panel.db")
_lock = threading.Lock()

# Ключ шифрования секретов роутеров. Берём из DB_SECRET, иначе выводим из
# SECRET_KEY/пароля панели (стабилен между воркерами). При смене ключа старые
# секреты не расшифруются — роутер нужно будет пересохранить.
def _fernet():
    base = os.environ.get("DB_SECRET") or os.environ.get("SECRET_KEY") \
        or os.environ.get("PANEL_PASSWORD") or "insecure-dev-key"
    key = base64.urlsafe_b64encode(hashlib.sha256(("fernet:" + base).encode()).digest())
    return Fernet(key)


def enc(s):
    if s is None:
        s = ""
    return _fernet().encrypt(s.encode()).decode()


def dec(token):
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except (InvalidToken, Exception):
        return ""  # ключ сменился/битый токен


@contextmanager
def _conn():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def init():
    with _lock, _conn() as c:
        c.execute("""
        CREATE TABLE IF NOT EXISTS routers(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL DEFAULT 22,
            method TEXT NOT NULL DEFAULT 'ssh',      -- ssh | api
            username TEXT NOT NULL DEFAULT '',
            secret_enc TEXT NOT NULL DEFAULT '',      -- пароль/токен (шифр.)
            secret_kind TEXT NOT NULL DEFAULT 'password', -- password | token
            key_path TEXT NOT NULL DEFAULT '',        -- путь к SSH-ключу (для ssh)
            address_list TEXT NOT NULL DEFAULT 'waf_blacklist',
            verify_tls INTEGER NOT NULL DEFAULT 0,    -- для api https
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )""")


FIELDS = ("name", "host", "port", "method", "username", "secret_kind",
          "key_path", "address_list", "verify_tls", "enabled")


def list_routers():
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM routers ORDER BY name")]


def get_router(rid):
    with _conn() as c:
        r = c.execute("SELECT * FROM routers WHERE id=?", (rid,)).fetchone()
        return dict(r) if r else None


def get_secret(rid):
    with _conn() as c:
        r = c.execute("SELECT secret_enc FROM routers WHERE id=?", (rid,)).fetchone()
        return dec(r["secret_enc"]) if r else ""


def add_router(data, secret):
    with _lock, _conn() as c:
        c.execute("""INSERT INTO routers
            (name,host,port,method,username,secret_enc,secret_kind,key_path,address_list,verify_tls,enabled)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (data["name"], data["host"], int(data["port"]), data["method"],
             data.get("username", ""), enc(secret), data.get("secret_kind", "password"),
             data.get("key_path", ""), data.get("address_list", "waf_blacklist"),
             1 if data.get("verify_tls") else 0, 1 if data.get("enabled", True) else 0))


def update_router(rid, data, secret=None):
    with _lock, _conn() as c:
        c.execute("""UPDATE routers SET
            name=?,host=?,port=?,method=?,username=?,secret_kind=?,key_path=?,
            address_list=?,verify_tls=?,enabled=? WHERE id=?""",
            (data["name"], data["host"], int(data["port"]), data["method"],
             data.get("username", ""), data.get("secret_kind", "password"),
             data.get("key_path", ""), data.get("address_list", "waf_blacklist"),
             1 if data.get("verify_tls") else 0, 1 if data.get("enabled", True) else 0, rid))
        if secret is not None and secret != "":
            c.execute("UPDATE routers SET secret_enc=? WHERE id=?", (enc(secret), rid))


def delete_router(rid):
    with _lock, _conn() as c:
        c.execute("DELETE FROM routers WHERE id=?", (rid,))
