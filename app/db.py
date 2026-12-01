import os
import sqlite3
import threading
from datetime import datetime, timezone

import config

DB_PATH = os.path.join(config.DATA_DIR, "vpnhub.sqlite")
LOCK = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS hubs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    subnet TEXT NOT NULL,
    port INTEGER NOT NULL UNIQUE,
    client_to_client INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hub_id INTEGER NOT NULL REFERENCES hubs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    ip TEXT NOT NULL,
    lan_subnets TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    serial TEXT NOT NULL,
    cert_pem TEXT NOT NULL,
    key_pem TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init():
    with LOCK, connect() as con:
        con.executescript(SCHEMA)


def query(sql, args=(), one=False):
    with connect() as con:
        rows = con.execute(sql, args).fetchall()
    rows = [dict(r) for r in rows]
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()) -> int:
    with LOCK, connect() as con:
        cur = con.execute(sql, args)
        return cur.lastrowid


def hub(hub_id):
    return query("SELECT * FROM hubs WHERE id = ?", (hub_id,), one=True)


def hubs():
    return query("SELECT * FROM hubs ORDER BY id")


def clients(hub_id, include_revoked=False):
    sql = "SELECT * FROM clients WHERE hub_id = ?"
    if not include_revoked:
        sql += " AND revoked = 0"
    return query(sql + " ORDER BY id", (hub_id,))


def client(client_id):
    return query("SELECT * FROM clients WHERE id = ?", (client_id,), one=True)
