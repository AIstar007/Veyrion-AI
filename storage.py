"""Small SQL dialect boundary. A configured database must never silently fall back."""

from contextlib import contextmanager, closing
import sqlite3
import os

DDL = """
CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY, snapshot INTEGER, patch TEXT, stale INTEGER, revision INTEGER);
INSERT INTO config VALUES (1,3,'{}',0,0) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS reviews (proof TEXT PRIMARY KEY, state TEXT, owner TEXT);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, stamp TEXT, role TEXT, action TEXT, detail TEXT, revision INTEGER);
CREATE TABLE IF NOT EXISTS catalog (id INTEGER PRIMARY KEY, summary TEXT);
"""


class Postgres:
    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, args=()):
        return self.conn.execute(sql.replace("?", "%s"), args)


def engine():
    return "PostgreSQL" if os.getenv("VEYRION_POSTGRES") else "SQLite"


@contextmanager
def connection(path, initialize=False):
    url = os.getenv("VEYRION_POSTGRES")
    if not url:
        with closing(sqlite3.connect(path, timeout=5)) as db, db:
            if initialize:
                db.executescript(DDL)
            else:
                db.execute("BEGIN IMMEDIATE")
            yield db
    else:
        import psycopg

        with psycopg.connect(url, connect_timeout=5) as raw:
            db = Postgres(raw)
            if initialize:
                for stmt in DDL.replace(
                    "events (id INTEGER", "events (id BIGSERIAL"
                ).split(";"):
                    if stmt.strip():
                        db.execute(stmt)
            else:
                db.execute("SELECT id FROM config WHERE id=1 FOR UPDATE")
            yield db
