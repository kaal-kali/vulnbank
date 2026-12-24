"""Tiny DB layer. SQLite (default, local) or PostgreSQL (docker compose).

Autocommit everywhere on purpose: there are no multi-statement transactions,
which is what makes the A06 race and A10 partial-failure demos work.
Safe helpers use '?' placeholders. Vulnerable code builds SQL with f-strings
and calls q()/ex() with params=None (see VULN tags).
"""
import os
import sqlite3
import threading
import time
from decimal import Decimal

from . import config

IS_PG = config.DATABASE_URL.startswith("postgres")
_pool = None
_pool_lock = threading.Lock()


def _sqlite_path():
    return config.DATABASE_URL.replace("sqlite:///", "", 1)


def _pg_pool():
    global _pool
    with _pool_lock:
        if _pool is None:
            import psycopg2.pool  # only needed in compose mode
            last = None
            for _ in range(30):
                try:
                    _pool = psycopg2.pool.ThreadedConnectionPool(1, 20, config.DATABASE_URL)
                    break
                except Exception as e:  # db container still starting
                    last = e
                    time.sleep(1)
            if _pool is None:
                raise last
    return _pool


def _adapt(sql, params):
    if params is None:
        return sql
    return sql.replace("?", "%s") if IS_PG else sql


def _clean(v):
    return float(v) if isinstance(v, Decimal) else v


def _run(sql, params, fetch, want_id=False):
    sql = _adapt(sql, params)
    if IS_PG:
        pool = _pg_pool()
        conn = pool.getconn()
        conn.autocommit = True
        try:
            cur = conn.cursor()
            if want_id and "returning" not in sql.lower():
                sql += " RETURNING id"
            cur.execute(sql, params) if params is not None else cur.execute(sql)
            if fetch or want_id:
                if cur.description:
                    cols = [d[0] for d in cur.description]
                    rows = [{c: _clean(v) for c, v in zip(cols, r)} for r in cur.fetchall()]
                else:
                    rows = []
                if want_id:
                    return rows[0]["id"] if rows else None
                return rows
            return None
        finally:
            pool.putconn(conn)
    conn = sqlite3.connect(_sqlite_path(), timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(sql, params) if params is not None else conn.execute(sql)
        if want_id:
            return cur.lastrowid
        if fetch:
            return [dict(r) for r in cur.fetchall()]
        return None
    finally:
        conn.close()


def q(sql, params=None):
    return _run(sql, params, True)


def one(sql, params=None):
    rows = q(sql, params)
    return rows[0] if rows else None


def ex(sql, params=None):
    _run(sql, params, False)


def insert(sql, params=None):
    return _run(sql, params, False, want_id=True)


def script(sql_text):
    """Run a multi-statement schema script (used by reset/seed only)."""
    for stmt in [s.strip() for s in sql_text.split(";") if s.strip()]:
        ex(stmt)


def exists():
    if IS_PG:
        try:
            return bool(q("SELECT 1 FROM users LIMIT 1"))
        except Exception:
            return False
    return os.path.exists(_sqlite_path()) and os.path.getsize(_sqlite_path()) > 0
