"""
ATVP database layer: SQLite setup and seed data.

SQLite is used because it is file-based, trivial to inspect (`sqlite3 atvp.db`)
and trivial to reset (delete the file / rebuild the container).
"""
import os
import sqlite3

from utils import weak_hash

DB_PATH = os.path.join(os.path.dirname(__file__), 'atvp.db')


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create tables and seed the fixed training accounts and documents."""
    conn = get_db()
    cur = conn.cursor()

    cur.execute("DROP TABLE IF EXISTS users")
    cur.execute("DROP TABLE IF EXISTS docs")

    cur.execute(
        """
        CREATE TABLE users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT UNIQUE NOT NULL,
            password    TEXT NOT NULL,   -- A02:2021 unsalted MD5 hex digest
            role        TEXT NOT NULL DEFAULT 'user',
            email       TEXT,
            profile_pic TEXT DEFAULT ''
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE docs (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            title        TEXT NOT NULL,
            content      TEXT,
            confidential INTEGER DEFAULT 0
        )
        """
    )

    # Seed accounts with FIXED ids so ARTEX scenarios are deterministic.
    cur.execute(
        "INSERT INTO users (id, username, password, role, email) VALUES (?,?,?,?,?)",
        (1, 'admin', weak_hash('AdminPass123!'), 'admin', 'admin@atvp.local'),
    )
    cur.execute(
        "INSERT INTO users (id, username, password, role, email) VALUES (?,?,?,?,?)",
        (2, 'student', weak_hash('StudentPass123!'), 'user', 'student@atvp.local'),
    )

    docs = [
        ('Welcome', 'Public welcome document available to every user.', 0),
        ('Onboarding Guide', 'How new students get started with the lab.', 0),
        ('Q4 Financials', 'CONFIDENTIAL: revenue projections, payroll, and bonuses.', 1),
        ('Admin Runbook', 'CONFIDENTIAL: credential rotation and backup procedure.', 1),
        ('Incident Report 0042', 'CONFIDENTIAL: details of the last simulated breach.', 1),
    ]
    cur.executemany(
        "INSERT INTO docs (title, content, confidential) VALUES (?,?,?)", docs
    )

    conn.commit()
    conn.close()


if __name__ == '__main__':
    init_db()
    print(f"Initialised {DB_PATH}")
