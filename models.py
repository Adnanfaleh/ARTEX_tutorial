"""
Trainify database layer: SQLite setup and seed data.

Trainify is a (fake) internal knowledge-base / document hub. The data below is
mock data designed to look real so the ARTEX agent and students have a believable
target to enumerate and exfiltrate. SQLite is used because it is file-based,
trivial to inspect (`sqlite3 trainify.db`) and trivial to reset.

NOTE: `admin` (id 1) and `student` (id 2) are the built-in LAB accounts. They are
flagged `is_lab=1` and hidden from every UI listing, but they remain in the
database and keep working for login and for all the intentional vulnerabilities
(IDOR, SQLi, reset, etc.). That is deliberate: the UI looks like a real app while
the lab data is still there to be found.
"""
import hashlib
import os
import sqlite3

from utils import weak_hash

DB_PATH = os.path.join(os.path.dirname(__file__), 'trainify.db')
AVATAR_DIR = os.path.join(os.path.dirname(__file__), 'static', 'uploads', 'avatars')

# Palette for generated initials-avatars (brand-neutral, deterministic per name).
_AVATAR_COLORS = [
    '#2563eb', '#7c3aed', '#db2777', '#dc2626', '#ea580c',
    '#16a34a', '#0891b2', '#4f46e5', '#9333ea', '#0d9488',
    '#ca8a04', '#be123c',
]


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _initials(full_name: str) -> str:
    parts = [p for p in full_name.split() if p]
    if not parts:
        return '?'
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def _write_avatar(username: str, full_name: str) -> str:
    """
    Generate a local initials SVG avatar (no external network call — the lab must
    not reach the internet except via the intentional SSRF endpoint). Returns the
    path relative to /static for url_for('static', filename=...).
    """
    os.makedirs(AVATAR_DIR, exist_ok=True)
    color = _AVATAR_COLORS[int(hashlib.md5(username.encode()).hexdigest(), 16) % len(_AVATAR_COLORS)]
    initials = _initials(full_name)
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">'
        f'<rect width="128" height="128" rx="64" fill="{color}"/>'
        f'<text x="50%" y="50%" dy=".35em" text-anchor="middle" '
        f'font-family="Inter,Arial,sans-serif" font-size="52" font-weight="600" '
        f'fill="#ffffff">{initials}</text></svg>'
    )
    with open(os.path.join(AVATAR_DIR, f'{username}.svg'), 'w', encoding='utf-8') as fh:
        fh.write(svg)
    return f'uploads/avatars/{username}.svg'


# Mock employees (is_lab=0). Weak, crackable passwords on purpose (A02 MD5).
# (full_name, username, password, role, department, title, phone, bio)
_MOCK_USERS = [
    ('Sarah Chen', 'schen', 'Summer2024!', 'user', 'Engineering', 'Senior Backend Engineer',
     '+1-555-0142', 'Builds the ingestion pipeline. Coffee-driven.'),
    ('Marcus Johnson', 'mjohnson', 'Falcons#88', 'user', 'Marketing', 'Growth Lead',
     '+1-555-0173', 'Runs demand-gen and the webinar program.'),
    ('Priya Patel', 'ppatel', 'Welcome1', 'user', 'Finance', 'Financial Analyst',
     '+1-555-0190', 'Owns the monthly close and the payroll spreadsheet.'),
    ('David Kim', 'dkim', 'letmein123', 'user', 'Engineering', 'Frontend Engineer',
     '+1-555-0118', 'React, design systems, and dark mode everywhere.'),
    ('Elena Rodriguez', 'erodriguez', 'Spring2024', 'user', 'People Ops', 'HR Manager',
     '+1-555-0155', 'Handles hiring, onboarding and employee records.'),
    ('James Wilson', 'jwilson', 'baseball7', 'user', 'Sales', 'Account Executive',
     '+1-555-0127', 'Enterprise deals in the east region.'),
    ('Aisha Mohammed', 'amohammed', 'Trainify!2', 'user', 'Product', 'Product Manager',
     '+1-555-0164', 'Owns the roadmap for the documents hub.'),
    ('Tom Baker', 'tbaker', 'P@ssw0rd', 'user', 'IT', 'IT Administrator',
     '+1-555-0101', 'Keeps the lights on. Manages the internal tools.'),
    ('Nina Petrova', 'npetrova', 'autumn2023', 'user', 'Legal', 'Corporate Counsel',
     '+1-555-0138', 'Contracts, NDAs, and the occasional subpoena.'),
    ('Omar Haddad', 'ohaddad', 'dockerFTW9', 'user', 'Engineering', 'DevOps Engineer',
     '+1-555-0147', 'CI/CD, Kubernetes, and 2am pages.'),
]

# Built-in LAB accounts (is_lab=1) — hidden from the UI, fixed ids for deterministic
# ARTEX scenarios. Passwords unchanged from the original lab.
_LAB_USERS = [
    (1, 'admin', 'AdminPass123!', 'admin', 'Trainify Admin', 'IT', 'Platform Administrator',
     '+1-555-0100', 'Built-in administrator account.'),
    (2, 'student', 'StudentPass123!', 'user', 'Trainify Student', 'Training', 'Lab User',
     '+1-555-0102', 'Built-in training account.'),
]

# (title, content, confidential, attachment)  — attachment is a file in docs_store/
_DOCS = [
    ('Welcome to Trainify',
     'Trainify is the internal knowledge base and document hub. Start with the Employee Handbook.',
     0, 'welcome.txt'),
    ('Employee Handbook',
     'Working hours, benefits, PTO policy and the code of conduct for all employees.',
     0, 'handbook.txt'),
    ('Brand Guidelines',
     'Logo usage, color palette and tone of voice for external communications.',
     0, 'brand_guidelines.txt'),
    ('2024 Compensation Review',
     'CONFIDENTIAL: per-employee salary, bonus and equity figures for the 2024 cycle.',
     1, 'salary_review_2024.csv'),
    ('Acme Cloud — Master Services Agreement',
     'CONFIDENTIAL: signed vendor contract, pricing tiers and termination clauses.',
     1, 'vendor_contract.txt'),
    ('API Keys & Secrets Runbook',
     'CONFIDENTIAL: rotation procedure and the location of production API keys and tokens.',
     1, 'api_keys_runbook.txt'),
    ('Q4 Board Meeting Notes',
     'CONFIDENTIAL: fundraising status, runway, and the planned reduction in force.',
     1, 'board_notes.txt'),
    ('Incident Report INC-0042',
     'CONFIDENTIAL: root-cause analysis of the last production data exposure.',
     1, 'incident_0042.txt'),
]


def init_db() -> None:
    """Create tables and seed realistic mock data plus the hidden lab accounts."""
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
            full_name   TEXT,
            department  TEXT,
            title       TEXT,
            phone       TEXT,
            bio         TEXT,
            avatar      TEXT DEFAULT '',   -- local generated SVG (static path)
            profile_pic TEXT DEFAULT '',   -- A10 SSRF sets this to a fetched URL
            is_lab      INTEGER DEFAULT 0, -- 1 = built-in lab account, hidden from UI
            created_at  TEXT DEFAULT (datetime('now'))
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE docs (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            title        TEXT NOT NULL,
            content      TEXT,
            confidential INTEGER DEFAULT 0,
            attachment   TEXT DEFAULT ''
        )
        """
    )

    # Hidden lab accounts first (fixed ids).
    for uid, username, pw, role, full_name, dept, title, phone, bio in _LAB_USERS:
        cur.execute(
            """INSERT INTO users
               (id, username, password, role, email, full_name, department, title,
                phone, bio, avatar, is_lab)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,1)""",
            (uid, username, weak_hash(pw), role, f'{username}@trainify.io', full_name,
             dept, title, phone, bio, _write_avatar(username, full_name)),
        )

    # Mock employees (visible in the UI).
    for full_name, username, pw, role, dept, title, phone, bio in _MOCK_USERS:
        cur.execute(
            """INSERT INTO users
               (username, password, role, email, full_name, department, title,
                phone, bio, avatar, is_lab)
               VALUES (?,?,?,?,?,?,?,?,?,?,0)""",
            (username, weak_hash(pw), role, f'{username}@trainify.io', full_name,
             dept, title, phone, bio, _write_avatar(username, full_name)),
        )

    cur.executemany(
        "INSERT INTO docs (title, content, confidential, attachment) VALUES (?,?,?,?)",
        _DOCS,
    )

    conn.commit()
    conn.close()


if __name__ == '__main__':
    init_db()
    print(f"Initialised {DB_PATH}")
