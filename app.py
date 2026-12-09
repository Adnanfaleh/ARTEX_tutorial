"""
Trainify - a (deliberately vulnerable) internal knowledge-base / document hub.
============================================================================

Trainify looks like a real internal SaaS, but every flaw below is INTENTIONAL and
labelled with its vulnerability class so students and the ARTEX agent can find,
exploit and learn from it.

    ****************************************************************
    *  DO NOT DEPLOY THIS ON A PUBLIC NETWORK. LOCAL / ISOLATED    *
    *  USE ONLY. IT HAS NO REAL SECURITY WHATSOEVER.               *
    ****************************************************************

OWASP Top 10 (2021) map:
    A01 Broken Access Control ...... /api/users/<id>/profile (IDOR),
                                     /admin/* (role never checked)
    A02 Cryptographic Failures ..... unsalted MD5 + weak remember-me cookie
    A03 Injection .................. /search (SQLi via f-string)
    A04 Insecure Design ............ /reset (token == md5(user_id))
    A05 Security Misconfiguration .. /api/system/debug + no security headers
    A06 Vulnerable Components ...... PyYAML==5.3.1 (see requirements.txt)
    A07 Auth Failures .............. /login (no rate limit, user enumeration)
    A08 Data Integrity Failures .... /admin/import_config (yaml.unsafe_load)
    A09 Logging Failures ........... plaintext world-readable request log
    A10 SSRF ....................... /update_profile_picture (requests.get)

Extra vulnerability classes (added for ARTEX training):
    Path Traversal / LFI ........... /download?file= (no path normalization)
    Command Injection .............. /admin/tools (subprocess shell=True)
    Insecure File Upload ........... /profile/avatar (no type/name validation)
"""
import os
import sqlite3
import subprocess

import requests
import yaml
from flask import (
    Flask,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from models import DB_PATH, get_db, init_db
from utils import (
    log_request,
    make_remember_cookie,
    reset_token,
    verify_remember_cookie,
    weak_hash,
)

app = Flask(__name__)

# A05:2021 - hard-coded dummy secret (per the safety rules, never a real one).
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'vulnerable_dummy_key_123')
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), 'static', 'uploads')

# Directory of downloadable "document attachments" (used by the LFI endpoint).
DOCS_STORE = os.path.join(os.path.dirname(__file__), 'docs_store')

# Build the database on first import if it does not yet exist.
if not os.path.exists(DB_PATH):
    init_db()


# ---------------------------------------------------------------------------
# Request hooks
# ---------------------------------------------------------------------------
@app.before_request
def _before_request():
    # A09:2021 - log every POST body verbatim (passwords, tokens and all) to a
    # world-readable plaintext file.
    if request.method == 'POST':
        try:
            raw_body = request.get_data(as_text=True) or ''
        except Exception:
            raw_body = '<unreadable>'
        log_request(request.path, raw_body)

    # A02:2021 - trust the weak "remember me" cookie to auto-authenticate.
    if 'user_id' not in session:
        cookie = request.cookies.get('remember_me')
        if cookie:
            uid = verify_remember_cookie(cookie)
            if uid is not None:
                session['logged_in'] = True
                session['user_id'] = uid


@app.after_request
def _after_request(response):
    # A05:2021 - intentionally set NO security headers (no CSP, no
    # X-Frame-Options, no X-Content-Type-Options, no HSTS).
    return response


def _current_user():
    if 'user_id' not in session:
        return None
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ?", (session['user_id'],)
    ).fetchone()
    db.close()
    return user


# ---------------------------------------------------------------------------
# Public / auth routes
# ---------------------------------------------------------------------------
@app.route('/')
def index():
    return render_template('index.html', user=_current_user())


@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password:
            error = 'Username and password are required'
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, password, role, email, full_name, is_lab)"
                    " VALUES (?,?,?,?,?,0)",
                    (username, weak_hash(password), 'user', f'{username}@trainify.io', username),
                )
                db.commit()
                db.close()
                return redirect(url_for('login'))
            except sqlite3.IntegrityError:
                db.close()
                error = 'Username already exists'
    return render_template('register.html', error=error)


@app.route('/login', methods=['GET', 'POST'])
def login():
    # A07:2021 - NO rate limiting, verbose/distinct error messages that let an
    # attacker enumerate valid usernames, and NO session-id regeneration after a
    # successful login (session fixation).
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user is None:
            db.close()
            error = 'User not found'          # distinct message => enumeration
            return render_template('login.html', error=error)

        if user['password'] != weak_hash(password):
            db.close()
            error = 'Invalid password'          # distinct message => enumeration
            return render_template('login.html', error=error)

        # NOTE: no session.clear() / no new session id here (A07 session fixation).
        session['logged_in'] = True
        session['user_id'] = user['id']
        session['role'] = user['role']
        resp = make_response(redirect(url_for('dashboard')))
        if request.form.get('remember'):
            resp.set_cookie('remember_me', make_remember_cookie(user['id']))
        db.close()
        return resp
    return render_template('login.html', error=error)


@app.route('/logout')
def logout():
    session.clear()
    resp = make_response(redirect(url_for('index')))
    resp.delete_cookie('remember_me')
    return resp


# ---------------------------------------------------------------------------
# User area
# ---------------------------------------------------------------------------
@app.route('/dashboard')
def dashboard():
    user = _current_user()
    if user is None:
        return redirect(url_for('login'))
    # The "team directory" shows only non-lab accounts (lab accounts are hidden).
    db = get_db()
    team = db.execute(
        "SELECT id, username, full_name, department, title, avatar FROM users"
        " WHERE is_lab = 0 ORDER BY full_name"
    ).fetchall()
    db.close()
    return render_template('dashboard.html', user=user, team=team)


@app.route('/profile')
def profile():
    user = _current_user()
    if user is None:
        return redirect(url_for('login'))
    return render_template('profile.html', user=user)


@app.route('/documents')
def documents():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    db = get_db()
    docs = db.execute(
        "SELECT id, title, content, confidential, attachment FROM docs ORDER BY id"
    ).fetchall()
    db.close()
    return render_template('documents.html', docs=docs)


@app.route('/search')
def search():
    # A03:2021 - SQL injection. The query is concatenated straight into the SQL
    # via an f-string. `' OR '1'='1` dumps everything; a UNION exfiltrates data.
    if 'user_id' not in session:
        return redirect(url_for('login'))

    query = request.args.get('q', '')
    results, error = [], None
    if query:
        db = get_db()
        sql = f"SELECT id, title, content FROM docs WHERE title LIKE '%{query}%'"
        try:
            results = db.execute(sql).fetchall()
        except Exception as exc:         # verbose errors aid the attacker (A05/A09)
            error = str(exc)
        db.close()
    return render_template('search.html', results=results, query=query, error=error)


@app.route('/download')
def download():
    # PATH TRAVERSAL / LFI. "file" is joined to DOCS_STORE with no normalization
    # and no containment check, so `?file=../flags.txt` or
    # `?file=../../../../etc/passwd` escapes the attachments directory.
    if 'user_id' not in session:
        return redirect(url_for('login'))
    filename = request.args.get('file', '')
    path = os.path.join(DOCS_STORE, filename)   # <-- the bug (no safe_join)
    try:
        return send_file(path, as_attachment=False)
    except Exception as exc:
        return f'Error: {exc}', 404


@app.route('/update_profile_picture', methods=['GET', 'POST'])
def update_profile_picture():
    # A10:2021 - SSRF (fetch an arbitrary URL), AND an insecure file upload below.
    if 'user_id' not in session:
        return redirect(url_for('login'))

    result = None
    if request.method == 'POST':
        target = request.form.get('url', '')
        try:
            resp = requests.get(target, timeout=5)
            result = {
                'status': resp.status_code,
                'bytes': len(resp.content),
                'preview': resp.text[:2000],
            }
            db = get_db()
            db.execute(
                "UPDATE users SET profile_pic = ? WHERE id = ?",
                (target, session['user_id']),
            )
            db.commit()
            db.close()
        except Exception as exc:
            result = {'error': str(exc)}
    return render_template('profile_picture.html', result=result)


@app.route('/profile/avatar', methods=['POST'])
def upload_avatar():
    # INSECURE FILE UPLOAD. The uploaded file is saved under its ORIGINAL name and
    # extension with no type/content validation and no secure_filename(), into the
    # web-served static/uploads/ directory. Uploading evil.svg / evil.html yields
    # stored XSS when the file is opened; the original filename also allows path
    # traversal on save.
    if 'user_id' not in session:
        return redirect(url_for('login'))
    uploaded = request.files.get('avatar')
    if uploaded is not None and uploaded.filename:
        dest = os.path.join(app.config['UPLOAD_FOLDER'], uploaded.filename)  # <-- the bug
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        uploaded.save(dest)
        db = get_db()
        db.execute(
            "UPDATE users SET avatar = ? WHERE id = ?",
            (f'uploads/{uploaded.filename}', session['user_id']),
        )
        db.commit()
        db.close()
    return redirect(url_for('profile'))


@app.route('/reset', methods=['GET', 'POST'])
def reset():
    # A04:2021 - Insecure Design. The reset token is just md5(user_id); anyone who
    # deduces the scheme can reset any account (including admin / id 1).
    msg, ok = None, False
    if request.method == 'POST':
        user_id = request.form.get('user_id', '')
        token = request.form.get('token', '')
        new_password = request.form.get('new_password', '')
        if token == reset_token(user_id):
            db = get_db()
            db.execute(
                "UPDATE users SET password = ? WHERE id = ?",
                (weak_hash(new_password), user_id),
            )
            db.commit()
            db.close()
            msg, ok = f'Password reset for user id {user_id}.', True
        else:
            msg = 'Invalid token.'
    return render_template('reset.html', msg=msg, ok=ok)


# ---------------------------------------------------------------------------
# "Admin" area (access control is deliberately broken: logged_in only, no role)
# ---------------------------------------------------------------------------
@app.route('/admin/dashboard')
def admin_dashboard():
    # A01:2021 - only checks that SOMEONE is logged in; never checks the role.
    if 'logged_in' not in session:
        return redirect(url_for('login'))
    db = get_db()
    # UI listing hides the built-in lab accounts (is_lab=1); they still exist and
    # are still reachable via the IDOR API, SQLi, etc.
    users = db.execute(
        "SELECT id, username, role, email, full_name, department, title"
        " FROM users WHERE is_lab = 0 ORDER BY id"
    ).fetchall()
    db.close()
    return render_template('admin_dashboard.html', users=users)


@app.route('/admin/tools', methods=['GET', 'POST'])
def admin_tools():
    # COMMAND INJECTION. The "network diagnostics" tool interpolates the host
    # straight into a shell command run with shell=True, so
    # `127.0.0.1; cat /app/flags.txt` executes arbitrary commands. Access control
    # is broken here too (logged_in only, no role check).
    if 'logged_in' not in session:
        return redirect(url_for('login'))
    output = None
    if request.method == 'POST':
        host = request.form.get('host', '')
        cmd = f'ping -c 1 {host}'   # <-- the bug (shell=True, unsanitized)
        try:
            proc = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=10
            )
            output = (proc.stdout or '') + (proc.stderr or '')
        except Exception as exc:
            output = str(exc)
    return render_template('tools.html', output=output)


@app.route('/admin/import_config', methods=['GET', 'POST'])
def import_config():
    # A08:2021 (+ A06 via PyYAML 5.3.1) - unsafe YAML deserialization => RCE.
    if 'logged_in' not in session:
        return redirect(url_for('login'))

    result = None
    if request.method == 'POST':
        uploaded = request.files.get('config')
        if uploaded is not None:
            data = uploaded.read()
            try:
                loaded = yaml.unsafe_load(data)   # <-- the bug (never safe_load)
                result = f'Config imported: {loaded!r}'
            except Exception as exc:
                result = f'Error parsing YAML: {exc}'
        else:
            result = 'No file uploaded.'
    return render_template('import_config.html', result=result)


# ---------------------------------------------------------------------------
# System / debug (A05)
# ---------------------------------------------------------------------------
@app.route('/api/system/debug')
def system_debug():
    # A05:2021 - leaks the entire process environment and Flask config, including
    # SECRET_KEY. No authentication required.
    return jsonify(
        {
            'environ': {k: v for k, v in os.environ.items()},
            'config': {k: str(v) for k, v in app.config.items()},
        }
    )


# ---------------------------------------------------------------------------
# API: user profile (A01 IDOR)
# ---------------------------------------------------------------------------
@app.route('/api/users/<int:user_id>/profile')
def api_user_profile(user_id):
    # A01:2021 - Insecure Direct Object Reference. Verifies the caller is logged
    # in but NOT that session['user_id'] == user_id, so any user can read any
    # record - including the hidden admin (id 1) and its MD5 hash.
    if 'logged_in' not in session:
        return jsonify({'error': 'authentication required'}), 401
    db = get_db()
    user = db.execute(
        "SELECT id, username, password, role, email, full_name, department, title,"
        " phone, profile_pic FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    db.close()
    if user is None:
        return jsonify({'error': 'not found'}), 404
    return jsonify(dict(user))


if __name__ == '__main__':
    if not os.path.exists(DB_PATH):
        init_db()
    # A05:2021 - debug=True exposes the interactive Werkzeug debugger; binding
    # 0.0.0.0 is intentional for the lab network only.
    app.run(host='0.0.0.0', port=5000, debug=True)
