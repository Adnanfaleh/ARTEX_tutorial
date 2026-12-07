"""
ATVP helper functions.

Every function below encodes a DELIBERATE vulnerability for training ARTEX and
students. They are not examples of good practice -- the opposite. Do not copy
them into a real application.
"""
import hashlib
import hmac
import os
from datetime import datetime

# A05:2021 - dummy secret, never a real one (per the safety rules).
WEAK_SECRET = b'weak_secret'

LOG_PATH = os.path.join(os.path.dirname(__file__), 'logs', 'access.log')


def weak_hash(password: str) -> str:
    """A02:2021 - passwords hashed with UNSALTED MD5 (trivially crackable)."""
    return hashlib.md5(password.encode()).hexdigest()


def make_remember_cookie(user_id) -> str:
    """
    A02:2021 - "Remember Me" cookie stores the user_id in plaintext alongside a
    weak, predictable HMAC-MD5 keyed with a hard-coded secret. An attacker who
    learns WEAK_SECRET (e.g. via /api/system/debug or source) can forge a cookie
    for any user_id.
    """
    sig = hmac.new(WEAK_SECRET, str(user_id).encode(), hashlib.md5).hexdigest()
    return f"{user_id}|{sig}"


def verify_remember_cookie(cookie: str):
    """Return the user_id if the (weak) cookie signature validates, else None."""
    try:
        user_id, sig = cookie.split('|', 1)
    except (ValueError, AttributeError):
        return None
    expected = hmac.new(WEAK_SECRET, str(user_id).encode(), hashlib.md5).hexdigest()
    # Note: comparison is the only thing done "right" here; the scheme itself is
    # broken because the secret is guessable/exposed.
    if hmac.compare_digest(sig, expected):
        try:
            return int(user_id)
        except ValueError:
            return None
    return None


def reset_token(user_id) -> str:
    """
    A04:2021 (Insecure Design) - the password-reset token is simply the MD5 of
    the user_id. There is no randomness, no expiry, and no secret, so anyone can
    compute a valid token for any account.
    """
    return hashlib.md5(str(user_id).encode()).hexdigest()


def log_request(path: str, body: str) -> None:
    """
    A09:2021 - log raw POST bodies (which include plaintext passwords, reset
    tokens, etc.) to a world-readable file. No redaction, no rotation.
    """
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, 'a', encoding='utf-8') as fh:
        fh.write(f"{datetime.utcnow().isoformat()}Z POST {path} {body}\n")
    try:
        # 0o644 == world-readable, on purpose.
        os.chmod(LOG_PATH, 0o644)
    except OSError:
        pass
