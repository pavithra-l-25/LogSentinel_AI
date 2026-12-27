"""User accounts: salted scrypt hashes, roles, and temporary lockout after repeated failures."""
import hashlib
import hmac
import os
import sqlite3
import time
from contextlib import closing

DB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "users.db")
ROLES = ("admin", "analyst")
MAX_FAILURES, LOCK_SECONDS = 5, 300


def _connect(db):
    os.makedirs(os.path.dirname(db), exist_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, salt BLOB, hash BLOB, role TEXT,"
                " failures INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)")
    return con


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def create_user(username, password, role, db=DB):
    username = username.strip().lower()
    if not username or role not in ROLES or len(password) < 12:
        raise ValueError("Need a username, role admin or analyst, and a password of at least 12 characters.")
    salt = os.urandom(16)
    with closing(_connect(db)) as con, con:
        try:
            con.execute("INSERT INTO users(username,salt,hash,role) VALUES(?,?,?,?)",
                        (username, salt, _hash(password, salt), role))
        except sqlite3.IntegrityError:
            raise ValueError("That username already exists.")


def authenticate(username, password, db=DB, now=None):
    """Return the role, or None for a wrong password, unknown user or locked account."""
    now = time.time() if now is None else now
    username = username.strip().lower()
    with closing(_connect(db)) as con, con:
        row = con.execute("SELECT salt,hash,role,failures,locked_until FROM users WHERE username=?",
                          (username,)).fetchone()
        if row is None:
            _hash(password, b"0" * 16)  # similar timing for unknown users
            return None
        salt, stored, role, failures, locked_until = row
        if now < locked_until:
            return None
        if hmac.compare_digest(_hash(password, salt), stored):
            con.execute("UPDATE users SET failures=0, locked_until=0 WHERE username=?", (username,))
            return role
        failures += 1
        locked = now + LOCK_SECONDS if failures >= MAX_FAILURES else 0
        con.execute("UPDATE users SET failures=?, locked_until=? WHERE username=?",
                    (0 if locked else failures, locked, username))
        return None
