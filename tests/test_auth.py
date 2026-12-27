import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logsentinel.auth import authenticate, create_user


def test_login_roles_and_lockout(tmp_path):
    db = str(tmp_path / "u.db")
    create_user("Asha", "correct-horse-battery", "analyst", db)
    assert authenticate("asha", "correct-horse-battery", db) == "analyst"
    assert authenticate("nobody", "x", db) is None
    for _ in range(5):
        assert authenticate("asha", "wrong", db, now=1000) is None
    assert authenticate("asha", "correct-horse-battery", db, now=1001) is None
    assert authenticate("asha", "correct-horse-battery", db, now=1400) == "analyst"


def test_weak_password_rejected(tmp_path):
    with pytest.raises(ValueError):
        create_user("a", "short", "admin", str(tmp_path / "u.db"))
