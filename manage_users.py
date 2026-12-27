"""Create an account:  python manage_users.py"""
from getpass import getpass

from logsentinel.auth import create_user

name = input("Username: ")
role = input("Role (admin or analyst): ").strip().lower()
password = getpass("Password (at least 12 characters, nothing shows while typing): ")
if password != getpass("Repeat password: "):
    raise SystemExit("Passwords do not match.")
try:
    create_user(name, password, role)
except ValueError as exc:
    raise SystemExit(str(exc))
print("Account created.")
