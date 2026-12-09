"""Argon2id password hashing and password strength validation."""

from __future__ import annotations

import re

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# Explicit Argon2id configuration
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128


def validate_password_strength(password: str) -> list[str]:
    """Validate password complexity requirements. Returns list of error messages."""
    errors: list[str] = []
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if isinstance(password, str) and len(password) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.")
    if not password or not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not password or not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not password or not re.search(r"[0-9]", password):
        errors.append("Password must include at least one digit.")
    if not password or not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password must include at least one special character.")
    return errors


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not password:
        raise ValueError("Password cannot be empty.")
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    if not password_hash or not password:
        return False
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if stored Argon2id hash parameters need upgrading."""
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except Exception:
        return False
