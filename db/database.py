"""
db/database.py
--------------
All SQLite read/write operations for the secure LMS.

Tables
------
users
    id          INTEGER PRIMARY KEY AUTOINCREMENT
    username    TEXT    UNIQUE NOT NULL
    password    TEXT    NOT NULL              ← bcrypt hash, never plaintext

file_records
    id              INTEGER PRIMARY KEY AUTOINCREMENT
    username        TEXT    NOT NULL
    original_name   TEXT    NOT NULL
    chunk_count     INTEGER NOT NULL
    hash_value      TEXT    NOT NULL          ← hex SHA-256 digest of original file
    cipher          TEXT    NOT NULL          ← "AES" or "BLOWFISH"
    uploaded_at     TEXT    NOT NULL          ← ISO-8601 UTC timestamp

Design notes
------------
- sqlite3 is part of Python's standard library. No external server or
  installation is required.
- The .db file is created automatically on first run at DB_PATH.
- All connections use context managers so transactions are committed or
  rolled back cleanly without manual calls.
- Row objects are converted to plain dicts before being returned so callers
  never depend on sqlite3.Row internals.
"""

import sqlite3
import os
from datetime import datetime, timezone
from typing import Optional

from config import DB_PATH, DB_DIR


# ── Internal helpers ──────────────────────────────────────────────────────────

def _get_connection() -> sqlite3.Connection:
    """
    Open and return a new sqlite3 connection with row_factory set to
    sqlite3.Row so columns are accessible by name as well as index.
    The DB_DIR is created if it does not exist yet.
    """
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # Enforce foreign-key constraints (off by default in SQLite).
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _row_to_dict(row: Optional[sqlite3.Row]) -> Optional[dict]:
    """Convert a sqlite3.Row to a plain dict, or return None if row is None."""
    return dict(row) if row is not None else None


# ── Initialisation ────────────────────────────────────────────────────────────

def init_db() -> None:
    """
    Create the database and both tables if they do not already exist.
    Safe to call on every application start — uses CREATE TABLE IF NOT EXISTS.
    """
    create_users_table = """
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT    UNIQUE NOT NULL,
            password    TEXT    NOT NULL
        );
    """
    create_file_records_table = """
        CREATE TABLE IF NOT EXISTS file_records (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT    NOT NULL,
            original_name   TEXT    NOT NULL,
            chunk_count     INTEGER NOT NULL,
            hash_value      TEXT    NOT NULL,
            cipher          TEXT    NOT NULL DEFAULT 'AES',
            uploaded_at     TEXT    NOT NULL,
            UNIQUE(username, original_name)
        );
    """
    with _get_connection() as conn:
        conn.execute(create_users_table)
        conn.execute(create_file_records_table)
        conn.commit()


# ── User operations ───────────────────────────────────────────────────────────

def create_user(username: str, hashed_password: str) -> bool:
    """
    Insert a new user row into the users table.

    Parameters
    ----------
    username        : The chosen username (must be unique).
    hashed_password : A bcrypt hash string — the raw password is NEVER stored.

    Returns
    -------
    True  — user was created successfully.
    False — username already exists (IntegrityError on UNIQUE constraint).
    """
    sql = "INSERT INTO users (username, password) VALUES (?, ?);"
    try:
        with _get_connection() as conn:
            conn.execute(sql, (username, hashed_password))
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        # UNIQUE constraint on username violated.
        return False


def get_user(username: str) -> Optional[dict]:
    """
    Fetch a user row by username.

    Returns
    -------
    A dict with keys {id, username, password} if found, else None.
    The 'password' value is the bcrypt hash — callers use bcrypt.checkpw()
    to verify a candidate password against it.
    """
    sql = "SELECT id, username, password FROM users WHERE username = ?;"
    with _get_connection() as conn:
        row = conn.execute(sql, (username,)).fetchone()
    return _row_to_dict(row)


# ── File record operations ────────────────────────────────────────────────────

def save_file_record(
    username: str,
    original_name: str,
    chunk_count: int,
    hash_value: str,
    cipher: str = "AES",
) -> bool:
    """
    Persist metadata about a successfully uploaded file.

    Parameters
    ----------
    username      : Owner of the file.
    original_name : Original filename (e.g. "report.pdf").
    chunk_count   : How many encrypted chunks were produced.
    hash_value    : Hex SHA-256 digest of the original plaintext file.
    cipher        : Cipher used — "AES" or "BLOWFISH".

    Returns
    -------
    True  — record saved.
    False — a record for this (username, original_name) pair already exists.
            The caller should prompt the user to rename or overwrite.
    """
    uploaded_at = datetime.now(timezone.utc).isoformat()
    sql = """
        INSERT INTO file_records
            (username, original_name, chunk_count, hash_value, cipher, uploaded_at)
        VALUES (?, ?, ?, ?, ?, ?);
    """
    try:
        with _get_connection() as conn:
            conn.execute(
                sql,
                (username, original_name, chunk_count, hash_value, cipher, uploaded_at),
            )
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        # UNIQUE(username, original_name) violated.
        return False


def get_file_records(username: str) -> list[dict]:
    """
    Return a list of all file metadata records owned by *username*.
    Each dict has keys: {id, username, original_name, chunk_count,
                         hash_value, cipher, uploaded_at}.
    Returns an empty list if the user has no uploads.
    """
    sql = """
        SELECT id, username, original_name, chunk_count, hash_value, cipher, uploaded_at
        FROM   file_records
        WHERE  username = ?
        ORDER  BY uploaded_at DESC;
    """
    with _get_connection() as conn:
        rows = conn.execute(sql, (username,)).fetchall()
    return [dict(r) for r in rows]


def get_file_record(username: str, original_name: str) -> Optional[dict]:
    """
    Fetch a single file record by (username, original_name).

    Returns
    -------
    Dict with file metadata, or None if not found.
    """
    sql = """
        SELECT id, username, original_name, chunk_count, hash_value, cipher, uploaded_at
        FROM   file_records
        WHERE  username = ? AND original_name = ?;
    """
    with _get_connection() as conn:
        row = conn.execute(sql, (username, original_name)).fetchone()
    return _row_to_dict(row)


def delete_file_record(username: str, original_name: str) -> bool:
    """
    Remove a file record for (username, original_name).

    Returns
    -------
    True  — row was deleted.
    False — no matching row found (nothing to delete).
    """
    sql = """
        DELETE FROM file_records
        WHERE username = ? AND original_name = ?;
    """
    with _get_connection() as conn:
        cursor = conn.execute(sql, (username, original_name))
        conn.commit()
    return cursor.rowcount > 0
