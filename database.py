"""
database.py — CET324 Secure Registration Prototype
====================================================
Handles all PostgreSQL interactions using parameterised queries
to prevent SQL injection (OWASP A03:2021 — Injection).

Connection credentials are loaded exclusively from environment
variables — never hard-coded in source.
"""

import os
import logging
import psycopg2
from dotenv import load_dotenv

load_dotenv()
log = logging.getLogger("cet324.db")

# ── DDL for reference — run once against your PostgreSQL instance ──
# CREATE TABLE IF NOT EXISTS users (
#     id            SERIAL PRIMARY KEY,
#     username      VARCHAR(32) UNIQUE NOT NULL,
#     password_hash TEXT NOT NULL,
#     created_at    TIMESTAMPTZ DEFAULT NOW()
# );


def _get_conn():
    """
    Open a new PostgreSQL connection using environment-variable credentials.
    Using a connection per-request is intentional for a simple prototype;
    production systems should use a connection pool (e.g. psycopg2.pool or SQLAlchemy).
    """
    return psycopg2.connect(
        dbname=os.getenv("DB_NAME", "postgres"),
        user=os.getenv("DB_USER", "postgres"),
        password=os.getenv("DB_PASSWORD"),
        host=os.getenv("DB_HOST", "localhost"),
        port=os.getenv("DB_PORT", "5432"),
    )


def create_user(username: str, password_hash: str) -> None:
    """
    Insert a new user into the database.

    Parameters
    ----------
    username : str — already validated by security.validate_username()
    password_hash : str — bcrypt hash produced by security.hash_pw()

    Raises
    ------
    Exception("Username already taken.")  — on UNIQUE constraint violation
    Exception — on any other database error (caller logs it)
    """
    conn = None
    try:
        conn = _get_conn()
        with conn.cursor() as cur:
            # Parameterised query — the %s placeholders are escaped by
            # psycopg2, making SQL injection structurally impossible here.
            cur.execute(
                "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
                (username, password_hash),
            )
        conn.commit()
        log.info("User created: %s", username)

    except psycopg2.IntegrityError:
        if conn:
            conn.rollback()
        log.warning("Duplicate username rejected: %s", username)
        raise Exception("Username already taken.")

    except Exception as exc:
        if conn:
            conn.rollback()
        log.error("DB error in create_user: %s", exc)
        raise

    finally:
        if conn:
            conn.close()