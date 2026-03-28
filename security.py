"""
security.py — CET324 Secure Registration Prototype
====================================================
Implements:
  - Password strength evaluation with entropy estimation
  - bcrypt hashing (cost factor 12)
  - Math-based CAPTCHA generation
  - Input sanitisation utilities

Design principle: Secure by Design — no secrets are logged,
no raw passwords are retained beyond the scope of hashing.
"""

import re
import math
import bcrypt
import random
import unicodedata

# ─────────────────────────────────────────────────────────────────
# COMMON PASSWORD BLOCKLIST
# In production, replace with the HIBP SHA-1 k-Anonymity API or
# a local copy of the Have I Been Pwned 500k list.
# ─────────────────────────────────────────────────────────────────
COMMON_PASSWORDS: set[str] = {
    "password", "12345678", "qwerty", "admin123", "password123",
    "letmein", "welcome", "monkey", "dragon", "master", "abc123",
    "iloveyou", "sunshine", "princess", "football", "123456789",
    "passw0rd", "1q2w3e4r", "shadow", "superman", "trustno1",
}


# ─────────────────────────────────────────────────────────────────
# PASSWORD STRENGTH ALGORITHM
# ─────────────────────────────────────────────────────────────────
def _entropy(password: str) -> float:
    """
    Estimate Shannon entropy in bits: H = L × log₂(N)
    where L = password length, N = pool size of character classes used.

    NIST SP 800-63B §5.1.1 treats entropy as a useful — if imperfect —
    proxy for password guessing resistance.
    """
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"[0-9]", password): pool += 10
    if re.search(r"[^a-zA-Z0-9]", password): pool += 32
    return len(password) * math.log2(pool) if pool else 0.0


def strength(password: str) -> tuple[str, list[str]]:
    """
    Evaluate password strength.

    Returns
    -------
    (status, feedback) where status ∈ {"Weak", "Medium", "Strong", "Very Strong"}
    and feedback is a list of human-readable improvement suggestions.

    Rubric
    ------
    Score  Criteria met (max 6)
    ≤ 2    → Weak
    3–4    → Medium
    5      → Strong
    6      → Very Strong

    The 12-character minimum (not 8) is intentional:
    A 2023 Hive Systems study shows that an 8-char mixed-case+digit
    password can be cracked in under an hour with commodity GPUs,
    whereas 12 chars raises that to years at the same complexity.
    """
    feedback: list[str] = []
    score = 0

    # Criterion 1 — common password blocklist
    if password.lower() in COMMON_PASSWORDS:
        feedback.append("This password appears in breach databases.")
    else:
        score += 1

    # Criterion 2 — minimum length (12 chars per NIST SP 800-63B)
    if len(password) >= 12:
        score += 1
    else:
        feedback.append(f"Too short — use at least 12 characters (currently {len(password)}).")

    # Criterion 3 — uppercase
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add at least one uppercase letter (A–Z).")

    # Criterion 4 — lowercase
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add at least one lowercase letter (a–z).")

    # Criterion 5 — digit
    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Include at least one number (0–9).")

    # Criterion 6 — special character
    if re.search(r"[!@#$%^&*()\-_=+\[\]{}|;:'\",.<>?/`~\\]", password):
        score += 1
    else:
        feedback.append("Add a special character (e.g. !, @, #, $).")

    entropy_bits = _entropy(password)

    if score <= 2 or password.lower() in COMMON_PASSWORDS:
        status = "Weak"
    elif score <= 4:
        status = "Medium"
    elif score == 5:
        status = "Strong"
    else:
        status = "Very Strong"

    return status, feedback, round(entropy_bits, 1)

    """
    Hash a password with bcrypt using a cost factor of 12.

    Cost factor 12 is recommended by OWASP Password Storage Cheat Sheet
    (2024). It requires ~300ms on modern hardware — slow enough to
    impede bulk offline cracking, fast enough for a good UX.

    The salt is generated and embedded automatically by bcrypt.gensalt().
    Returning a decoded UTF-8 string makes it PostgreSQL TEXT-compatible.
    """
# ─────────────────────────────────────────────────────────────────
# PASSWORD HASHING
# ─────────────────────────────────────────────────────────────────
def hash_pw(password: str) -> str:

    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_pw(plain: str, hashed: str) -> bool:
    """Constant-time comparison via bcrypt.checkpw to prevent timing attacks."""
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))


# ─────────────────────────────────────────────────────────────────
# CAPTCHA
# ─────────────────────────────────────────────────────────────────
def captcha() -> tuple[str, str]:
    """
    Generate a simple arithmetic CAPTCHA.

    Returns (question_string, answer_string).
    The answer is stored server-side in the Flask session — never sent
    to the client — which prevents trivial scraping attacks.

    Operator pool deliberately excludes division to avoid floats.
    """
    ops = [
        lambda: (f"{(a := random.randint(1, 15))} + {(b := random.randint(1, 15))}", a + b),
        lambda: (f"{(a := random.randint(5, 20))} − {(b := random.randint(1, a))}", a - b),
        lambda: (f"{(a := random.randint(2, 9))} × {(b := random.randint(2, 9))}", a * b),
    ]
    # Re-evaluate with concrete values
    a1 = random.randint(1, 15)
    b1 = random.randint(1, 15)
    a2 = random.randint(5, 20)
    b2 = random.randint(1, a2)
    a3 = random.randint(2, 9)
    b3 = random.randint(2, 9)

    choices = [
        (f"What is {a1} + {b1}?", a1 + b1),
        (f"What is {a2} − {b2}?", a2 - b2),
        (f"What is {a3} × {b3}?", a3 * b3),
    ]
    q, a = random.choice(choices)
    return q, str(a)


# ─────────────────────────────────────────────────────────────────
# INPUT SANITISATION
# ─────────────────────────────────────────────────────────────────
_USERNAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_\-]{2,31}$")

def validate_username(username: str) -> list[str]:
    """
    Enforce username constraints as a defence-in-depth measure.
    Parameterised queries in database.py are the primary SQL injection
    defence; this function adds a second layer.

    Returns a list of error strings (empty list = valid).
    """
    errors: list[str] = []
    username = username.strip()

    if not username:
        errors.append("Username is required.")
        return errors  # no further checks needed

    # Normalise to NFC to prevent Unicode homoglyph attacks
    username = unicodedata.normalize("NFC", username)

    if not _USERNAME_RE.match(username):
        errors.append(
            "Username must be 3–32 characters, start with a letter, "
            "and contain only letters, numbers, _ or -."
        )

    return errors