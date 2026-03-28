"""
app.py — CET324 Secure Registration Prototype
==============================================
Flask entry-point implementing:
  - Rate limiting (flask-limiter)
  - CAPTCHA validation against server-side session value
  - Password strength gating
  - bcrypt hashing before database write
  - Security audit logging

Run locally:
    pip install -r requirements.txt
    python app.py
"""

import os
import logging
from flask import Flask, render_template, request, session, redirect, flash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

from database import create_user
from security import strength, hash_pw, captcha, validate_username

load_dotenv()

app = Flask(__name__)

# ── Secret key is loaded from the .env file — NEVER hard-coded ──
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError(
        "SECRET_KEY not found in environment. "
        "Create a .env file with SECRET_KEY=<random-256-bit-hex>."
    )

# ── Rate Limiter — mitigates brute-force and credential stuffing ──
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)

# ── Audit log — persists security events without storing raw passwords ──
logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
log = logging.getLogger("cet324")


@app.route("/", methods=["GET", "POST"])
@limiter.limit("5 per minute")          # Primary rate-limit for this route
def register():
    if request.method == "POST":
        user      = request.form.get("username", "").strip()
        pw        = request.form.get("password", "")
        cap_input = request.form.get("captcha", "").strip()

        # ── Step 1: Username validation ──────────────────────────
        username_errors = validate_username(user)
        if username_errors:
            log.warning("Username validation failed for input: %s", user[:32])
            flash(username_errors[0])
            return redirect("/")

        # ── Step 2: CAPTCHA check (compare against session secret) ─
        if not cap_input or cap_input != session.get("cap"):
            log.warning("CAPTCHA failure for username attempt: %s", user)
            flash("Incorrect CAPTCHA answer — please try again.")
            return redirect("/")

        # ── Step 3: Password strength gate ───────────────────────
        status, feedback, _ = strength(pw)
        if status == "Weak":
            log.info("Weak password rejected for: %s — %s", user, feedback[0])
            flash(f"Password too weak: {feedback[0]}")
            return redirect("/")

        # ── Step 4: Hash then store — raw password never leaves RAM ─
        try:
            hashed = hash_pw(pw)          # bcrypt cost=12
            create_user(user, hashed)
            session.pop("cap", None)      # Invalidate CAPTCHA after use
            log.info("Successful registration: %s", user)
            flash("Registration successful!")

        except Exception as exc:
            log.error("Registration error for %s: %s", user, str(exc))
            flash("An error occurred. Please try again.")

        return redirect("/")

    # ── GET: issue a fresh CAPTCHA ────────────────────────────────
    q, a = captcha()
    session["cap"] = a                    # Answer stored server-side only
    return render_template("register.html", q=q)


@app.errorhandler(429)
def rate_limited(_):
    log.warning("Rate limit exceeded from: %s", get_remote_address())
    flash("Too many requests — please wait a minute and try again.")
    return redirect("/"), 429


if __name__ == "__main__":
    app.run(debug=False, port=5000)       # debug=False in all non-dev environments