"""
modules/auth.py
---------------
User registration, login, password validation, and in-memory session
management for the secure LMS.

Responsibilities
----------------
- Validate username and password inputs before any DB or crypto operation.
- Hash passwords with bcrypt before storage (plaintext NEVER stored).
- Verify a candidate password against the stored bcrypt hash at login.
- Maintain a lightweight in-memory session dict for the duration of the run.

Design notes
------------
- bcrypt is chosen over SHA-256 for passwords because it:
    1. Is adaptive (work factor can be increased as hardware improves).
    2. Incorporates a random salt automatically (no manual salt management).
    3. Is deliberately slow, making offline brute-force attacks expensive.
- The 'password' column in the DB always contains the bcrypt hash string,
  never the plaintext password.
- Session state is a simple module-level dict — this is a single-process
  terminal app, so no token/cookie machinery is needed.
"""

import re
import bcrypt

from db.database import create_user, get_user


# ── Session ───────────────────────────────────────────────────────────────────
# In-memory only; wiped when the process exits.

_session: dict = {
    "username": None,
    "logged_in": False,
}


def get_session() -> dict:
    """Return a copy of the current session state."""
    return dict(_session)


def set_session(username: str) -> None:
    """Mark a user as logged in for the current process lifetime."""
    _session["username"] = username
    _session["logged_in"] = True


def clear_session() -> None:
    """Log out the current user (reset session to unauthenticated state)."""
    _session["username"] = None
    _session["logged_in"] = False


# ── Input validation ──────────────────────────────────────────────────────────

def validate_username(username: str) -> tuple[bool, str]:
    """
    Validate a proposed username against these rules:
      - 3 to 20 characters long
      - Alphanumeric characters only (letters and digits)
      - No spaces, underscores, or special characters

    Returns
    -------
    (True, "")           — username is valid.
    (False, reason_str)  — username violates a rule; reason_str describes why.
    """
    if not username:
        return False, "Username cannot be empty."
    if len(username) < 3:
        return False, "Username must be at least 3 characters long."
    if len(username) > 20:
        return False, "Username cannot exceed 20 characters."
    if not re.fullmatch(r"[A-Za-z0-9]+", username):
        return False, "Username may only contain letters and digits (no spaces or special characters)."
    return True, ""


def validate_password_strength(password: str) -> tuple[bool, str]:
    """
    Validate a proposed password against these rules:
      - At least 8 characters
      - At least one uppercase letter  (A–Z)
      - At least one lowercase letter  (a–z)
      - At least one digit             (0–9)
      - At least one special character (!@#$%^&*…)

    Returns
    -------
    (True, "")           — password meets all requirements.
    (False, reason_str)  — first violated rule, described in plain English.
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit (0–9)."
    if not re.search(r"[!@#$%^&*()\-_=+\[\]{};:'\",.<>?/\\|`~]", password):
        return False, "Password must contain at least one special character."
    return True, ""


# ── Registration ──────────────────────────────────────────────────────────────

def register_user(username: str, password: str) -> tuple[bool, str]:
    """
    Register a new user in the system.

    Flow
    ----
    1. Validate username format.
    2. Validate password strength.
    3. Hash the password with bcrypt (random salt included automatically).
    4. Insert the username + hash into the DB via create_user().

    Parameters
    ----------
    username : Desired username (will be validated).
    password : Plaintext password chosen by the user (will be hashed; never stored).

    Returns
    -------
    (True,  "Registration successful.")           — account created.
    (False, "Descriptive error message.")         — validation or DB error.
    """
    # Step 1: Validate username
    valid, reason = validate_username(username)
    if not valid:
        return False, reason

    # Step 2: Validate password strength
    valid, reason = validate_password_strength(password)
    if not valid:
        return False, reason

    # Step 3: Hash the password — bcrypt.hashpw() automatically generates a
    # random salt and incorporates it into the hash string.
    # The plaintext password is not referenced after this call.
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    # Step 4: Persist — create_user() returns False if the username is taken
    created = create_user(username, hashed.decode("utf-8"))
    if not created:
        return False, f"Username '{username}' is already taken. Please choose another."

    return True, "Registration successful. You can now log in."


# ── Login ─────────────────────────────────────────────────────────────────────

def login_user(username: str, password: str) -> tuple[bool, str]:
    """
    Authenticate an existing user.

    Flow
    ----
    1. Look up the username in the DB.
    2. Use bcrypt.checkpw() to compare the candidate password with the stored hash.
    3. Update the in-memory session if authentication succeeds.

    Parameters
    ----------
    username : Username to authenticate.
    password : Candidate plaintext password (compared via bcrypt, never stored).

    Returns
    -------
    (True,  "Login successful.")          — credentials valid; session updated.
    (False, "Descriptive error message.") — user not found or wrong password.

    Security note
    -------------
    We return the same generic message for "user not found" and "wrong password"
    to avoid leaking whether a username exists in the system (user enumeration).
    """
    if not username or not password:
        return False, "Username and password are required."

    user = get_user(username)

    # Use a constant-time comparison via bcrypt to prevent timing attacks.
    # Even if the user does not exist we run checkpw against a pre-generated
    # dummy hash so the response time is indistinguishable from a
    # wrong-password case (prevents user enumeration via timing).
    # This is a valid bcrypt hash of the string "__dummy__".
    _DUMMY_HASH = b"$2b$12$CYArgKJoFYtAIc0L5hRThOEQzhJpqjQ1hd5qg4pwSoiKjmGcvM2oG"
    stored_hash = user["password"].encode("utf-8") if user else _DUMMY_HASH

    password_matches = bcrypt.checkpw(password.encode("utf-8"), stored_hash)

    if not user or not password_matches:
        return False, "Invalid username or password."

    set_session(username)
    return True, f"Welcome back, {username}!"
