"""
CloudShield authentication service.

Hardening (C-01):
  * No hard-coded users or passwords. Accounts come from the environment:
      CLOUDSHIELD_ADMIN_PASSWORD_HASH   (werkzeug hash, preferred)
      CLOUDSHIELD_ADMIN_PASSWORD        (plain text, hashed at start-up)
      CLOUDSHIELD_ANALYST_PASSWORD_HASH / CLOUDSHIELD_ANALYST_PASSWORD
    If none are set, login is disabled and every protected route answers 401.
  * No default JWT secret. If JWT_SECRET is missing a random per-process secret
    is generated, so tokens never verify across restarts or workers. That is
    safe-by-default; set JWT_SECRET (>= 32 chars) for real deployments.
  * Short-lived tokens (default 8 h) and a role check decorator.
"""

import os
import time
import secrets
import logging
from functools import wraps

import jwt
from flask import request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash

logger = logging.getLogger("cloudshield.auth")

JWT_ALGORITHM = "HS256"
TOKEN_TTL_SECONDS = int(os.environ.get("JWT_TTL_SECONDS", str(8 * 3600)))

_env_secret = os.environ.get("JWT_SECRET", "")
if not _env_secret:
    JWT_SECRET = secrets.token_urlsafe(48)
    logger.warning("JWT_SECRET not set: using a random per-process secret. "
                   "Tokens will not survive a restart.")
else:
    if len(_env_secret) < 32:
        logger.warning("JWT_SECRET is shorter than 32 characters; use a longer secret.")
    JWT_SECRET = _env_secret

ROLE_ORDER = {"viewer": 0, "analyst": 1, "admin": 2}


def _load_users() -> dict:
    users = {}
    for username, role, name in (("admin", "admin", "Admin User"),
                                 ("analyst", "analyst", "SOC Analyst")):
        prefix = f"CLOUDSHIELD_{username.upper()}_PASSWORD"
        pw_hash = os.environ.get(prefix + "_HASH", "")
        if not pw_hash and os.environ.get(prefix):
            pw_hash = generate_password_hash(os.environ[prefix])
        if pw_hash:
            users[username] = {"password_hash": pw_hash, "role": role, "name": name}
    if not users:
        logger.warning("No CloudShield users configured; login is disabled.")
    return users


USERS = _load_users()

# A fixed hash used to keep timing similar for unknown usernames.
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16))


def reload_users():
    """Re-read users from the environment (used by tests)."""
    global USERS
    USERS = _load_users()
    return USERS


def verify_credentials(username, password):
    if not isinstance(username, str) or not isinstance(password, str):
        return None
    user = USERS.get(username)
    if not user:
        check_password_hash(_DUMMY_HASH, password or "x")
        return None
    if check_password_hash(user["password_hash"], password):
        return {"role": user["role"], "name": user["name"]}
    return None


def generate_token(username, role):
    now = int(time.time())
    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM],
                          options={"require": ["exp", "sub", "role"]})
    except jwt.ExpiredSignatureError:
        return {"error": "Token expired"}
    except jwt.InvalidTokenError:
        return {"error": "Invalid token"}


def current_identity():
    """Return the decoded token for the current request, or None."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    decoded = decode_token(header.split(" ", 1)[1].strip())
    if "error" in decoded:
        return None
    return decoded


def require_role(min_role="analyst"):
    """Route decorator: require a valid bearer token with at least `min_role`."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if request.method == "OPTIONS":
                return jsonify({}), 200
            ident = current_identity()
            if not ident:
                return jsonify({"status": "error", "message": "Authentication required"}), 401
            if ROLE_ORDER.get(ident.get("role"), -1) < ROLE_ORDER[min_role]:
                return jsonify({"status": "error", "message": "Insufficient role"}), 403
            g.identity = ident
            return fn(*args, **kwargs)
        return wrapper
    return decorator
