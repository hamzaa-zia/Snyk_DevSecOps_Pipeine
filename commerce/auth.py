from datetime import datetime, timedelta, timezone
from functools import wraps
import hashlib
import secrets

from flask import current_app, g, request
from werkzeug.security import check_password_hash, generate_password_hash

from commerce.db import get_db
from commerce.responses import error_response


def password_hash(password):
    return generate_password_hash(password)


def password_matches(password, hashed):
    return check_password_hash(hashed, password)


def token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_access_token(user_id):
    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=current_app.config["TOKEN_TTL_SECONDS"]
    )
    db = get_db()
    db.execute(
        "INSERT INTO auth_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (token_digest(token), user_id, expires_at.isoformat(timespec="seconds")),
    )
    db.commit()
    return token


def require_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        scheme, separator, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not separator or not token or " " in token:
            return error_response("unauthorized", "A valid bearer token is required", 401)

        db = get_db()
        token_hash = token_digest(token)
        session = db.execute(
            "SELECT user_id, expires_at FROM auth_tokens WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if session is None or session["expires_at"] <= now:
            if session is not None:
                db.execute("DELETE FROM auth_tokens WHERE token_hash = ?", (token_hash,))
                db.commit()
            return error_response("unauthorized", "A valid bearer token is required", 401)

        g.user_id = session["user_id"]
        return view(*args, **kwargs)

    return wrapped
