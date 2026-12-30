from functools import wraps
from typing import Optional
from flask import flash, jsonify, redirect, render_template, request, url_for
from flask_jwt_extended import (
    get_jwt_identity,
    unset_jwt_cookies,
    verify_jwt_in_request,
)
from app.models import User, db
from app.security.validation import log_security_event


def _wants_json() -> bool:
    """Determine if the current request expects a JSON API response."""
    if request.path.startswith("/api/"):
        return True
    if request.is_json:
        return True
    return False


def get_current_user() -> Optional[User]:
    """Fetch the currently authenticated user from the database by JWT identity."""
    try:
        identity = get_jwt_identity()
        if identity is None:
            return None
        user_id = int(identity)
        return db.session.get(User, user_id)
    except (ValueError, TypeError, RuntimeError):
        return None


def load_optional_user() -> Optional[User]:
    """Silently check for a valid, non-revoked JWT on public pages."""
    try:
        verify_jwt_in_request(optional=True)
        user = get_current_user()
        if user and user.is_active:
            return user
        return None
    except Exception:
        return None


def active_user_required(fn):
    """Require a valid, non-revoked JWT belonging to an active user account."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        verify_jwt_in_request()
        user = get_current_user()
        if user is None:
            if _wants_json():
                return jsonify({"error": "Authentication required."}), 401
            flash("Your session is invalid or has expired. Please log in again.", "warning")
            resp = redirect(url_for("auth.login"))
            unset_jwt_cookies(resp)
            return resp

        if not user.is_active:
            log_security_event(
                "ACCOUNT_DEACTIVATED_BLOCKED",
                user_id=user.id,
                actor_email=user.email,
                severity="WARNING",
                details=f"Deactivated account attempted to access {request.path}",
            )
            if _wants_json():
                resp = jsonify({"error": "Your account has been deactivated."})
                unset_jwt_cookies(resp)
                return resp, 403
            flash("Your account has been deactivated. Contact an administrator.", "danger")
            resp = redirect(url_for("auth.login"))
            unset_jwt_cookies(resp)
            return resp

        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    """Require a valid JWT belonging to an active administrator account."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        verify_jwt_in_request()
        user = get_current_user()
        if user is None:
            if _wants_json():
                return jsonify({"error": "Authentication required."}), 401
            flash("Please log in to continue.", "warning")
            resp = redirect(url_for("auth.login"))
            unset_jwt_cookies(resp)
            return resp

        if not user.is_active:
            log_security_event(
                "ACCOUNT_DEACTIVATED_BLOCKED",
                user_id=user.id,
                actor_email=user.email,
                severity="WARNING",
                details=f"Deactivated account attempted to access admin route {request.path}",
            )
            if _wants_json():
                resp = jsonify({"error": "Your account has been deactivated."})
                unset_jwt_cookies(resp)
                return resp, 403
            flash("Your account has been deactivated. Contact an administrator.", "danger")
            resp = redirect(url_for("auth.login"))
            unset_jwt_cookies(resp)
            return resp

        if user.role != "admin":
            log_security_event(
                "UNAUTHORIZED_ACCESS",
                user_id=user.id,
                actor_email=user.email,
                severity="CRITICAL",
                details=f"Non-admin user attempted to access {request.path}",
            )
            if _wants_json():
                return jsonify({"error": "Administrator privileges required."}), 403
            return render_template("unauthorized.html", current_user=user), 403

        return fn(*args, **kwargs)

    return wrapper
