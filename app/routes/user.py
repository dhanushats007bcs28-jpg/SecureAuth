from datetime import datetime, timezone
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_jwt_extended import create_access_token, get_jwt, set_access_cookies
from app import bcrypt
from app.models import SecurityEvent, TokenBlocklist, User, db, utcnow
from app.security.decorators import active_user_required, get_current_user
from app.security.validation import (
    log_security_event,
    validate_password_strength,
    validate_profile_fields,
)

user_bp = Blueprint("user", __name__)


@user_bp.route("/dashboard")
@active_user_required
def dashboard():
    """Authenticated user's personal dashboard."""
    current_user = get_current_user()
    recent_events = (
        SecurityEvent.query.filter_by(user_id=current_user.id)
        .order_by(SecurityEvent.created_at.desc())
        .limit(8)
        .all()
    )
    return render_template(
        "user/dashboard.html",
        current_user=current_user,
        recent_events=recent_events,
    )


@user_bp.route("/profile", methods=["GET", "POST"])
@active_user_required
def profile():
    """View and update the authenticated user's own profile."""
    current_user = get_current_user()

    if request.method == "POST":
        # Strictly allow-list editable fields (prevents mass assignment of role/is_active)
        ok, cleaned, errors = validate_profile_fields(
            username=request.form.get("username"),
            full_name=request.form.get("full_name"),
            bio=request.form.get("bio"),
        )

        if ok and cleaned["username"] != current_user.username:
            conflict = User.query.filter(
                User.username == cleaned["username"],
                User.id != current_user.id,
            ).first()
            if conflict:
                ok = False
                errors.append("That username is already taken. Please choose another.")

        if not ok:
            for err in errors:
                flash(err, "danger")
            return render_template("user/profile.html", current_user=current_user), 400

        current_user.username = cleaned["username"]
        current_user.full_name = cleaned["full_name"]
        current_user.bio = cleaned["bio"]
        db.session.commit()

        log_security_event(
            "PROFILE_UPDATED",
            user_id=current_user.id,
            actor_email=current_user.email,
            severity="INFO",
            details="User updated profile information.",
        )
        flash("Your profile has been updated securely.", "success")
        return redirect(url_for("user.profile"))

    return render_template("user/profile.html", current_user=current_user)


@user_bp.route("/change-password", methods=["GET", "POST"])
@active_user_required
def change_password():
    """Securely change the authenticated user's password and rotate their JWT."""
    current_user = get_current_user()

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not bcrypt.check_password_hash(current_user.password_hash, current_password):
            log_security_event(
                "PASSWORD_CHANGE_FAILED",
                user_id=current_user.id,
                actor_email=current_user.email,
                severity="WARNING",
                details="Incorrect current password supplied during password change.",
            )
            flash("Current password is incorrect.", "danger")
            return render_template("user/change_password.html", current_user=current_user), 400

        ok_p, p_errs = validate_password_strength(new_password)
        if not ok_p:
            for err in p_errs:
                flash(err, "danger")
            return render_template("user/change_password.html", current_user=current_user), 400

        if new_password != confirm_password:
            flash("New passwords do not match.", "danger")
            return render_template("user/change_password.html", current_user=current_user), 400

        if bcrypt.check_password_hash(current_user.password_hash, new_password):
            flash("New password must be different from your current password.", "danger")
            return render_template("user/change_password.html", current_user=current_user), 400

        # Update password hash
        current_user.password_hash = bcrypt.generate_password_hash(
            new_password, rounds=current_app.config["BCRYPT_LOG_ROUNDS"]
        ).decode("utf-8")

        # Revoke the old JWT token so stolen old tokens stop working
        jwt_data = get_jwt()
        old_jti = jwt_data.get("jti")
        exp_ts = jwt_data.get("exp")
        if old_jti and TokenBlocklist.query.filter_by(jti=old_jti).first() is None:
            expires_at = (
                datetime.fromtimestamp(exp_ts, tz=timezone.utc).replace(tzinfo=None)
                if exp_ts
                else utcnow()
            )
            db.session.add(
                TokenBlocklist(
                    jti=old_jti,
                    token_type=jwt_data.get("type", "access"),
                    user_id=current_user.id,
                    expires_at=expires_at,
                )
            )
        db.session.commit()

        log_security_event(
            "PASSWORD_CHANGED",
            user_id=current_user.id,
            actor_email=current_user.email,
            severity="INFO",
            details="Password changed and previous JWT rotated/revoked.",
        )

        # Issue a fresh token for the current session
        fresh_token = create_access_token(
            identity=str(current_user.id),
            additional_claims={"role": current_user.role, "username": current_user.username},
        )
        resp = redirect(url_for("user.dashboard"))
        set_access_cookies(resp, fresh_token)
        flash("Password updated successfully and your session token has been rotated.", "success")
        return resp

    return render_template("user/change_password.html", current_user=current_user)
