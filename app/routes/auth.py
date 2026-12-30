from datetime import datetime, timezone
from flask import Blueprint, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_jwt_extended import (
    create_access_token,
    get_jwt,
    set_access_cookies,
    unset_jwt_cookies,
    verify_jwt_in_request,
)
from app import bcrypt, csrf, limiter
from app.models import TokenBlocklist, User, db, utcnow
from app.security.decorators import active_user_required, get_current_user, load_optional_user
from app.security.validation import (
    log_security_event,
    safe_next_url,
    validate_email,
    validate_password_strength,
    validate_username,
)

auth_bp = Blueprint("auth", __name__)


def _revoke_current_token(user_id: int = None) -> bool:
    """Add the current request's JWT jti to the database blocklist."""
    try:
        jwt_data = get_jwt()
        jti = jwt_data.get("jti")
        token_type = jwt_data.get("type", "access")
        exp_ts = jwt_data.get("exp")
        if not jti:
            return False
        if TokenBlocklist.query.filter_by(jti=jti).first() is None:
            expires_at = (
                datetime.fromtimestamp(exp_ts, tz=timezone.utc).replace(tzinfo=None)
                if exp_ts
                else utcnow()
            )
            db.session.add(
                TokenBlocklist(
                    jti=jti,
                    token_type=token_type,
                    user_id=user_id,
                    expires_at=expires_at,
                )
            )
            db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        return False


def _issue_token_for_user(user: User) -> str:
    """Create a signed JWT containing minimal non-sensitive claims."""
    return create_access_token(
        identity=str(user.id),
        additional_claims={"role": user.role, "username": user.username},
    )


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    """Register a new standard user account with strong validation and bcrypt hashing."""
    existing_user = load_optional_user()
    if existing_user:
        return redirect(url_for("user.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "")
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors = []
        ok_u, norm_username, u_err = validate_username(username)
        if not ok_u:
            errors.append(u_err)

        ok_e, norm_email, e_err = validate_email(email)
        if not ok_e:
            errors.append(e_err)

        ok_p, p_errs = validate_password_strength(password)
        if not ok_p:
            errors.extend(p_errs)

        if password != confirm_password:
            errors.append("Passwords do not match.")

        if not errors:
            if User.query.filter_by(email=norm_email).first():
                errors.append("An account with that email address already exists.")
            if User.query.filter_by(username=norm_username).first():
                errors.append("That username is already taken. Please choose another.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return (
                render_template(
                    "auth/register.html",
                    form_data={"username": username, "email": email},
                ),
                400,
            )

        password_hash = bcrypt.generate_password_hash(
            password, rounds=current_app.config["BCRYPT_LOG_ROUNDS"]
        ).decode("utf-8")

        new_user = User(
            username=norm_username,
            email=norm_email,
            password_hash=password_hash,
            role="user",  # Always assign least-privilege role on public registration
            is_active=True,
        )
        db.session.add(new_user)
        db.session.commit()

        log_security_event(
            "REGISTER_SUCCESS",
            user_id=new_user.id,
            actor_email=new_user.email,
            severity="INFO",
            details="New user registered successfully.",
        )
        flash("Account created successfully! Please sign in with your credentials.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form_data={})


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    """Authenticate a user with bcrypt verification, rate limiting, and JWT cookies."""
    existing_user = load_optional_user()
    if existing_user:
        return redirect(url_for("admin.dashboard") if existing_user.role == "admin" else url_for("user.dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        next_param = request.form.get("next") or request.args.get("next")

        ok_e, norm_email, _ = validate_email(email)
        if not ok_e or not password:
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", email=email, next_url=next_param), 401

        user = User.query.filter_by(email=norm_email).first()

        # Always verify against a bcrypt hash or reject generically to prevent email enumeration
        if user is None or not bcrypt.check_password_hash(user.password_hash, password):
            if user is not None:
                user.failed_login_attempts += 1
                db.session.commit()
            log_security_event(
                "LOGIN_FAILED",
                user_id=user.id if user else None,
                actor_email=norm_email,
                severity="WARNING",
                details="Failed login attempt (invalid credentials).",
            )
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", email=email, next_url=next_param), 401

        if not user.is_active:
            log_security_event(
                "ACCOUNT_DEACTIVATED_BLOCKED",
                user_id=user.id,
                actor_email=user.email,
                severity="WARNING",
                details="Login blocked because account is deactivated.",
            )
            flash("Your account has been deactivated. Please contact an administrator.", "danger")
            return render_template("auth/login.html", email=email, next_url=next_param), 403

        user.failed_login_attempts = 0
        user.last_login_at = utcnow()
        db.session.commit()

        access_token = _issue_token_for_user(user)
        log_security_event(
            "LOGIN_SUCCESS",
            user_id=user.id,
            actor_email=user.email,
            severity="INFO",
            details="User authenticated successfully via web login.",
        )

        default_dest = url_for("admin.dashboard") if user.role == "admin" else url_for("user.dashboard")
        dest = safe_next_url(next_param, default_dest)
        resp = redirect(dest)
        set_access_cookies(resp, access_token)
        flash(f"Welcome back, {user.username}!", "success")
        return resp

    return render_template("auth/login.html", email="", next_url=request.args.get("next", ""))


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Securely log out by revoking the JWT token and clearing cookies."""
    user = None
    try:
        verify_jwt_in_request(optional=True)
        user = get_current_user()
        if get_jwt():
            _revoke_current_token(user.id if user else None)
    except Exception:
        pass

    if user:
        log_security_event(
            "LOGOUT",
            user_id=user.id,
            actor_email=user.email,
            severity="INFO",
            details="User logged out and JWT token revoked.",
        )

    resp = redirect(url_for("main.index"))
    unset_jwt_cookies(resp)
    flash("You have been securely logged out and your session token was revoked.", "info")
    return resp


# ---------------------------------------------------------------------------
# JSON API Endpoints (stateless Bearer JWT support for API clients & tests)
# ---------------------------------------------------------------------------

@auth_bp.route("/api/auth/register", methods=["POST"])
@csrf.exempt
@limiter.limit("10 per minute")
def api_register():
    """API endpoint to register a new user account."""
    data = request.get_json(silent=True) or {}
    ok_u, norm_username, u_err = validate_username(data.get("username"))
    ok_e, norm_email, e_err = validate_email(data.get("email"))
    ok_p, p_errs = validate_password_strength(data.get("password"))

    errors = []
    if not ok_u:
        errors.append(u_err)
    if not ok_e:
        errors.append(e_err)
    if not ok_p:
        errors.extend(p_errs)

    if errors:
        return jsonify({"error": "Validation failed.", "details": errors}), 400

    if User.query.filter_by(email=norm_email).first():
        return jsonify({"error": "An account with that email address already exists."}), 409
    if User.query.filter_by(username=norm_username).first():
        return jsonify({"error": "That username is already taken."}), 409

    password_hash = bcrypt.generate_password_hash(
        data["password"], rounds=current_app.config["BCRYPT_LOG_ROUNDS"]
    ).decode("utf-8")

    user = User(
        username=norm_username,
        email=norm_email,
        password_hash=password_hash,
        role="user",
        is_active=True,
    )
    db.session.add(user)
    db.session.commit()

    log_security_event(
        "REGISTER_SUCCESS",
        user_id=user.id,
        actor_email=user.email,
        severity="INFO",
        details="User registered via API.",
    )
    return jsonify({"message": "Registration successful.", "user": user.to_safe_dict()}), 201


@auth_bp.route("/api/auth/login", methods=["POST"])
@csrf.exempt
@limiter.limit("5 per minute")
def api_login():
    """API endpoint to authenticate and receive a signed JWT access token."""
    data = request.get_json(silent=True) or {}
    ok_e, norm_email, _ = validate_email(data.get("email"))
    password = data.get("password", "")

    if not ok_e or not password:
        return jsonify({"error": "Invalid email or password."}), 401

    user = User.query.filter_by(email=norm_email).first()
    if user is None or not bcrypt.check_password_hash(user.password_hash, password):
        if user is not None:
            user.failed_login_attempts += 1
            db.session.commit()
        log_security_event(
            "LOGIN_FAILED",
            user_id=user.id if user else None,
            actor_email=norm_email,
            severity="WARNING",
            details="Failed API login attempt.",
        )
        return jsonify({"error": "Invalid email or password."}), 401

    if not user.is_active:
        log_security_event(
            "ACCOUNT_DEACTIVATED_BLOCKED",
            user_id=user.id,
            actor_email=user.email,
            severity="WARNING",
            details="API login blocked because account is deactivated.",
        )
        return jsonify({"error": "Your account has been deactivated."}), 403

    user.failed_login_attempts = 0
    user.last_login_at = utcnow()
    db.session.commit()

    token = _issue_token_for_user(user)
    log_security_event(
        "LOGIN_SUCCESS",
        user_id=user.id,
        actor_email=user.email,
        severity="INFO",
        details="User authenticated via API.",
    )
    return jsonify({"access_token": token, "user": user.to_safe_dict()}), 200


@auth_bp.route("/api/auth/logout", methods=["POST"])
@csrf.exempt
@active_user_required
def api_logout():
    """API endpoint to revoke the current JWT token."""
    user = get_current_user()
    _revoke_current_token(user.id if user else None)
    if user:
        log_security_event(
            "LOGOUT",
            user_id=user.id,
            actor_email=user.email,
            severity="INFO",
            details="JWT revoked via API logout.",
        )
    resp = jsonify({"message": "Token revoked successfully."})
    unset_jwt_cookies(resp)
    return resp, 200


@auth_bp.route("/api/auth/me", methods=["GET"])
@active_user_required
def api_me():
    """API endpoint returning the authenticated user's own safe profile."""
    user = get_current_user()
    return jsonify({"user": user.to_safe_dict()}), 200
