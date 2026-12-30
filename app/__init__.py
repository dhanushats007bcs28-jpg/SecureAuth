import os
from datetime import datetime, timezone
import click
from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, unset_jwt_cookies
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect

from app.config import config_map
from app.models import TokenBlocklist, User, db

bcrypt = Bcrypt()
jwt = JWTManager()
csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address)


def _is_api_request() -> bool:
    return request.path.startswith("/api/")


def _register_extensions(app: Flask) -> None:
    db.init_app(app)
    bcrypt.init_app(app)
    jwt.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)


def _register_jwt_callbacks(app: Flask) -> None:
    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(jwt_header, jwt_payload) -> bool:
        jti = jwt_payload.get("jti")
        if not jti:
            return True
        token = TokenBlocklist.query.filter_by(jti=jti).first()
        return token is not None

    @jwt.revoked_token_loader
    def revoked_token_callback(jwt_header, jwt_payload):
        if _is_api_request():
            return jsonify({"error": "Token has been revoked. Please log in again."}), 401
        flash("Your session has been revoked. Please log in again.", "warning")
        resp = redirect(url_for("auth.login"))
        unset_jwt_cookies(resp)
        return resp

    @jwt.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        if _is_api_request():
            return jsonify({"error": "Token has expired. Please log in again."}), 401
        flash("Your session has expired. Please log in again.", "warning")
        resp = redirect(url_for("auth.login"))
        unset_jwt_cookies(resp)
        return resp

    @jwt.invalid_token_loader
    def invalid_token_callback(error):
        if _is_api_request():
            return jsonify({"error": "Invalid authentication token."}), 401
        flash("Invalid session token. Please log in again.", "danger")
        resp = redirect(url_for("auth.login"))
        unset_jwt_cookies(resp)
        return resp

    @jwt.unauthorized_loader
    def missing_token_callback(error):
        if _is_api_request():
            return jsonify({"error": "Authentication token is required."}), 401
        flash("Please log in to access this page.", "info")
        return redirect(url_for("auth.login", next=request.path))


def _register_security_headers(app: Flask) -> None:
    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com 'unsafe-inline'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )
        if not app.debug and not app.testing and app.config.get("JWT_COOKIE_SECURE"):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        if _is_api_request():
            return jsonify({"error": "CSRF validation failed."}), 400
        flash("Your form session expired or failed security verification. Please try again.", "danger")
        return redirect(request.referrer or url_for("main.index"))

    @app.errorhandler(403)
    def forbidden_error(e):
        if _is_api_request():
            return jsonify({"error": "Access denied."}), 403
        from app.security.decorators import load_optional_user
        return render_template("unauthorized.html", current_user=load_optional_user()), 403

    @app.errorhandler(404)
    def not_found_error(e):
        if _is_api_request():
            return jsonify({"error": "Resource not found."}), 404
        from app.security.decorators import load_optional_user
        return render_template("errors/404.html", current_user=load_optional_user()), 404

    @app.errorhandler(429)
    def rate_limit_error(e):
        from app.security.validation import log_security_event
        log_security_event(
            "RATE_LIMIT_EXCEEDED",
            severity="WARNING",
            details=f"Rate limit exceeded on {request.path}",
        )
        if _is_api_request():
            return jsonify({"error": "Too many requests. Please wait before trying again."}), 429
        from app.security.decorators import load_optional_user
        flash("Too many attempts detected. Please wait a minute before trying again.", "danger")
        return render_template("auth/login.html", current_user=load_optional_user(), rate_limited=True), 429

    @app.errorhandler(500)
    def internal_error(e):
        db.session.rollback()
        if _is_api_request():
            return jsonify({"error": "An internal server error occurred."}), 500
        from app.security.decorators import load_optional_user
        return render_template("errors/500.html", current_user=load_optional_user()), 500


def _register_cli_commands(app: Flask) -> None:
    @app.cli.command("init-db")
    def init_db_command():
        """Create database tables if they do not exist."""
        with app.app_context():
            db.create_all()
        click.echo("Initialized the SecureAuth database successfully.")

    @app.cli.command("create-admin")
    @click.option("--username", default=None, help="Admin username (or set ADMIN_USERNAME env var).")
    @click.option("--email", default=None, help="Admin email (or set ADMIN_EMAIL env var).")
    @click.option("--password", default=None, help="Admin password (or set ADMIN_PASSWORD env var).")
    def create_admin_command(username, email, password):
        """Securely bootstrap an initial administrator account via CLI or environment variables."""
        from app.security.validation import (
            log_security_event,
            validate_email,
            validate_password_strength,
            validate_username,
        )

        raw_username = username or os.environ.get("ADMIN_USERNAME")
        raw_email = email or os.environ.get("ADMIN_EMAIL")
        raw_password = password or os.environ.get("ADMIN_PASSWORD")

        if not raw_username:
            raw_username = click.prompt("Admin username")
        if not raw_email:
            raw_email = click.prompt("Admin email")
        if not raw_password:
            raw_password = click.prompt("Admin password", hide_input=True, confirmation_prompt=True)

        ok_u, norm_username, u_err = validate_username(raw_username)
        if not ok_u:
            raise click.ClickException(u_err)

        ok_e, norm_email, e_err = validate_email(raw_email)
        if not ok_e:
            raise click.ClickException(e_err)

        ok_p, p_errs = validate_password_strength(raw_password)
        if not ok_p:
            raise click.ClickException("Weak admin password: " + " ".join(p_errs))

        existing_email = User.query.filter_by(email=norm_email).first()
        if existing_email:
            raise click.ClickException(f"A user with email {norm_email} already exists.")
        existing_username = User.query.filter_by(username=norm_username).first()
        if existing_username:
            raise click.ClickException(f"A user with username {norm_username} already exists.")

        password_hash = bcrypt.generate_password_hash(
            raw_password, rounds=app.config["BCRYPT_LOG_ROUNDS"]
        ).decode("utf-8")

        admin = User(
            username=norm_username,
            email=norm_email,
            password_hash=password_hash,
            role="admin",
            is_active=True,
            full_name="System Administrator",
        )
        db.session.add(admin)
        db.session.commit()

        log_security_event(
            "ADMIN_BOOTSTRAPPED",
            user_id=admin.id,
            actor_email=admin.email,
            severity="INFO",
            details="Initial administrator account created via CLI bootstrap.",
        )
        click.echo(f"Administrator account '{admin.username}' ({admin.email}) created successfully.")

    @app.cli.command("purge-expired-tokens")
    def purge_expired_tokens_command():
        """Remove expired JWT entries from the token blocklist table."""
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        deleted = TokenBlocklist.query.filter(TokenBlocklist.expires_at < now).delete()
        db.session.commit()
        click.echo(f"Purged {deleted} expired token(s) from the blocklist.")


def create_app(config_name: str = None) -> Flask:
    """Application factory for SecureAuth."""
    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_map.get(config_name, config_map["default"]))

    os.makedirs(app.instance_path, exist_ok=True)

    _register_extensions(app)
    _register_jwt_callbacks(app)
    _register_security_headers(app)
    _register_error_handlers(app)
    _register_cli_commands(app)

    from app.routes.main import main_bp
    from app.routes.auth import auth_bp
    from app.routes.user import user_bp
    from app.routes.admin import admin_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)

    @app.context_processor
    def inject_globals():
        return {"current_year": datetime.now(timezone.utc).year}

    with app.app_context():
        db.create_all()
        _bootstrap_admin_from_env(app)

    return app


def _bootstrap_admin_from_env(app: Flask) -> None:
    """Safely create an initial admin from environment variables if explicitly configured.

    Intended for environments without interactive shell access (e.g., Render Free tier).
    No credentials are hardcoded; runs only when ADMIN_EMAIL and ADMIN_PASSWORD are set
    and no matching user exists yet.
    """
    if app.config.get("TESTING"):
        return

    raw_email = os.environ.get("ADMIN_EMAIL", "").strip()
    raw_password = os.environ.get("ADMIN_PASSWORD", "")
    raw_username = os.environ.get("ADMIN_USERNAME", "security_admin").strip()

    if not raw_email or not raw_password:
        return

    from app.security.validation import (
        log_security_event,
        validate_email,
        validate_password_strength,
        validate_username,
    )

    ok_u, norm_username, _ = validate_username(raw_username)
    ok_e, norm_email, _ = validate_email(raw_email)
    ok_p, _ = validate_password_strength(raw_password)
    if not (ok_u and ok_e and ok_p):
        return

    if User.query.filter_by(email=norm_email).first() or User.query.filter_by(username=norm_username).first():
        return

    from sqlalchemy.exc import IntegrityError

    password_hash = bcrypt.generate_password_hash(
        raw_password, rounds=app.config["BCRYPT_LOG_ROUNDS"]
    ).decode("utf-8")

    admin = User(
        username=norm_username,
        email=norm_email,
        password_hash=password_hash,
        role="admin",
        is_active=True,
        full_name="System Administrator",
    )
    db.session.add(admin)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return

    log_security_event(
        "ADMIN_BOOTSTRAPPED",
        user_id=admin.id,
        actor_email=admin.email,
        severity="INFO",
        details="Initial administrator account bootstrapped from environment variables.",
    )
