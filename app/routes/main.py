from flask import Blueprint, render_template
from app.security.decorators import load_optional_user

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    """Public landing page introducing SecureAuth security controls."""
    current_user = load_optional_user()
    return render_template("index.html", current_user=current_user)


@main_bp.route("/unauthorized")
def unauthorized():
    """Explicit 403 Unauthorized Access page."""
    current_user = load_optional_user()
    return render_template("unauthorized.html", current_user=current_user), 403
