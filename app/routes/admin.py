from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for
from sqlalchemy import or_
from app.models import SecurityEvent, TokenBlocklist, User, db
from app.security.decorators import admin_required, get_current_user
from app.security.validation import log_security_event, sanitize_text

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/admin")
@admin_required
def dashboard():
    """Administrator overview dashboard with security metrics and audit log."""
    current_user = get_current_user()
    total_users = User.query.count()
    active_users = User.query.filter_by(is_active=True).count()
    inactive_users = total_users - active_users
    admin_count = User.query.filter_by(role="admin").count()
    revoked_tokens = TokenBlocklist.query.count()
    failed_logins = SecurityEvent.query.filter_by(event_type="LOGIN_FAILED").count()
    recent_events = (
        SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(15).all()
    )

    stats = {
        "total_users": total_users,
        "active_users": active_users,
        "inactive_users": inactive_users,
        "admin_count": admin_count,
        "revoked_tokens": revoked_tokens,
        "failed_logins": failed_logins,
    }
    return render_template(
        "admin/dashboard.html",
        current_user=current_user,
        stats=stats,
        recent_events=recent_events,
    )


@admin_bp.route("/admin/users")
@admin_required
def users():
    """User management page with safe parameterized search and filtering."""
    current_user = get_current_user()
    search = sanitize_text(request.args.get("q", ""), max_length=100)
    role_filter = sanitize_text(request.args.get("role", ""), max_length=20)
    status_filter = sanitize_text(request.args.get("status", ""), max_length=20)

    query = User.query
    if search:
        # Parameterized SQLAlchemy LIKE pattern (immune to SQL injection)
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                User.username.ilike(pattern),
                User.email.ilike(pattern),
                User.full_name.ilike(pattern),
            )
        )
    if role_filter in ("user", "admin"):
        query = query.filter_by(role=role_filter)
    if status_filter == "active":
        query = query.filter_by(is_active=True)
    elif status_filter == "inactive":
        query = query.filter_by(is_active=False)

    user_list = query.order_by(User.created_at.desc()).all()
    return render_template(
        "admin/users.html",
        current_user=current_user,
        users=user_list,
        search=search,
        role_filter=role_filter,
        status_filter=status_filter,
    )


@admin_bp.route("/admin/users/<int:user_id>/toggle-status", methods=["POST"])
@admin_required
def toggle_user_status(user_id: int):
    """Activate or deactivate a user account (prevents self-deactivation)."""
    current_user = get_current_user()
    target = db.session.get(User, user_id)
    if target is None:
        flash("User not found.", "danger")
        return redirect(url_for("admin.users"))

    if target.id == current_user.id:
        flash("You cannot deactivate your own administrator account.", "warning")
        return redirect(url_for("admin.users"))

    target.is_active = not target.is_active
    db.session.commit()

    new_status = "activated" if target.is_active else "deactivated"
    log_security_event(
        "ADMIN_USER_STATUS_CHANGED",
        user_id=current_user.id,
        actor_email=current_user.email,
        severity="WARNING" if not target.is_active else "INFO",
        details=f"Admin {new_status} user account '{target.username}' ({target.email}).",
    )
    flash(f"Account '{target.username}' has been {new_status}.", "success")
    return redirect(url_for("admin.users"))


@admin_bp.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id: int):
    """Delete a user account (prevents self-deletion)."""
    current_user = get_current_user()
    target = db.session.get(User, user_id)
    if target is None:
        flash("User not found.", "danger")
        return redirect(url_for("admin.users"))

    if target.id == current_user.id:
        flash("You cannot delete your own administrator account.", "warning")
        return redirect(url_for("admin.users"))

    deleted_username = target.username
    deleted_email = target.email
    db.session.delete(target)
    db.session.commit()

    log_security_event(
        "ADMIN_USER_DELETED",
        user_id=current_user.id,
        actor_email=current_user.email,
        severity="CRITICAL",
        details=f"Admin deleted user account '{deleted_username}' ({deleted_email}).",
    )
    flash(f"Account '{deleted_username}' has been permanently deleted.", "success")
    return redirect(url_for("admin.users"))


@admin_bp.route("/api/admin/users", methods=["GET"])
@admin_required
def api_list_users():
    """Admin-only API endpoint returning all registered users (safe fields only)."""
    all_users = User.query.order_by(User.created_at.desc()).all()
    return jsonify({"users": [u.to_safe_dict() for u in all_users]}), 200
