import re
from typing import Tuple, List, Optional
from urllib.parse import urlparse
from flask import request
from app.models import db, SecurityEvent

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,29}$")
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
SPECIAL_CHAR_RE = re.compile(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]")


def sanitize_text(value: Optional[str], max_length: int = 500) -> str:
    """Strip surrounding whitespace and remove ASCII control characters."""
    if not value:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value)).strip()
    return cleaned[:max_length]


def validate_username(username: Optional[str]) -> Tuple[bool, str, str]:
    """Validate and normalize a username.

    Returns: (is_valid, normalized_username, error_message)
    """
    cleaned = sanitize_text(username, max_length=50)
    if not cleaned:
        return False, "", "Username is required."
    if len(cleaned) < 3 or len(cleaned) > 30:
        return False, cleaned, "Username must be between 3 and 30 characters."
    if not USERNAME_RE.match(cleaned):
        return (
            False,
            cleaned,
            "Username must start with a letter or number and contain only letters, numbers, underscores, or hyphens.",
        )
    return True, cleaned, ""


def validate_email(email: Optional[str]) -> Tuple[bool, str, str]:
    """Validate and normalize an email address.

    Returns: (is_valid, normalized_email, error_message)
    """
    cleaned = sanitize_text(email, max_length=120).lower()
    if not cleaned:
        return False, "", "Email address is required."
    if len(cleaned) > 120:
        return False, cleaned, "Email address must not exceed 120 characters."
    if not EMAIL_RE.match(cleaned):
        return False, cleaned, "Please enter a valid email address."
    return True, cleaned, ""


def validate_password_strength(password: Optional[str]) -> Tuple[bool, List[str]]:
    """Enforce strong password complexity rules.

    Requirements:
    - 8 to 128 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    errors: List[str] = []
    if not password:
        return False, ["Password is required."]
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if len(password) > 128:
        errors.append("Password must not exceed 128 characters.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one number.")
    if not SPECIAL_CHAR_RE.search(password):
        errors.append("Password must include at least one special character.")
    return len(errors) == 0, errors


def validate_profile_fields(
    username: Optional[str], full_name: Optional[str], bio: Optional[str]
) -> Tuple[bool, dict, List[str]]:
    """Validate profile update fields strictly (prevents mass assignment)."""
    errors: List[str] = []
    ok, norm_username, u_err = validate_username(username)
    if not ok:
        errors.append(u_err)

    norm_full_name = sanitize_text(full_name, max_length=100)
    if full_name and len(str(full_name).strip()) > 100:
        errors.append("Full name must not exceed 100 characters.")

    norm_bio = sanitize_text(bio, max_length=500)
    if bio and len(str(bio).strip()) > 500:
        errors.append("Bio must not exceed 500 characters.")

    return (
        len(errors) == 0,
        {
            "username": norm_username,
            "full_name": norm_full_name,
            "bio": norm_bio,
        },
        errors,
    )


def safe_next_url(target: Optional[str], fallback: str) -> str:
    """Prevent open-redirect vulnerabilities by allowing only relative local paths."""
    if not target:
        return fallback
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/"):
        return fallback
    if target.startswith("//"):
        return fallback
    return target


def get_client_ip() -> str:
    """Return the client IP address safely truncated for audit logging."""
    try:
        ip = request.remote_addr or "unknown"
    except RuntimeError:
        ip = "system"
    return str(ip)[:45]


def get_user_agent() -> str:
    """Return the User-Agent header safely truncated for audit logging."""
    try:
        ua = request.headers.get("User-Agent", "unknown")
    except RuntimeError:
        ua = "system"
    return sanitize_text(ua, max_length=255)


def log_security_event(
    event_type: str,
    user_id: Optional[int] = None,
    actor_email: Optional[str] = None,
    severity: str = "INFO",
    details: Optional[str] = None,
) -> None:
    """Record a security event in the database audit log."""
    try:
        event = SecurityEvent(
            event_type=sanitize_text(event_type, 60),
            user_id=user_id,
            actor_email=sanitize_text(actor_email, 120) if actor_email else None,
            ip_address=get_client_ip(),
            user_agent=get_user_agent(),
            severity=severity if severity in ("INFO", "WARNING", "CRITICAL") else "INFO",
            details=sanitize_text(details, 500) if details else None,
        )
        db.session.add(event)
        db.session.commit()
    except Exception:
        db.session.rollback()
