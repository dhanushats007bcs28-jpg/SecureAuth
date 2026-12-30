from datetime import timedelta
from flask_jwt_extended import create_access_token
from app import bcrypt, create_app
from app.models import SecurityEvent, TokenBlocklist, User, db
from tests.conftest import login_api


def test_successful_user_registration(client, app):
    resp = client.post(
        "/api/auth/register",
        json={
            "username": "bob_sec",
            "email": "bob@example.com",
            "password": "SafePassword!42",
        },
    )
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["user"]["email"] == "bob@example.com"
    assert data["user"]["role"] == "user"
    assert "password_hash" not in data["user"]

    with app.app_context():
        saved = User.query.filter_by(email="bob@example.com").first()
        assert saved is not None
        assert saved.password_hash != "SafePassword!42"
        assert saved.password_hash.startswith("$2")


def test_duplicate_email_rejection(client, standard_user):
    resp = client.post(
        "/api/auth/register",
        json={
            "username": "another_name",
            "email": standard_user["email"],
            "password": "SafePassword!42",
        },
    )
    assert resp.status_code == 409
    assert "already exists" in resp.get_json()["error"].lower()


def test_password_hashing_uses_bcrypt(app, standard_user):
    with app.app_context():
        user = db.session.get(User, standard_user["id"])
        assert user.password_hash != standard_user["password"]
        assert user.password_hash.startswith(("$2a$", "$2b$"))
        assert bcrypt.check_password_hash(user.password_hash, standard_user["password"])
        assert not bcrypt.check_password_hash(user.password_hash, "WrongPassword!1")


def test_successful_login_and_me_endpoint(client, standard_user):
    resp = login_api(client, standard_user["email"], standard_user["password"])
    assert resp.status_code == 200
    token = resp.get_json()["access_token"]
    assert token

    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.get_json()["user"]["email"] == standard_user["email"]


def test_invalid_login_rejection_no_enumeration(client, standard_user):
    wrong_pw = login_api(client, standard_user["email"], "TotallyWrong!9")
    unknown_email = login_api(client, "nonexistent@example.com", "TotallyWrong!9")

    assert wrong_pw.status_code == 401
    assert unknown_email.status_code == 401
    # Both must return the exact same generic message to prevent email enumeration
    assert wrong_pw.get_json()["error"] == unknown_email.get_json()["error"]


def test_jwt_revocation_on_logout(client, app, standard_user):
    login_resp = login_api(client, standard_user["email"], standard_user["password"])
    token = login_resp.get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Token works before logout
    assert client.get("/api/auth/me", headers=headers).status_code == 200

    # Logout revokes token
    logout_resp = client.post("/api/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    # Revoked token is rejected
    after_resp = client.get("/api/auth/me", headers=headers)
    assert after_resp.status_code == 401
    assert "revoked" in after_resp.get_json()["error"].lower()

    with app.app_context():
        assert TokenBlocklist.query.count() == 1


def test_jwt_expiration(client, app, standard_user):
    with app.app_context():
        expired_token = create_access_token(
            identity=str(standard_user["id"]),
            expires_delta=timedelta(seconds=-5),
        )
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    assert resp.status_code == 401
    assert "expired" in resp.get_json()["error"].lower()


def test_unauthorized_access_prevention(client):
    # Unauthenticated API call
    api_resp = client.get("/api/auth/me")
    assert api_resp.status_code == 401

    # Tampered/invalid JWT
    bad_resp = client.get("/api/auth/me", headers={"Authorization": "Bearer not.a.valid.jwt"})
    assert bad_resp.status_code == 401

    # Unauthenticated browser request redirects to login
    web_resp = client.get("/dashboard")
    assert web_resp.status_code == 302
    assert "/login" in web_resp.headers["Location"]


def test_admin_route_protection_rbac(client, app, standard_user, admin_user):
    user_token = login_api(client, standard_user["email"], standard_user["password"]).get_json()["access_token"]
    admin_token = login_api(client, admin_user["email"], admin_user["password"]).get_json()["access_token"]

    # Regular user blocked from admin API and web page
    assert client.get("/api/admin/users", headers={"Authorization": f"Bearer {user_token}"}).status_code == 403
    assert client.get("/admin", headers={"Authorization": f"Bearer {user_token}"}).status_code == 403
    assert client.get("/admin/users", headers={"Authorization": f"Bearer {user_token}"}).status_code == 403

    # Admin allowed
    admin_api = client.get("/api/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
    assert admin_api.status_code == 200
    assert len(admin_api.get_json()["users"]) == 2
    assert client.get("/admin", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200

    # Unauthorized attempt was logged
    with app.app_context():
        violation = SecurityEvent.query.filter_by(event_type="UNAUTHORIZED_ACCESS").first()
        assert violation is not None
        assert violation.severity == "CRITICAL"


def test_sql_injection_resistance(client, admin_user):
    # Attempt classic SQLi payloads on login endpoint
    sqli_payloads = [
        "' OR '1'='1",
        "admin@example.com' --",
        "' UNION SELECT 1,2,3,4,5 --",
    ]
    for payload in sqli_payloads:
        resp = login_api(client, payload, "anything")
        assert resp.status_code == 401

    # Attempt SQLi payload on admin search filter
    admin_token = login_api(client, admin_user["email"], admin_user["password"]).get_json()["access_token"]
    resp = client.get(
        "/admin/users",
        query_string={"q": "' OR 1=1 --"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 200
    assert b"No user accounts match" in resp.data


def test_input_validation_rejects_bad_inputs(client):
    # Weak password
    r1 = client.post(
        "/api/auth/register",
        json={"username": "valid_user", "email": "v@example.com", "password": "weak"},
    )
    assert r1.status_code == 400

    # Invalid email
    r2 = client.post(
        "/api/auth/register",
        json={"username": "valid_user", "email": "not-an-email", "password": "StrongPassword!1"},
    )
    assert r2.status_code == 400

    # Invalid username
    r3 = client.post(
        "/api/auth/register",
        json={"username": "a!", "email": "v@example.com", "password": "StrongPassword!1"},
    )
    assert r3.status_code == 400


def test_account_deactivation_blocks_access(client, app, standard_user):
    # Obtain valid token while active
    token = login_api(client, standard_user["email"], standard_user["password"]).get_json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/auth/me", headers=headers).status_code == 200

    # Deactivate account in DB
    with app.app_context():
        user = db.session.get(User, standard_user["id"])
        user.is_active = False
        db.session.commit()

    # Existing token must be blocked immediately
    blocked_resp = client.get("/api/auth/me", headers=headers)
    assert blocked_resp.status_code == 403

    # New login must also be blocked
    login_resp = login_api(client, standard_user["email"], standard_user["password"])
    assert login_resp.status_code == 403


def test_security_headers_present(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "Content-Security-Policy" in resp.headers


def test_login_rate_limiting(client, standard_user):
    # 5 attempts allowed per minute; 6th should trigger 429
    statuses = []
    for _ in range(6):
        r = login_api(client, standard_user["email"], "WrongPassword!1")
        statuses.append(r.status_code)
    assert 429 in statuses


def test_mass_assignment_prevented_on_profile_update(client, app, standard_user):
    token = login_api(client, standard_user["email"], standard_user["password"]).get_json()["access_token"]
    resp = client.post(
        "/profile",
        data={
            "username": standard_user["username"],
            "full_name": "Updated Alice",
            "bio": "Cybersecurity student",
            "role": "admin",       # Attempted privilege escalation
            "is_active": "false",  # Attempted status tamper
        },
        headers={"Authorization": f"Bearer {token}"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    with app.app_context():
        user = db.session.get(User, standard_user["id"])
        assert user.full_name == "Updated Alice"
        assert user.role == "user"
        assert user.is_active is True


def test_csrf_protection_enforced_when_enabled():
    csrf_app = create_app("development")
    csrf_app.config.update(
        TESTING=False,
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        WTF_CSRF_ENABLED=True,
        RATELIMIT_ENABLED=False,
    )
    with csrf_app.app_context():
        db.create_all()
        test_client = csrf_app.test_client()
        resp = test_client.post(
            "/login",
            data={"email": "test@example.com", "password": "Password!1"},
            follow_redirects=False,
        )
        # Missing CSRF token triggers CSRFError handler redirect
        assert resp.status_code == 302
