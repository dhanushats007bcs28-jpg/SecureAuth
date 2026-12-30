import pytest
from app import bcrypt, create_app
from app.models import User, db


@pytest.fixture()
def app():
    """Create a fresh isolated Flask application for each test."""
    test_app = create_app("testing")
    with test_app.app_context():
        db.create_all()
        yield test_app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()


@pytest.fixture()
def standard_user(app):
    """Create a standard active user in the test database."""
    with app.app_context():
        pw_hash = bcrypt.generate_password_hash("StrongPass!123", rounds=4).decode("utf-8")
        user = User(
            username="alice_user",
            email="alice@example.com",
            password_hash=pw_hash,
            role="user",
            is_active=True,
            full_name="Alice Tester",
        )
        db.session.add(user)
        db.session.commit()
        return {"id": user.id, "username": user.username, "email": user.email, "password": "StrongPass!123"}


@pytest.fixture()
def admin_user(app):
    """Create an administrator account in the test database."""
    with app.app_context():
        pw_hash = bcrypt.generate_password_hash("AdminPass!999", rounds=4).decode("utf-8")
        admin = User(
            username="sec_admin",
            email="admin@example.com",
            password_hash=pw_hash,
            role="admin",
            is_active=True,
            full_name="Security Admin",
        )
        db.session.add(admin)
        db.session.commit()
        return {"id": admin.id, "username": admin.username, "email": admin.email, "password": "AdminPass!999"}


def login_api(client, email, password):
    """Helper to authenticate via API and return the JSON response."""
    return client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )
