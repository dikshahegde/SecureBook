import os

import pytest

os.environ.setdefault("SECRET_KEY", "pytest-only-secret-key")

from app.main import create_app


@pytest.fixture
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "DATABASE": str(tmp_path / "test.db"),
            "SESSION_COOKIE_SECURE": False,
        }
    )


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username):
    return client.post(
        "/register",
        json={"username": username, "password": "correct-horse-battery"},
    )


def login(client, username):
    return client.post(
        "/login",
        json={"username": username, "password": "correct-horse-battery"},
    )


def test_register_login_and_booking_work(client):
    assert register(client, "alice").status_code == 201
    assert login(client, "alice").status_code == 200
    response = client.post(
        "/appointments", json={"slot": "2026-12-03T10:00", "service": "consultation"}
    )
    assert response.status_code == 201
    assert response.json["slot"] == "2026-12-03T10:00"


def test_booking_same_slot_twice_returns_conflict(client):
    register(client, "alice")
    login(client, "alice")
    booking = {"slot": "2026-12-03T10:00", "service": "consultation"}
    assert client.post("/appointments", json=booking).status_code == 201
    assert client.post("/appointments", json=booking).status_code == 409


def test_unauthenticated_appointment_access_returns_401(client):
    assert client.get("/appointments").status_code == 401


def test_customer_cannot_visit_admin_page(client):
    register(client, "alice")
    login(client, "alice")
    assert client.get("/admin/appointments").status_code == 403


def test_user_cannot_cancel_another_users_appointment(client):
    register(client, "alice")
    login(client, "alice")
    booking = client.post(
        "/appointments", json={"slot": "2026-12-03T10:00", "service": "consultation"}
    )
    appointment_id = booking.json["id"]
    client.post("/logout")

    register(client, "bob")
    login(client, "bob")
    response = client.delete(f"/appointments/{appointment_id}")
    assert response.status_code == 404


def test_registration_rejects_short_credentials_and_duplicates(client):
    assert client.post(
        "/register", json={"username": "ab", "password": "long-enough"}
    ).status_code == 400
    assert client.post(
        "/register", json={"username": "alice", "password": "short"}
    ).status_code == 400
    assert register(client, "alice").status_code == 201
    assert register(client, "alice").status_code == 409


def test_admin_route_allows_admin_role(app, client):
    register(client, "admin")
    with app.app_context():
        from flask import current_app

        db = current_app.config["DATABASE"]
    import sqlite3

    with sqlite3.connect(db) as connection:
        connection.execute("UPDATE users SET role = 'admin' WHERE username = ?", ("admin",))
    login(client, "admin")
    assert client.get("/admin/appointments").status_code == 200


def test_health_and_logout(client):
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/me").status_code == 401
    assert client.post("/logout").status_code == 200


def test_current_user_returns_authenticated_username(client):
    register(client, "alice")
    assert login(client, "alice").status_code == 200
    response = client.get("/me")
    assert response.status_code == 200
    assert response.json["username"] == "alice"


def test_login_is_rate_limited_after_ten_failed_attempts(client):
    for _ in range(10):
        response = client.post(
            "/login", json={"username": "alice", "password": "wrong-password"}
        )
        assert response.status_code == 401
    response = client.post(
        "/login", json={"username": "alice", "password": "wrong-password"}
    )
    assert response.status_code == 429


def test_login_cookie_has_secure_attributes(tmp_path):
    secure_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "DATABASE": str(tmp_path / "secure.db"),
            "SESSION_COOKIE_SECURE": True,
        }
    )
    client = secure_app.test_client()
    register(client, "alice")
    response = login(client, "alice")
    cookie = response.headers["Set-Cookie"]
    assert "Secure" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
