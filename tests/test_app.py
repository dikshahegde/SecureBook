import json
import os
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from io import BytesIO
from urllib.error import HTTPError

import pytest
from werkzeug.security import generate_password_hash

_test_import_directory = tempfile.TemporaryDirectory()
_test_import_database = os.path.join(_test_import_directory.name, "import.db")
_original_secret_key = os.environ.get("SECRET_KEY")
_original_database = os.environ.get("DATABASE")
_original_encryption_key = os.environ.get("DATABASE_ENCRYPTION_KEY")
os.environ["SECRET_KEY"] = "test-import-secret-key-with-at-least-32-characters"
os.environ["DATABASE"] = _test_import_database
os.environ["DATABASE_ENCRYPTION_KEY"] = "a" * 64

from app.main import create_app
from app.database import connect_database
from app.reminder_worker import send_due_reminders

if _original_secret_key is None:
    os.environ.pop("SECRET_KEY", None)
else:
    os.environ["SECRET_KEY"] = _original_secret_key
if _original_database is None:
    os.environ.pop("DATABASE", None)
else:
    os.environ["DATABASE"] = _original_database
if _original_encryption_key is None:
    os.environ.pop("DATABASE_ENCRYPTION_KEY", None)
else:
    os.environ["DATABASE_ENCRYPTION_KEY"] = _original_encryption_key

TEST_DATABASE_KEY = "b" * 64


@pytest.fixture
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "DATABASE": str(tmp_path / "test.db"),
            "DATABASE_ENCRYPTION_KEY": TEST_DATABASE_KEY,
            "SESSION_COOKIE_SECURE": False,
            "FRONTEND_ORIGIN": "http://127.0.0.1:5500",
        }
    )


@pytest.fixture
def client(app):
    return app.test_client()


def add_csrf_token(client):
    response = client.get("/csrf")
    client.environ_base["HTTP_X_CSRF_TOKEN"] = response.json["csrf_token"]


def register(client, username, email=None):
    add_csrf_token(client)
    return client.post(
        "/register",
        json={
            "username": username,
            "password": "correct-horse-battery",
            "email": email or f"{username}@example.com",
        },
    )


def login(client, username):
    add_csrf_token(client)
    response = client.post(
        "/login",
        json={"username": username, "password": "correct-horse-battery"},
    )
    if response.status_code == 200:
        client.environ_base["HTTP_X_CSRF_TOKEN"] = response.json["csrf_token"]
    return response


def test_register_login_and_booking_work(client):
    assert register(client, "alice").status_code == 201
    assert login(client, "alice").status_code == 200
    response = client.post(
        "/appointments", json={"slot": "2026-12-03T10:00", "service": "consultation"}
    )
    assert response.status_code == 201
    assert response.json["slot"] == "2026-12-03T10:00"


def test_registration_stores_a_scrypt_hash_instead_of_the_password(app, client):
    assert register(client, "alice").status_code == 201
    with closing(
        connect_database(app.config["DATABASE"], app.config["DATABASE_ENCRYPTION_KEY"])
    ) as connection:
        password_hash = connection.execute(
            "SELECT password_hash FROM users WHERE username = ?", ("alice",)
        ).fetchone()[0]

    assert password_hash.startswith("scrypt:")
    assert password_hash != "correct-horse-battery"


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
    add_csrf_token(client)
    assert client.post(
        "/register",
        json={"username": "no-email", "password": "correct-horse-battery"},
    ).status_code == 400
    assert client.post(
        "/register", json={"username": "ab", "password": "long-enough"}
    ).status_code == 400
    assert client.post(
        "/register", json={"username": "alice", "password": "short"}
    ).status_code == 400
    assert client.post(
        "/register", json={"username": "alice", "password": "long-enough"}
    ).status_code == 400
    assert register(client, "alice").status_code == 201
    assert register(client, "alice").status_code == 409
    assert register(client, "bob", email="ALICE@example.com").status_code == 409
    assert register(client, "charlie", email="not-an-email").status_code == 400


def test_signup_and_login_require_csrf_tokens(client):
    credentials = {
        "username": "alice",
        "password": "correct-horse-battery",
        "email": "alice@example.com",
    }

    assert client.post("/register", json=credentials).status_code == 403
    assert client.post(
        "/login", json={"username": "alice", "password": credentials["password"]}
    ).status_code == 403


def test_admin_route_allows_admin_role(app, client):
    register(client, "admin")
    with app.app_context():
        from flask import current_app

        db = current_app.config["DATABASE"]
    with closing(
        connect_database(db, app.config["DATABASE_ENCRYPTION_KEY"])
    ) as connection:
        connection.execute("UPDATE users SET role = 'admin' WHERE username = ?", ("admin",))
        connection.commit()
    login(client, "admin")
    assert client.get("/admin/appointments").status_code == 200


def test_health_and_logout(client):
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/me").status_code == 401
    assert client.post("/logout").status_code == 200


def test_frontend_origin_can_make_credentialed_api_requests(client):
    response = client.options(
        "/login",
        headers={
            "Origin": "http://127.0.0.1:5500",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type, x-csrf-token",
        },
    )

    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "http://127.0.0.1:5500"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"


def test_frontend_origin_can_update_email(client):
    response = client.options(
        "/me",
        headers={
            "Origin": "http://127.0.0.1:5500",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "content-type, x-csrf-token",
        },
    )

    assert response.status_code == 200
    assert "PUT" in response.headers["Access-Control-Allow-Methods"]
    assert "X-CSRF-Token" in response.headers["Access-Control-Allow-Headers"]


def test_cors_does_not_allow_unconfigured_origins(client):
    response = client.get("/health", headers={"Origin": "http://localhost:5500"})

    assert "Access-Control-Allow-Origin" not in response.headers


def test_security_headers_are_set(client):
    response = client.get("/health")

    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_current_user_returns_authenticated_username(client):
    register(client, "alice")
    assert login(client, "alice").status_code == 200
    response = client.get("/me")
    assert response.status_code == 200
    assert response.json["username"] == "alice"
    assert response.json["email"] == "alice@example.com"


def test_authenticated_writes_require_a_csrf_token(client):
    register(client, "alice")
    login(client, "alice")
    client.environ_base.pop("HTTP_X_CSRF_TOKEN", None)

    response = client.post(
        "/appointments",
        json={"slot": "2027-01-03T10:00:00Z", "service": "Consultation"},
    )

    assert response.status_code == 403
    assert response.json["error"] == "Invalid or missing CSRF token"


def test_user_can_update_email_for_reminders(client):
    register(client, "alice")
    login(client, "alice")

    response = client.put("/me", json={"email": " Alice.New@example.com "})

    assert response.status_code == 200
    assert response.json["email"] == "alice.new@example.com"
    assert client.get("/me").json["email"] == "alice.new@example.com"


def test_existing_user_database_can_be_upgraded_to_collect_email(tmp_path):
    database = tmp_path / "legacy.db"
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'customer'
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE appointments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    slot TEXT NOT NULL UNIQUE,
                    service TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (
                    "legacy",
                    generate_password_hash(
                        "correct-horse-battery", method="pbkdf2:sha256"
                    ),
                ),
            )
            connection.execute(
                "INSERT INTO appointments (user_id, slot, service) VALUES (1, ?, ?)",
                ("2027-01-03T10:00:00Z", "Legacy visit"),
            )

    legacy_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "DATABASE": str(database),
            "DATABASE_ENCRYPTION_KEY": TEST_DATABASE_KEY,
            "SESSION_COOKIE_SECURE": False,
        }
    )
    legacy_client = legacy_app.test_client()
    assert login(legacy_client, "legacy").status_code == 200
    assert legacy_client.get("/me").json["email"] is None
    assert legacy_client.get("/appointments").json["appointments"][0]["service"] == "Legacy visit"
    with closing(
        connect_database(database, TEST_DATABASE_KEY)
    ) as connection:
        password_hash = connection.execute(
            "SELECT password_hash FROM users WHERE username = ?", ("legacy",)
        ).fetchone()[0]
    assert password_hash.startswith("scrypt:")
    assert legacy_client.put(
        "/me", json={"email": "legacy@example.com"}
    ).status_code == 200
    with database.open("rb") as database_file:
        assert database_file.read(16) != b"SQLite format 3\x00"


def test_wrong_database_key_fails_without_modifying_database(tmp_path):
    database = tmp_path / "encrypted.db"
    create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "DATABASE": str(database),
            "DATABASE_ENCRYPTION_KEY": TEST_DATABASE_KEY,
        }
    )
    original_bytes = database.read_bytes()

    with pytest.raises(RuntimeError, match="Could not unlock the encrypted database"):
        create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "DATABASE": str(database),
                "DATABASE_ENCRYPTION_KEY": "c" * 64,
            }
        )

    assert database.read_bytes() == original_bytes


def test_login_is_rate_limited_after_ten_failed_attempts(client):
    add_csrf_token(client)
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
            "DATABASE_ENCRYPTION_KEY": TEST_DATABASE_KEY,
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


class FakeAIResponse:
    def __init__(self, result):
        self.payload = json.dumps(
            {
                "candidates": [
                    {"content": {"parts": [{"text": json.dumps(result)}]}}
                ]
            }
        ).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self):
        return self.payload


def mock_ai(monkeypatch, app, result):
    app.config["AI_API_KEY"] = "test-key"
    monkeypatch.setattr(
        "app.main.urllib.request.urlopen",
        lambda *_args, **_kwargs: FakeAIResponse(result),
    )


def test_assistant_requires_authentication(client):
    assert client.post("/assistant", json={"message": "Find my next visit"}).status_code == 401
    assert client.get("/reminders").status_code == 401


def test_assistant_uses_gemini_native_generate_content_api(app, client, monkeypatch):
    register(client, "alice")
    login(client, "alice")
    app.config.update(
        AI_API_KEY="test-gemini-key",
        AI_MODEL="gemini-test-model",
        GEMINI_API_BASE_URL="https://generativelanguage.googleapis.com/v1beta/models",
    )
    captured = {}

    def capture_request(request, **_kwargs):
        captured["request"] = request
        return FakeAIResponse(
            {
                "intent": "search",
                "service": None,
                "date": None,
                "time": None,
                "time_filter": "all",
            }
        )

    monkeypatch.setattr("app.main.urllib.request.urlopen", capture_request)

    response = client.post("/assistant", json={"message": "Show my appointments"})

    assert response.status_code == 200
    outgoing = captured["request"]
    assert outgoing.full_url.endswith("/gemini-test-model:generateContent")
    assert outgoing.get_header("X-goog-api-key") == "test-gemini-key"
    payload = json.loads(outgoing.data)
    assert "contents" in payload
    assert "messages" not in payload


def test_assistant_logs_provider_http_error_details_not_to_client(
    app, client, monkeypatch, caplog
):
    register(client, "alice")
    login(client, "alice")
    app.config["AI_API_KEY"] = "test-key"

    def reject_provider_request(*_args, **_kwargs):
        raise HTTPError(
            "https://provider.invalid/chat/completions",
            400,
            "Bad Request",
            None,
            BytesIO(b'[{"message":"Unknown model"}]'),
        )

    monkeypatch.setattr(
        "app.main.urllib.request.urlopen",
        reject_provider_request,
    )

    response = client.post("/assistant", json={"message": "Find my next visit"})

    assert response.status_code == 502
    assert "Unknown model" in caplog.text
    assert "Unknown model" not in response.json["error"]


def test_assistant_booking_waits_for_explicit_confirmation(app, client, monkeypatch):
    requested = (datetime.now(timezone.utc) + timedelta(days=3)).replace(
        minute=0, second=0, microsecond=0
    )
    requested_slot = requested.isoformat(timespec="minutes")
    register(client, "alice")
    login(client, "alice")
    assert client.post(
        "/appointments",
        json={"slot": requested_slot, "service": "Follow-up"},
    ).status_code == 201
    mock_ai(
        monkeypatch,
        app,
        {
            "intent": "book",
            "service": "Consultation",
            "date": requested.date().isoformat(),
            "time": requested.strftime("%H:%M"),
        },
    )

    response = client.post("/assistant", json={"message": "Book a consultation"})

    assert response.status_code == 200
    assert response.json["ready_to_confirm"] is True
    assert response.json["booking"]["service"] == "Consultation"
    assert "confirm" in response.json["response"].lower()
    assert len(client.get("/appointments").json["appointments"]) == 1


def test_assistant_asks_one_follow_up_at_a_time_before_confirmation(
    app, client, monkeypatch
):
    register(client, "alice")
    login(client, "alice")
    tomorrow = (datetime.now(timezone.utc) + timedelta(days=1)).date().isoformat()
    mock_ai(
        monkeypatch,
        app,
        {
            "intent": "book",
            "service": "Follow-up",
            "date": tomorrow,
            "time": None,
        },
    )

    first_response = client.post(
        "/assistant",
        json={
            "conversation": [
                {"role": "assistant", "content": "Tell me about your visit."},
                {
                    "role": "user",
                    "content": "Book a follow-up tomorrow, whenever is free.",
                },
            ],
        },
    )

    assert first_response.status_code == 200
    assert first_response.json["needs_follow_up"] is True
    assert "time or time window" in first_response.json["response"]
    assert client.get("/appointments").json["appointments"] == []

    mock_ai(
        monkeypatch,
        app,
        {
            "intent": "book",
            "service": "Follow-up",
            "date": tomorrow,
            "time": "14:00",
        },
    )
    second_response = client.post(
        "/assistant",
        json={
            "conversation": [
                {"role": "assistant", "content": "Tell me about your visit."},
                {
                    "role": "user",
                    "content": "Book a follow-up tomorrow, whenever is free.",
                },
                {
                    "role": "assistant",
                    "content": "What time or time window works?",
                },
                {"role": "user", "content": "Afternoon works."},
            ],
        },
    )

    assert second_response.status_code == 200
    assert second_response.json["ready_to_confirm"] is True
    assert second_response.json["booking"] == {
        "service": "Follow-up",
        "date": tomorrow,
        "time": "14:00",
    }
    assert client.get("/appointments").json["appointments"] == []


def test_assistant_search_returns_only_current_users_appointments(app, client, monkeypatch):
    register(client, "alice")
    login(client, "alice")
    alice_booking = client.post(
        "/appointments",
        json={
            "slot": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            "service": "Wellness visit",
        },
    )
    assert alice_booking.status_code == 201
    client.post("/logout")
    register(client, "bob")
    login(client, "bob")
    client.post(
        "/appointments",
        json={
            "slot": (datetime.now(timezone.utc) + timedelta(days=4)).isoformat(),
            "service": "Consultation",
        },
    )
    client.post("/logout")
    login(client, "alice")
    mock_ai(
        monkeypatch,
        app,
        {
            "intent": "search",
            "service": None,
            "date": None,
            "time": None,
            "time_filter": "all",
        },
    )

    response = client.post("/assistant", json={"message": "Show my appointments"})

    assert response.status_code == 200
    assert [item["service"] for item in response.json["appointments"]] == ["Wellness visit"]


def test_reminders_include_only_owned_appointments_in_next_day(client):
    register(client, "alice")
    login(client, "alice")
    soon = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    later = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    assert client.post(
        "/appointments", json={"slot": soon, "service": "Follow-up"}
    ).status_code == 201
    assert client.post(
        "/appointments", json={"slot": later, "service": "Consultation"}
    ).status_code == 201

    response = client.get("/reminders")

    assert response.status_code == 200
    assert len(response.json["reminders"]) == 1
    assert response.json["reminders"][0]["service"] == "Follow-up"
    assert "Follow-up" in response.json["reminders"][0]["summary"]


def test_email_reminder_worker_sends_due_reminder_once(app, client, monkeypatch):
    register(client, "alice")
    login(client, "alice")
    slot = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    assert client.post(
        "/appointments", json={"slot": slot, "service": "Follow-up"}
    ).status_code == 201
    app.config.update(
        SMTP_HOST="smtp.example.com",
        SMTP_PORT=587,
        SMTP_FROM="reminders@example.com",
        SMTP_USERNAME=None,
        SMTP_PASSWORD=None,
        SMTP_USE_TLS=True,
    )
    sent_messages = []

    class FakeSMTP:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def starttls(self):
            pass

        def send_message(self, message):
            sent_messages.append(message)

    monkeypatch.setattr("app.reminder_worker.smtplib.SMTP", FakeSMTP)

    assert send_due_reminders(app) == 1
    assert sent_messages[0]["To"] == "alice@example.com"
    assert "15 minutes" in sent_messages[0]["Subject"]
    assert send_due_reminders(app) == 0


def test_booking_schedules_email_reminder_exactly_15_minutes_before(
    app, client
):
    register(client, "alice")
    login(client, "alice")
    slot = (datetime.now(timezone.utc) + timedelta(hours=1)).replace(
        microsecond=0
    )
    booking = client.post(
        "/appointments",
        json={"slot": slot.isoformat(), "service": "Consultation"},
    )

    assert booking.status_code == 201
    with closing(
        connect_database(app.config["DATABASE"], app.config["DATABASE_ENCRYPTION_KEY"])
    ) as connection:
        reminder = connection.execute(
            "SELECT due_at FROM appointment_reminders WHERE appointment_id = ?",
            (booking.json["id"],),
        ).fetchone()
    assert reminder[0] == (slot - timedelta(minutes=15)).isoformat()


def test_manual_booking_conflict_includes_nearby_suggestions(client):
    requested = (datetime.now(timezone.utc) + timedelta(days=3)).replace(
        minute=0, second=0, microsecond=0
    ).isoformat(timespec="minutes")
    register(client, "alice")
    login(client, "alice")
    assert client.post(
        "/appointments", json={"slot": requested, "service": "Consultation"}
    ).status_code == 201

    response = client.post(
        "/appointments", json={"slot": requested, "service": "Consultation"}
    )

    assert response.status_code == 409
    assert response.json["suggestions"]
    assert requested not in response.json["suggestions"]
