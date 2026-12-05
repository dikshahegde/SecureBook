import os
import json
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, request, session
from dotenv import load_dotenv
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv(Path(__file__).resolve().parent.parent / ".env")


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE=os.environ.get(
            "DATABASE", str(Path(app.root_path).parent / "securebook.db")
        ),
        SESSION_COOKIE_SECURE=os.environ.get(
            "SESSION_COOKIE_SECURE", "true"
        ).lower() in {"1", "true", "yes", "on"},
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        FRONTEND_ORIGIN=os.environ.get(
            "FRONTEND_ORIGIN", "http://127.0.0.1:5500"
        ),
        AI_API_KEY=os.environ.get("AI_API_KEY"),
        GEMINI_API_BASE_URL=os.environ.get(
            "GEMINI_API_BASE_URL",
            "https://generativelanguage.googleapis.com/v1beta/models",
        ),
        AI_MODEL=os.environ.get("AI_MODEL", "gemini-4-hydrogen"),
    )
    if test_config:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("Set the SECRET_KEY environment variable before starting the app.")

    @app.after_request
    def add_frontend_cors_headers(response):
        origin = request.headers.get("Origin")
        if origin == app.config["FRONTEND_ORIGIN"]:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type"
            response.headers["Access-Control-Allow-Methods"] = (
                "GET, POST, DELETE, OPTIONS"
            )
            response.vary.add("Origin")
        return response

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    def init_db():
        database = Path(app.config["DATABASE"])
        database.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(database) as db:
            db.execute("PRAGMA foreign_keys = ON")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'customer'
                        CHECK (role IN ('customer', 'admin'))
                );
                CREATE TABLE IF NOT EXISTS appointments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    slot TEXT NOT NULL UNIQUE,
                    service TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS login_attempts (
                    ip_address TEXT PRIMARY KEY,
                    attempts INTEGER NOT NULL,
                    window_started_at INTEGER NOT NULL
                );
                """
            )

    @app.teardown_appcontext
    def close_db(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def login_required(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            user_id = session.get("user_id")
            if user_id is None:
                return jsonify(error="Authentication required"), 401
            user = get_db().execute(
                "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if user is None:
                session.clear()
                return jsonify(error="Authentication required"), 401
            g.user = user
            return view(*args, **kwargs)

        return wrapped_view

    def admin_required(view):
        @wraps(view)
        @login_required
        def wrapped_view(*args, **kwargs):
            if g.user["role"] != "admin":
                return jsonify(error="Admin access required"), 403
            return view(*args, **kwargs)

        return wrapped_view

    def parse_slot(slot):
        try:
            parsed = datetime.fromisoformat(slot.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    def slot_is_available(db, slot):
        requested = parse_slot(slot)
        for row in db.execute("SELECT slot FROM appointments").fetchall():
            existing = parse_slot(row["slot"])
            if row["slot"] == slot or (
                requested is not None and existing is not None and requested == existing
            ):
                return False
        return True

    def suggest_slots(db, preferred_slot, limit=3):
        preferred = parse_slot(preferred_slot)
        if preferred is None:
            return []
        suggestions = []
        for offset in range(1, 13):
            for direction in (-1, 1):
                candidate = preferred + timedelta(minutes=30 * offset * direction)
                if candidate <= datetime.now(timezone.utc):
                    continue
                slot = candidate.isoformat(timespec="minutes")
                if slot_is_available(db, slot):
                    suggestions.append(slot)
                    if len(suggestions) == limit:
                        return suggestions
        return suggestions

    def ask_ai(conversation, timezone_name):
        api_key = app.config.get("AI_API_KEY")
        if not api_key:
            raise RuntimeError("AI_API_KEY is not configured")
        transcript = "\n".join(
            f"{message['role']}: {message['content']}" for message in conversation
        )
        prompt = (
            "Extract the user's request for an appointment app from the full "
            "conversation. Return only a JSON object with keys intent ('book', "
            "'search', or 'clarify'), service (string or null), date (YYYY-MM-DD "
            "or null), time (24-hour HH:MM or null), and time_filter ('next', "
            "'upcoming', 'past', or 'all'). Use details from earlier user messages "
            "when the user answers a follow-up. Resolve relative dates using the "
            "current UTC time and the user's IANA timezone. If the user gives a "
            "time window, map morning to 10:00, afternoon to 14:00, and evening "
            "to 18:00 on the requested date. If the user says any time or whenever "
            "without a time window, leave time null so the assistant can ask. "
            "Never invent missing service, date, or time details. Never claim a "
            "booking was made; the user must confirm it. Current UTC time: "
            f"{datetime.now(timezone.utc).isoformat()}. User timezone: "
            f"{timezone_name}. Conversation:\n{transcript}"
        )
        body = json.dumps(
            {
                "systemInstruction": {
                    "parts": [
                        {
                            "text": "Extract appointment intent. Output valid JSON only."
                        }
                    ]
                },
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"responseMimeType": "application/json"},
            }
        ).encode("utf-8")
        request_object = urllib.request.Request(
            (
                f"{app.config['GEMINI_API_BASE_URL'].rstrip('/')}/"
                f"{urllib.parse.quote(app.config['AI_MODEL'], safe='')}:generateContent"
            ),
            data=body,
            headers={
                "x-goog-api-key": api_key,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(request_object, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
        content = payload["candidates"][0]["content"]["parts"][0]["text"]
        result = json.loads(content)
        if not isinstance(result, dict):
            raise ValueError("AI response must be a JSON object")
        return result

    def appointment_summary(appointment):
        parsed = parse_slot(appointment["slot"])
        if parsed is None:
            when = appointment["slot"]
        else:
            when = parsed.strftime("%A, %b %d at %I:%M %p UTC").replace(" 0", " ")
        return f"{appointment['service']} — {when}"

    @app.get("/health")
    def health():
        return jsonify(status="ok"), 200

    @app.get("/")
    def index():
        return jsonify(service="SecureBook API", status="ok"), 200

    @app.post("/register")
    def register():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="A JSON object is required"), 400
        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str) or len(username.strip()) < 3:
            return jsonify(error="Username must be at least 3 characters"), 400
        if not isinstance(password, str) or len(password) < 8:
            return jsonify(error="Password must be at least 8 characters"), 400

        try:
            cursor = get_db().execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username.strip(), generate_password_hash(password)),
            )
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            return jsonify(error="Username is already registered"), 409
        return jsonify(id=cursor.lastrowid, username=username.strip()), 201

    @app.post("/login")
    def login():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="A JSON object is required"), 400
        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify(error="Username and password are required"), 400

        now = int(time.time())
        window_seconds = 15 * 60
        ip_address = request.remote_addr or "unknown"
        db = get_db()
        db.execute(
            "DELETE FROM login_attempts WHERE window_started_at <= ?",
            (now - window_seconds,),
        )
        attempt = db.execute(
            "SELECT attempts FROM login_attempts WHERE ip_address = ?",
            (ip_address,),
        ).fetchone()
        db.commit()
        if attempt is not None and attempt["attempts"] >= 10:
            return jsonify(error="Too many login attempts; try again later"), 429

        user = get_db().execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username.strip(),)
        ).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            if attempt is None:
                db.execute(
                    "INSERT INTO login_attempts (ip_address, attempts, window_started_at) "
                    "VALUES (?, 1, ?)",
                    (ip_address, now),
                )
            else:
                db.execute(
                    "UPDATE login_attempts SET attempts = attempts + 1 WHERE ip_address = ?",
                    (ip_address,),
                )
            db.commit()
            return jsonify(error="Invalid username or password"), 401
        db.execute("DELETE FROM login_attempts WHERE ip_address = ?", (ip_address,))
        db.commit()
        session.clear()
        session["user_id"] = user["id"]
        return jsonify(message="Logged in", username=username.strip()), 200

    @app.post("/logout")
    def logout():
        session.clear()
        return jsonify(message="Logged out"), 200

    @app.get("/me")
    @login_required
    def current_user():
        return jsonify(username=g.user["username"], role=g.user["role"]), 200

    @app.post("/assistant")
    @login_required
    def assistant():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="A JSON object is required"), 400
        conversation = data.get("conversation")
        if conversation is None:
            message = data.get("message")
            if not isinstance(message, str) or not message.strip():
                return jsonify(error="Enter a message for the assistant"), 400
            conversation = [{"role": "user", "content": message}]
        if not isinstance(conversation, list) or not conversation or len(conversation) > 20:
            return jsonify(error="Conversation must contain 1 to 20 messages"), 400
        validated_conversation = []
        for item in conversation:
            if not isinstance(item, dict):
                return jsonify(error="Conversation messages must be objects"), 400
            role = item.get("role")
            content = item.get("content")
            if role not in {"user", "assistant"}:
                return jsonify(error="Conversation roles must be user or assistant"), 400
            if not isinstance(content, str) or not content.strip() or len(content) > 1000:
                return jsonify(error="Messages must contain 1 to 1000 characters"), 400
            validated_conversation.append(
                {"role": role, "content": content.strip()}
            )
        if validated_conversation[-1]["role"] != "user":
            return jsonify(error="The latest conversation message must be from the user"), 400
        timezone_name = data.get("timezone", "UTC")
        if not isinstance(timezone_name, str) or len(timezone_name) > 80:
            return jsonify(error="A valid timezone is required"), 400

        try:
            intent = ask_ai(validated_conversation, timezone_name)
        except RuntimeError as error:
            return jsonify(error=str(error)), 503
        except urllib.error.HTTPError as error:
            try:
                provider_payload = json.loads(error.read().decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                provider_payload = {}
            provider_message = None
            if isinstance(provider_payload, dict):
                provider_error = provider_payload.get("error", provider_payload)
                if isinstance(provider_error, dict):
                    provider_message = provider_error.get("message")
                elif isinstance(provider_error, str):
                    provider_message = provider_error
            elif isinstance(provider_payload, list):
                messages = []
                for item in provider_payload:
                    if isinstance(item, str):
                        messages.append(item)
                    elif isinstance(item, dict):
                        message = item.get("message", item.get("msg"))
                        if isinstance(message, str):
                            messages.append(message)
                provider_message = "; ".join(messages) or None
            if not isinstance(provider_message, str):
                provider_message = None
            app.logger.error(
                "AI provider rejected request (HTTP %s): %s",
                error.code,
                provider_message or "No error details returned",
            )
            return jsonify(
                error="The AI provider rejected the request. Check the backend terminal for details."
            ), 502
        except (
            urllib.error.URLError,
            TimeoutError,
            json.JSONDecodeError,
            KeyError,
            IndexError,
            TypeError,
            ValueError,
        ):
            app.logger.exception("AI assistant request failed")
            return jsonify(error="The AI assistant is temporarily unavailable"), 502

        db = get_db()
        action = intent.get("intent")
        service = intent.get("service")
        if action == "book":
            date_value = intent.get("date")
            time_value = intent.get("time")
            if not isinstance(service, str) or not service.strip():
                return jsonify(
                    intent="book",
                    response="What kind of appointment should I help you book?",
                    needs_follow_up=True,
                ), 200
            try:
                datetime.strptime(date_value, "%Y-%m-%d")
            except (TypeError, ValueError):
                return jsonify(
                    intent="book",
                    response="What day would you like to book it?",
                    needs_follow_up=True,
                ), 200
            try:
                datetime.strptime(time_value, "%H:%M")
            except (TypeError, ValueError):
                return jsonify(
                    intent="book",
                    response="What time or time window works for you? For example, morning, afternoon, or around 3 PM.",
                    needs_follow_up=True,
                ), 200
            return jsonify(
                intent="book",
                response="I have the details. Review your booking and confirm when you're ready.",
                needs_follow_up=False,
                ready_to_confirm=True,
                booking={
                    "service": service.strip(),
                    "date": date_value,
                    "time": time_value,
                },
            ), 200

        if action != "search":
            return jsonify(
                intent="clarify",
                response="Would you like to book an appointment or search your existing appointments?",
            ), 200
        appointments = db.execute(
            """
            SELECT id, slot, service FROM appointments
            WHERE user_id = ? ORDER BY id
            """,
            (g.user["id"],),
        ).fetchall()
        time_filter = intent.get("time_filter", "all")
        now = datetime.now(timezone.utc)
        matching = []
        for appointment in appointments:
            parsed = parse_slot(appointment["slot"])
            service_matches = (
                not isinstance(service, str)
                or not service.strip()
                or service.casefold() in appointment["service"].casefold()
            )
            time_matches = (
                time_filter == "all"
                or parsed is None
                or (time_filter == "upcoming" and parsed >= now)
                or (time_filter == "past" and parsed < now)
                or (time_filter == "next" and parsed >= now)
            )
            if service_matches and time_matches:
                matching.append(appointment)
        if time_filter == "next":
            matching.sort(key=lambda item: parse_slot(item["slot"]) or now)
            matching = matching[:1]
        summaries = [appointment_summary(item) for item in matching]
        if not summaries:
            response_text = "I couldn't find matching appointments in your schedule."
        elif time_filter == "next":
            response_text = f"Your next appointment is {summaries[0]}."
        else:
            response_text = "Here are the matching appointments in your schedule."
        return jsonify(
            intent="search",
            response=response_text,
            appointments=[dict(item) for item in matching],
            summaries=summaries,
        ), 200

    @app.get("/reminders")
    @login_required
    def reminders():
        now = datetime.now(timezone.utc)
        cutoff = now + timedelta(hours=24)
        appointments = get_db().execute(
            """
            SELECT id, slot, service FROM appointments
            WHERE user_id = ? ORDER BY slot
            """,
            (g.user["id"],),
        ).fetchall()
        upcoming = [
            dict(appointment)
            for appointment in appointments
            if (parsed := parse_slot(appointment["slot"])) is not None
            and now <= parsed <= cutoff
        ]
        return jsonify(
            reminders=[
                {
                    **appointment,
                    "summary": appointment_summary(appointment),
                }
                for appointment in upcoming
            ]
        ), 200

    @app.post("/appointments")
    @login_required
    def create_appointment():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="A JSON object is required"), 400
        slot = data.get("slot")
        service = data.get("service")
        if not isinstance(slot, str) or not slot.strip():
            return jsonify(error="A non-empty slot is required"), 400
        if not isinstance(service, str) or not service.strip():
            return jsonify(error="A non-empty service is required"), 400
        slot = slot.strip()
        if not slot_is_available(get_db(), slot):
            return jsonify(
                error="That slot is already booked",
                suggestions=suggest_slots(get_db(), slot),
            ), 409

        try:
            cursor = get_db().execute(
                "INSERT INTO appointments (user_id, slot, service) VALUES (?, ?, ?)",
                (g.user["id"], slot, service.strip()),
            )
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            return jsonify(
                error="That slot is already booked",
                suggestions=suggest_slots(get_db(), slot),
            ), 409
        return jsonify(
            id=cursor.lastrowid, slot=slot, service=service.strip()
        ), 201

    @app.get("/appointments")
    @login_required
    def list_appointments():
        appointments = get_db().execute(
            "SELECT id, slot, service FROM appointments WHERE user_id = ? ORDER BY id",
            (g.user["id"],),
        ).fetchall()
        return jsonify(
            appointments=[dict(appointment) for appointment in appointments]
        ), 200

    @app.delete("/appointments/<int:appointment_id>")
    @login_required
    def delete_appointment(appointment_id):
        cursor = get_db().execute(
            "DELETE FROM appointments WHERE id = ? AND user_id = ?",
            (appointment_id, g.user["id"]),
        )
        get_db().commit()
        if cursor.rowcount == 0:
            return jsonify(error="Appointment not found"), 404
        return jsonify(message="Appointment cancelled"), 200

    @app.get("/admin/appointments")
    @admin_required
    def admin_appointments():
        appointments = get_db().execute(
            """
            SELECT appointments.id, appointments.user_id, users.username,
                   appointments.slot, appointments.service
            FROM appointments
            JOIN users ON users.id = appointments.user_id
            ORDER BY appointments.id
            """
        ).fetchall()
        return jsonify(
            appointments=[dict(appointment) for appointment in appointments]
        ), 200

    init_db()
    return app


app = create_app()
