import os
import sqlite3
import time
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE=os.environ.get(
            "DATABASE", str(Path(app.root_path).parent / "securebook.db")
        ),
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("Set the SECRET_KEY environment variable before starting the app.")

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

    @app.get("/health")
    def health():
        return jsonify(status="ok"), 200

    @app.get("/")
    def index():
        return render_template("index.html")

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

        try:
            cursor = get_db().execute(
                "INSERT INTO appointments (user_id, slot, service) VALUES (?, ?, ?)",
                (g.user["id"], slot.strip(), service.strip()),
            )
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            return jsonify(error="That slot is already booked"), 409
        return jsonify(
            id=cursor.lastrowid, slot=slot.strip(), service=service.strip()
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
