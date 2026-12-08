import smtplib
import time
from contextlib import closing
from datetime import datetime, timezone
from email.message import EmailMessage

import sqlcipher3.dbapi2 as sqlite3

from app.database import connect_database
from app.main import app


def validate_smtp_config(application):
    required = ("SMTP_HOST", "SMTP_FROM")
    missing = [key for key in required if not application.config.get(key)]
    if missing:
        raise RuntimeError(
            "Configure SMTP_HOST and SMTP_FROM before starting the reminder worker."
        )
    if bool(application.config.get("SMTP_USERNAME")) != bool(
        application.config.get("SMTP_PASSWORD")
    ):
        raise RuntimeError("Configure both SMTP_USERNAME and SMTP_PASSWORD, or neither.")


def _appointment_time(value):
    appointment_time = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if appointment_time.tzinfo is None:
        appointment_time = appointment_time.replace(tzinfo=timezone.utc)
    return appointment_time.astimezone(timezone.utc)


def send_due_reminders(application):
    validate_smtp_config(application)
    now = datetime.now(timezone.utc)
    database = application.config["DATABASE"]
    with closing(
        connect_database(database, application.config["DATABASE_ENCRYPTION_KEY"])
    ) as connection:
        connection.row_factory = sqlite3.Row
        due_reminders = connection.execute(
            """
            SELECT appointment_reminders.appointment_id,
                   appointment_reminders.due_at,
                   appointments.slot,
                   appointments.service,
                   users.email
            FROM appointment_reminders
            JOIN appointments ON appointments.id =
                appointment_reminders.appointment_id
            JOIN users ON users.id = appointments.user_id
            WHERE appointment_reminders.sent_at IS NULL
              AND appointment_reminders.due_at <= ?
              AND users.email IS NOT NULL
              AND TRIM(users.email) != ''
            ORDER BY appointment_reminders.due_at
            """,
            (now.isoformat(),),
        ).fetchall()

    sent_count = 0
    for reminder in due_reminders:
        appointment_time = _appointment_time(reminder["slot"])
        if appointment_time <= now:
            with closing(
                connect_database(database, application.config["DATABASE_ENCRYPTION_KEY"])
            ) as connection:
                connection.execute(
                    "DELETE FROM appointment_reminders WHERE appointment_id = ?",
                    (reminder["appointment_id"],),
                )
                connection.commit()
            continue

        message = EmailMessage()
        message["Subject"] = "Your SecureBook appointment is in 15 minutes"
        message["From"] = application.config["SMTP_FROM"]
        message["To"] = reminder["email"]
        message.set_content(
            "This is a reminder that your "
            f"{reminder['service']} appointment is scheduled for "
            f"{appointment_time.strftime('%A, %B %d at %I:%M %p UTC')}."
        )

        try:
            with smtplib.SMTP(
                application.config["SMTP_HOST"],
                application.config["SMTP_PORT"],
                timeout=20,
            ) as mail_server:
                if application.config["SMTP_USE_TLS"]:
                    mail_server.starttls()
                username = application.config.get("SMTP_USERNAME")
                if username:
                    mail_server.login(username, application.config["SMTP_PASSWORD"])
                mail_server.send_message(message)
        except (OSError, smtplib.SMTPException):
            application.logger.exception(
                "Could not send appointment reminder for appointment %s",
                reminder["appointment_id"],
            )
            continue

        with closing(
            connect_database(database, application.config["DATABASE_ENCRYPTION_KEY"])
        ) as connection:
            connection.execute(
                """
                UPDATE appointment_reminders
                SET sent_at = ?
                WHERE appointment_id = ? AND sent_at IS NULL
                """,
                (datetime.now(timezone.utc).isoformat(), reminder["appointment_id"]),
            )
            connection.commit()
        sent_count += 1

    return sent_count


def main():
    validate_smtp_config(app)
    app.logger.info("SecureBook email reminder worker is running.")
    while True:
        send_due_reminders(app)
        time.sleep(30)


if __name__ == "__main__":
    main()
