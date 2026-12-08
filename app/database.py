import re
import sqlite3 as plaintext_sqlite3
from contextlib import closing
from pathlib import Path

import sqlcipher3.dbapi2 as sqlcipher3


DATABASE_KEY_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
SQLITE_HEADER = b"SQLite format 3\x00"


def validate_database_key(value):
    if not isinstance(value, str) or not DATABASE_KEY_PATTERN.fullmatch(value):
        raise RuntimeError(
            "Set DATABASE_ENCRYPTION_KEY to a 64-character hexadecimal key."
        )
    return value.lower()


def connect_database(path, key):
    encryption_key = validate_database_key(key)
    connection = sqlcipher3.connect(path)
    connection.execute(f"PRAGMA key = \"x'{encryption_key}'\"")
    connection.execute("PRAGMA cipher_compatibility = 4")
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _encrypt_plaintext_database(path, key):
    temporary_path = path.with_name(f"{path.name}.encrypted.tmp")
    if temporary_path.exists():
        raise RuntimeError(
            f"Remove or inspect the unfinished migration file: {temporary_path}"
        )

    source = plaintext_sqlite3.connect(str(path))
    destination = connect_database(str(temporary_path), key)
    migration_error = None
    try:
        destination.executescript("\n".join(source.iterdump()))
        destination.commit()
    except (plaintext_sqlite3.Error, sqlcipher3.Error, OSError) as error:
        migration_error = error
    finally:
        source.close()
        destination.close()
    if migration_error is not None:
        temporary_path.unlink(missing_ok=True)
        raise RuntimeError(
            "Could not encrypt the existing database; the original was not replaced."
        ) from migration_error

    try:
        with closing(connect_database(str(temporary_path), key)) as verification:
            verification.execute("SELECT count(*) FROM sqlite_master").fetchone()
        temporary_path.replace(path)
    except sqlcipher3.DatabaseError as error:
        temporary_path.unlink(missing_ok=True)
        raise RuntimeError(
            "Database encryption verification failed; the original was not replaced."
        ) from error


def prepare_database(path, key):
    database_path = Path(path)
    validate_database_key(key)
    if not database_path.exists() or database_path.stat().st_size == 0:
        return

    with database_path.open("rb") as database_file:
        header = database_file.read(len(SQLITE_HEADER))

    if header == SQLITE_HEADER:
        _encrypt_plaintext_database(database_path, key)
        return

    try:
        with closing(connect_database(str(database_path), key)) as connection:
            connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlcipher3.DatabaseError as error:
        raise RuntimeError(
            "Could not unlock the encrypted database. Verify "
            "DATABASE_ENCRYPTION_KEY; the database file was not changed."
        ) from error
