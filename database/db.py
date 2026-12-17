"""SQLAlchemy database instance and initialization helpers."""

from pathlib import Path
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event
from sqlalchemy.engine import Engine

db = SQLAlchemy()


@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, _connection_record):
    """Enforce foreign-key constraints in SQLite."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def init_db(app):
    """Ensure storage directories exist and create all database tables."""
    for folder_key in (
        "INSTANCE_DIR",
        "ORIGINAL_EVIDENCE_DIR",
        "ANALYSIS_COPIES_DIR",
        "REPORTS_DIR",
        "DATASETS_DIR",
        "SAVED_MODELS_DIR",
    ):
        folder = app.config.get(folder_key)
        if folder:
            Path(folder).mkdir(parents=True, exist_ok=True)

    # Import models so SQLAlchemy metadata is populated before create_all()
    import database.models  # noqa: F401

    with app.app_context():
        db.create_all()
