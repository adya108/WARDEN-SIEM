"""SQLAlchemy database engine and session management (SQLite + PostgreSQL-ready)."""

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import get_settings

settings = get_settings()

is_sqlite = settings.DATABASE_URL.startswith("sqlite")

engine_kwargs = {}
if is_sqlite:
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    engine_kwargs["pool_pre_ping"] = True
    engine_kwargs["pool_size"] = 10
    engine_kwargs["max_overflow"] = 20

engine = create_engine(settings.DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def ensure_schema_columns(target_engine=engine) -> None:
    """Safely add newly introduced columns when upgrading an existing SQLite/PostgreSQL DB."""
    inspector = inspect(target_engine)
    dialect_is_sqlite = target_engine.dialect.name == "sqlite"
    dt_type = "DATETIME" if dialect_is_sqlite else "TIMESTAMP WITH TIME ZONE"
    bool_false = "0" if dialect_is_sqlite else "FALSE"

    migrations = {
        "security_events": {
            "event_hash": "VARCHAR(64)",
        },
        "alerts": {
            "confidence_score": "INTEGER NOT NULL DEFAULT 75",
            "correlation_group_id": "VARCHAR(64)",
            "acknowledged_at": dt_type,
            "resolved_at": dt_type,
            "false_positive_reason": "TEXT",
        },
        "incidents": {
            "acknowledged_at": dt_type,
        },
        "detection_rules": {
            "condition_keyword": "VARCHAR(255)",
            "is_custom": f"BOOLEAN NOT NULL DEFAULT {bool_false}",
            "version": "INTEGER NOT NULL DEFAULT 1",
            "created_by": "VARCHAR(64) NOT NULL DEFAULT 'system'",
            "updated_by": "VARCHAR(64) NOT NULL DEFAULT 'system'",
            "created_at": dt_type,
        },
    }
    with target_engine.begin() as conn:
        for table_name, cols in migrations.items():
            if not inspector.has_table(table_name):
                continue
            existing = {c["name"] for c in inspector.get_columns(table_name)}
            for col_name, col_def in cols.items():
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"))


def get_db():
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
