import os

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import declarative_base, sessionmaker

DB_PATH = os.environ.get("DATABASE_URL", "sqlite:///./live_guard.db")
if DB_PATH.startswith("sqlite"):
    engine = create_engine(DB_PATH, connect_args={"check_same_thread": False, "timeout": 15.0})

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, connection_record):  # noqa: ARG001
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA temp_store=MEMORY")
            cursor.execute("PRAGMA cache_size=-16000")
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()
else:
    engine = create_engine(DB_PATH)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    from app.database import models  # noqa

    Base.metadata.create_all(bind=engine)
    if DB_PATH.startswith("sqlite"):
        with engine.begin() as conn:
            cols = {
                row[1] for row in conn.execute(text("PRAGMA table_info(task_contracts)")).fetchall()
            }
            if "permitted_data_categories" not in cols:
                conn.execute(
                    text(
                        "ALTER TABLE task_contracts ADD COLUMN permitted_data_categories "
                        'TEXT DEFAULT \'["ORDER_STATUS","ORDER_SUMMARY","CUSTOMER_IDENTITY"]\''
                    )
                )
            for idx_sql in (
                "CREATE INDEX IF NOT EXISTS ix_tool_requests_session_ts "
                "ON tool_requests (session_id, timestamp DESC)",
                "CREATE INDEX IF NOT EXISTS ix_tool_requests_task_ts "
                "ON tool_requests (task_id, timestamp DESC)",
                "CREATE INDEX IF NOT EXISTS ix_conv_session_ts "
                "ON conversation_messages (session_id, created_at ASC)",
                "CREATE INDEX IF NOT EXISTS ix_sip_action_ts "
                "ON sip_evidence (action_id, timestamp DESC)",
                "CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_logs (timestamp DESC)",
                "CREATE INDEX IF NOT EXISTS ix_restrictions_task_active "
                "ON persistent_restrictions (task_id, active)",
            ):
                conn.execute(text(idx_sql))
