from pathlib import Path
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
try:
    from .config import PROJECT_ROOT, get_settings
except ImportError:  # Supports running this module directly from app/.
    from config import PROJECT_ROOT, get_settings

settings = get_settings()


def _resolve_database_url(url: str) -> str:
    """Anchor a relative SQLite path to the project root.

    ``sqlite:///./data/onboarding.db`` resolves against the process working
    directory, so starting the server from ``app/`` opened a second database
    that had none of the Part C/D tables. Anchoring to the project root keeps
    one database no matter where the process is launched from.
    """
    prefix = "sqlite:///"
    if not url.startswith(prefix):
        return url
    path_part = url[len(prefix):]
    if path_part.startswith("/") or Path(path_part).is_absolute():
        return url
    absolute = (PROJECT_ROOT / path_part).resolve()
    absolute.parent.mkdir(parents=True, exist_ok=True)
    return f"{prefix}{absolute}"


DATABASE_URL = _resolve_database_url(settings.database_url)
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def ensure_part_c_schema() -> None:
    """Add the Part C columns to databases created by earlier builds."""
    if not DATABASE_URL.startswith("sqlite:///"):
        return
    columns = {column["name"] for column in inspect(engine).get_columns("repository_analyses")}
    if not columns:
        return
    statements = []
    if "analysis_source" not in columns:
        statements.append("ALTER TABLE repository_analyses ADD COLUMN analysis_source VARCHAR(32) DEFAULT 'rule_engine'")
    # Part D plans against this inventory, so older analyses need the column.
    if "inventory" not in columns:
        statements.append("ALTER TABLE repository_analyses ADD COLUMN inventory JSON")
    if statements:
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))


def ensure_part_d_schema() -> None:
    """Create the Part D deployment plan table on databases created by earlier builds."""
    try:
        from .models import DeploymentPlanRecord
    except ImportError:  # Supports running this module directly from app/.
        from models import DeploymentPlanRecord
    Base.metadata.create_all(bind=engine, tables=[DeploymentPlanRecord.__table__])
    if not DATABASE_URL.startswith("sqlite:///"):
        return
    # The selected deployment strategy is optional, so older jobs keep NULL and
    # continue to use automatic detection.
    columns = {column["name"] for column in inspect(engine).get_columns("deployment_jobs")}
    if columns and "strategy" not in columns:
        with engine.begin() as connection:
            connection.execute(text("ALTER TABLE deployment_jobs ADD COLUMN strategy VARCHAR(32)"))


def ensure_part_e_schema() -> None:
    """Create the Part E execution tables on databases created by earlier builds."""
    try:
        from .models import DeploymentEvent, DeploymentRun
    except ImportError:  # Supports running this module directly from app/.
        from models import DeploymentEvent, DeploymentRun
    Base.metadata.create_all(
        bind=engine, tables=[DeploymentRun.__table__, DeploymentEvent.__table__]
    )
    if not DATABASE_URL.startswith("sqlite:///"):
        return
    # The environment stage records its schema and secret references per run, so
    # runs created before that stage existed need the column.
    columns = {column["name"] for column in inspect(engine).get_columns("deployment_runs")}
    if columns and "environment" not in columns:
        with engine.begin() as connection:
            connection.execute(text("ALTER TABLE deployment_runs ADD COLUMN environment JSON"))


def ensure_environment_schema() -> None:
    """Create the approved environment value table.

    Values in this table are encrypted with the platform vault before they are
    written, and are only ever decrypted to generate the runtime environment file
    on a target server.
    """
    try:
        from .models import EnvironmentValue
    except ImportError:  # Supports running this module directly from app/.
        from models import EnvironmentValue
    Base.metadata.create_all(bind=engine, tables=[EnvironmentValue.__table__])


def ensure_server_schema() -> None:
    """Add the server connection-tracking columns to databases created by earlier builds."""
    if not DATABASE_URL.startswith("sqlite:///"):
        return
    columns = {column["name"] for column in inspect(engine).get_columns("servers")}
    if not columns:
        return
    additions = {
        "declared_provider": "VARCHAR(32)",
        "resolved_provider": "VARCHAR(32)",
        "provider_status": "VARCHAR(32)",
        "token_used_at": "DATETIME",
        "agent_token_digest": "VARCHAR(64)",
        "last_seen_at": "DATETIME",
        "host_key_fingerprint": "VARCHAR(128)",
    }
    statements = [f"ALTER TABLE servers ADD COLUMN {name} {ddl}" for name, ddl in additions.items() if name not in columns]
    if statements:
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))


def ensure_doctor_schema() -> None:
    """Add Part 1 doctor status columns to databases created by older builds."""
    if not DATABASE_URL.startswith("sqlite:///"):
        return
    columns = {column["name"] for column in inspect(engine).get_columns("deployment_jobs")}
    if not columns:
        return
    additions = {
        "doctor_status": "VARCHAR(32)", "doctor_detail": "TEXT", "doctor_updated_at": "DATETIME",
        "doctor_report": "JSON", "doctor_outcome": "VARCHAR(32)",
    }
    statements = [f"ALTER TABLE deployment_jobs ADD COLUMN {name} {ddl}" for name, ddl in additions.items() if name not in columns]
    if statements:
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
