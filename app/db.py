"""Database engine, session helpers and tiny key/value metadata store."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Generator, Optional

from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings


class Base(DeclarativeBase):
    pass


_engine: Optional[Engine] = None
_engine_url: Optional[str] = None
_SessionFactory: Optional[sessionmaker] = None


def _build_engine(url: str) -> Engine:
    kwargs = {"pool_pre_ping": True, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" not in url:
            settings.data_dir.mkdir(parents=True, exist_ok=True)
    else:
        kwargs["pool_size"] = 5
        kwargs["max_overflow"] = 10
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record):  # pragma: no cover - trivial
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


def get_engine() -> Engine:
    global _engine, _engine_url, _SessionFactory
    if _engine is None or _engine_url != settings.database_url:
        _engine = _build_engine(settings.database_url)
        _engine_url = settings.database_url
        _SessionFactory = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
    return _engine


def get_session_factory() -> sessionmaker:
    get_engine()
    assert _SessionFactory is not None
    return _SessionFactory


def reset_engine() -> None:
    """Used by tests to swap databases."""
    global _engine, _engine_url, _SessionFactory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _engine_url = None
    _SessionFactory = None


@contextmanager
def session_scope() -> Generator[Session, None, None]:
    session = get_session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db() -> None:
    from . import models  # noqa: F401  (register mappers)

    engine = get_engine()
    Base.metadata.create_all(engine)
    if engine.dialect.name == "sqlite":
        with engine.begin() as conn:
            conn.exec_driver_sql("PRAGMA journal_mode=WAL")
            conn.exec_driver_sql("PRAGMA busy_timeout=5000")


def init_db_retry(attempts: int = 30, delay: float = 1.0) -> None:
    """Both containers boot together; tolerate a concurrent create_all race."""
    import time

    from sqlalchemy.exc import SQLAlchemyError

    last_error: Optional[Exception] = None
    for attempt in range(1, attempts + 1):
        try:
            init_db()
            return
        except SQLAlchemyError as exc:  # pragma: no cover - boot timing path
            last_error = exc
            time.sleep(delay)
    raise RuntimeError("database tidak siap setelah %d percobaan" % attempts) from last_error


def get_meta(session: Session, key: str) -> Optional[str]:
    from .models import AppMeta

    value = session.scalar(select(AppMeta.value).where(AppMeta.key == key))
    return value


def set_meta(session: Session, key: str, value: str) -> None:
    from .models import AppMeta

    row = session.get(AppMeta, key)
    if row is None:
        session.add(AppMeta(key=key, value=value))
    else:
        row.value = value
