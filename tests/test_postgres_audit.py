import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.services import audit

TEST_DB_URL = os.getenv("TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(
    not TEST_DB_URL,
    reason="TEST_DATABASE_URL not set; skipping live PostgreSQL audit tests",
)


def _pg_session_factory():
    assert TEST_DB_URL is not None
    engine = create_engine(TEST_DB_URL, pool_pre_ping=True)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


def test_postgres_audit_log_blocks_update_delete_truncate():
    SessionLocal = _pg_session_factory()
    db = SessionLocal()
    try:
        audit.record(db, actor_id=None, action="pg_test", outcome="success")
        db.commit()

        for stmt in (
            "UPDATE audit_log SET action = 'hacked'",
            "DELETE FROM audit_log",
            "TRUNCATE TABLE audit_log",
        ):
            with pytest.raises(Exception):
                db.execute(text(stmt))
                db.commit()
            db.rollback()
    finally:
        db.close()


def test_postgres_parallel_audit_inserts_keep_chain_valid():
    SessionLocal = _pg_session_factory()

    def worker(i: int) -> None:
        db = SessionLocal()
        try:
            audit.record(db, actor_id=None, action=f"parallel_{i}", outcome="success")
            db.commit()
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(16)))

    db = SessionLocal()
    try:
        is_valid, total, broken_id = audit.verify_chain(db)
        assert is_valid is True, f"Chain broken at id={broken_id} (total={total})"
        assert total >= 16
        assert broken_id is None
    finally:
        db.close()
