from copy import deepcopy
from itertools import islice
import os
from pathlib import Path

from sqlalchemy import Column, JSON, String, create_engine, func, select
from sqlalchemy.orm import Session, declarative_base

ROOT = Path(__file__).resolve().parents[2]
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{(ROOT / 'cyberguard.sqlite3').as_posix()}")
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
Base = declarative_base()


class Assessment(Base):
    __tablename__ = "assessments"
    id = Column(String(36), primary_key=True)
    created = Column(String(40), nullable=False, index=True)
    data = Column(JSON, nullable=False)


def initialize():
    Base.metadata.create_all(engine)
    for item in list_jobs():
        if item["status"] in {"Running", "Paused"}:
            item.update(status="Stopped", stage="Interrupted by server restart")
            save(item)


def save(item):
    with Session(engine) as session:
        session.merge(Assessment(id=item["id"], created=item["created"], data=item))
        session.commit()


def get(job_id):
    with Session(engine) as session:
        item = session.get(Assessment, job_id)
        return item.data if item else None


def mutate(job_id, operation):
    # Serialize a read-modify-write without changing the existing assessment schema.
    with Session(engine) as session:
        if engine.dialect.name == "sqlite":
            session.connection().exec_driver_sql("BEGIN IMMEDIATE")
        entry = session.scalar(select(Assessment).where(Assessment.id == job_id).with_for_update())
        if entry is None:
            return None
        item = deepcopy(entry.data)
        operation(item)
        if item != entry.data:
            entry.data = item
        session.commit()
        return item


def list_jobs(limit=None, offset=0):
    with Session(engine) as session:
        query = select(Assessment.data).order_by(Assessment.created.desc(), Assessment.id.desc())
        if limit is not None:
            query = query.limit(limit)
        if offset:
            query = query.offset(offset)
        return list(session.scalars(query))


def comparable_jobs(item, matches, limit):
    with Session(engine) as session:
        query = select(Assessment.data).where(*(Assessment.data[key].as_string() == item[key]
                                                for key in ("project", "profile", "target", "status")))
        collected = func.coalesce(Assessment.data["collection_time"].as_string(), Assessment.created)
        query = query.order_by(collected.desc(), Assessment.created.desc(), Assessment.id.desc()).execution_options(yield_per=32)
        return list(islice(filter(matches, session.scalars(query)), limit))


def delete(job_id):
    with Session(engine) as session:
        item = session.get(Assessment, job_id)
        if item:
            session.delete(item)
            session.commit()
        return item is not None

