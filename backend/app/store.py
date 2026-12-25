from copy import deepcopy
from itertools import islice
import os
from pathlib import Path

from . import verification

from sqlalchemy import Column, JSON, LargeBinary, String, create_engine, func, select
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


class PreparedPDF(Base):
    __tablename__ = "prepared_assessment_pdfs"
    id = Column(String(36), primary_key=True)
    content = Column(LargeBinary, nullable=False)


def initialize():
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        if engine.dialect.name == "sqlite":
            session.connection().exec_driver_sql("BEGIN IMMEDIATE")
        query = select(Assessment).where(Assessment.data["status"].as_string().in_(("Running", "Paused")))
        for entry in session.scalars(query.with_for_update()):
            item = dict(entry.data)
            item.update(status="Stopped", stage="Interrupted by server restart")
            verification.finish_interrupted(item)
            if "verification" in item:
                item["verification"] = verification.snapshot(item)
            entry.data = item
        session.commit()


def save(item, *, pdf=None):
    if "verification" in item:
        item["verification"] = verification.snapshot(item)
    with Session(engine) as session:
        session.merge(Assessment(id=item["id"], created=item["created"], data=item))
        if pdf is not None:
            session.merge(PreparedPDF(id=item["id"], content=pdf))
        session.commit()


def prepared_pdf(job_id):
    with Session(engine) as session:
        row = session.get(PreparedPDF, job_id)
        return row.content if row else None


def latest_zap_sync(project):
    with Session(engine) as session:
        data = Assessment.data
        query = select(data["zap_sync"]).where(
            (data["profile"].as_string() == "zap-passive") | (data["zap_sync"]["state"].as_string() == "analyzed"),
            data["project"].as_string() == project,
            data["zap_sync"]["synced"].as_string().is_not(None),
        ).order_by(data["zap_sync"]["synced"].as_string().desc()).limit(1)
        return session.scalar(query)


def previous_evidence(item, limit=5):
    with Session(engine) as session:
        data = Assessment.data
        query = select(data).where(
            Assessment.id != item["id"], Assessment.created < item["created"],
            data["target"].as_string() == item["target"], data["project"].as_string() == item["project"],
            data["status"].as_string() == "Complete",
            data["profile"].as_string().in_(("quick", "comprehensive", "private", "zap-passive")),
        ).order_by(Assessment.created.desc()).limit(limit)
        return list(session.scalars(query))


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


def history_summary(limit=None, offset=0):
    fields = ("target", "project", "created", "profile", "status")
    data = Assessment.data
    # JSON array length is supported by both SQLite JSON1 and PostgreSQL's JSON type.
    query = select(Assessment.id, *(data[key].as_string().label(key) for key in fields),
                   data["requests"].as_integer().label("requests"),
                   func.coalesce(func.json_array_length(data["findings"]), 0).label("count"))
    query = query.order_by(Assessment.created.desc(), Assessment.id.desc()).offset(offset)
    if limit is not None:
        query = query.limit(limit)
    with Session(engine) as session:
        return [dict(row) for row in session.execute(query).mappings()]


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
            pdf = session.get(PreparedPDF, job_id)
            if pdf:
                session.delete(pdf)
            session.delete(item)
            session.commit()
        return item is not None
