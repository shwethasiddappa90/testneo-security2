"""
TestNeo Security Track — Database Configuration
SQLAlchemy engine + session factory (SQLite dev, PostgreSQL-ready)
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from dotenv import load_dotenv

load_dotenv()

# Swap DATABASE_URL env var to use PostgreSQL in production
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./testneo_security.db")

# SQLite needs check_same_thread=False; ignored by PostgreSQL
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    echo=False,  # Set True for SQL query logging
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    """FastAPI dependency: yields a database session and closes it after use."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all tables defined in models. Called at app startup."""
    # Import all model modules so Base picks up metadata
    from backend.models import user, scan, pii_finding, secret_finding  # noqa: F401
    from backend.models import openapi_finding, llm_event, security_event  # noqa: F401
    Base.metadata.create_all(bind=engine)
