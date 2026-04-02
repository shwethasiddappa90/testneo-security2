"""
TestNeo Security Track — FastAPI Application Entry Point

Run with:
    uvicorn backend.main:app --reload --port 8000
    or from project root:
    uvicorn main:app --reload --port 8000
"""

import logging
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from backend.database import init_db
from backend.api import auth, pii, secrets, openapi, llm, events

# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("testneo")

# ---------------------------------------------------------------------------
# App initialization
# ---------------------------------------------------------------------------

app = FastAPI(
    title="TestNeo Security Track API",
    description=(
        "Unified security middleware layer for the TestNeo AI-powered testing platform. "
        "Provides PII detection, secret scanning, OpenAPI security analysis, "
        "LLM guard, and security observability."
    ),
    version="1.0.0",
    contact={"name": "TestNeo Security Team"},
    license_info={"name": "MIT"},
    docs_url="/docs",
    redoc_url="/redoc",
)

# ---------------------------------------------------------------------------
# CORS — allow the Next.js frontend on localhost:3000
# ---------------------------------------------------------------------------

ALLOWED_ORIGINS = os.getenv(
    "ALLOWED_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000"
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Routers
# ---------------------------------------------------------------------------

app.include_router(auth.router)
app.include_router(pii.router)
app.include_router(secrets.router)
app.include_router(openapi.router)
app.include_router(llm.router)
app.include_router(events.router)

# ---------------------------------------------------------------------------
# Startup / Shutdown
# ---------------------------------------------------------------------------

@app.on_event("startup")
def on_startup():
    logger.info("TestNeo Security Track starting up...")
    init_db()
    logger.info("Database initialized.")
    # Ensure observability directory exists
    os.makedirs("observability", exist_ok=True)


@app.on_event("shutdown")
def on_shutdown():
    logger.info("TestNeo Security Track shutting down.")


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/health", tags=["System"])
def health_check():
    return {
        "status": "ok",
        "service": "testneo-security-track",
        "version": "1.0.0",
    }


@app.get("/", tags=["System"])
def root():
    return {
        "message": "TestNeo Security Track API",
        "docs": "/docs",
        "health": "/health",
    }
