# TestNeo Security Track — Architecture

## System Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                          TESTNEO PLATFORM                           │
│                                                                     │
│  User Actions:                                                      │
│  • Login     • Paste text     • Upload PDF/code/zip                 │
│  • Upload OpenAPI spec        • Interact with LLM assistant         │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    SECURITY MIDDLEWARE LAYER                        │
│                      (FastAPI Backend)                              │
│                                                                     │
│  ┌────────────────┐  ┌──────────────────┐  ┌──────────────────┐    │
│  │  PII ENGINE    │  │  SECRET SCANNER  │  │  OPENAPI         │    │
│  │                │  │                  │  │  ANALYZER        │    │
│  │ 12 PII regex   │  │ 18 secret rules  │  │                  │    │
│  │ patterns:      │  │ patterns:        │  │ JSON/YAML parser │    │
│  │ • Email        │  │ • OpenAI keys    │  │ OWASP API Top 10 │    │
│  │ • Phone        │  │ • AWS keys       │  │ Security score   │    │
│  │ • Aadhaar      │  │ • GitHub tokens  │  │ 0–100            │    │
│  │ • PAN          │  │ • Stripe keys    │  │                  │    │
│  │ • SSN          │  │ • Private keys   │  └──────────────────┘    │
│  │ • Credit card  │  │ • DB strings     │                          │
│  │ • Passport     │  │ • JWT tokens     │  ┌──────────────────┐    │
│  │ • IP address   │  │ • Passwords      │  │  LLM GUARD       │    │
│  │ • JWT tokens   │  │ • Slack, Twilio  │  │                  │    │
│  │                │  │ • Sendgrid etc.  │  │ Input guard:     │    │
│  │ Masking:       │  │                  │  │ 20+ injection    │    │
│  │ j***@x.com     │  │ sk-****..abc     │  │ patterns         │    │
│  │ SHA-256 hash   │  │ SHA-256 hash     │  │                  │    │
│  │                │  │                  │  │ Output guard:    │    │
│  │ PDF support    │  │ Zip repo scan    │  │ PII + secret     │    │
│  └────────────────┘  └──────────────────┘  │ scan of LLM      │    │
│                                            │ responses        │    │
│                                            └──────────────────┘    │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                       SECURITY EVENT BUS                            │
│                                                                     │
│  Event schema:                                                      │
│  {                                                                  │
│    "event_id": "uuid",                                              │
│    "event_type": "PII_DETECTED | SECRET_LEAK_DETECTED |            │
│                   OPENAPI_SECURITY_ANALYZED | PROMPT_BLOCKED |      │
│                   UNSAFE_LLM_OUTPUT | PII_IN_PROMPT",              │
│    "timestamp": "ISO8601",                                          │
│    "severity": "low | medium | high | critical",                   │
│    "module": "pii_engine | secret_scanner | ... ",                 │
│    "user_id": "...",                                                │
│    "scan_id": "...",                                                │
│    "metadata": {}                                                   │
│  }                                                                  │
│                                                                     │
│  Sinks:                                                             │
│  • SQLite (security_events table)                                   │
│  • JSONL file (observability/security_events.jsonl)                │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  DATABASE LAYER (SQLAlchemy ORM)                    │
│                                                                     │
│  Tables:                                                            │
│  • users           — auth accounts                                  │
│  • scans           — scan run metadata                              │
│  • pii_findings    — PII match records (masked, hashed)             │
│  • secret_findings — Secret leak records (file, line, rule)         │
│  • openapi_findings— API spec issues (path, OWASP ref)              │
│  • llm_events      — LLM guard decisions                            │
│  • security_events — Central event log (all modules emit here)      │
│                                                                     │
│  Dev: SQLite                                                        │
│  Prod: PostgreSQL-ready (swap DATABASE_URL env var)                 │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│               SECURITY DASHBOARD (Next.js 14 Frontend)              │
│                                                                     │
│  Pages:                                                             │
│  / ──────── Security Dashboard (metrics + event feed)               │
│  /pii ───── PII Detection Tool                                      │
│  /secrets ─ Secret Scanner                                          │
│  /openapi ─ OpenAPI Analyzer + Score Gauge                          │
│  /llm ───── LLM Security Monitor (input + output guard)             │
│                                                                     │
│  Features:                                                          │
│  • Real-time event feed                                             │
│  • Severity distribution bars                                       │
│  • Per-module metric cards                                          │
│  • Animated security score gauge                                    │
│  • Masked findings tables                                           │
└─────────────────────────────────────────────────────────────────────┘
```

## Data Flow Diagram

```
Text Input / PDF / Code / ZIP / OpenAPI spec / LLM prompt
     │
     ▼
FastAPI Route Handler (/scan/pii, /scan/secrets, /scan/openapi, /llm/check-input)
     │
     ├── Security Engine (detect/scan/analyze/guard)
     │       │
     │       └── Returns findings list
     │
     ├── Persist scan + findings to DB
     │
     ├── Emit SecurityEvent via event_bus.emit()
     │       │
     │       ├── Writes to security_events table
     │       └── Appends to JSONL file
     │
     └── Return structured JSON response to client
```

## Technology Stack

| Layer | Technology | Rationale |
|---|---|---|
| Frontend | Next.js 14 + TypeScript | App Router, SSR-ready, typed |
| Styling | Tailwind CSS + custom CSS | Utility + glassmorphism |
| Backend | Python FastAPI | Async, auto-docs, fast |
| ORM | SQLAlchemy 2.0 | PostgreSQL-ready |
| Dev DB | SQLite | Zero-config for dev |
| Auth | JWT (python-jose) + bcrypt | Stateless, secure |
| PDF | PyMuPDF | Fast, pure Python |
| YAML | PyYAML | OpenAPI spec parsing |
| Events | Structured JSON → SQLite + JSONL | Queryable + SIEM-forwardable |
