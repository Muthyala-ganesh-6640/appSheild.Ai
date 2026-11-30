# AppShield AI

**Intelligent Application Security Monitoring Platform**

AppShield AI is a full-stack, AI-assisted website security posture monitoring platform powered by **FastAPI**, **MongoDB (PyMongo Async API)**, **React + TypeScript**, and **Ollama**. Users can register accounts, add websites they own or are authorized to assess, verify domain ownership via DNS TXT or `.well-known` HTTP verification, run passive non-invasive security assessments (SSL/TLS, HTTP security headers, cookie configuration, HTTP settings, and DNS records), inspect transparent weighted security scores (0–100), query an evidence-grounded AI Security Advisor, download PDF/JSON security reports, configure scheduled monitoring, and receive alerts when security posture changes.

---

## Key Features

- **User Authentication & Data Isolation**: Argon2/bcrypt password hashing, JWT access + refresh tokens, password strength validation, profile & notification preference management, and strict per-user `ObjectId` data isolation.
- **Domain Ownership Verification**: Mandatory DNS TXT (`_appshield-verification.<domain>`) or HTTP `.well-known/appshield-verification.txt` verification before scanning is allowed.
- **Modular Real Security Scanning Engine**:
  - **SSL/TLS Checker**: HTTPS availability, CA chain validation, hostname matching, X.509 expiry/issuer/subject/SAN inspection, and TLS protocol version detection.
  - **HTTP Security Header Analyzer**: Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.
  - **HTTP & Cookie Configuration Analyzer**: Checks HTTP-to-HTTPS redirect behavior, `Secure` / `HttpOnly` / `SameSite` cookie attributes (without falsely flagging sites that set no cookies), server header disclosure, risky redirects, and insecure `http://` mixed-content references.
  - **DNS Security Checker**: Resolves A/AAAA/MX/NS/TXT/CAA records, checks SPF (`v=spf1`), DMARC (`_dmarc`), and optional discoverable DKIM selectors.
- **Transparent Weighted Scoring (0–100)**:
  - SSL/TLS Security: 25 pts | HTTP Security Headers: 30 pts | Cookie Security: 15 pts | HTTPS Configuration: 15 pts | DNS Security: 15 pts
  - Displays grade (`Excellent`, `Good`, `Needs Improvement`, `Poor`, `Critical`), assessment coverage percentage, and distinguishes `passed`, `warning`, `failed`, `skipped`, and `unknown` checks.
- **AI Security Advisor (Ollama / Cloud)**: Explains real findings in plain English, prioritizes remediation steps, compares scans, and summarizes reports strictly from recorded scan evidence, with automatic evidence-only fallback if the AI service is offline.
- **Reports, Alerts & Scheduled Monitoring**: Auto-generated PDF (ReportLab) and JSON reports, report comparison, daily/weekly/monthly recurring schedules, change detection, in-app notifications, and optional SMTP email alerts.
- **SSRF Protection**: Rejects `localhost`, private/loopback/link-local/multicast/CGNAT/metadata IPs, non-HTTP(S) schemes, credentials in URLs, arbitrary ports, private DNS resolutions, and unsafe redirect hops.

---

## Technology Stack

- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Lucide React, Recharts, React Router, Axios
- **Backend**: Python 3.10+, FastAPI, Pydantic v2, PyMongo Async API (`AsyncMongoClient`), Passlib (Argon2/bcrypt), PyJWT, httpx, dnspython, cryptography, BeautifulSoup4, ReportLab
- **Database**: MongoDB (Local MongoDB Community Server or MongoDB Atlas)
- **AI**: Ollama (local, default) or configurable OpenAI-compatible cloud endpoint

---

## MongoDB Collection Architecture & Indexes

AppShield AI stores data across 8 MongoDB collections using BSON `ObjectId` references (`user_id`, `website_id`, `scan_id`):

| Collection | Key Fields | Indexes |
| --- | --- | --- |
| `users` | `_id`, `name`, `email`, `password_hash`, `is_active`, `created_at`, `updated_at` | `email` (unique) |
| `websites` | `_id`, `user_id`, `domain`, `verification_token`, `verification_status`, `verified_at`, `last_scan_at`, `security_score`, `created_at`, `updated_at` | `user_id`, `domain`, `(user_id, domain)` unique |
| `scans` | `_id`, `website_id`, `user_id`, `status`, `security_score`, `coverage_percentage`, `ssl_results`, `header_results`, `cookie_results`, `dns_results`, `started_at`, `completed_at`, `created_at` | `user_id`, `website_id`, `created_at`, `(website_id, status, completed_at)` |
| `findings` | `_id`, `scan_id`, `website_id`, `user_id`, `category`, `title`, `description`, `severity`, `evidence`, `recommendation`, `status`, `created_at` | `scan_id`, `user_id`, `severity`, `(scan_id, severity, status)` |
| `reports` | `_id`, `scan_id`, `website_id`, `user_id`, `report_path`, `report_format`, `created_at` | `scan_id`, `(user_id, created_at)` |
| `alerts` | `_id`, `user_id`, `website_id`, `type`, `severity`, `message`, `is_read`, `created_at` | `user_id`, `is_read`, `(user_id, is_read, created_at)` |
| `scan_schedules` | `_id`, `user_id`, `website_id`, `frequency`, `enabled`, `next_scan_at`, `created_at`, `updated_at` | `next_scan_at`, `website_id` (unique), `user_id` |
| `ai_conversations` | `_id`, `user_id`, `website_id`, `question`, `answer`, `created_at` | `user_id`, `(user_id, created_at)` |

Indexes are created idempotently during FastAPI application startup in `app/database/mongodb.py` (`ensure_indexes`).

---

## Prerequisites

- Python 3.10+
- Node.js 20+ and npm 10+
- MongoDB 7+ / 8+ locally, Docker Desktop, or a MongoDB Atlas cluster
- Optional: [Ollama](https://ollama.com/) installed locally for AI Security Advisor

---

## MongoDB Installation & Setup

### Local MongoDB

- **Windows**: Install MongoDB Community Server and ensure the MongoDB Windows service is running on `localhost:27017`.
- **macOS (Homebrew)**: `brew tap mongodb/brew && brew install mongodb-community && brew services start mongodb-community`
- **Docker**: `docker run -d --name appshield-mongo -p 27017:27017 mongo:7`

### MongoDB Atlas (Cloud)

1. Create a free M0 cluster in [MongoDB Atlas](https://www.mongodb.com/atlas).
2. Create a database user with read/write access and allowlist your backend IP (or Render outbound IPs).
3. Copy the SRV connection string (`mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority`) into `MONGODB_URI` in `backend/.env` or your hosting dashboard. Never commit real credentials.

---

## Installation & Startup

### 1. Environment Configuration

Copy `.env.example` to `backend/.env`:

```bash
cp .env.example backend/.env
```

Configure `MONGODB_URI`, `MONGODB_DATABASE`, and `JWT_SECRET`:

```env
MONGODB_URI=mongodb://localhost:27017
MONGODB_DATABASE=appshield_ai
JWT_SECRET=replace_with_secure_random_secret
JWT_ALGORITHM=HS256
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.1
```

### 2. Backend Startup

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

On startup, FastAPI connects `AsyncMongoClient`, runs `admin.command("ping")`, and idempotently builds all MongoDB indexes. Check `http://127.0.0.1:8000/api/health` to verify `database.connected: true`.

### 3. Frontend Startup

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173/`.

### 4. Ollama Setup (Optional AI Provider)

```bash
ollama pull llama3.1
ollama serve
```

If Ollama is unreachable, scanning, scoring, reports, alerts, and the AI Advisor continue working using the deterministic evidence-based fallback.

### Quick Start with Docker Compose

```bash
docker compose up --build
```

---

## Optional SQL-to-MongoDB Migration

If upgrading from an earlier local SQLite `appshield.db` instance, run the non-destructive migration script (preserves source records):

```bash
cd backend
python -m scripts.migrate_sql_to_mongo --sqlite-path ./appshield.db
```

---

## Running Automated Tests

Tests use an isolated `appshield_ai_test` database and never modify `appshield_ai`.

### Backend (`pytest`)

```bash
cd backend
pytest -v
```

### Frontend (`Vitest` + TypeScript build)

```bash
cd frontend
npm run test
npm run build
```

---

## Troubleshooting

- **`/api/health` shows `connected: false` or endpoints return HTTP `503`**: Verify `mongod` is running on `27017` (or Atlas IP access list + `MONGODB_URI` credentials are valid).
- **Duplicate email error (`409`)**: Emails are normalized to lowercase and enforced by a unique index on `users.email`.
- **Invalid ID (`400`)**: MongoDB endpoints expect valid 24-character hex `ObjectId` strings.
- **Ollama unreachable**: Confirm `OLLAMA_BASE_URL` matches your running Ollama server; AppShield AI gracefully falls back to evidence-only responses without blocking scans.

---

## Security Limitations

- AppShield AI performs **passive, non-invasive configuration checks** only. It does **not** perform exploitation, vulnerability fuzzing, authenticated crawling, brute-force testing, or penetration testing.
- Always ensure you own or have explicit written authorization for every domain added to the platform.
