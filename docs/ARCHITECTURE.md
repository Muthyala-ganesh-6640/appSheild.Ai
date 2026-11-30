# AppShield AI — System Architecture (MongoDB Edition)

## 1. High-Level Architecture

AppShield AI is a full-stack application security monitoring platform split into:

1. **Frontend (`frontend/`)**: React 18 + TypeScript + Vite + Tailwind CSS SPA using Recharts for telemetry visualizations, Lucide React icons, React Router v7, and an Axios HTTP client with transparent JWT refresh handling.
2. **Backend (`backend/`)**: Async FastAPI REST API + Pydantic v2 validation + PyMongo Async API (`AsyncMongoClient`) + Argon2/bcrypt password hashing + JWT access/refresh tokens.
3. **Database (`MongoDB`)**: MongoDB (local `mongodb://localhost:27017` or MongoDB Atlas `mongodb+srv://...`) using BSON `ObjectId` references across 8 dedicated collections.
4. **Passive Security Scanning Engine (`backend/app/scanners/`)**:
   - `ssrf_client.py` + `core/ssrf.py`: Validates URLs, schemes, ports, DNS resolutions, and every redirect hop; blocks loopback, private, link-local, multicast, CGNAT, and cloud metadata endpoints; enforces timeouts and max body sizes.
   - `ssl_checker.py`: Performs TLS handshake, verifies CA chain + hostname matching, inspects X.509 expiry/issuer/subject/SANs, and detects negotiated TLS version.
   - `header_analyzer.py`: Inspects `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.
   - `http_config.py`: Analyzes HTTP-to-HTTPS redirects, `Set-Cookie` (`Secure`, `HttpOnly`, `SameSite`, skipping cleanly without penalty if no cookies are set), server header disclosure, and mixed-content `http://` references.
   - `dns_checker.py`: Queries A/AAAA/MX/NS/TXT/CAA, SPF (`v=spf1`), DMARC (`_dmarc`), and optional discoverable DKIM selectors.
   - `scoring.py`: Transparent 100-point weighted scoring (`ssl`: 25, `headers`: 30, `cookies`: 15, `http_config`: 15, `dns`: 15) + coverage percentage distinguishing `passed`, `warning`, `failed`, `skipped`, and `unknown`.
5. **AI Security Advisor (`backend/app/ai/`)**: Connects to configurable local Ollama (`/api/chat`) or optional cloud OpenAI-compatible endpoints, strictly grounded in recorded scan evidence, with deterministic evidence-only fallback when the AI service is offline.
6. **Reports, Alerts & Background Monitoring**: ReportLab PDF & JSON export, delta comparison against previous scans, automatic alerting on score drops / critical findings / SSL expiry / config drift, and recurring schedule polling.

## 2. MongoDB Collections & Indexes

Large and growing datasets (`scans`, `findings`, `alerts`, `ai_conversations`) are stored in separate collections linked by `ObjectId` references (`user_id`, `website_id`, `scan_id`) rather than unbounded embedded arrays:

- `users`: `email` (unique)
- `websites`: `user_id`, `domain`, compound unique `(user_id, domain)`
- `scans`: `user_id`, `website_id`, `created_at`, compound `(website_id, status, completed_at)`, compound `(user_id, started_at)`
- `findings`: `scan_id`, `user_id`, `severity`, compound `(scan_id, severity, status)`
- `reports`: `scan_id`, compound `(user_id, created_at)`
- `alerts`: `user_id`, `is_read`, compound `(user_id, is_read, created_at)`
- `scan_schedules`: `next_scan_at`, `website_id` (unique), `user_id`
- `ai_conversations`: `user_id`, compound `(user_id, created_at)`

## 3. Security Controls & Limitations

- **Ownership Verification Gate**: Domains cannot be scanned until ownership is verified via DNS TXT (`_appshield-verification.<domain>`) or `.well-known/appshield-verification.txt`.
- **Non-Invasive Scope**: AppShield AI performs passive configuration and posture inspection only. It does not perform exploitation, brute-force, credential testing, or intrusive penetration testing.
- **Data Isolation**: Every query filters by `user_id` (`ObjectId`) derived from the verified JWT access token.
