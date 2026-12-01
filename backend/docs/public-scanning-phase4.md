# Phase 4 – Public Scanning Foundation & Anonymous Scans

## 1. Visitor Journey & Capability Token Security
1. Visitor submits a domain via `POST /api/public/scans`.
2. Backend validates & canonicalises the domain (`DomainValidatorService`), applies abuse protections (`RateLimitService`, concurrent scan cap, optional CAPTCHA hook), creates an anonymous `scans` row (`organisation_id = NULL`, `user_id = NULL`, `expires_at` set), and enqueues a `public-scan.run` BullMQ job.
3. API returns `202 Accepted` with `{ scanId, domain, status, accessToken, expiresAt, createdAt }`.
4. **Frontend handling:** The browser should retain `accessToken` in memory or `sessionStorage` (never in URLs or server-logged query strings) and send it in the `X-Scan-Token` request header when polling `GET /api/public/scans/:scanId` or fetching `GET /api/public/scans/:scanId/report`.
5. **Storage:** Only the SHA-256 hex hash (`access_token_hash`) is stored in PostgreSQL and verified with `crypto.timingSafeEqual`. `scanId` alone never grants access.

---

## 2. Database Migration (`20261130000001_add_public_scan_capability`)
Non-destructive additive columns on `public.scans`:
- `access_token_hash TEXT` (with `CHECK (access_token_hash IS NULL OR access_token_hash ~ '^[0-9a-f]{64}$')` and partial unique index `scans_access_token_hash_key`)
- `access_revoked_at TIMESTAMPTZ`
- `correlation_id TEXT`

All existing columns, constraints (`scans_anonymous_must_expire`, `scans_complete_has_scores`), triggers, foreign keys, and data remain untouched.

---

## 3. Domain Validation, SSRF & Abuse Protections
- **Domain Validation (`DomainValidatorService`):** Trims whitespace, strips a single trailing dot, converts IDN via IDNA Punycode (`domainToASCII`), lowercases, validates label/total lengths (3–253), and rejects URLs, schemes, paths, ports, IP literals, `localhost`, and `.local`/`.internal`/`.arpa`/`.localdomain`/`.lan`/`.corp`/`.intranet`/`.invalid` hostnames.
- **SSRF & DNS Rebinding (`SsrfGuardService`, `SafeHttpClientService`):** Blocks loopback, RFC1918 private, CGNAT, link-local/cloud metadata (`169.254.169.254`), multicast, reserved IPv4/IPv6, and IPv4-mapped IPv6 ranges. Validates DNS A/AAAA before connecting, pins the validated IP in `lookup`, validates every redirect hop (max 3), restricts to HTTPS (or HTTP if explicitly enabled) and standard ports (443/80), and enforces timeouts and 1 MB max response size.
- **Abuse Protection:** Configurable per-IP rate limit (`PUBLIC_SCAN_RATE_LIMIT_PER_IP_PER_HOUR=20`), per-domain quota (`PUBLIC_SCAN_RATE_LIMIT_PER_DOMAIN_PER_HOUR=10`), max concurrent active scans per IP (`PUBLIC_SCAN_MAX_CONCURRENT_SCANS=5`), `100kb` request body limit, `TRUST_PROXY=false` default, and `CAPTCHA_ENABLED=false` hook.

---

## 4. Retention & Worker Lifecycle
- **Anonymous Scan TTL:** `PUBLIC_SCAN_TTL_HOURS=72` (configurable product policy; confirm exact retention period with business stakeholders).
- **Cleanup:** `RecurringJobsScheduler` schedules `public-scan.cleanup` hourly via `upsertJobScheduler`. `PublicScanProcessor` deletes only unclaimed expired anonymous scans (`organisation_id IS NULL AND expires_at < now()`), leaving claimed/authenticated scans intact.
- **Phase 4 Orchestration:** `PublicScanProcessor` transitions `QUEUED` → `RUNNING` → `PARTIAL` with `failure_reason = 'DNS and security checks are not yet enabled (pending Phase 5 scanner)'`. No fake scores or checks are generated.
