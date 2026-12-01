# Phase 5 – Real DNS Scanner & Scoring Engine

## 1. Architecture (`src/modules/scanner/`)
- **Orchestration:** `ScanOrchestratorService` executes all 12 registered `DomainChecker`s with bounded concurrency (`SCANNER_CONCURRENCY=4`), isolates checker errors into `ERROR` results, generates findings (`FindingGeneratorService`), computes scores (`ScoringService`), and persists transactionally (`PrismaScannerRepository`).
- **Shared Engine:** Both anonymous public scans and authenticated domain scans use `ScanOrchestratorService`.

---

## 2. Implemented Checks & Status Semantics
| Check (`check_type`) | Category | Status Mapping | Notes |
|---|---|---|---|
| `MX` | `DELIVERY` | `PASS` / `WARN` / `FAIL` / `ERROR` | Detects mail provider; never claims inbox delivery works merely from MX presence |
| `SPF` | `SECURITY` | `PASS` / `WARN` / `FAIL` / `ERROR` | Rejects multiple SPF, `+all`, invalid tokens, `>10` top-level lookups |
| `DKIM` | `SECURITY` | `PASS` / `WARN` / `SKIPPED` (`NOT_ASSESSED`) / `ERROR` | Checks configured selectors (`DKIM_SELECTORS`); never marks missing guessed selectors as `FAIL` |
| `DMARC` | `SECURITY` | `PASS` / `WARN` / `FAIL` / `ERROR` | Distinguishes `p=none` (`WARN`, not enforcing) from `p=quarantine`/`p=reject` (`PASS`) |
| `MTA_STS` | `DELIVERY` | `PASS` / `WARN` / `FAIL` / `ERROR` | Fetches `/.well-known/mta-sts.txt` via `SafeHttpClientService` (SSRF + DNS-rebinding protected) |
| `TLS_RPT` | `DELIVERY` | `PASS` / `WARN` / `FAIL` / `ERROR` | Validates `_smtp._tls` `v=TLSRPTv1` & `rua=` syntax |
| `DNSSEC` | `SECURITY` | `PASS` / `WARN` / `FAIL` / `SKIPPED` (`NOT_ASSESSED`) / `ERROR` | Uses `DOH_DNSSEC_URL` if configured; `NOT_ASSESSED` when unconfigured/indeterminate |
| `CAA` | `SECURITY` | `PASS` / `WARN` / `ERROR` | Checks CAA `issue`/`issuewild` restrictions |
| `BLOCKLISTS` | `DELIVERY` | `PASS` / `WARN` / `FAIL` / `SKIPPED` (`NOT_ASSESSED`) / `ERROR` | Uses `BLOCKLIST_PROVIDERS` + `blocklist_cache`; `NOT_ASSESSED` when unconfigured |
| `LOOKALIKE_DOMAINS` | `SECURITY` | `PASS` / `WARN` | Bounded sample (max 6 variants); labeled as risk signals only |
| `FORGOTTEN_SERVICES` | `SECURITY` | `PASS` / `WARN` | Checks standard subdomain CNAMEs for `NXDOMAIN` dangling indicators (no takeover attempts) |
| `DOMAIN_EXPIRY` | `SECURITY` | `PASS` / `WARN` / `FAIL` / `SKIPPED` (`NOT_ASSESSED`) / `ERROR` | Real RDAP lookup via `SafeHttpClientService` + `rdap_cache`; never invents expiry dates |

---

## 3. Deterministic Scoring (`SCANNER_RULES_VERSION = v1.0.0`)
- **Weights:**
  - `DELIVERY` (100 total): `MX` (40), `BLOCKLISTS` (35), `MTA_STS` (15), `TLS_RPT` (10)
  - `SECURITY` (100 total): `DMARC` (30), `SPF` (25), `DKIM` (15), `DNSSEC` (10), `CAA` (5), `DOMAIN_EXPIRY` (5), `FORGOTTEN_SERVICES` (5), `LOOKALIKE_DOMAINS` (5)
- **Exclusions:** `SKIPPED` (`NOT_ASSESSED`), `ERROR`, and `INFO` are excluded from both numerator and denominator.
- **Sufficient Evidence Gate:** Requires at least 2 core checks (`MX`, `SPF`, `DMARC`) assessed to compute `scoreTotal` and `grade`; otherwise `scoreTotal = null` and `status = 'PARTIAL'` (or `'FAILED'` if 0 checks assessed).
- **Grades:** Matches PostgreSQL `grade_for_score()`: `>=90 A`, `>=80 B`, `>=70 C`, `>=60 D`, `>=50 E`, `<50 F`.
