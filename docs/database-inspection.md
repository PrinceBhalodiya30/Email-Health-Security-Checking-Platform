# Phase 0 – Environment and Database Inspection Report

**Database Target:** `email_health_platform`  
**Inspection Date:** 2026-11-30  

---

## 1. Workspace & Environment Inspection

### Workspace Files
The workspace root (`d:\Rishvi\Email Health & Security Check for Online Sellers\Email Health & Security Checking Platform`) currently contains only:
- `agents.md` (permanent development rules)
- `Email_Health_Security_Platform.sql` (1,834 lines, 94,390 bytes)

No NestJS project, `package.json`, `prisma/` directory, `.env` file, or `docs/backend-phases/` directory exists yet.

### Installed Tooling
- **Node.js:** `v26.13.1`
- **npm:** `12.0.2` (Note: `npm.ps1` is blocked by PowerShell `ExecutionPolicy`; `npm.cmd` works)
- **Git:** `2.52.0.windows.1`
- **PostgreSQL CLI (`psql.exe`):** Installed at:
  - `C:\Program Files\PostgreSQL\18\bin\psql.exe`
  - `C:\Program Files\PostgreSQL\19\bin\psql.exe`
  - (Not on system `PATH`)
- **Redis CLI (`redis-cli`):** Not found
- **Docker:** Not found
- **WSL:** Not installed

### Backend Project Location
The backend NestJS application should be initialized in the workspace root (or a dedicated `backend/` folder if a monorepo with frontend is planned — decision needed if not already fixed).

---

## 2. Live PostgreSQL Inspection (Blocked – Credentials Required)

### Service Status
Two PostgreSQL Windows services are running locally:
1. `postgresql-x64-18` (PostgreSQL Server 18) — listening on `0.0.0.0:5432` and `[::]:5432`
2. `postgresql-x64-19` (PostgreSQL Server 19) — listening on `0.0.0.0:5433` and `[::]:5433`

### Connection Check
- Checked environment variables (`PG*`, `POSTGRES*`, `DATABASE*`): **none are set**.
- Attempted non-interactive connection (`psql.exe -w -U postgres -d email_health_platform`) on both port `5432` and port `5433`:
  - Both failed with `fe_sendauth: no password supplied`.

### Status
Live database verification (confirming `email_health_platform` exists, exact PostgreSQL version, installed extensions, live tables, row counts, and schema parity against `Email_Health_Security_Platform.sql`) **could not be completed** without database credentials and port confirmation.

---

## 3. Redis Inspection

- **Windows Services:** No Redis or Memurai service found.
- **Standard Install Paths:** No `C:\Program Files\Redis*` or `C:\Program Files\Memurai*` directories found.
- **Network Port Check:** `127.0.0.1:6379` is **not reachable** (`TcpTestSucceeded: False`).
- **WSL / Docker:** Neither is installed.

**Conclusion:** Redis is **not currently installed or reachable** on this machine. BullMQ requires Redis before background job queues/workers can be executed.

---

## 4. SQL Schema File Inspection (`Email_Health_Security_Platform.sql`)

> **Note:** The following inventory is derived from `Email_Health_Security_Platform.sql` (marked `VERSION 2`, targeting PostgreSQL 15+). Live database verification is still pending.

### 4.1 Extensions (2)
- `citext` — Case-insensitive text (used for emails, domains, etc.)
- `btree_gist` — GiST operator classes (used for `EXCLUDE USING gist` on `price_bands`)

### 4.2 Custom Domain (1)
- `fqdn AS CITEXT` — Enforces lowercase, length 3–253, and hostname regex validation (no trailing dot, punycode allowed).

### 4.3 PostgreSQL Enums (29)
| Enum | Values |
|---|---|
| `user_role` | `USER`, `PARTNER`, `SUPPORT`, `ADMIN` |
| `org_role` | `OWNER`, `ADMIN`, `MEMBER`, `VIEWER` |
| `grade` | `A`, `B`, `C`, `D`, `E`, `F` |
| `priority` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `check_status` | `PASS`, `WARN`, `FAIL`, `INFO`, `SKIPPED`, `ERROR` |
| `check_category` | `DELIVERY`, `SECURITY` |
| `check_type` | `SPF`, `DKIM`, `DMARC`, `MX`, `SENDING_SOURCES`, `TEST_EMAIL`, `LOOKALIKE_DOMAINS`, `BLOCKLISTS`, `MTA_STS`, `TLS_RPT`, `DNSSEC`, `CAA`, `DOMAIN_EXPIRY`, `FORGOTTEN_SERVICES` |
| `scan_source` | `WEB`, `API`, `MONITOR`, `PARTNER_REPORT` |
| `scan_status` | `QUEUED`, `RUNNING`, `COMPLETE`, `PARTIAL`, `FAILED` |
| `verify_method` | `DNS_TXT`, `EMAIL`, `FILE` |
| `fix_timing` | `NOW`, `THIS_WEEK`, `LATER` |
| `report_status` | `BUILDING`, `READY`, `FAILED`, `EXPIRED` |
| `product_type` | `ONE_OFF`, `SUBSCRIPTION` |
| `order_status` | `PENDING`, `PAID`, `FAILED`, `CANCELED`, `REFUNDED`, `PARTIALLY_REFUNDED` |
| `payment_status` | `SUCCEEDED`, `FAILED`, `REFUNDED`, `PARTIALLY_REFUNDED` |
| `sub_status` | `INCOMPLETE`, `INCOMPLETE_EXPIRED`, `TRIALING`, `ACTIVE`, `PAST_DUE`, `UNPAID`, `PAUSED`, `CANCELED` |
| `billing_interval` | `MONTH`, `YEAR` |
| `monitor_state` | `UNKNOWN`, `HEALTHY`, `DEGRADED`, `FAILING`, `PENDING_CONFIRM` |
| `alert_type` | `SCORE_DROPPED`, `SENDER_FAILING`, `DELIVERY_FAILURE`, `SPOOFING_ATTEMPT`, `LOOKALIKE_DOMAIN`, `BLOCKLISTED`, `DOMAIN_EXPIRING`, `DNS_RECORD_CHANGED`, `DMARC_POLICY_CHANGED`, `FORGOTTEN_SERVICE`, `RECOVERED` |
| `alert_status` | `PENDING`, `SENT`, `FAILED`, `SUPPRESSED` |
| `notify_status` | `QUEUED`, `SENT`, `DELIVERED`, `BOUNCED`, `FAILED` |
| `test_email_status` | `QUEUED`, `WAITING`, `RECEIVED`, `EXPIRED`, `FAILED` |
| `mailbox_placement` | `INBOX`, `SPAM`, `UNKNOWN` |
| `lookalike_kind` | `TYPO`, `HOMOGLYPH`, `HYPHEN`, `TLD_SWAP`, `KEYWORD`, `OTHER` |
| `lookalike_status` | `NEW`, `REVIEWED`, `DISMISSED`, `REPORTED`, `TAKEN_DOWN` |
| `job_status` | `QUEUED`, `AWAITING_ACCESS`, `IN_PROGRESS`, `AWAITING_CUSTOMER`, `DONE`, `CANCELED` |
| `dmarc_disposition` | `NONE`, `QUARANTINE`, `REJECT` |
| `artifact_type` | `DNS_RECORDS_TXT`, `ZONE_FILE`, `PDF_GUIDE`, `CSV_RECORDS`, `JSON_EXPORT`, `PLATFORM_GUIDE`, `OTHER` |
| `artifact_status` | `PENDING`, `GENERATING`, `READY`, `FAILED`, `EXPIRED`, `DELETED` |
| `retention_action` | `NONE`, `REDACT`, `ANONYMISE`, `DELETE` |

### 4.4 Tables (36)

#### Organisations, Users & Auth
1. `organisations` — Business accounts (`id`, `name`, `created_by_user_id`, `created_at`, `updated_at`, `deleted_at`)
2. `users` — Accounts (`id`, `email` [CITEXT], `name`, `company_name`, `role`, `default_organisation_id`, `is_linnworks_client`, `linnworks_account_ref`, `stripe_customer_id`, `marketing_opt_in`, `email_verified_at`, `last_login_at`, `created_at`, `updated_at`, `deleted_at`)
3. `organisation_members` — Membership & `org_role` (`OWNER`, `ADMIN`, `MEMBER`, `VIEWER`)
4. `organisation_invitations` — Expiring, single-use hashed-token invitations (partial unique index for open invitations)
5. `magic_link_tokens` — Hashed (`token_hash` SHA-256 hex) single-use login tokens
6. `sessions` — Hashed (`token_hash` SHA-256 hex) user sessions with `expires_at`, `last_seen_at`

#### Domains
7. `domains` — Owned domains (`organisation_id`, `name` [`fqdn`], `verified_at`, `dns_provider`, `mail_provider`, `dmarc_rua_token`, `current_score`, `current_grade`, `last_scan_id`, `last_scanned_at`, `deleted_at`)
8. `domain_verifications` — Single-use, immutable, expiring verification tokens (`token_hash`)

#### Scan (Free Check & History)
9. `scans` — Scan jobs/results (`organisation_id` nullable for anonymous scans, `user_id`, `domain_id`, `parent_scan_id`, `normalized_domain` [`fqdn`], `source`, `status`, `score_total`, `score_delivery`, `score_security`, `grade`, `rules_version`, `expires_at`)
10. `scan_results` — 1:1 JSONB `summary` & `detected_providers` per scan
11. `security_rules` — Versioned rules (`code`, `rules_version`, `check_type`, `category`, `severity`, `plain_english`, `fix_template`, `score_penalty`)
12. `scan_checks` — Per-check status & score (`SPF`, `DKIM`, `DMARC`, etc.) per scan
13. `findings` — Individual findings linked to `scans`, `scan_checks`, and `security_rules`
14. `dns_records` — Raw DNS query results per scan (`query_name`, `record_type`, `rcode`, `answers` JSONB, `ttl`, `dnssec_validated`)
15. `spoof_examples` — 1:1 "what a scammer could send" preview per scan

#### Sending Systems & Real Email Testing
16. `sender_services` — Known email senders (`service_key`, `spf_includes` `TEXT[]`, `dkim_selectors` `TEXT[]`, `ip_ranges` `CIDR[]`, `fix_guidance` JSONB)
17. `test_emails` — Single-use test email tokens (`token_hash`, `status`, `placement`, `token_expires_at`, `expires_at`)
18. `email_headers` — 1:1 headers-only capture for `test_emails` (`raw`, `parsed` JSONB, `spf_auth`, `dkim_auth`, `dmarc_auth`, `sending_ip` `INET`, `raw_purged_at`)
19. `sending_sources` — Detected sending systems per scan (`source_ips` `INET[]`, `spf_status`, `dkim_status`, `dmarc_aligned_status`, `overall_status`)

#### Fix Plan & Fix Pack Artifacts
20. `recommendations` — Prioritized recommendations per scan
21. `fix_plans` — 1:1 fix plan per scan (`dns_host`, `platforms` `TEXT[]`, `headline`)
22. `fix_plan_steps` — Ordered steps (`step_order`, `timing`, `record_text`, `unlocked`)
23. `fix_pack_artifacts` — Object-storage references for generated fix-pack files (`storage_key`, `checksum_sha256`, `status`)

#### Lookalike Watch, Partners & Shareable Reports
24. `lookalike_domains` — Lookalike domain candidates (`candidate_domain` [`fqdn`], `kind`, `similarity`, `status`)
25. `partners` — Partner accounts (e.g., Linnworks)
26. `reports` — Shareable multi-domain reports (`access_token_hash`, `counts` JSONB, `status`, `expires_at`)
27. `report_domains` — Domains included in a `report`

#### Plans, Products, Subscriptions, Orders, Payments & Service Jobs *(Payment scope deferred)*
28. `plans` — Entitlements (`FREE`, `DONE_FOR_YOU`, `PROTECT`)
29. `products` — Purchasable items (`ONE_OFF`, `SUBSCRIPTION`)
30. `price_bands` — Volume pricing with `EXCLUDE USING gist` overlap prevention
31. `subscriptions` — Recurring subscriptions (protected by `prevent_financial_delete`)
32. `orders` — One-time orders (protected by `prevent_financial_delete`)
33. `payments` — Payment events (protected by `prevent_financial_delete`)
34. `partner_attributions` — Partner commissions (protected by `prevent_financial_delete`)
35. `stripe_webhook_events` — Raw Stripe webhook log
36. `service_jobs` — "Done for you" execution tracking

#### Protect (Monitoring, Alerts & Notifications)
37. `monitoring_domains` — Active monitored domains tied to `subscriptions` and `domains`
38. `monitoring_history` — Historical monitoring snapshots
39. `alerts` — Deduplicated alerts (`dedupe_key` UNIQUE, `type`, `severity`, `status`)
40. `notification_logs` — Outbound email delivery logs
41. `notification_preferences` — Per-member, per-org notification settings (auto-created by trigger)

#### DMARC Aggregate Reports
42. `dmarc_reports` — Parsed aggregate report metadata + `raw_xml`
43. `dmarc_report_records` — Per-source-IP records (`source_ip` `INET`, `disposition`, `dkim_aligned`, `spf_aligned`, `is_suspicious`)

#### Caches, Observatory, Audit & Retention
44. `rdap_cache` — Cached RDAP lookups (`key`, `response` JSONB, `expires_at`)
45. `blocklist_cache` — Cached blocklist lookups (`key`, `response` JSONB, `expires_at`)
46. `observatory_snapshots` — Aggregate statistics snapshots
47. `audit_logs` — Append-only audit trail with automatic secret redaction trigger
48. `retention_policies` — Data retention configuration (`data_class`, `action`, `retain_days`, `enabled`)

*(Correction: total table count in the SQL file is **48 tables**.)*

### 4.5 Functions (16) & Triggers (17 explicit + dynamic `updated_at`)
- **Utility / Domain:** `set_updated_at()`, `grade_for_score(INTEGER)`, `hash_token(TEXT)`
- **Org / Auth Triggers:**
  - `create_personal_organisation()` + `users_create_personal_org` (`AFTER INSERT ON users`) — auto-creates personal org + `OWNER` membership + sets `default_organisation_id` (skippable via `SET LOCAL app.skip_personal_org = 'on'`).
  - `protect_last_owner()` + `organisation_members_protect_last_owner` (`BEFORE UPDATE/DELETE`) — prevents removing/demoting the last `OWNER` of an active org.
- **Verification & Test Email:**
  - `enforce_verification_token_rules()` + `domain_verifications_token_rules`
  - `consume_domain_verification(p_domain_id, p_token)`
  - `enforce_test_email_rules()` + `test_emails_rules`
  - `consume_test_email_token(p_token)`
- **Fix Plan Integrity:**
  - `enforce_fix_step_scan()` + `fix_plan_steps_scan_rule`
- **Financial & Subscription Guards:**
  - `prevent_financial_delete()` + `orders_no_delete`, `payments_no_delete`, `subscriptions_no_delete`, `partner_attributions_no_delete`
  - `validate_subscription()` + `subscriptions_validate`
  - `deactivate_monitoring_on_status()` + `subscriptions_deactivate_monitoring`
- **Monitoring Integrity:**
  - `enforce_monitoring_domain_limit()` + `monitoring_domains_limit` (uses `SELECT ... FOR UPDATE` on `subscriptions`)
  - `enforce_monitoring_history_scan()` + `monitoring_history_scan_rule`
- **Notifications:**
  - `create_default_notification_preferences()` + `organisation_members_default_prefs` (`AFTER INSERT ON organisation_members`)
  - `should_notify(p_user_id, p_organisation_id, p_severity)`
- **Audit & Retention:**
  - `redact_secrets(JSONB)` + `audit_logs_sanitise()` + `audit_logs_redact`
  - `audit_logs_append_only()` + `audit_logs_no_update`, `audit_logs_no_delete`
  - `retention_days(TEXT)`
  - `audit_retention_policy_change()` + `retention_policies_audit`
  - `purge_expired_data(p_batch_size)`
  - `anonymise_user(p_user_id)`
- **Dynamic Triggers:** `DO $$` block attaches `<table_name>_set_updated_at` (`BEFORE UPDATE`) to every base table with an `updated_at` column.

---

## 5. Unsupported or Potentially Problematic Prisma Mappings

As noted in the SQL file itself and observed during inspection, Prisma cannot natively represent several PostgreSQL features in `schema.prisma`:

1. **Custom Domain (`fqdn`):**
   - `fqdn` is a PostgreSQL `DOMAIN` over `CITEXT` with a `CHECK` constraint. `prisma db pull` will likely map `fqdn` (and `citext`) columns to `Unsupported("fqdn")` / `Unsupported("citext")` or `String` depending on Prisma version. Columns typed as `Unsupported(...)` cannot be queried/filtered directly with standard Prisma Client methods without raw SQL or carefully adjusting the Prisma field type (while keeping the DB column untouched).
2. **PostgreSQL Network Types (`INET`, `CIDR`, `INET[]`, `CIDR[]`):**
   - Used in `sender_services.ip_ranges` (`CIDR[]`), `email_headers.sending_ip` (`INET`), `sending_sources.source_ips` (`INET[]`), and `dmarc_report_records.source_ip` (`INET`). Prisma maps `INET`/`CIDR` to `String` or `Unsupported("inet")`/`Unsupported("cidr")`; array variants (`INET[]`, `CIDR[]`) often require `Unsupported(...)` and raw SQL for reads/writes.
3. **Composite Foreign Keys with Column-Specific `ON DELETE SET NULL (column)` (PostgreSQL 15+):**
   - Used on `scans.parent_scan_id`, `test_emails.domain_id`, `test_emails.scan_id`, `sending_sources.test_email_id`, `recommendations.finding_id`, `service_jobs.*`, `alerts.monitoring_domain_id`. Prisma does not support column-targeted `ON DELETE SET NULL (col)` syntax.
4. **Partial Unique Indexes & Partial Indexes:**
   - e.g. `domains_org_name_key`, `organisation_invitations_open_key`, `fix_pack_artifacts_live_name_key`, `subscriptions_one_live_per_plan_key`, `monitoring_domains_one_active_key`. Prisma does not represent `WHERE` clauses on indexes.
5. **`CHECK` and `EXCLUDE USING gist` Constraints:**
   - e.g. `price_bands` GiST exclusion constraint, SHA-256 hex regex checks, score range checks.
6. **Database Triggers & Functions:**
   - `users_create_personal_org` (inserts org + membership + updates user `default_organisation_id` on `INSERT INTO users`), `organisation_members_default_prefs`, `audit_logs_redact`, `audit_logs_no_update`/`no_delete`, `consume_domain_verification()`, `consume_test_email_token()`, `purge_expired_data()`, `anonymise_user()`.
   - **Important:** Because `users_create_personal_org` mutates `users.default_organisation_id` in an `AFTER INSERT` trigger, a Prisma `user.create()` return value may not reflect `default_organisation_id` unless re-fetched or handled explicitly.

---

## 6. Database Risks, Inconsistencies & Decisions Needed

1. **PostgreSQL Credentials & Instance Selection (Blocker for Phase 0 Completion):**
   - Two PostgreSQL instances are running locally: **PostgreSQL 18 (port 5432)** and **PostgreSQL 19 (port 5433)**.
   - Please confirm which instance/port hosts `email_health_platform` and provide/configure environment credentials (`DATABASE_URL` or `PGHOST`/`PGPORT`/`PGUSER`/`PGPASSWORD`) so live read-only inspection can be completed.
2. **Redis Not Installed / Not Reachable (Blocker for BullMQ in later phases):**
   - Redis is not running on `127.0.0.1:6379`, and neither Docker nor WSL is installed. Please decide how Redis will be provided locally (e.g., Memurai, Redis for Windows, or WSL/Docker) before BullMQ setup.
3. **`check_status` Enum vs `AGENTS.md` Terminology:**
   - `AGENTS.md` mentions `FAIL, WARNING, PASS and NOT_ASSESSED`, whereas `Email_Health_Security_Platform.sql` defines `check_status` as `('PASS', 'WARN', 'FAIL', 'INFO', 'SKIPPED', 'ERROR')`. The application layer should map `WARN` / `SKIPPED` cleanly to API/domain concepts without altering the DB enum.
4. **Deferred Payments vs Monitoring Entitlements:**
   - Payment/Stripe implementation is deferred, yet `monitoring_domains` has a trigger (`enforce_monitoring_domain_limit`) that **requires** an active/trialing `subscriptions` row with `current_period_end > now()` and a `PROTECT` plan. We will need a clear decision on how monitoring is tested or provisioned in dev/MVP without Stripe checkout (e.g., admin-seeded or test subscription rows).
5. **Minor SQL Observation (`anonymise_user` line 1744):**
   - Line 1744 in `Email_Health_Security_Platform.sql` has `UPDATE service_jobs SET customer_notes = NULL, access_notes = NULL WHERE user_id IS NULL AND false; -- placeholder removed below`. This is harmless (no-op) and should not be modified unless approved.
6. **Prisma Baseline Strategy:**
   - Never run `prisma db push` or `prisma migrate reset`. When Phase 1/2 reaches Prisma setup, we should use `prisma db pull` (introspection) and baseline migrations against the existing database.
