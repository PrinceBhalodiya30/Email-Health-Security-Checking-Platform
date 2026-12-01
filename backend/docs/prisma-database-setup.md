# Prisma & PostgreSQL Setup Guide

**Database:** `Email_Health_Security_Platform` (PostgreSQL 19.0, schema `public`)  
**Prisma Version:** `prisma@6.19.3` / `@prisma/client@6.19.3`  

---

## 1. Overview

The PostgreSQL database already existed and was created from `Email_Health_Security_Platform.sql` prior to NestJS/Prisma setup.  
Prisma was connected via `prisma db pull` (introspection) against the live database without modifying any existing tables, constraints, triggers, functions, or data.

---

## 2. Introspection Findings (`prisma/schema.prisma`)

- **48 models** and **29 PostgreSQL enums** introspected from the live `public` schema.
- **`citext` & `fqdn` domain:** Mapped by Prisma as `String @db.Citext`. The database-level `fqdn` domain `CHECK` constraints remain enforced by PostgreSQL.
- **`INET` & `INET[]`:** Mapped as `String @db.Inet` / `String[] @db.Inet`.
- **`CIDR[]` (`sender_services.ip_ranges`):** Prisma cannot natively represent `cidr[]`. Adjusted in `prisma/schema.prisma` to `Unsupported("cidr[]") @default(dbgenerated("'{}'::cidr[]"))` (without altering the database). Read/write operations on `ip_ranges` must use `prisma.$queryRaw` / `prisma.$executeRaw` when needed.
- **Composite Foreign Key on `service_jobs`:** Added `@@unique([order_id, organisation_id])` in `prisma/schema.prisma` to satisfy Prisma's 1:1 relation validation (matching the existing `order_id` unique constraint in PostgreSQL; no DB change performed).
- **Column-Specific `ON DELETE SET NULL (col)` (PostgreSQL 15+):** Prisma emits 7 schema warnings for composite FKs where PostgreSQL sets only one column to `NULL` on delete. PostgreSQL enforces the exact column-level behavior.

### Custom PostgreSQL Features Preserved in SQL (Not Represented in `schema.prisma`)
- **Extensions:** `citext`, `btree_gist`
- **Custom Domain:** `fqdn`
- **Exclusion Constraint:** `price_bands_product_id_int4range_excl` (`EXCLUDE USING gist`)
- **Check Constraints:** All 68+ table `CHECK` constraints (e.g., SHA-256 hex token checks, score ranges, retention rules)
- **Partial Unique Indexes & Partial Indexes:** e.g., `domains_org_name_key`, `organisation_invitations_open_key`, `subscriptions_one_live_per_plan_key`, `monitoring_domains_one_active_key`
- **Functions (16) & Triggers (17+):** Including `users_create_personal_org`, `organisation_members_protect_last_owner`, `consume_domain_verification()`, `consume_test_email_token()`, `prevent_financial_delete()`, `audit_logs_redact`, `audit_logs_no_update`/`no_delete`, `purge_expired_data()`, `anonymise_user()`, and `*_set_updated_at` triggers.

---

## 3. NestJS Integration

- **`PrismaService`** (`src/infrastructure/database/prisma.service.ts`):
  - Extends `PrismaClient`, connects on `onModuleInit()`, disconnects on `onModuleDestroy()`, logs connection errors safely without exposing `DATABASE_URL` or credentials.
- **`DatabaseModule`** (`src/infrastructure/database/database.module.ts`):
  - `@Global()` module exporting `PrismaService`.
  - Registered in both `ApiModule` (`src/api/api.module.ts`) and `WorkerModule` (`src/worker/worker.module.ts`).

---

## 4. Baseline Migration Strategy

**Strict Rules:**
- **NEVER** run `prisma migrate reset`
- **NEVER** run `prisma db push`
- **NEVER** run an unreviewed `prisma migrate dev`
- **NEVER** re-execute `Email_Health_Security_Platform.sql` against the populated database

### Baseline Procedure (When Ready to Track Migrations)
1. Create the baseline directory:
   ```bash
   mkdir -p prisma/migrations/00000000000000_baseline
   ```
2. Generate the baseline SQL from an empty shadow/source diff or copy the verified schema DDL (`Email_Health_Security_Platform.sql`) into `prisma/migrations/00000000000000_baseline/migration.sql`, ensuring it matches the live database and will **not** be re-executed.
3. Verify using `prisma migrate diff` against the live database that there is no unexpected drift.
4. Mark the baseline migration as already applied (without executing it):
   ```bash
   npx prisma migrate resolve --applied 00000000000000_baseline
   ```
5. Verify status:
   ```bash
   npx prisma migrate status
   ```

### Future Schema Changes
1. Propose and get explicit approval for any schema change.
2. Create a migration with `--create-only` (`npx prisma migrate dev --create-only --name <change_name>`).
3. Review and edit the generated `migration.sql` (adding any PostgreSQL-specific `CHECK`, partial index, trigger, or `fqdn`/`cidr[]` DDL that Prisma cannot generate).
4. Apply reviewed migrations with `npx prisma migrate deploy` and re-run `npx prisma db pull` / `npx prisma generate` if needed.
