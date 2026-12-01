# Shared Architecture & BullMQ Infrastructure

## 1. Modular Monolith & Clean Architecture Conventions

Every business feature module under `src/modules/<feature>/` follows a 4-layer Clean Architecture layout:

```text
src/modules/<feature>/
├── domain/          # Pure entities, value rules, domain ports (interfaces), domain errors
├── application/     # Use cases and application services coordinating business flows
├── infrastructure/  # Prisma repositories, BullMQ queue adapters, external service adapters
├── presentation/    # Thin NestJS controllers, class-validator DTOs, response mapping
└── <feature>.module.ts
```

### Dependency Rules
- `domain/` MUST NOT import NestJS (`@nestjs/*`), Prisma (`@prisma/client`), or BullMQ (`bullmq`).
- `application/` depends on `domain/` ports/interfaces via NestJS DI tokens (`Symbol(...)`), never on concrete Prisma or BullMQ implementations directly.
- `infrastructure/` implements `domain/` ports using `PrismaService`, `@InjectQueue(...)`, `DNS_RESOLVER`, or `EMAIL_PROVIDER`.
- `presentation/` stays thin: validates DTOs, invokes use cases, and maps domain errors to HTTP exceptions.

Demonstrated in `src/modules/diagnostics-example/`.

---

## 2. Shared Infrastructure (`src/infrastructure/`)

| Module | Responsibility |
|---|---|
| `database/` (`DatabaseModule`, `PrismaService`) | Global PostgreSQL access via Prisma Client with lifecycle hooks and credential-safe error logging |
| `redis/` (`RedisModule`, `RedisService`, `redis.config.ts`) | Central Redis `RedisOptions` builder (`maxRetriesPerRequest: null` for BullMQ) and health-check client |
| `queue/` (`QueueModule`, `QueueHealthService`, `queue.constants.ts`, `queue.types.ts`, `queue-error.classifier.ts`) | Shared BullMQ root configuration, typed job payloads, conservative retry/concurrency defaults, and health/failed-job inspection |
| `email/` (`EmailModule`, `EMAIL_PROVIDER`, `NoopEmailAdapter`) | Email provider abstraction (swappable with SES/Postmark/SMTP in later phases) |
| `dns/` (`DnsModule`, `DNS_RESOLVER`, `NodeDnsAdapter`) | DNS resolver abstraction wrapping `node:dns/promises` with explicit timeouts |

---

## 3. API vs Worker Process Separation

- **API (`src/api/api.module.ts` & `src/api/main.ts`):**
  - Imports `QueueModule` and feature modules to **enqueue** jobs and inspect queue health.
  - **Never** registers `@Processor()` classes or recurring schedulers.
- **Worker (`src/worker/worker.module.ts` & `src/worker/main.ts`):**
  - Boots via `NestFactory.createApplicationContext(WorkerModule)` with **no HTTP server** and **no HTTP port**.
  - Registers BullMQ `@Processor()` classes (`DiagnosticsProcessor`) and worker-only schedulers (`RecurringJobsScheduler`).
  - Handles `SIGINT` / `SIGTERM` and closes NestJS context (which gracefully drains BullMQ workers and quits Redis connections).

---

## 4. BullMQ Defaults & Reliability Foundations

- **Conservative Defaults (`queue.constants.ts`):**
  - `attempts: 3`
  - `backoff: { type: 'exponential', delay: 2000 }` (2s, 4s, 8s — respectful of external DNS/email limits)
  - `concurrency: 5`
  - `timeout: 30_000` ms per job
  - `removeOnComplete: { age: 3600, count: 500 }`
  - `removeOnFail: { age: 7 * 24 * 3600, count: 1000 }`
- **Idempotency:** Jobs carry an explicit `idempotencyKey` passed as BullMQ `jobId` to prevent duplicate queued/active jobs.
- **Correlation IDs:** Every job payload extends `BaseJobPayload` (`correlationId`, `idempotencyKey`, `requestedAt`), logged on start, completion, and failure.
- **Error Classification (`queue-error.classifier.ts`):**
  - `TransientJobError` (and unexpected network/timeout errors) are retried with exponential backoff.
  - `PermanentJobError` (and invalid payloads) are converted to BullMQ `UnrecoverableError` so retries are skipped immediately.
- **Worker-Only Scheduling (`RecurringJobsScheduler`):**
  - Uses BullMQ `queue.upsertJobScheduler(...)` on `OnModuleInit` (only in the Worker process), ensuring multiple worker replicas never create duplicate recurring schedules.
- **Permanent Data Policy:** Redis is strictly for queue coordination and transient job state; permanent business outcomes and history belong in PostgreSQL.
