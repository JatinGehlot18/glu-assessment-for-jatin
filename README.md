# playwright-auth-state-manager

A reusable, encrypted, isolated authentication-state manager for Playwright and
browser-based agents. Authenticate once, reuse the session safely across runs, and let
missing / expired / corrupted sessions recover themselves with exactly one controlled
re-authentication attempt.

## Why

Logging in through the UI on every test/agent run is slow and, worse, tends to leak
credentials and cookies into logs, git, and CI artifacts. This library gives you a single
`ensureAuthenticated()` call that:

- Reuses a previously saved session when it's still valid.
- Re-authenticates exactly once when the session is missing, expired, or corrupted — never
  silently retries.
- Keeps sessions for different users and environments completely separate.
- Is safe to call concurrently (multiple workers/processes) for the same user.
- Never writes plaintext cookies/tokens to disk, logs, or error messages.

It is app-agnostic: you supply a `login()` callback that drives your app's actual login
flow with a Playwright `page`; this library only handles storing, validating, and reusing
the resulting state.

## Install

```bash
npm install playwright-auth-state-manager
```

`@playwright/test` is a peer dependency — install it if you haven't already.

## Setup

1. Generate a 32-byte AES-256 key and put it in your environment (never in source control):

   ```bash
   openssl rand -base64 32
   ```

   ```bash
   export AUTH_STATE_ENCRYPTION_KEY="<generated value>"
   ```

   In CI, source this from your platform's secret store (GitHub Actions secrets, Vault,
   etc.), not a committed `.env` file. See `.env.example`.

2. Use it in a test or agent script:

   ```ts
   import { chromium } from '@playwright/test';
   import { AuthStateManager } from 'playwright-auth-state-manager';

   const manager = new AuthStateManager({ environment: 'staging' });
   const browser = await chromium.launch();

   const { context } = await manager.ensureAuthenticated({
     userId: process.env.TEST_USER_EMAIL!,
     browser,
     login: async ({ page }) => {
       await page.goto('https://app.example.com/login');
       await page.fill('#email', process.env.TEST_USER_EMAIL!);
       await page.fill('#password', process.env.TEST_USER_PASSWORD!);
       await page.click('button[type=submit]');
       await page.waitForURL('https://app.example.com/dashboard');
     },
   });

   const page = await context.newPage();
   await page.goto('https://app.example.com/dashboard');
   ```

   Credentials come from your own environment variables and are only ever touched by your
   `login()` callback — the library itself never reads or persists raw credentials.

## Design

```
ensureAuthenticated(userId, login)
  └─ acquire per-(environment, user) file lock
       ├─ load + validate stored session (JSON shape → expiry → decrypt → content shape)
       │    ├─ valid  → return it, release lock, no login performed
       │    └─ invalid (any reason) → quarantine/remove the bad file
       ├─ run login() exactly once
       │    ├─ success → capture storageState, encrypt, write atomically, release lock
       │    └─ failure → release lock, throw AuthenticationFailedError (no partial state saved)
```

**Isolation.** Sessions are stored at
`<storageDir>/<environment>/<tenantId>/<sha256(userId)>.session.json`. `environment` (set
per `AuthStateManager` instance), `tenantId` (per call, defaults to `"default"` for
single-tenant callers), and `userId` (per call) all namespace the file independently — the
same `userId` in two different tenants, or the same user+tenant in two different
environments, are always treated as completely separate sessions. `userId` is hashed by
default so raw identifiers (e.g. emails) never appear in filenames or logs; pass
`hashUserId` to customize. `invalidate()` and `getSessionMetadata()` take an optional
second `tenantId` argument to target the right one.

**Encryption.** Each session is encrypted with AES-256-GCM using a key loaded from
`AUTH_STATE_ENCRYPTION_KEY` (configurable). GCM is authenticated encryption, so the auth
tag alone detects tampering or truncation — no separate checksum is needed. Only the
encrypted envelope and non-sensitive metadata (a user-ID hash, timestamps) ever touch disk.

**No plaintext on disk.** Playwright's `browser.newContext({ storageState })` accepts an
in-memory object, not just a file path. This library decrypts straight into memory and
hands that object to `newContext()` — the plaintext session is never written to disk, only
the encrypted envelope is.

**Expiry.** Each session is stamped with `createdAt` / `expiresAt` at write time, based on
`ttlMs` (default 12h). Expiry is checked directly on the unencrypted metadata, so an
expired session is caught before decryption is attempted.

**Corruption detection.** A session is treated as corrupted — and quarantined (renamed to
`*.corrupted-<timestamp>`, since it's still ciphertext, safe to keep for forensics) — if
any of: the file isn't valid JSON, the envelope fails schema validation, decryption fails
(wrong key / tampered ciphertext), or the decrypted content doesn't match Playwright's
`storageState` shape.

**Exactly one re-authentication attempt.** All three failure modes (missing, expired,
corrupted) converge on the same path: run the caller's `login()` once. On failure, the
library throws and does **not** retry — automatic retries against a real login endpoint
risk hammering it or triggering account lockouts. Retry policy is the caller's decision.

**Concurrency.** `ensureAuthenticated()` acquires a cross-process advisory file lock
([`proper-lockfile`](https://www.npmjs.com/package/proper-lockfile), which handles stale
locks from crashed processes) scoped to that user's session file before doing anything.
Callers that have to wait for the lock re-check the file once they acquire it — so if
another caller just finished logging in, they reuse that result instead of logging in
again. Only one caller ends up performing the actual login.

## API

```ts
new AuthStateManager(options: {
  environment: string;               // required; namespaces storage
  storageDir?: string;                // default '.auth'
  encryptionKeyEnvVar?: string;       // default 'AUTH_STATE_ENCRYPTION_KEY'
  ttlMs?: number;                     // default 12h
  lockTimeoutMs?: number;             // default 30s
  hashUserId?: (userId: string) => string; // default sha256(userId)
})

.ensureAuthenticated({ userId, tenantId?, browser, login, contextOptions? })
  -> Promise<{ context: BrowserContext; reauthenticated: boolean }>
  // tenantId defaults to "default"

.invalidate(userId: string, tenantId?: string) -> Promise<void>       // force-delete a session
.getSessionMetadata(userId: string, tenantId?: string) -> Promise<SessionMetadata | null> // no secrets returned
```

## Testing

```bash
npm install
npm run typecheck
npm test              # unit + integration
```

Integration tests run against a tiny in-repo mock login server
(`tests/fixtures/mock-login-app`) — no external services or network access required. Test
coverage maps directly to the acceptance criteria:

| Scenario | Spec |
| --- | --- |
| Reuse a valid saved session | `tests/integration/reuse.spec.ts` |
| Expired session → single re-auth | `tests/integration/expiry.spec.ts` |
| Missing/corrupted/tampered session → single re-auth | `tests/integration/corruption.spec.ts` |
| Concurrent callers, same user → exactly one login | `tests/integration/concurrency.spec.ts` |
| Isolation by user, tenant, and environment | `tests/integration/isolation.spec.ts` |
| Crypto round-trip, redaction, schema validation | `tests/unit/*` |

## Security limitations

Being upfront about what this library does *not* solve:

- **Single static key, no rotation.** v1 uses one key from one env var. Rotating means
  re-running `ensureAuthenticated()` for every user with the new key set — old sessions
  will fail decryption (treated as corrupted) and simply re-authenticate. There's no
  multi-key/versioned-key support yet.
- **The key is only as safe as your environment.** This library doesn't integrate with a
  secrets manager; if `AUTH_STATE_ENCRYPTION_KEY` leaks (e.g. printed in CI logs, checked
  into `.env`), stored sessions are readable. Use your CI platform's secret store, and
  never `echo`/log the variable.
- **Playwright traces, videos, screenshots, and HARs are not redacted by this library.**
  If you enable tracing around the `login()` call, Playwright may capture the password
  field, cookies, or auth headers into the trace/HAR file verbatim — this is a Playwright
  capability, not something this library can intercept. Keep tracing off during login (see
  `playwright.config.ts` in this repo for the default), or scrub trace artifacts before
  uploading them from CI.
- **Locking assumes a lock-aware filesystem.** `proper-lockfile` works reliably on a local
  disk or a single machine. On some network filesystems, advisory locks aren't honored
  correctly across hosts — don't point `storageDir` at one of those for multi-host
  concurrent access.
- **This is not a secrets manager.** It's a session-state cache. Don't use it to store
  long-lived credentials, only ephemeral, revocable browser session state.
