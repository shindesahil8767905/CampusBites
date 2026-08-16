# CampusBites Architecture

This document outlines the architecture for CampusBites.

## System Components

1.  **Frontend (Next.js)**
    *   App Router for fast server-side rendering and routing.
    *   CSS Modules for scoped styling.
    *   Zustand for client-side state (cart).
    *   TanStack Query for server state (polling orders, fetching menu).
    *   React Hook Form + Zod for validation.
2.  **Backend (FastAPI)**
    *   High-performance asynchronous Python framework.
    *   Pydantic for data validation.
    *   SQLAlchemy (async) for ORM.
    *   Alembic for database migrations.
3.  **Database (PostgreSQL)**
    *   Relational database for users, menus, and orders.
    *   Hosted on Neon or Supabase in production.
4.  **Integrations (Razorpay)**
    *   Payment gateway for UPI and cards.
    *   Secure server-to-server webhooks for idempotency.

---

## Security

*   **Authentication**: JWT Access tokens (short-lived) + Refresh tokens (long-lived) stored in HttpOnly cookies.
*   **CSRF**: Non-HttpOnly signed CSRF token verified via double-submit cookie pattern (`X-CSRF-Token` header + `csrf_token` cookie).
*   **Validation**: Frontend prices are ignored; backend is the authoritative source.

---

## Authentication Flows

### Registration

1. Client submits `POST /api/v1/auth/register` with email and password.
2. Backend computes the Argon2 hash of the password.
3. If the email already exists, the backend acts as if it succeeded to prevent account enumeration but does not create a new user or token.
4. An unverified User record is created transactionally with a hashed verification token.
5. The raw cryptographically secure token (32 bytes) is dispatched via the Email Service. Raw tokens are never stored or logged.

### Email Verification

1. Client submits `POST /api/v1/auth/verify-email` with the raw token.
2. Backend computes the SHA-256 hash of the token.
3. Backend retrieves the token record from the DB, ensuring it hasn't expired and `used_at` is null.
4. Transactionally, `used_at` is set to the current UTC time, and the user's `is_verified` flag is set to True.
5. Token becomes permanently invalid (single-use constraint).

### Login Flow (Phase 4C)

1. Client submits `POST /api/v1/auth/login` with `email` and `password`.
2. Email is normalised (strip + lowercase) by the Pydantic schema — same normalisation as registration.
3. `AuthService.login()` performs:
   - User lookup via `UserRepository.get_by_email`.
   - Argon2 password verification.
   - Account verification check.
   - All three failure modes raise `InvalidCredentialsError`; the router maps them all to the **same** generic `HTTP 401` to prevent enumeration.
4. On success:
   - A short-lived JWT access token is created (`sub=user.id`, `type=access`, `iat`, `exp`).
   - A cryptographically secure raw refresh token is generated (`secrets.token_urlsafe(32)`).
   - Only the SHA-256 hash of the refresh token is stored in `refresh_sessions.hashed_token`. The raw token is never written to the database.
   - The `RefreshSession` record is flushed (not committed yet).
   - An HMAC-signed CSRF token is generated.
5. The database transaction is committed.
6. Three cookies are set on the response (see Cookie Architecture below).
7. The response body contains only a safe user object — no tokens, no hashes.

---

## Access Token Lifecycle

| Property | Value |
|----------|-------|
| Type | JWT (HS256) |
| Claims | `sub` (user UUID), `type=access`, `iat`, `exp` |
| Expiry | 15 minutes (configurable via `ACCESS_TOKEN_EXPIRE_MINUTES`) |
| Transport | HttpOnly cookie only — never in response body or localStorage |
| Rotation | Re-issued on each successful login; refresh endpoint (Phase 4D) will rotate it |
| Revocation | Not individually revocable in Phase 4C; relies on short expiry |

**Security note**: Role and other authorisation attributes are NOT encoded in the JWT. `get_current_user` always queries the database so the DB is the authoritative source for user state.

---

## Refresh Session Creation

On each successful login:
- A new `RefreshSession` row is created in PostgreSQL.
- `hashed_token` = SHA-256 hex digest of the raw refresh token.
- `expires_at` = now + `REFRESH_TOKEN_EXPIRE_DAYS` (default 7 days).
- `is_revoked` = False.
- `device_info` = truncated User-Agent (max 200 chars), for audit purposes only — **not** used as an authentication factor.
- Session is persisted in the same transaction as the login; if it fails, the login fails atomically.

---

## Cookie Architecture

Three cookies are set on successful login. All cookie security attributes are **environment-driven** via `settings` — no values are hardcoded.

| Cookie | Name | HttpOnly | Path | Purpose |
|--------|------|----------|------|---------|
| Access token | `access_token` | **Yes** | `/api/` | Short-lived JWT; never readable by JS |
| Refresh token | `refresh_token` | **Yes** | `/api/v1/auth/` | Long-lived opaque token; scoped to auth sub-tree only |
| CSRF | `csrf_token` | **No** | `/` | HMAC-signed token; JS reads it and forwards as `X-CSRF-Token` header |

**Environment-driven settings:**

| Setting | Default | Production |
|---------|---------|-----------|
| `SECURE_COOKIES` | `True` | Must be `True` |
| `SAME_SITE` | `"lax"` | `"lax"` (or `"strict"` on same-origin proxy) |
| `COOKIE_DOMAIN` | `None` | Set to shared domain if using subdomain architecture |

**Cookie prefix note**: The `__Host-` prefix is intentionally not used. It requires `Secure + Path=/ + no Domain`, which conflicts with the intentional path separation (access at `/api/`, refresh at `/api/v1/auth/`). Cookie naming will be revisited once the production domain architecture is finalised.

### Path Separation Rationale

- `access_token` at `/api/` → sent on all API calls, not on HTML page loads.
- `refresh_token` at `/api/v1/auth/` → sent **only** to the auth sub-tree (refresh, logout). Not sent on regular API calls, reducing exposure.
- `csrf_token` at `/` → sent everywhere so the frontend can read and forward it on any page.

---

## Production Domain Architecture (To Be Decided)

The production domain architecture has not yet been finalised. The two viable options are:

**Option A — Same-site custom domain (recommended)**
```
app.campusbites.com  →  Next.js
api.campusbites.com  →  FastAPI
```
Both domains share the `campusbites.com` registrable domain. `SameSite=Lax` cookies issued by `api.campusbites.com` with `Domain=.campusbites.com` work correctly for browser-initiated requests from `app.campusbites.com`.

**Option B — Next.js API Proxy (same-origin)**
```
app.campusbites.com  →  Next.js (proxies /api/* to FastAPI)
```
Requests from the browser are same-origin. `SameSite=Lax` cookies set by the Next.js proxy work without needing a shared domain.

**Do not use** `SameSite=None` to paper over cross-site deployment: it requires `Secure=True` and strips CSRF protection benefits.

The implementation uses `SAME_SITE`, `SECURE_COOKIES`, and `COOKIE_DOMAIN` settings so either architecture can be activated by configuration without code changes.

---

## Current-User Dependency (`get_current_user`)

`get_current_user` in `app/api/deps.py` is the authoritative authentication gate for protected endpoints.

**Flow:**
1. Reads `access_token` from the HttpOnly cookie.
2. Decodes and validates the JWT (signature, algorithm, expiry).
3. Verifies `type == "access"` — refresh tokens are structurally different and must not grant access.
4. Parses `sub` as a UUID.
5. Queries `UserRepository.get_by_id(db, user_id)` — **the database is the source of truth**, not the JWT payload.
6. Returns the live `User` ORM object; raises HTTP 401 if the user no longer exists.

**Security properties:**
- Role, verification status, and account state are always read from the database.
- JWT claims other than `sub` are not trusted for authorisation decisions.
- All failure modes return the same generic `"Could not validate credentials"` 401.
- No user data is queried directly in route handlers — all access goes through the repository layer.

---

## Local Development Email Architecture

During local development or automated tests (when `SMTP_USER` is not defined), the Email Service abstracts actual SMTP delivery. Instead of dispatching real emails, it logs a generic summary that a mock email was dispatched without logging the raw token, guaranteeing security while preserving standard workflows.

---

## Refresh Token Rotation (Phase 4D)

### Refresh Endpoint
The `POST /api/v1/auth/refresh` endpoint reissues access and CSRF tokens while rotating the refresh token. 
- Requires the `refresh_token` HttpOnly cookie.
- Requires CSRF protection using the signed double-submit mechanism (`X-CSRF-Token` header + `csrf_token` cookie + Origin/Referer defense). SameSite=Lax is treated as defense-in-depth, but not as the sole CSRF boundary.
- Tokens must not be supplied in JSON, query parameters, or Authorization headers.

### Rotation and Transaction Behavior
A successful refresh initiates an atomic transaction:
1. `SELECT ... FOR UPDATE` acquires a pessimistic row-level lock on the old session.
2. The old session is validated and marked `is_revoked = True`.
3. A new raw refresh token is generated and hashed.
4. A replacement `RefreshSession` is created.
5. `db.flush()` is called.
6. The transaction commits.

Only after a successful commit do the response cookies (access, refresh, csrf) get set. If the transaction rolls back at any point, no new cookies are issued, tokens are not exposed, and the old session remains unrevoked (the revocation was rolled back).

### Concurrency Protection
Pessimistic row-level locking (`SELECT ... FOR UPDATE`) guarantees only one concurrent request can successfully rotate a refresh token.
- Request A acquires the lock, validates, marks `is_revoked = True`, and commits.
- Request B blocks waiting for the lock. Once A commits, B acquires the lock, reads `is_revoked = True`, and fails with a generic 401.

### Revoked Token Reuse Detection
If a revoked session is presented to the refresh endpoint:
- The request is rejected with a generic 401.
- Safe metadata (session ID) is logged. Raw tokens are never logged.
- The MVP does not revoke the entire session family (unrelated sessions remain active). Session-family revocation is a future hardening improvement.

---

## Logout and Session Revocation (Phase 4E)

### Logout Flow
The `POST /api/v1/auth/logout` endpoint allows a user to safely terminate their current authentication session.
- **CSRF Protection:** Logout is a state-changing operation and strictly requires the double-submit CSRF mechanism (`X-CSRF-Token` header + `csrf_token` cookie) and Origin/Referer verification.
- **Session Isolation:** Logout only revokes the specific `RefreshSession` associated with the supplied `refresh_token` cookie. It does not affect the user's other active sessions on different devices (e.g., logging out on a laptop leaves the phone session active).
- **Idempotency:** The endpoint acts idempotently. If the request lacks a refresh token, or the token is unknown/already revoked, the server responds with a generic `200 OK` success without exposing the session state.

### Cookie Clearing
Regardless of the server-side revocation status, the logout endpoint always commands the browser to clear all authentication cookies (`access_token`, `refresh_token`, `csrf_token`).
- Cookies are cleared by returning them in the response with `Max-Age=0`.
- The clearing instructions explicitly match the exact attributes used to set them (e.g., `Path=/api/` for access token, `Path=/api/v1/auth/` for refresh token) to guarantee the browser deletes them successfully.

### Stateless Access Token Behavior
Access tokens are short-lived, stateless JWTs and are **not** tracked in the database. 
- Upon logout, the refresh token is immediately revoked on the server.
- The browser deletes the access token cookie.
- However, if the client (or an attacker) had previously extracted the access token, the JWT itself remains valid until its natural expiration time (`ACCESS_TOKEN_EXPIRE_MINUTES`). 
- Logout does not instantly invalidate already-issued access JWTs. Security relies on their short lifetime.

---

## Current User and Authorization (Phase 4F)

### The `/me` Flow
The `GET /api/v1/auth/me` endpoint returns the safe profile of the currently authenticated user.
- **Dependency Flow:** It relies solely on the `get_current_user` dependency.
- **Safe Response Schema:** It maps the SQLAlchemy ORM object directly to a Pydantic `UserResponse` schema, which deliberately excludes sensitive fields like `hashed_password`, `refresh_sessions`, and security tokens.
- **No Client Input:** The endpoint takes no user IDs or parameters from the client. It identifies the user strictly from the verified access token.

### Authentication Dependency (`get_current_user`)
This is the single reusable dependency for identifying who is making the request.
- Reads the `access_token` from the HttpOnly cookie.
- Cryptographically verifies the JWT signature and expiration.
- Parses the `sub` claim into a UUID.
- **Database Authority:** It queries PostgreSQL for the live `User` record. This guarantees that requests are rejected immediately if a user is deleted, regardless of whether their JWT hasn't naturally expired yet.

### Verified-User Dependency (`require_verified_user`)
A discrete dependency that wraps `get_current_user` and enforces `is_verified == True`.
- Returns `403 Forbidden` if the user is unverified.

### Role Authorization (`require_role`)
A factory dependency (e.g., `require_role("admin")`) for securing endpoints.
- **Database Source of Truth:** It inspects the `.role` property of the live PostgreSQL `User` object.
- **Untrusted JWTs:** It deliberately **does not** rely on role claims embedded within the JWT. This guarantees that role changes in the database (e.g., an admin promoting a student to staff) take *immediate* effect on the very next request, without requiring the user to log out and log back in to rotate their JWT.
- **Exact Matches:** Roles are evaluated via exact string matching against the database enum. There is no implicit hierarchy (e.g., admin does not automatically inherit staff access unless explicitly configured).

### 401 vs 403 HTTP Behavior
To prevent enumeration and leakages:
- **401 Unauthorized:** Returned generically for *any* authentication failure (missing cookie, invalid signature, expired token, malformed subject, or deleted database user). The client receives the same response and cannot differentiate *why* the credential failed.
- **403 Forbidden:** Returned when a user is successfully authenticated but lacks the specific authorization required for the resource (e.g., unverified account, insufficient role).

---

## Password Reset (Phase 4G)

### Forgot-Password Flow
- The user requests a password reset via `POST /api/v1/auth/forgot-password`.
- To prevent account enumeration, the API always returns a generic success message ("If an account exists, password reset instructions have been sent.") regardless of whether the email is registered or not.
- If the user exists, any **previously unused** password reset tokens for that user are immediately invalidated (marked as used) before a new one is generated. This ensures only the most recent token remains actively valid.
- The system generates a cryptographically secure, 32-byte URL-safe raw token.
- Only the **SHA-256 hash** of this token is stored in the database (`password_reset_tokens.token_hash`). The raw token is immediately sent to the user via the `EmailService` and is never logged or persisted.

### Reset-Password Flow
- The user submits their raw token and a new password to `POST /api/v1/auth/reset-password`.
- The backend hashes the incoming token and looks up the `PasswordResetToken` record, acquiring a pessimistic row-level lock (`FOR UPDATE`) to prevent race conditions (e.g. concurrent token reuse).
- The token is rejected if it is invalid, expired, or already used.
- The new password undergoes standard strength validation and is hashed using Argon2.
- In a single atomic transaction:
  1. The user's `hashed_password` is updated.
  2. The reset token is marked as used (populating `used_at`).
  3. **All active refresh sessions** for that user are revoked. This acts as a global logout, forcibly disconnecting all devices (laptops, phones, browsers) so they must re-authenticate with the new password.
- If any step fails, the entire transaction rolls back.

### Token Security & Session Revocation
- **Single-use:** Reset tokens can only be used once. After a successful password reset, `used_at` is populated.
- **Expiration:** Tokens expire 1 hour after creation.
- **Stateless Access Tokens:** Similar to logout, revoking refresh sessions does not immediately invalidate short-lived access JWTs that were already issued to clients. However, they will naturally expire within their short window (`ACCESS_TOKEN_EXPIRE_MINUTES`). The mandatory requirement to acquire new access tokens via the refresh endpoint (which is now revoked) ensures the attacker/device loses access rapidly.
- **CSRF Protection:** Both `/forgot-password` and `/reset-password` endpoints require strict CSRF protection (double-submit cookies) as they change security-sensitive server state.
