# GuardForge Security Notes

## Implemented hardening

- OAuth authorization code flow with `state` + PKCE (`S256`) for Google/GitHub.
- OAuth state stored hashed, with expiry and single-use (`used_at`).
- Redirect sanitization blocks `//`, absolute URLs, encoded external URLs, and backslash bypasses.
- Sessions are opaque, high-entropy server tokens; DB stores only `sha256(token)`.
- Session cookies are `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` in production.
- Production startup check enforces HTTPS `AUTH_BASE_URL`.
- Security headers added: `Referrer-Policy`, `X-Content-Type-Options`, and `HSTS` in production.
- Passwords hashed with PBKDF2-HMAC-SHA256 (200k iterations).
- Distributed rate limiting via SQLite-backed buckets (`rate_limits` table) for OAuth start, password auth, OTP request, OTP verify.
- CSRF middleware for state-changing POST endpoints using cookie + `X-CSRF-Token` check.
- Account/IP login fail-safe lockout with exponential backoff after repeated failures.
- OAuth/email stale artifact cleanup on auth-start to reduce replay/garbage accumulation.
- KMS-grade encryption adapter hooks for provider token-at-rest encryption via `GUARDFORGE_KMS_ENCRYPT_CMD`/`GUARDFORGE_KMS_DECRYPT_CMD`.

## Known limitations / next enterprise steps

- Replace command-hook KMS adapter with native cloud SDK envelope encryption + key rotation policy.
- Move distributed limiter from SQLite to Redis/Upstash for high-traffic clusters.
- Add signed audit trail, anomaly detection, and automated incident response hooks.
- Add enterprise SSO/SAML, passkeys/WebAuthn, and advanced device/session management.
