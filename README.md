# GuardForge Auth Platform

GuardForge is a production-minded auth foundation with:
- Email auth (password + OTP)
- Google OAuth (auth code + PKCE)
- GitHub OAuth (auth code + PKCE)
- Secure server-side sessions (hashed token storage + HttpOnly cookies)

## Routes

- `GET /login`
- `GET /dashboard` (protected)
- `POST /auth/logout`
- `GET /auth/google`
- `GET /auth/google/callback`
- `GET /auth/github`
- `GET /auth/github/callback`
- `POST /complete-login` (email/password)
- `POST /v1/auth/email/request`
- `POST /v1/auth/email/verify`
- `POST /v1/auth/session`
- `GET /v1/me` (current authenticated user via session cookie)
- `POST /v1/projects` (create project)
- `GET /v1/projects` (list your projects)
- `POST /v1/projects/clients/issue` (issue `clientId` + one-time `clientSecret`)
- `POST /v1/projects/clients/rotate` (rotate secret)
- `POST /v1/projects/clients/revoke` (revoke credentials)
- `POST /v1/projects/clients/list` (list client IDs + hints)

## Environment

Copy `.env.example` and set values.

Local callbacks:
- `http://localhost:8000/auth/google/callback`
- `http://localhost:8000/auth/github/callback`

Production callbacks:
- `https://YOUR_DOMAIN.com/auth/google/callback`
- `https://YOUR_DOMAIN.com/auth/github/callback`

## Run

```bash
python3 server.py
```

## Test

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
```


## Enterprise hardening included

- HTTPS enforcement in production config.
- OAuth state + PKCE with replay checks.
- Hashed server-side session tokens with secure cookie flags.
- Basic abuse protection via rate limits for auth endpoints.
- Password verification fixed to require correct password for returning users.


- Added auth fail-safes: login lockout/backoff, stale auth-record cleanup, and callback-failure throttling.
