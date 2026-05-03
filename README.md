# Auth Provider IAM (Keycloak-like Skeleton)

This repository contains a modular Identity & Access Management (IAM) starter inspired by Keycloak:

- Multi-tenant **Realms** (PostgreSQL)
- **OAuth2 / OpenID Connect** Authorization Code Flow with **PKCE**
- **JWT** access token + ID token, plus **refresh token** rotation
- Basic **RBAC** (role mapping at realm scope or client scope)
- Redis-backed **rate limiting** for brute-force protection
- Minimal **Admin Console** (React + Tailwind) with per-realm branding
- Simple **OpenAPI** JSON + Swagger UI

> This is a foundational skeleton, not a full Keycloak replacement.

## Tech Stack

- Go (tested with `go1.24.x`)
- PostgreSQL
- Redis (optional, for rate limiting)
- React + Vite + Tailwind (admin UI)

## Project Layout

- `main.go`: application entrypoint
- `internal/config`: env config
- `internal/infra/postgres`: postgres connection
- `internal/infra/redisx`: redis connection (optional)
- `internal/iam/model`: GORM models (Realm, Client, User, Role, etc.)
- `internal/iam/repo`: repositories (GORM)
- `internal/iam/service`: services (user/admin/OIDC + token engine)
- `internal/httpx`: HTTP router, handlers, middleware
- `migrations`: SQL migrations
- `web/admin`: React admin console

## Configuration (Environment Variables)

Required:

- `POSTGRES_DSN`  
  Example: `postgres://user:pass@localhost:5432/auth?sslmode=disable`

Optional:

- `HTTP_ADDR` (default `:8080`)
- `PUBLIC_URL` (default `http://localhost:8080`)
- `REDIS_ADDR` (default `localhost:6379`)
- `REDIS_PASSWORD` (default empty)
- `REDIS_DB` (default `0`)
- `ACCESS_TOKEN_TTL_SECONDS` (default `900`)
- `ID_TOKEN_TTL_SECONDS` (default `900`)
- `REFRESH_TOKEN_TTL_SECONDS` (default `2592000`)
- `AUTH_CODE_TTL_SECONDS` (default `300`)
- `JWT_KID` (default `default`)
- `JWT_PRIVATE_KEY_PEM` / `JWT_PUBLIC_KEY_PEM`  
  If empty, a dev keypair is generated at startup (for development only).

## Run Backend

```bash
go run .
```

Health check:

```bash
curl http://localhost:8080/health
```

## Database Migrations

This repo includes a SQL migration file:

- `migrations/0001_init.sql`

The migration runner is available at:

- `internal/iam/migrate/sql.go` (`migrate.ApplySQLMigrations`)

Current `main.go` uses GORM `AutoMigrate`. If you prefer SQL migrations, call:

```go
migrate.ApplySQLMigrations(pg.Gorm, "migrations")
```

## API Overview

### Realm / Branding

- `GET /realms/{realmKey}/branding`

### User Management

- `POST /realms/{realmKey}/users/register`
- `POST /realms/{realmKey}/users/login` (issues tokens)
- `GET /realms/{realmKey}/me` (Bearer access token)
- `PUT /realms/{realmKey}/me` (Bearer access token)
- `POST /realms/{realmKey}/users/reset-password/request`
- `POST /realms/{realmKey}/users/reset-password/confirm`

### OIDC Endpoints

- `GET /realms/{realmKey}/.well-known/openid-configuration`
- `GET /realms/{realmKey}/protocol/openid-connect/certs` (JWKS)
- `GET /realms/{realmKey}/protocol/openid-connect/auth` (Authorization Code + PKCE)
- `POST /realms/{realmKey}/protocol/openid-connect/token` (`authorization_code`, `refresh_token`)
- `GET /realms/{realmKey}/protocol/openid-connect/userinfo` (Bearer access token)

### Admin (Skeleton)

> Admin endpoints are intentionally minimal and currently do not enforce admin auth.

- `POST /admin/realms`
- `POST /admin/realms/{realmKey}/clients`
- `POST /admin/realms/{realmKey}/roles`
- `GET /admin/realms/{realmKey}/users`
- `POST /admin/realms/{realmKey}/users/{userID}/roles`

### OpenAPI / Swagger

- `GET /openapi.json`
- `GET /docs`

## Rate Limiting (Brute-force Protection)

Rate limiting is enabled only when Redis is reachable.

Applied to:

- `POST /realms/{realmKey}/users/login`
- `POST /realms/{realmKey}/protocol/openid-connect/token`
- password reset endpoints

## Run Admin Console (React)

```bash
cd web/admin
npm install
npm run dev
```

Vite dev server defaults to `http://localhost:5173` and proxies API calls to `http://localhost:8080`.

The login page loads branding per realm (logo + primary color) from:

- `/realms/{realmKey}/branding`

## Tests

### Migration Test (requires PostgreSQL)

Set a separate DSN for tests:

```bash
set POSTGRES_DSN_TEST=postgres://user:pass@localhost:5432/auth?sslmode=disable
go test ./internal/iam/migrate -run TestApplySQLMigrations -count=1
```

### All Tests

```bash
go test ./...
```

