CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS realms (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  key VARCHAR(64) NOT NULL UNIQUE,
  name VARCHAR(128) NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS realm_brandings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL UNIQUE REFERENCES realms(id) ON DELETE CASCADE,
  logo_url VARCHAR(512) NOT NULL DEFAULT '',
  primary_hex VARCHAR(16) NOT NULL DEFAULT '#2563eb',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS clients (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
  client_id VARCHAR(128) NOT NULL,
  name VARCHAR(128) NOT NULL,
  secret_hash VARCHAR(255) NOT NULL,
  redirect_uris TEXT NOT NULL DEFAULT '',
  scopes_csv TEXT NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT clients_realm_client_id_uniq UNIQUE (realm_id, client_id)
);

CREATE INDEX IF NOT EXISTS clients_realm_id_idx ON clients(realm_id);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
  email VARCHAR(320) NOT NULL,
  username VARCHAR(64) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  first_name VARCHAR(128) NOT NULL DEFAULT '',
  last_name VARCHAR(128) NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT users_realm_email_uniq UNIQUE (realm_id, email),
  CONSTRAINT users_realm_username_uniq UNIQUE (realm_id, username)
);

CREATE INDEX IF NOT EXISTS users_realm_id_idx ON users(realm_id);

CREATE TABLE IF NOT EXISTS roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
  client_id UUID NULL REFERENCES clients(id) ON DELETE CASCADE,
  key VARCHAR(128) NOT NULL,
  name VARCHAR(128) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS roles_realm_id_idx ON roles(realm_id);
CREATE INDEX IF NOT EXISTS roles_client_id_idx ON roles(client_id);
CREATE UNIQUE INDEX IF NOT EXISTS roles_realm_global_key_uniq ON roles(realm_id, key) WHERE client_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS roles_realm_client_key_uniq ON roles(realm_id, client_id, key) WHERE client_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  client_id UUID NULL REFERENCES clients(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS user_roles_realm_id_idx ON user_roles(realm_id);
CREATE INDEX IF NOT EXISTS user_roles_user_id_idx ON user_roles(user_id);
CREATE INDEX IF NOT EXISTS user_roles_role_id_idx ON user_roles(role_id);
CREATE UNIQUE INDEX IF NOT EXISTS user_roles_global_uniq ON user_roles(realm_id, user_id, role_id) WHERE client_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS user_roles_client_uniq ON user_roles(realm_id, user_id, role_id, client_id) WHERE client_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS auth_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
  client_id UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash VARCHAR(255) NOT NULL UNIQUE,
  redirect_uri TEXT NOT NULL,
  scopes_csv TEXT NOT NULL DEFAULT '',
  nonce VARCHAR(255) NOT NULL DEFAULT '',
  code_challenge VARCHAR(255) NOT NULL,
  code_challenge_method VARCHAR(16) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS auth_codes_expires_at_idx ON auth_codes(expires_at);
CREATE INDEX IF NOT EXISTS auth_codes_realm_id_idx ON auth_codes(realm_id);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
  client_id UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash VARCHAR(255) NOT NULL UNIQUE,
  scopes_csv TEXT NOT NULL DEFAULT '',
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS refresh_tokens_expires_at_idx ON refresh_tokens(expires_at);
CREATE INDEX IF NOT EXISTS refresh_tokens_realm_id_idx ON refresh_tokens(realm_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_revoked_at_idx ON refresh_tokens(revoked_at);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  realm_id UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash VARCHAR(255) NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS password_reset_tokens_expires_at_idx ON password_reset_tokens(expires_at);
CREATE INDEX IF NOT EXISTS password_reset_tokens_used_at_idx ON password_reset_tokens(used_at);

