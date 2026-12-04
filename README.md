# pg_oauth_keycloak

`pg_oauth_keycloak` is an OAuth validator module for **PostgreSQL 18 and 19**. It lets clients log in to PostgreSQL with Keycloak access tokens, using the native `oauth` authentication method.

- **Offline validation:** checks the JWT signature against Keycloak's JWKS (RS256/384/512). The JWKS is cached once for the whole server.
- **Online validation (optional):** RFC 7662 introspection, which honours token revocation.
- **Strict claim checks** on both paths: `iss`, `aud`/`azp`, `typ=Bearer`, `exp` and `nbf`.
- **Role check in the validator:** the requested role must match the token identity, and SUPERUSER and BYPASSRLS roles are refused by default. This makes `delegate_ident_mapping=1` safe.
- **Token claims for row-level security:** Keycloak groups, realm roles and selected claims (for example `department`) become read-only session variables.
- [`ducklake_rls/`](ducklake_rls/) applies tag-driven RLS to a [DuckLake](https://ducklake.select) catalog stored in PostgreSQL.

> **Status: experimental.** The module passes a black-box attack suite ([`test/security/`](test/security/)) on PostgreSQL 18.7 and 19.0, but it has not had an independent security audit. Review it before production use.

---

## Contents

1. [Requirements](#1-requirements)
2. [Build and install](#2-build-and-install)
3. [Keycloak configuration](#3-keycloak-configuration)
4. [PostgreSQL configuration](#4-postgresql-configuration)
5. [Connecting](#5-connecting)
6. [Session variables and row-level security](#6-session-variables-and-row-level-security)
7. [Parameter reference](#7-parameter-reference)
8. [Security model](#8-security-model)
9. [Tests](#9-tests)
10. [Troubleshooting](#10-troubleshooting)

---

## 1. Requirements

- PostgreSQL 18 or 19, with server development headers.
- libcurl, OpenSSL 3 and jansson, including their development headers.
- Keycloak (any OIDC-capable version), reachable from the database server over **https**. Plain `http://` is accepted only for loopback addresses.

```bash
# Debian / Ubuntu (PGDG repository)
sudo apt-get install -y build-essential postgresql-server-dev-18 \
     libcurl4-openssl-dev libssl-dev libjansson-dev

# RHEL / Fedora / Rocky
sudo dnf install -y gcc make postgresql18-devel libcurl-devel openssl-devel jansson-devel
```

## 2. Build and install

```bash
git clone https://github.com/0814celsus/pg_keykloak_validator.git
cd pg_keykloak_validator
make PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config
sudo make install PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config
```

`PG_CONFIG` selects which PostgreSQL installation to build against.

## 3. Keycloak configuration

1. **Client for PostgreSQL** (for example `postgres-validator`):
   - Turn **Client authentication** on.
   - Copy the client secret. The module only needs it for introspection.
   - The module uses this client ID as the **required audience**.
2. **Client for your applications** (for example `my-app`), which users get tokens from:
   - Enable the grants your clients use. psql's built-in flow needs **Device authorization grant**.
   - Add an **Audience** mapper so that tokens include `postgres-validator` in `aud`: go to *Client scopes → my-app-dedicated → Add mapper → By configuration → Audience*, set *Included Client Audience* to `postgres-validator`, and turn on *Add to access token*. Without this mapper, every login fails with "audience does not include client_id".
3. **Groups:** add a *Group Membership* mapper with token claim name `groups` and *Add to access token* turned on. *Full group path* gives values like `/sales/emea`.
4. **Department or other attributes:** add a *User Attribute* mapper (for example `department`) and list the claim name in `oauth_keycloak.export_claims`.
5. **Usernames:** the default identity is `preferred_username`. Make sure users **cannot change their username** (*Realm settings → Login → Edit username* off), or use `identity_claim = 'sub'` together with a `pg_ident.conf` map.

## 4. PostgreSQL configuration

`postgresql.conf` (both library settings need a restart):

```ini
oauth_validator_libraries = 'pg_oauth_keycloak'
shared_preload_libraries  = 'pg_oauth_keycloak'   # registers the session variables in EVERY session

oauth_keycloak.realm_url  = 'https://keycloak.example.com/realms/my-realm'   # must equal the token "iss"
oauth_keycloak.client_id  = 'postgres-validator'                             # required audience
#oauth_keycloak.client_secret = '...'            # only for introspection
#oauth_keycloak.use_introspection = off
#oauth_keycloak.identity_claim = 'preferred_username'
#oauth_keycloak.export_claims = 'department'
```

`pg_hba.conf`:

```
# TYPE  DATABASE  USER  ADDRESS      METHOD  OPTIONS
hostssl mydb      all   10.0.0.0/8   oauth   issuer="https://keycloak.example.com/realms/my-realm" scope="openid"
```

Identity mapping options:

| | pg_hba option | Who decides the role |
|---|---|---|
| A | (none) | PostgreSQL. The identity must equal the role name. |
| B | `map=oauth_map` | `pg_ident.conf`. You may set `match_role_to_identity = off`. |
| C | `delegate_ident_mapping=1` | The validator. Safe only with `match_role_to_identity = on` (the default). |

Create the login roles:

```sql
CREATE ROLE alice LOGIN;
GRANT CONNECT ON DATABASE mydb TO alice;
```

## 5. Connecting

libpq does **not** accept a raw token as a password. The options are:

- **psql, device flow:**

  ```bash
  psql "host=db dbname=mydb user=alice oauth_issuer=https://keycloak.example.com/realms/my-realm oauth_client_id=my-app"
  ```

  psql prints a URL and a code; you sign in to Keycloak in your browser.
- **DuckDB** (postgres extension 1.5+), with a token you already have:

  ```sql
  -- shell: export PGOAUTHTOKEN=<access token>   (also works for ducklake:postgres: attaches)
  -- or, for plain postgres attaches only: SET pg_oauth_token = '<access token>';
  ATTACH 'host=db dbname=mydb user=alice oauth_issuer=https://keycloak.example.com/realms/my-realm oauth_client_id=my-app'
    AS pg (TYPE postgres);
  ```

- **Your own libpq application:** install a `PQsetAuthDataHook()` handler for `PQAUTHDATA_OAUTH_BEARER_TOKEN` that returns the token.

## 6. Session variables and row-level security

After a successful login the validator writes these variables. Users cannot `SET`, `RESET` or `set_config()` them, cannot pass them as startup options, and `ALTER ROLE`/`ALTER DATABASE … SET` values are overridden.

| Variable | Content |
|---|---|
| `oauth_keycloak.authenticated` | `on` in sessions authenticated by this module |
| `oauth_keycloak.session_sub`, `session_email`, `session_scopes` | the claims of the same name |
| `oauth_keycloak.session_groups_json` | JSON array of `groups` |
| `oauth_keycloak.session_roles_json` | JSON array of `realm_access.roles` |
| `oauth_keycloak.session_claims` | JSON object holding the claims listed in `export_claims` |
| `oauth_keycloak.session_groups`, `session_roles`, `session_resource_roles` | comma-separated forms. Values containing `,` are left out, so prefer the JSON variables. |

`system_user` is `oauth:<identity>` and cannot be forged by password, peer or cert sessions. Use it in policies as a second guard:

```sql
CREATE FUNCTION oauth_groups() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN system_user LIKE 'oauth:%'
              THEN coalesce(nullif(current_setting('oauth_keycloak.session_groups_json', true), ''), '[]')::jsonb
              ELSE '[]'::jsonb END $$;

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY by_group ON orders USING (oauth_groups() ? tenant_group);

-- department claim (export_claims = 'department')
CREATE POLICY by_dept ON reports
  USING (current_setting('oauth_keycloak.session_claims', true)::jsonb ->> 'department' = department);
```

Table owners, superusers and BYPASSRLS roles skip RLS. That is why the validator refuses OAuth logins to SUPERUSER and BYPASSRLS roles. Superusers can still change these variables.

For tag-based schema, table and column visibility in a DuckLake catalog, see [`ducklake_rls/`](ducklake_rls/).

## 7. Parameter reference

All parameters can be reloaded without a restart (`SELECT pg_reload_conf()`).

| Parameter | Default | Description |
|---|---|---|
| `oauth_keycloak.realm_url` | — | **Required.** Realm URL. Must equal `iss`. https, or http to loopback only. |
| `oauth_keycloak.client_id` | — | **Required.** Required audience (`aud`, and `azp` when there are several audiences). Also the introspection client. |
| `oauth_keycloak.client_secret` | — | Introspection secret, sent with HTTP Basic auth. Superuser-only. |
| `oauth_keycloak.use_introspection` | `off` | `on`: validate online via introspection, with the same claim checks. `off`: JWKS first, and introspection only on technical errors. |
| `oauth_keycloak.introspection_fallback` | `off` | With introspection on, use JWKS while Keycloak is unreachable. Revoked tokens are then accepted during the outage. |
| `oauth_keycloak.identity_claim` | `preferred_username` | `preferred_username`, `sub`, or `email` (requires `email_verified`). |
| `oauth_keycloak.match_role_to_identity` | `on` | The requested role must equal the identity. |
| `oauth_keycloak.allow_privileged_roles` | `off` | Allow OAuth logins to SUPERUSER or BYPASSRLS roles. |
| `oauth_keycloak.export_claims` | — | Comma-separated top-level claims copied into `session_claims`. |
| `oauth_keycloak.jwks_cache_ttl` | `3600` | JWKS cache lifetime in seconds. Refetches for unknown key IDs happen at most every 10 s, server-wide. |
| `oauth_keycloak.http_timeout` | `10` | Seconds. Keep it below `authentication_timeout`. |
| `oauth_keycloak.verify_ssl` | `on` | Never turn off in production. |

## 8. Security model

- Accepted algorithms are an allow-list (RS256/384/512) and must match the JWK's `alg`. `none`, HMAC algorithms and keys under 2048 bits are rejected.
- A token answered `active:false` by introspection is never retried offline. Technical errors fail closed unless `introspection_fallback` is on.
- The JWKS is shared through a DSM segment, and refetches for unknown key IDs are rate-limited. Unauthenticated clients can't use the server to flood Keycloak.
- Validation problems are logged at `COMMERROR`, so they go to the server log only and are never sent to the client.
- Session variables are `PGC_SUSET` plus `GUC_DISALLOW_IN_FILE`, written with `PGC_S_OVERRIDE`, and the `oauth_keycloak.` prefix is reserved. Without `shared_preload_libraries` these protections apply only inside OAuth sessions. Policies should therefore also check `system_user`.

## 9. Tests

[`test/security/`](test/security/) contains a mock Keycloak, a raw wire-protocol client that can send malicious tokens, and 32 attack and functional tests:

```bash
make test-security PG_BINDIR=/usr/lib/postgresql/18/bin
```

[`ducklake_rls/test_ducklake_rls.sh`](ducklake_rls/test_ducklake_rls.sh) tests the DuckLake RLS layer end to end, from DuckDB through OAuth.

## 10. Troubleshooting

Look for `pg_oauth_keycloak:` lines in the server log.

| Log message | Fix |
|---|---|
| `audience does not include client_id` | Add the Audience mapper (§3). |
| `issuer mismatch` | `realm_url` must equal `iss` exactly (no trailing slash). |
| `identity "x" may not connect as role "y"` | Connect as the role named in the token, or use a `pg_ident.conf` map with `match_role_to_identity = off`. |
| `role "x" is SUPERUSER or BYPASSRLS; refusing OAuth login` | Intended. Use an unprivileged role. |
| `token type is not 'Bearer'` | You sent an ID or refresh token. Send the access token. |
| `JWKS document invalid` / `request … failed` | Check network, DNS and TLS from the database host to Keycloak. A private CA must be in the system trust store. |
| `realm_url must use https://` | Plain http is allowed for loopback only. |

## License

PostgreSQL License — see [LICENSE](LICENSE).
