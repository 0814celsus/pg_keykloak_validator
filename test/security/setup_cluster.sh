#!/usr/bin/env bash
# Create a throw-away PostgreSQL cluster wired to the mock IdP.
#
#   setup_cluster.sh <pg_bindir> <module.so> <datadir> <port>
#
# The module .so is copied into the pkglibdir that belongs to <pg_bindir>.
# Databases:
#   plain  - oauth, authn_id must equal the role name (no map)
#   deleg  - oauth, delegate_ident_mapping=1 (validator decides)
#   pwdb   - cleartext password (non-OAuth session, for GUC tamper tests)
set -euo pipefail
BIN=$1; SO=$2; DATA=$3; PORT=$4
IDP_PORT=${MOCK_IDP_PORT:-18080}
REALM="http://127.0.0.1:${IDP_PORT}/realms/test"
SOCK=${SOCKDIR:-/tmp/pgsock.$PORT}; mkdir -p "$SOCK"
PKGLIB=$("$BIN/pg_config" --pkglibdir 2>/dev/null || echo "$(dirname "$BIN")/lib")

if ! cmp -s "$SO" "$PKGLIB/pg_oauth_keycloak.so"; then
  cp "$SO" "$PKGLIB/pg_oauth_keycloak.so" 2>/dev/null || {
    echo "cannot write $PKGLIB — run 'sudo make install' first" >&2; exit 1; }
fi
"$BIN/pg_ctl" -D "$DATA" -m immediate stop >/dev/null 2>&1 || true
rm -rf "$DATA"; mkdir -p "$DATA"
"$BIN/initdb" -D "$DATA" -U postgres -A trust >/dev/null

cat >> "$DATA/postgresql.conf" <<EOF
port = $PORT
listen_addresses = '127.0.0.1'
unix_socket_directories = '$SOCK'
logging_collector = off
log_min_messages = info
log_connections = 'authentication'
oauth_validator_libraries = 'pg_oauth_keycloak'
oauth_keycloak.realm_url = '$REALM'
oauth_keycloak.client_id = 'pg-validator'
oauth_keycloak.client_secret = 's3cret'
oauth_keycloak.verify_ssl = on
EOF
if [ -n "${EXTRA_CONF:-}" ]; then printf '%b\n' "$EXTRA_CONF" >> "$DATA/postgresql.conf"; fi

cat > "$DATA/pg_hba.conf" <<EOF
local all   all                 trust
host  pwdb  all   127.0.0.1/32  password
host  deleg all   127.0.0.1/32  oauth issuer="$REALM" scope="openid" delegate_ident_mapping=1
host  plain all   127.0.0.1/32  oauth issuer="$REALM" scope="openid"
EOF

"$BIN/pg_ctl" -D "$DATA" -l "$DATA/server.log" -w start >/dev/null
P="${PSQL:-psql} -X -q -h $SOCK -p $PORT -U postgres -v ON_ERROR_STOP=1"
$P -d postgres <<'SQL'
CREATE ROLE alice LOGIN;
CREATE ROLE bob LOGIN;
CREATE ROLE mallory LOGIN PASSWORD 'mallory';
CREATE DATABASE plain; CREATE DATABASE deleg; CREATE DATABASE pwdb;
SQL
echo "$SOCK" > "$DATA/sockdir"
echo "cluster up: port=$PORT data=$DATA sock=$SOCK"
