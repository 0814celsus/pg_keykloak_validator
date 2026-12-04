#!/usr/bin/env bash
# End-to-end test: DuckDB (OAuth via pg_oauth_token) → PostgreSQL + pg_oauth_keycloak
# → RLS on the DuckLake catalog driven by ducklake_tag / ducklake_column_tag.
#
#   test_ducklake_rls.sh <duckdb-binary> <pg-port> <pg-socket-dir> <data-path>
#
# Expects: mock IdP on :18080, hardened module, a "lake" database whose
# DuckLake catalog is owned by lake_owner (password 'lake'), pg_hba lines
#   host lake lake_owner 127.0.0.1/32 password
#   host lake all        127.0.0.1/32 oauth issuer=... scope=openid
set -uo pipefail
DUCK=$1; PORT=$2; SOCK=$3; DATA=$4
HERE=$(cd "$(dirname "$0")" && pwd)
ISS="http://127.0.0.1:18080/realms/test"
PSQL="psql -X -q -h $SOCK -p $PORT -U postgres -d lake -v ON_ERROR_STOP=1"
OWNER="ducklake:postgres:host=127.0.0.1 port=$PORT dbname=lake user=lake_owner password=lake"
export PGOAUTHDEBUG=UNSAFE   # test IdP is http://127.0.0.1 — never set this in production

mint() {  # user groups-json department
  python3 - "$@" <<'EOF'
import json, os, sys, time, urllib.request
u, groups, dept = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3]
now = int(time.time())
c = {"iss": "http://127.0.0.1:18080/realms/test", "aud": "pg-validator", "azp": "pg-validator",
     "typ": "Bearer", "exp": now + 600, "iat": now, "sub": f"uuid-{u}",
     "preferred_username": u, "groups": groups,
     "realm_access": {"roles": json.loads(os.environ.get("ROLES", "[]"))}}
if dept:
    c["department"] = dept
req = urllib.request.Request("http://127.0.0.1:18080/mint", json.dumps(c).encode())
print(json.load(urllib.request.urlopen(req))["token"])
EOF
}

echo "== 1. owner: move inlined rows to Parquet, disable inlining, add more data"
$DUCK -c "
LOAD ducklake; LOAD postgres;
ATTACH '$OWNER' AS lk (DATA_PATH '$DATA/');
CALL lk.set_option('data_inlining_row_limit', 0);
CALL ducklake_flush_inlined_data('lk');
INSERT INTO lk.sales.orders VALUES (3,'initech',75,'777-88-9999','EU');
" || exit 1

echo "== 2. install RLS + tags + grants"
$PSQL -c "CREATE ROLE carol LOGIN" 2>/dev/null; $PSQL -c "CREATE ROLE dave LOGIN" 2>/dev/null
$PSQL -c "DROP SCHEMA IF EXISTS __security CASCADE; DELETE FROM ducklake_tag WHERE key IN ('access','pii'); DELETE FROM ducklake_column_tag WHERE key IN ('access','pii');" >/dev/null
$PSQL -v catalog_owner=lake_owner -v reader_role=lake_reader -f "$HERE/ducklake_rls.sql" || exit 1
$PSQL <<'SQL' || exit 1
GRANT lake_reader TO alice, bob, carol, dave;
SET ROLE lake_owner;
INSERT INTO __security.controlled_keys VALUES ('access'), ('pii') ON CONFLICT DO NOTHING;
INSERT INTO __security.grants VALUES
  ('department', 'hr',         'access', 'hr'),          -- hr department sees schema hr
  ('group',      '/sales',     'access', 'sales'),       -- /sales group sees access=sales
  ('role',       'pii_reader', 'pii',    'restricted')   -- realm role pii_reader sees PII
ON CONFLICT DO NOTHING;
SELECT __security.tag_object('hr', NULL, 'access', 'hr');
SELECT __security.tag_object('sales', 'v_orders', 'access', 'sales');
SELECT __security.tag_column('sales', 'orders', 'ssn', 'pii', 'restricted');
SQL

echo "== 2b. owner DuckDB still attaches with classification tags present"
$DUCK -c "LOAD ducklake; LOAD postgres; ATTACH '$OWNER' AS lk; COMMENT ON COLUMN lk.sales.orders.amount IS 'net amount'; SELECT count(*) AS owner_sees_orders FROM lk.sales.orders;" 2>&1 || exit 1

as_user() {  # user groups dept sql...
  local u=$1 g=$2 d=$3; shift 3
  local tok; tok=$(mint "$u" "$g" "$d")
  echo; echo "---------------- $u  groups=$g department=${d:-none} roles=${ROLES:-[]}"
  # DuckDB 1.5.6: SET pg_oauth_token is NOT passed to the connection the
  # ducklake extension opens for its metadata catalog; PGOAUTHTOKEN is.
  PGOAUTHTOKEN="$tok" $DUCK -c "
LOAD ducklake; LOAD postgres;
ATTACH 'ducklake:postgres:host=127.0.0.1 port=$PORT dbname=lake user=$u oauth_issuer=$ISS oauth_client_id=pg-validator' AS lk (READ_ONLY, DATA_PATH '$DATA/');
$*" 2>&1
}

Q="
SELECT schema_name, table_name AS name, 'table' AS kind FROM duckdb_tables() WHERE database_name = 'lk'
UNION ALL SELECT schema_name, view_name, 'view' FROM duckdb_views() WHERE database_name = 'lk' ORDER BY ALL;
SELECT * FROM lk.sales.orders ORDER BY id;
"
as_user alice '["/sales"]' sales "$Q SELECT * FROM lk.sales.v_orders; SELECT * FROM lk.hr.salaries;"
as_user bob   '["/hr"]'    hr    "$Q SELECT * FROM lk.hr.salaries; SELECT * FROM lk.sales.v_orders;"
as_user carol '[]'         ''    "$Q"
ROLES='["pii_reader"]' as_user dave '["/sales"]' sales "$Q"   # realm role pii_reader

echo; echo "== 3. alice queries the catalog directly (what RLS hides at the SQL level)"
tok=$(mint alice '["/sales"]' sales)
$DUCK -c "
LOAD postgres; SET pg_oauth_token = '$tok';
ATTACH 'host=127.0.0.1 port=$PORT dbname=lake user=alice oauth_issuer=$ISS oauth_client_id=pg-validator' AS p (TYPE postgres, READ_ONLY);
SELECT * FROM postgres_query('p', 'SELECT table_id, column_name FROM ducklake_column WHERE end_snapshot IS NULL ORDER BY 1,2');
SELECT * FROM postgres_query('p', 'SELECT count(*) AS ssn_stats FROM ducklake_file_column_stats s JOIN ducklake_column c USING (table_id, column_id) WHERE c.column_name = ''ssn''');
SELECT * FROM postgres_query('p', 'SELECT count(*) AS change_log_rows FROM ducklake_snapshot_changes');
SELECT * FROM postgres_query('p', 'SELECT count(*) AS grants_readable FROM __security.grants');
" 2>&1

echo; echo "== 4. LIMIT: alice reads a visible table's Parquet file directly"
$DUCK -c "
LOAD postgres; SET pg_oauth_token = '$tok';
ATTACH 'host=127.0.0.1 port=$PORT dbname=lake user=alice oauth_issuer=$ISS oauth_client_id=pg-validator' AS p (TYPE postgres, READ_ONLY);
SET VARIABLE files = (SELECT list('$DATA/' || spath || tpath || fpath) FROM postgres_query('p',
  'SELECT s.path AS spath, t.path AS tpath, f.path AS fpath FROM ducklake_data_file f JOIN ducklake_table t USING (table_id) JOIN ducklake_schema s USING (schema_id) WHERE t.table_name = ''orders'' AND f.end_snapshot IS NULL'));
SELECT * FROM read_parquet(getvariable('files'), union_by_name = true) ORDER BY id;
" 2>&1
